package main

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/oklog/ulid/v2"
	"github.com/xuri/excelize/v2"
)

func TestLegacyMigrationAndExportReproduction(t *testing.T) {
	dsn := os.Getenv("DEMO_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set DEMO_TEST_DATABASE_URL to a PostgreSQL database where the test can create an isolated schema")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	admin, err := pgxpool.New(ctx, dsn)
	check(t, err)
	defer admin.Close()

	sandbox := "exports_test_" + strings.ToLower(ulid.Make().String())
	identifier := pgx.Identifier{sandbox}.Sanitize()
	_, err = admin.Exec(ctx, "CREATE SCHEMA "+identifier)
	check(t, err)
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if _, err := admin.Exec(cleanup, "DROP SCHEMA "+identifier+" CASCADE"); err != nil {
			t.Errorf("drop isolated test schema: %v", err)
		}
	}()
	config, err := pgxpool.ParseConfig(dsn)
	check(t, err)
	config.ConnConfig.RuntimeParams["search_path"] = sandbox
	pool, err := pgxpool.NewWithConfig(ctx, config)
	check(t, err)
	defer pool.Close()

	rules, err := loadRules("../rules/demo.yaml")
	check(t, err)
	store := Store{pool}
	_, err = pool.Exec(ctx, schema)
	check(t, err)
	legacy := replayBatch(time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)).Events[0]
	legacyDecision := rules.evaluate(legacy, false)
	_, err = pool.Exec(ctx, `INSERT INTO events
		(event_id, host_id, ts_utc, destination_ip, destination_port, source, status, payload, decision)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::jsonb - 'thresholds')`,
		legacy.ID, legacy.Host, legacy.Time, netip.MustParseAddr(legacy.DestinationIP),
		int32(legacy.DestinationPort), legacy.Source, legacyDecision.Status, legacy, legacyDecision)
	check(t, err)
	oldEvidence, err := makeEvidence(Record{Event: legacy, Decision: legacyDecision})
	check(t, err)
	_, err = store.saveArtifact(ctx, oldEvidence)
	check(t, err)

	check(t, store.migrate(ctx))
	check(t, store.migrate(ctx))
	var pid int64
	var src netip.Addr
	err = pool.QueryRow(ctx, `SELECT pid, source_ip FROM events WHERE event_id = $1`, legacy.ID).Scan(&pid, &src)
	check(t, err)
	if pid != int64(legacy.PID) || src.String() != legacy.SourceIP {
		t.Fatalf("unexpected legacy typed fields: %d, %s", pid, src)
	}

	handler := API{store: store, rules: rules, operator: "demo-integrator"}.routes(t.TempDir())
	request := func(method, path string, body any, status int) *httptest.ResponseRecorder {
		t.Helper()
		payload, err := json.Marshal(body)
		check(t, err)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(method, path, bytes.NewReader(payload)))
		if response.Code != status {
			t.Fatalf("%s %s status %d, want %d: %s", method, path, response.Code, status, response.Body)
		}
		return response
	}
	download := func(path, sha string) []byte {
		t.Helper()
		response := request(http.MethodGet, path, nil, http.StatusOK)
		if response.Header().Get("X-Content-SHA256") != sha || digest(response.Body.Bytes()) != sha {
			t.Fatalf("invalid download digest: %s", path)
		}
		return response.Body.Bytes()
	}
	legacyRecord := readResponse[Record](t, request(http.MethodGet, "/v1/events/"+legacy.ID, nil, http.StatusOK))
	if legacyRecord.Batch != nil || legacyRecord.Environment != environmentUnknown || legacyRecord.Thresholds.Alert != 70 {
		t.Fatalf("unexpected legacy lineage: %+v", legacyRecord)
	}
	download("/v1/evidence/"+oldEvidence.ID+"/download", oldEvidence.SHA256)

	start := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	batch := replayBatch(start)
	result := readResponse[BatchResult](t, request(http.MethodPost, "/v1/events", batch, http.StatusOK))
	if result.Inserted != 4 {
		t.Fatalf("expected four inserts: %+v", result)
	}
	repeat := readResponse[BatchResult](t, request(http.MethodPost, "/v1/events", batch, http.StatusOK))
	if repeat.Inserted != 0 || repeat.Duplicates != 4 {
		t.Fatalf("retry changed events: %+v", repeat)
	}
	conflict := batch
	conflict.AgentVersion = "different"
	request(http.MethodPost, "/v1/events", conflict, http.StatusConflict)

	late := batch.Events[0]
	late.ID = ulid.Make().String()
	late.Time = start.Add(2 * time.Hour)
	conflictingEvent := batch.Events[1]
	conflictingEvent.PID++
	invalidBatch := Batch{ID: ulid.Make().String(), Schema: 1, AgentVersion: "integration-test", Events: []Event{late, conflictingEvent}}
	request(http.MethodPost, "/v1/events", invalidBatch, http.StatusConflict)
	request(http.MethodGet, "/v1/events/"+late.ID, nil, http.StatusNotFound)
	var orphan bool
	err = pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM ingest_batches WHERE batch_id = $1)`, invalidBatch.ID).Scan(&orphan)
	check(t, err)
	if orphan {
		t.Fatal("conflicting batch was partially saved")
	}

	record := readResponse[Record](t, request(http.MethodGet, "/v1/events/"+batch.Events[0].ID, nil, http.StatusOK))
	if record.Batch == nil || record.Batch.ID != batch.ID || record.Batch.Schema != batch.Schema ||
		record.Batch.Agent != batch.AgentVersion || record.Batch.ReceivedAt.IsZero() || record.Environment != environmentDemo {
		t.Fatalf("missing ingestion lineage: %+v", record)
	}
	summary := readResponse[map[string]int](t, request(http.MethodGet,
		"/v1/events/summary?from=2026-10-01T00:00:00Z&to=2027-01-01T00:00:00Z&source=replay&environment=demo",
		nil, http.StatusOK))
	if !reflect.DeepEqual(summary, map[string]int{"normal": 1, "review": 1, "alert": 2}) {
		t.Fatalf("unexpected console counts: %v", summary)
	}

	reportBody := map[string]string{"quarter": "2026-Q4", "source": "replay", "environment": "demo"}
	csvBody := map[string]string{"from_date": "2026-10-01", "to_date": "2026-12-31", "source": "replay", "environment": "demo"}
	csvEndpoint := "/v1/products/outbound-risk-daily/exports"
	report := readResponse[ExportRun](t, request(http.MethodPost, "/v1/reports", reportBody, http.StatusCreated))
	product := readResponse[ExportRun](t, request(http.MethodPost, csvEndpoint, csvBody, http.StatusCreated))
	reportRange := report.Selection
	reportRange.Quarter = ""
	if product.EventCount != 4 || report.EventCount != 4 || product.Selection != reportRange {
		t.Fatalf("report and CSV disagree on inputs: %+v %+v", report, product)
	}
	manifest := readResponse[ExportRun](t, request(http.MethodGet, "/v1/exports/"+report.ID, nil, http.StatusOK))
	if !reflect.DeepEqual(manifest, report) || manifest.Operator != "demo-integrator" ||
		manifest.OperatorSource != "gateway_os_account" || manifest.ExportedAt.IsZero() ||
		!reflect.DeepEqual(manifest.Fields, reportFields) || len(manifest.Policies) != 1 ||
		manifest.Policies[0] != (RulePolicy{rules.Version, Thresholds{40, 70}}) {
		t.Fatalf("incomplete export metadata: %+v", manifest)
	}
	reportData := workbookRows(t, download(report.DownloadURL, report.SHA256))
	if !reflect.DeepEqual(reportData[summarySheet][4], []string{"样例回放", "4", "1", "1", "2"}) ||
		len(reportData[detailSheet]) != 4 ||
		!reflect.DeepEqual(reportData[appendixSheet][6], []string{rules.Version, "40", "70"}) {
		t.Fatalf("unexpected report worksheets: %v", reportData)
	}
	csvData := download(product.DownloadURL, product.SHA256)
	csvRows, err := csv.NewReader(bytes.NewReader(csvData)).ReadAll()
	check(t, err)
	if !reflect.DeepEqual(csvRows, [][]string{
		dailyFields,
		{"2026-10-01", "demo", "replay", "alert", "2"},
		{"2026-10-01", "demo", "replay", "normal", "1"},
		{"2026-10-01", "demo", "replay", "review", "1"},
	}) {
		t.Fatalf("unexpected aggregate CSV: %v", csvRows)
	}

	full := Batch{ID: ulid.Make().String(), Schema: 1, AgentVersion: "integration-full"}
	for _, address := range []string{"127.0.0.1", "192.168.5.5", "fe80::2", "192.0.2.77"} {
		event := batch.Events[0]
		event.ID, event.Source, event.CaptureMode = ulid.Make().String(), sourceLive, captureFull
		event.Process, event.DestinationIP = nil, address
		if strings.Contains(address, ":") {
			event.SourceIP, event.SourceScope, event.DestinationScope = "fe80::1", 5, 7
		}
		full.Events = append(full.Events, event)
	}
	if got := readResponse[BatchResult](t, request(http.MethodPost, "/v1/events", full, http.StatusOK)); got.Inserted != 4 {
		t.Fatalf("insert full observations: %+v", got)
	}
	if got := readResponse[BatchResult](t, request(http.MethodPost, "/v1/events", full, http.StatusOK)); got.Duplicates != 4 {
		t.Fatalf("retry full observations: %+v", got)
	}
	for index, scope := range []string{scopeLoopback, scopePrivate, scopePrivate, scopeOther} {
		event := full.Events[index]
		view := readResponse[Record](t, request(http.MethodGet, "/v1/events/"+event.ID, nil, http.StatusOK))
		if view.CaptureMode != captureFull || view.PeerScope != scope || view.Direction != "unknown" ||
			view.Status != statusObserved || view.RuleVersion != "" || len(view.Hits) != 0 || view.Process != nil ||
			view.SourceScope != event.SourceScope || view.DestinationScope != event.DestinationScope {
			t.Fatalf("incorrect full TCP observation: %+v", view)
		}
	}
	filtered := readResponse[struct{ Events []Record }](t, request(http.MethodGet,
		"/v1/events?capture_mode=full&peer_scope=private_link_local", nil, http.StatusOK))
	observed := readResponse[map[string]int](t, request(http.MethodGet,
		"/v1/events/summary?capture_mode=full&peer_scope=private_link_local", nil, http.StatusOK))
	if len(filtered.Events) != 2 || !reflect.DeepEqual(observed, map[string]int{statusObserved: 2}) {
		t.Fatalf("full view list and summary disagree: %v / %v", filtered, observed)
	}
	request(http.MethodGet, "/v1/events?peer_scope=loopback", nil, http.StatusBadRequest)
	unfilteredReport := readResponse[ExportRun](t, request(http.MethodPost, "/v1/reports",
		map[string]string{"quarter": "2026-Q4"}, http.StatusCreated))
	unfilteredCSV := readResponse[ExportRun](t, request(http.MethodPost, csvEndpoint,
		map[string]string{"from_date": "2026-10-01", "to_date": "2026-12-31"}, http.StatusCreated))
	if unfilteredReport.EventCount != 4 || unfilteredCSV.EventCount != 4 {
		t.Fatal("full observations leaked into the targeted-risk products")
	}

	rules.Version = "after-export"
	validBatch := Batch{ID: ulid.Make().String(), Schema: 1, AgentVersion: "integration-test", Events: []Event{late}}
	request(http.MethodPost, "/v1/events", validBatch, http.StatusOK)
	newReport := readResponse[ExportRun](t, request(http.MethodPost, "/v1/reports", reportBody, http.StatusCreated))
	newProduct := readResponse[ExportRun](t, request(http.MethodPost, csvEndpoint, csvBody, http.StatusCreated))
	if newReport.EventCount != 5 || newProduct.EventCount != 5 || len(newReport.Policies) != 2 {
		t.Fatalf("new exports did not include the late event: %+v %+v", newReport, newProduct)
	}
	redo := func(original ExportRun) ExportRun {
		run := readResponse[ExportRun](t, request(http.MethodPost, "/v1/exports/"+original.ID+"/reproduce", nil, http.StatusCreated))
		if run.ReproducedFrom == nil || *run.ReproducedFrom != original.ID || run.EventCount != 4 {
			t.Fatalf("reproduction changed membership: %+v", run)
		}
		return run
	}
	reproduced := redo(report)
	if actual := workbookRows(t, download(reproduced.DownloadURL, reproduced.SHA256)); !reflect.DeepEqual(actual, reportData) {
		t.Fatalf("reproduced report changed: %v", actual)
	}
	reproducedCSV := redo(product)
	if !bytes.Equal(download(reproducedCSV.DownloadURL, reproducedCSV.SHA256), csvData) {
		t.Fatal("reproduced CSV changed")
	}

	targeted := full.Events[3]
	targeted.ID, targeted.CaptureMode = ulid.Make().String(), ""
	afterFull := Batch{ID: ulid.Make().String(), Schema: 1, AgentVersion: "integration-targeted", Events: []Event{targeted}}
	request(http.MethodPost, "/v1/events", afterFull, http.StatusOK)
	risk := readResponse[Record](t, request(http.MethodGet, "/v1/events/"+targeted.ID, nil, http.StatusOK))
	if risk.Status != "review" || len(risk.Hits) != 1 || risk.Hits[0].ID != "R-06" {
		t.Fatalf("a full observation changed the targeted baseline: %+v", risk)
	}

	t.Run("cursor under concurrent ingestion", func(t *testing.T) {
		rangeQuery := "/v1/events?pagination=cursor&host_id=seek-test&from=2026-10-01T00:00:00Z&to=2027-01-01T00:00:00Z&limit=2"
		request("GET", "/v1/events?pagination=cursor", nil, 400)
		request("GET", rangeQuery+"&page=1", nil, 400)
		request("GET", strings.Replace(rangeQuery, "limit=2", "limit=1001", 1), nil, 400)
		request("GET", strings.Replace(rangeQuery, "2027-01", "2027-06", 1), nil, 400)
		request("GET", rangeQuery+"&cursor=bad", nil, 400)
		b := Batch{ID: ulid.Make().String(), Schema: 1, AgentVersion: "seek-test"}
		for i := 0; i < 4; i++ {
			e := batch.Events[0]
			e.ID, e.Host, e.Time = ulid.Make().String(), "seek-test", start.Add(999*time.Nanosecond)
			b.Events = append(b.Events, e)
		}
		request("POST", "/v1/events", b, 200)
		type result struct {
			Events []Record
			Next   string `json:"next_cursor"`
		}
		first := readResponse[result](t, request("GET", rangeQuery, nil, 200))
		if len(first.Events) != 2 || first.Next == "" {
			t.Fatal("missing first page or cursor")
		}
		newer := b.Events[0]
		newer.ID, newer.Time = ulid.Make().String(), start.Add(time.Minute)
		request("POST", "/v1/events", Batch{ulid.Make().String(), 1, "seek-test", []Event{newer}}, 200)
		request("GET", strings.Replace(rangeQuery, "seek-test", "other", 1)+"&cursor="+first.Next, nil, 400)
		second := readResponse[result](t, request("GET", rangeQuery+"&cursor="+first.Next, nil, 200))
		var got, want []string
		for _, e := range append(first.Events, second.Events...) {
			got = append(got, e.ID)
		}
		for _, e := range b.Events {
			want = append(want, e.ID)
		}
		slices.Sort(got)
		slices.Sort(want)
		if second.Next != "" || !slices.Equal(got, want) {
			t.Fatalf("unstable seek pages: %v vs %v", got, want)
		}
	})

	t.Run("archived artifact access", func(t *testing.T) {
		evidence := readResponse[Artifact](t, request("POST", "/v1/events/"+legacy.ID+"/evidence", nil, 200))
		if evidence.ID != oldEvidence.ID {
			t.Fatal("legacy evidence replaced")
		}
		download("/v1/evidence/"+evidence.ID+"/download", oldEvidence.SHA256)
		type history struct{ Entries []AccessEntry }
		log := readResponse[history](t, request("GET", "/v1/artifacts/"+evidence.ID+"/access", nil, 200))
		if len(log.Entries) < 2 || log.Entries[0].Action != "download_requested" ||
			log.Entries[1].Action != "evidence_requested" || log.Entries[0].Operator != "demo-integrator" ||
			!slices.Contains(log.Entries[0].Fields["event.json"], "event_id") {
			t.Fatalf("incomplete evidence history: %+v", log)
		}
		csvLog := readResponse[history](t, request("GET", "/v1/artifacts/"+product.ID+"/access", nil, 200))
		if len(csvLog.Entries) == 0 || !slices.Equal(csvLog.Entries[0].Fields["csv"], dailyFields) {
			t.Fatal("CSV access fields differ from delivered product")
		}
	})
	t.Run("TCP lifecycle reordered retry and conflict", func(t *testing.T) {
		e := full.Events[0]
		e.ID = ulid.Make().String()
		opened := e.Time
		closed := opened.Add(time.Second)
		send := func(tcp TCPObservation, code int) {
			e.TCP = &tcp
			b := Batch{ulid.Make().String(), 2, "test-etw", []Event{e}}
			request("POST", "/v1/events", b, code)
			if code == 200 {
				request("POST", "/v1/events", b, code)
			}
		}
		send(TCPObservation{Closed: &closed}, 200)
		send(TCPObservation{Snapshot: true}, 200)
		send(TCPObservation{OpenKind: "accept", Opened: &opened}, 200)
		send(TCPObservation{OpenKind: "connect", Opened: &opened}, 409)
		tooEarly := opened.Add(-time.Second)
		send(TCPObservation{Closed: &tooEarly}, 409)
		got := readResponse[Record](t, request("GET", "/v1/events/"+e.ID, nil, 200))
		if got.Direction != "inbound" || !got.TCP.Snapshot || !got.TCP.Closed.Equal(closed) || !got.TCP.Opened.Equal(opened) {
			t.Fatalf("lost lifecycle: %+v", got)
		}
		request("POST", "/v1/events", Batch{ulid.Make().String(), 1, "legacy", []Event{e}}, 400)
	})
	t.Run("context facts and frozen DNS decision", func(t *testing.T) {
		e := replayBatch(start).Events[0]
		e.Host, e.Source, e.Time = "context-test", "live", start.Add(time.Hour)
		e.DestinationIP = "192.0.2.20"
		e.DestinationPort = 443
		id := func() string { return ulid.Make().String() }
		dns := ContextFact{ID: id(), Host: e.Host, Time: e.Time.Add(-time.Second), Kind: "dns", PID: e.PID,
			DNS: &DNSResult{Name: "Drive.Example.Test.", Type: 28, Answers: []string{"::ffff:192.0.2.20"}}}
		udp := ContextFact{ID: id(), Host: e.Host, Time: dns.Time, Kind: "udp_endpoint", PID: e.PID,
			UDP: &UDPEndpoint{IP: "::", Port: 8530}}
		asset := ContextFact{ID: id(), Host: e.Host, Time: dns.Time, Kind: "asset",
			Asset: &AssetItem{Category: "software", Fields: map[string]string{"name": "Fixture"}}}
		path := "/v1/events"
		batch := ContextBatch{id(), 3, "test-context", []ContextFact{dns, udp, asset}}
		got := readResponse[BatchResult](t, request("POST", path, batch, 200))
		if got.Inserted != 3 {
			t.Fatalf("inserted: %+v", got)
		}
		got = readResponse[BatchResult](t, request("POST", path, batch, 200))
		if got.Duplicates != 3 || got.Inserted != 0 {
			t.Fatalf("duplicate: %+v", got)
		}
		tcpCollision := e
		tcpCollision.ID = dns.ID
		request("POST", path, Batch{id(), 1, "test-tcp", []Event{tcpCollision}}, 409)
		contextCollision := udp
		contextCollision.ID = legacy.ID
		request("POST", path, ContextBatch{id(), 3, "test-context", []ContextFact{contextCollision}}, 409)
		extra := udp
		extra.ID = id()
		bad := asset
		bad.Asset = &AssetItem{Category: "software", Fields: map[string]string{"name": "Conflicting value"}}
		request("POST", path, ContextBatch{id(), 3, "test-context", []ContextFact{extra, bad}}, 409)
		query := "/v1/context?from=2026-10-01T00:00:00Z&to=2026-10-02T00:00:00Z&host_id=" + e.Host + "&kind="
		for _, kind := range []string{"dns", "udp_endpoint", "asset"} {
			result := readResponse[struct{ Events []ContextFact }](t, request("GET", query+kind, nil, 200))
			if len(result.Events) != 1 {
				t.Fatalf("%s count: %d", kind, len(result.Events))
			}
		}
		for _, tc := range []struct {
			suffix string
			count  int
		}{
			{"dns&q=EXAMPLE&pid=" + strconv.Itoa(int(e.PID)), 1},
			{"dns&q=drive&pid=1", 0},
			{"dns&q=%25", 0},
			{"udp_endpoint&q=8530", 1},
			{"udp_endpoint&q=853", 0},
			{"asset&asset_category=software&q=fixture", 1},
			{"asset&asset_category=process&q=fixture", 0},
		} {
			result := readResponse[struct{ Events []ContextFact }](t, request("GET", query+tc.suffix, nil, 200))
			if len(result.Events) != tc.count {
				t.Fatalf("%s returned %d records, want %d", tc.suffix, len(result.Events), tc.count)
			}
		}
		request("GET", query+"asset&asset_category=invalid", nil, 400)
		request("GET", query+"dns&pid=-1", nil, 400)

		many := ContextBatch{id(), 3, "test-context", nil}
		for i := 0; i < 101; i++ {
			row := dns
			row.ID, row.Host = id(), "context-page-test"
			row.Time = dns.Time.Add(time.Duration(i) * time.Millisecond)
			many.Events = append(many.Events, row)
		}
		request("POST", path, many, 200)
		cursors := "/v1/context?from=2026-10-01T00:00:00Z&to=2026-10-02T00:00:00Z&host_id=context-page-test&kind=dns"
		type contextPage struct {
			Events []ContextFact
			Next   string `json:"next_cursor"`
		}
		first := readResponse[contextPage](t, request("GET", cursors+"&q=drive", nil, 200))
		if len(first.Events) != 100 || first.Next == "" {
			t.Fatal("context cursor missing after a full page")
		}
		request("GET", cursors+"&q=another&cursor="+first.Next, nil, 400)
		last := readResponse[contextPage](t, request("GET", cursors+"&q=drive&cursor="+first.Next, nil, 200))
		if len(last.Events) != 1 || last.Events[0].ID != many.Events[0].ID || last.Next != "" {
			t.Fatal("filtered cursor did not reach the remaining record")
		}
		send := func() Record {
			e.ID = id()
			request("POST", path, Batch{id(), 1, "test-tcp", []Event{e}}, 200)
			return readResponse[Record](t, request("GET", path+"/"+e.ID, nil, 200))
		}
		withDNS := send()
		if !slices.Equal(withDNS.Domains, []string{"drive.example.test"}) || !slices.ContainsFunc(withDNS.Hits, func(h RuleHit) bool { return h.ID == "R-03" && h.Score == 65 }) {
			t.Fatalf("unique DNS evidence: %+v", withDNS.Decision)
		}
		dns.ID = id()
		dns.DNS = &DNSResult{Name: "different.example.test", Type: 1, Answers: []string{e.DestinationIP}}
		request("POST", path, ContextBatch{id(), 3, "test-context", []ContextFact{dns}}, 200)
		ambiguous := send()
		if len(ambiguous.Domains) != 2 || slices.ContainsFunc(ambiguous.Hits, func(h RuleHit) bool { return h.ID == "R-03" }) {
			t.Fatalf("ambiguous DNS evidence: %+v", ambiguous.Decision)
		}
		original := readResponse[Record](t, request("GET", path+"/"+withDNS.ID, nil, 200))
		if !reflect.DeepEqual(original.Decision, withDNS.Decision) {
			t.Fatal("late DNS changed the frozen decision")
		}
		e.Time = start.Add(4 * time.Hour)
		hitDNS := func(record Record) bool {
			return slices.ContainsFunc(record.Hits, func(h RuleHit) bool {
				return h.ID == "R-05" && h.Score == 55 && h.Reason != ""
			})
		}
		dns.ID, dns.Time = id(), e.Time.Add(-15*time.Minute)
		dns.DNS = &DNSResult{Name: "missing.example.test", Type: 1, Status: 9003}
		request("POST", path, ContextBatch{id(), 3, "test-context", []ContextFact{dns}}, 200)
		if hitDNS(send()) {
			t.Fatal("one abnormal hour scored")
		}
		dns.ID, dns.Time = id(), e.Time.Add(-75*time.Minute)
		dns.DNS = &DNSResult{Name: "q7b9f3k6p42mz1y8v0tu5xwcsd.example.test", Type: 1}
		request("POST", path, ContextBatch{id(), 3, "test-context", []ContextFact{dns}}, 200)
		if !hitDNS(send()) {
			t.Fatal("two consecutive abnormal hours did not score")
		}
		e.Time = e.Time.Add(time.Hour)
		if hitDNS(send()) {
			t.Fatal("a later empty hour did not break the streak")
		}
	})
}

func TestRemoteProcessRule(t *testing.T) {
	rules, err := loadRules("../rules/demo.yaml")
	check(t, err)
	e := replayBatch(time.Now().UTC()).Events[0]
	process := `C:\Program Files\Demo\AnyDesk.EXE`
	e.Process = &process
	if d := rules.evaluate(e, true); d.Score != 75 || d.Hits[0].ID != "R-04" {
		t.Fatalf("name match: %+v", d)
	}
	rules.OperationsHosts = []string{e.Host}
	e.DestinationPort = 3389
	if d := rules.evaluate(e, true); slices.ContainsFunc(d.Hits, func(h RuleHit) bool { return h.ID == "R-04" }) {
		t.Fatalf("IT host triggered R-04: %+v", d)
	}
	delete(rules.Rules, "r01")
	delete(rules.Rules, "r02")
	delete(rules.Rules, "r03")
	delete(rules.Rules, "r04")
	delete(rules.Rules, "r05")
	d := rules.evaluate(e, false)
	if !slices.Equal(d.EnabledRules, []string{"R-06"}) || d.Score != 40 {
		t.Fatalf("rule inventory: %+v", d)
	}
	report, err := makeReport(ExportSelection{Quarter: "2026-Q4"}, nil, []Record{{Event: e, Decision: d}})
	check(t, err)
	rows := workbookRows(t, report.Content)[summarySheet]
	if !reflect.DeepEqual(rows[len(rows)-1], []string{"R-06", "1"}) {
		t.Fatalf("rule summary: %v", rows)
	}
	for _, row := range rows {
		if len(row) > 0 && (row[0] == "R-01" || row[0] == "R-04") {
			t.Fatal("disabled rules leaked into report")
		}
	}
}

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func readResponse[T any](t *testing.T, response *httptest.ResponseRecorder) T {
	t.Helper()
	var result T
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(fmt.Errorf("decode API response: %w", err))
	}
	return result
}

func workbookRows(t *testing.T, data []byte) map[string][][]string {
	t.Helper()
	book, err := excelize.OpenReader(bytes.NewReader(data))
	check(t, err)
	defer book.Close()
	result := make(map[string][][]string)
	for _, sheet := range book.GetSheetList() {
		result[sheet], err = book.GetRows(sheet)
		check(t, err)
	}
	return result
}
