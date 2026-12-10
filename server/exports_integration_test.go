package main

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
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
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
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
	_, err = pool.Exec(ctx, `INSERT INTO artifacts (id, kind, event_id, filename, sha256, content) VALUES ($1,$2,$3,$4,$5,$6)`,
		oldEvidence.ID, oldEvidence.Kind, oldEvidence.EventID, oldEvidence.Filename, oldEvidence.SHA256, oldEvidence.Content)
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
		req := httptest.NewRequest(method, path, bytes.NewReader(payload))
		req.Header.Set("Content-Type", "application/json")
		handler.ServeHTTP(response, req)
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
		!reflect.DeepEqual(manifest.Fields, reportFieldsFor(exportVersion)) || len(manifest.Policies) != 1 ||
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
			view.Status != statusObserved || view.AssessmentExclusion != "missing_connect" || view.RuleVersion != "" || len(view.Hits) != 0 || view.Process != nil ||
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
	legacyRecords, err := listRecords(ctx, pool, Filter{From: &report.Selection.From, To: &report.Selection.To,
		Source: sourceReplay, Environment: environmentDemo}, 0, nil, nil)
	check(t, err)
	legacyRecords = slices.DeleteFunc(legacyRecords, func(r Record) bool { return r.ID == late.ID })
	legacyReport, err := makeReport(report.Selection, report.Policies, legacyRecords, 1)
	check(t, err)
	_, err = store.saveArtifact(ctx, legacyReport)
	check(t, err)
	_, err = pool.Exec(ctx, `INSERT INTO export_runs
		(export_id, product_code, product_version, exported_at, operator_name, operator_source, selection, fields, rule_policies, event_count)
		SELECT $1, product_code, 1, exported_at, operator_name, operator_source, selection, $2, rule_policies, event_count
		FROM export_runs WHERE export_id=$3`, legacyReport.ID, reportFields, report.ID)
	check(t, err)
	_, err = pool.Exec(ctx, `INSERT INTO export_members (export_id,event_id,decision)
		SELECT $1,event_id,decision FROM export_members WHERE export_id=$2`, legacyReport.ID, report.ID)
	check(t, err)
	v1 := redo(ExportRun{ID: legacyReport.ID})
	if v1.Version != 1 || !reflect.DeepEqual(v1.Fields, reportFields) ||
		!reflect.DeepEqual(workbookRows(t, download(v1.DownloadURL, v1.SHA256)), workbookRows(t, legacyReport.Content)) {
		t.Fatal("v1 report could not be reproduced in its original format")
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
		if got.Direction != "inbound" || got.AssessmentExclusion != "inbound" || !got.TCP.Snapshot || !got.TCP.Closed.Equal(closed) || !got.TCP.Opened.Equal(opened) {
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
		request("GET", query+"asset&group=failed", nil, 400)
		missingIP, failed := dns, dns
		missingIP.ID, failed.ID = id(), id()
		missingIP.DNS = &DNSResult{Name: "no-ip.example.test", Type: 5, Answers: []string{}}
		failed.DNS = &DNSResult{Name: "missing.example.test", Type: 1, Status: 9003}
		loopback, specific := udp, udp
		loopback.ID, specific.ID = id(), id()
		loopback.UDP = &UDPEndpoint{IP: "127.0.0.8", Port: 5353}
		specific.UDP = &UDPEndpoint{IP: "192.168.5.4", Port: 5353}
		request("POST", path, ContextBatch{id(), 3, "test-context", []ContextFact{missingIP, failed, loopback, specific}}, 200)
		for _, tc := range []struct{ kind, group, id string }{
			{"dns", "answered", dns.ID}, {"dns", "no_ip", missingIP.ID}, {"dns", "failed", failed.ID},
			{"udp_endpoint", "any_address", udp.ID}, {"udp_endpoint", "loopback", loopback.ID}, {"udp_endpoint", "specific", specific.ID},
		} {
			result := readResponse[struct {
				Events []struct {
					ContextFact
					Group string
				}
			}](t, request("GET", query+tc.kind+"&group="+tc.group, nil, 200))
			if len(result.Events) != 1 || result.Events[0].ID != tc.id || result.Events[0].Group != tc.group {
				t.Fatalf("incorrect observation group %s: %+v", tc.group, result.Events)
			}
		}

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
		request("GET", cursors+"&q=drive&group=answered&cursor="+first.Next, nil, 400)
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
	t.Run("full outbound assessment and exports", func(t *testing.T) {
		e := batch.Events[0]
		e.ID, e.Host, e.Source, e.CaptureMode = ulid.Make().String(), "full-risk-test", sourceLive, captureFull
		e.SourceIP, e.DestinationIP, e.DestinationPort = "192.168.5.2", "192.168.5.3", 18081
		e.TCP = &TCPObservation{Snapshot: true}
		e.Time = start.Add(3 * time.Hour)
		opened := e.Time.Add(-time.Second)
		path := "/v1/events/" + e.ID
		send := func(event Event) string {
			t.Helper()
			b := Batch{ulid.Make().String(), 2, "full-risk-test", []Event{event}}
			request("POST", "/v1/events", b, 200)
			if retry := readResponse[BatchResult](t, request("POST", "/v1/events", b, 200)); retry.Duplicates != 1 {
				t.Fatalf("full batch retry: %+v", retry)
			}
			return b.ID
		}
		firstBatch := send(e)
		before := readResponse[Artifact](t, request("POST", path+"/evidence", nil, 200))
		reportBody := map[string]string{"quarter": "2026-Q4", "capture_mode": "full", "source": "live", "environment": "demo"}
		csvBody := map[string]string{"from_date": "2026-10-01", "to_date": "2026-12-31", "capture_mode": "full", "source": "live", "environment": "demo"}
		prior := readResponse[ExportRun](t, request("POST", "/v1/reports", reportBody, 201))
		if prior.EventCount != 0 {
			t.Fatal("snapshot-only full record appeared in a risk export")
		}
		dns := ContextFact{ID: ulid.Make().String(), Host: e.Host, Time: opened.Add(-time.Second), Kind: "dns", PID: e.PID,
			DNS: &DNSResult{Name: "target.example.test", Type: 1, Answers: []string{e.DestinationIP}}}
		request("POST", "/v1/events", ContextBatch{ulid.Make().String(), 3, "test-context", []ContextFact{dns}}, 200)
		e.TCP = &TCPObservation{OpenKind: "connect", Opened: &opened}
		assessmentBatch := send(e)
		got := readResponse[Record](t, request("GET", path, nil, 200))
		if got.ID != e.ID || got.Status != "alert" || got.AssessmentExclusion != "" || got.Score != 100 || !got.TCP.Snapshot || got.Direction != "outbound" ||
			got.Batch.ID != firstBatch || got.AssessmentBatch != assessmentBatch || len(got.Hits) != 2 ||
			len(got.DNSMatches) != 1 || got.DNSMatches[0].ID != dns.ID {
			t.Fatalf("full assessment differs from expected rule evidence: %+v", got)
		}
		finished := e.Time.Add(time.Second)
		e.TCP = &TCPObservation{Closed: &finished}
		send(e)
		dns.ID = ulid.Make().String()
		dns.DNS.Name = "late.example.test"
		request("POST", "/v1/events", ContextBatch{ulid.Make().String(), 3, "test-context", []ContextFact{dns}}, 200)
		if later := readResponse[Record](t, request("GET", path, nil, 200)); !reflect.DeepEqual(got.Decision, later.Decision) || !later.TCP.Closed.Equal(finished) {
			t.Fatalf("later lifecycle or DNS changed the assessment: %+v", later)
		}
		for _, tc := range []struct{ peer, reason string }{
			{"127.0.0.1", "loopback"}, {e.SourceIP, "same_address"}, {"224.0.0.1", "address_scope"}, {"0.0.0.0", "address_scope"},
		} {
			other := e
			other.ID, other.DestinationIP = ulid.Make().String(), tc.peer
			other.TCP = &TCPObservation{OpenKind: "connect", Opened: &opened}
			send(other)
			observed := readResponse[Record](t, request("GET", "/v1/events/"+other.ID, nil, 200))
			if observed.Status != statusObserved || observed.AssessmentExclusion != tc.reason {
				t.Fatalf("TCP exclusion reason for %s: %+v", tc.peer, observed)
			}
		}
		inbound := e
		inbound.ID = ulid.Make().String()
		inbound.TCP = &TCPObservation{OpenKind: "accept", Opened: &opened}
		send(inbound)
		riskQuery := "/v1/events?view=risk&capture_mode=full&event_id=" + e.ID
		listed := readResponse[struct{ Events []Record }](t, request("GET", riskQuery, nil, 200))
		summary := readResponse[map[string]int](t, request("GET", "/v1/events/summary?view=risk&capture_mode=full", nil, 200))
		if len(listed.Events) != 1 || listed.Events[0].ID != e.ID || summary["alert"] != 1 || summary["review"] != 0 || summary["normal"] != 0 {
			t.Fatalf("incorrect full risk list or summary: %+v / %v", listed, summary)
		}
		evidence := readResponse[Artifact](t, request("POST", path+"/evidence", nil, 200))
		if evidence.ID == before.ID || evidence.EventID == nil || *evidence.EventID != e.ID {
			t.Fatal("assessed event returned observation-only evidence")
		}
		content := download("/v1/evidence/"+evidence.ID+"/download", evidence.SHA256)
		archive, err := zip.NewReader(bytes.NewReader(content), int64(len(content)))
		check(t, err)
		decisionReader, err := archive.Open("decision.json")
		check(t, err)
		var archived Decision
		check(t, json.NewDecoder(decisionReader).Decode(&archived))
		check(t, decisionReader.Close())
		if !reflect.DeepEqual(got.Decision, archived) {
			t.Fatalf("evidence decision differs from API: %+v", archived)
		}
		download("/v1/evidence/"+before.ID+"/download", before.SHA256)
		newRun := readResponse[ExportRun](t, request("POST", "/v1/reports", reportBody, 201))
		newCSV := readResponse[ExportRun](t, request("POST", csvEndpoint, csvBody, 201))
		xlsx := workbookRows(t, download(newRun.DownloadURL, newRun.SHA256))
		csvData := download(newCSV.DownloadURL, newCSV.SHA256)
		if newRun.EventCount != 1 || newCSV.EventCount != 1 || len(xlsx[detailSheet]) != 2 ||
			xlsx[detailSheet][1][0] != e.ID || xlsx[detailSheet][1][13] != "全机出站" ||
			!bytes.Contains(csvData, []byte("2026-10-01,demo,live,alert,1")) {
			t.Fatalf("full event omitted or duplicated in exports: %v / %s", xlsx, csvData)
		}
		combined := readResponse[ExportRun](t, request("POST", "/v1/reports", map[string]string{"quarter": "2026-Q4", "source": "live"}, 201))
		fixed := readResponse[ExportRun](t, request("POST", "/v1/reports",
			map[string]string{"quarter": "2026-Q4", "source": "live", "capture_mode": "targeted"}, 201))
		if combined.EventCount != fixed.EventCount+newRun.EventCount {
			t.Fatal("all-modes export did not combine the targeted and full assessments")
		}
		priorRedo := readResponse[ExportRun](t, request("POST", "/v1/exports/"+prior.ID+"/reproduce", nil, 201))
		if priorRedo.EventCount != 0 {
			t.Fatal("older report gained the late assessment during reproduction")
		}
		e.ID = ulid.Make().String()
		e.TCP = &TCPObservation{OpenKind: "connect", Opened: &opened}
		send(e)
		repeat := readResponse[Record](t, request("GET", "/v1/events/"+e.ID, nil, 200))
		if repeat.Status != "review" || repeat.Score != 60 || len(repeat.Hits) != 1 || repeat.Hits[0].ID != "R-01" {
			t.Fatalf("second connection did not use the full destination baseline: %+v", repeat)
		}
		_, err = pool.Exec(ctx, `UPDATE events SET status='observed', decision=$2 WHERE event_id=$1`, e.ID,
			Decision{Status: statusObserved, Hits: []RuleHit{}})
		check(t, err)
		old := readResponse[Record](t, request("GET", "/v1/events/"+e.ID, nil, 200))
		if old.Direction != "outbound" || old.AssessmentExclusion != "historical" {
			t.Fatalf("pre-upgrade outbound observation was not explained: %+v", old)
		}
	})

	t.Run("DNS correlation separates reused PIDs", func(t *testing.T) {
		at := time.Date(2026, 10, 1, 8, 0, 0, 0, time.UTC)
		currentStart := at.Add(-time.Minute)
		previousStart := at.Add(-2 * time.Minute)
		name := strings.Repeat("a", 42) + ".example.test"
		fields := []ContextFact{
			{ID: ulid.Make().String(), Host: "dns-process-test", Time: at.Add(-10 * time.Second), Kind: "dns", PID: 2400, ProcessStartedAt: &currentStart,
				DNS: &DNSResult{Name: name, Type: 1, Answers: []string{"192.0.2.65"}}},
			{ID: ulid.Make().String(), Host: "dns-process-test", Time: at.Add(-90 * time.Second), Kind: "dns", PID: 2400, ProcessStartedAt: &previousStart,
				DNS: &DNSResult{Name: "previous.example.test", Type: 1, Answers: []string{"192.0.2.65"}}},
		}
		request("POST", "/v1/events", ContextBatch{ID: ulid.Make().String(), Schema: 3, Agent: "context-instance-test", Events: fields}, 200)
		event := Event{ID: ulid.Make().String(), Host: "dns-process-test", Time: at, PID: 2400, ProcessStartedAt: &currentStart,
			SourceIP: "192.0.2.60", SourcePort: 50100, DestinationIP: "192.0.2.65", DestinationPort: 443, Protocol: "TCP", Source: sourceLive,
			CaptureMode: captureFull, TCP: &TCPObservation{OpenKind: "connect", Opened: &at}}
		field, err := loadRules("../rules/field.yaml")
		check(t, err)
		_, err = store.ingest(ctx, Batch{ID: ulid.Make().String(), Schema: 2, AgentVersion: "tcp-instance-test", Events: []Event{event}}, field)
		check(t, err)
		got := readResponse[Record](t, request("GET", "/v1/events/"+event.ID, nil, 200))
		if got.Score != 35 || got.Status != "normal" || len(got.DNSMatches) != 1 || !got.DNSMatches[0].ProcessVerified || got.DNSMatches[0].ID != fields[0].ID {
			t.Fatalf("process-specific DNS evidence missing from persisted decision: %+v", got)
		}
		if got.Inputs.DestinationHistory.State != destinationUnavailable {
			t.Fatalf("cold-start DNS fixture has no earlier connection history: %+v", got.Inputs)
		}
	})

	t.Run("reviewed risk export and library reuse", func(t *testing.T) {
		const exports = "/v1/risk-library/exports"
		request("POST", exports, map[string]any{}, 409)
		e := targeted
		e.ID, e.Host, e.DestinationIP, e.DestinationPort = ulid.Make().String(), "review-host", "192.0.2.49", 443
		process := `C:\Tools\sample.exe`
		e.Process = &process
		unreviewed := e
		unreviewed.ID, unreviewed.DestinationPort = ulid.Make().String(), 3389
		request("POST", "/v1/events", Batch{ulid.Make().String(), 1, "test-library", []Event{e, unreviewed}}, 200)
		reviewPath := "/v1/events/" + e.ID + "/review"
		payload := map[string]any{"verdict": "risk", "note": "经受控用例确认非授权连接", "previous_revision": 0}
		request("PUT", "/v1/events/"+batch.Events[0].ID+"/review", payload, 409)
		first := readResponse[EventReview](t, request("PUT", reviewPath, payload, 200))
		retry := readResponse[EventReview](t, request("PUT", reviewPath, payload, 200))
		if first.Revision != retry.Revision {
			t.Fatal("retry created another review revision")
		}
		asSeen := readResponse[Record](t, request("GET", "/v1/events/"+e.ID, nil, 200))
		if asSeen.Review == nil || asSeen.Review.Revision != first.Revision || asSeen.Status != "review" {
			t.Fatalf("manual review altered the original rule result or is missing: %+v", asSeen)
		}
		packageRun := readResponse[RiskLibraryExport](t, request("POST", exports, map[string]any{}, 201))
		packageBytes := download(packageRun.DownloadURL, packageRun.SHA256)
		var bundle RiskLibrary
		check(t, json.Unmarshal(packageBytes, &bundle))
		if packageRun.SampleCount != 1 || packageRun.Matchable != 1 || len(bundle.Samples) != 1 || bundle.Samples[0].EventID != e.ID ||
			bundle.Samples[0].Review.Revision != first.Revision || bundle.Samples[0].Record.RuleVersion != asSeen.RuleVersion {
			t.Fatalf("package includes unexpected review or lost lineage: %+v", bundle)
		}
		dir := t.TempDir()
		check(t, os.WriteFile(filepath.Join(dir, "library.json"), packageBytes, 0600))
		config := filepath.Join(dir, "rules.yaml")
		check(t, os.WriteFile(config, []byte("version: library-test\nrisk_library_path: library.json\nrules:\n  r06: {name: 新目的地址, score: 40}\n"), 0600))
		withLibrary, err := loadRules(config)
		check(t, err)
		decision := withLibrary.evaluate(e, true)
		if decision.Status != "review" || decision.Policy == nil || decision.Policy.Kind != "risk_library" ||
			decision.Policy.ID != e.ID || decision.Policy.LibrarySHA256 != packageRun.SHA256 {
			t.Fatalf("reused dataset did not identify the matching connection: %+v", decision)
		}
		incoming := e
		incoming.ID, incoming.SourcePort = ulid.Make().String(), e.SourcePort+1
		_, err = store.ingest(ctx, Batch{ulid.Make().String(), 1, "reused-library", []Event{incoming}}, withLibrary)
		check(t, err)
		persisted := readResponse[Record](t, request("GET", "/v1/events/"+incoming.ID, nil, 200))
		if persisted.Policy == nil || persisted.Policy.ID != e.ID || persisted.Score != 40 || persisted.Status != "review" {
			t.Fatalf("the matching library decision was not saved on ingestion: %+v", persisted)
		}
		e.Host = "other-host"
		if decision := withLibrary.evaluate(e, true); decision.Status != "normal" || decision.Policy != nil {
			t.Fatal("library reused a sample outside its confirmed scope")
		}
		payload["verdict"], payload["note"] = "trusted", "复核后确认受控端点可信"
		request("PUT", reviewPath, payload, 409)
		payload["previous_revision"] = first.Revision
		request("PUT", reviewPath, payload, 200)
		revokedRun := readResponse[RiskLibraryExport](t, request("POST", exports, map[string]any{}, 201))
		revokedBytes := download(revokedRun.DownloadURL, revokedRun.SHA256)
		var revokedBundle RiskLibrary
		check(t, json.Unmarshal(revokedBytes, &revokedBundle))
		if revokedRun.SampleCount != 0 || revokedRun.Matchable != 0 || revokedRun.RevokedCount != 1 ||
			len(revokedBundle.Revocations) != 1 || revokedBundle.Revocations[0].EventID != e.ID {
			t.Fatalf("withdrawal export missing sample lineage: %+v", revokedBundle)
		}
		check(t, os.WriteFile(filepath.Join(dir, "library.json"), revokedBytes, 0600))
		withoutRevoked, err := loadRules(config)
		check(t, err)
		if decision := withoutRevoked.evaluate(incoming, true); decision.Policy != nil || decision.Score != 0 {
			t.Fatalf("withdrawn library sample still matches: %+v", decision)
		}
		if !bytes.Equal(packageBytes, download(packageRun.DownloadURL, packageRun.SHA256)) {
			t.Fatal("later review rewrote an already exported package")
		}
	})

	t.Run("lead pack scopes connection selection and preserves archived evidence", func(t *testing.T) {
		at := time.Date(2027, 1, 2, 1, 0, 0, 0, time.UTC)
		peerIP := "203.0.113.19"
		started := at.Add(-time.Minute)
		path := `C:\Demo\browser.exe`
		first := Event{
			ID: ulid.Make().String(), Host: "lead-host-one", Time: at, PID: 4200, Process: &path, ProcessStartedAt: &started,
			SourceIP: "192.168.20.10", SourcePort: 51111, DestinationIP: peerIP, DestinationPort: 443,
			Protocol: "TCP", Source: sourceLive, CaptureMode: captureFull, TCP: &TCPObservation{OpenKind: "connect", Opened: &at},
		}
		second := first
		second.ID, second.Host, second.Time = ulid.Make().String(), "lead-host-two", at.Add(time.Second)
		second.ProcessStartedAt, second.TCP = nil, &TCPObservation{Snapshot: true}
		reused := first
		reused.ID, reused.Time = ulid.Make().String(), at.Add(2*time.Second)
		restarted := at.Add(time.Second)
		reused.ProcessStartedAt, reused.TCP = &restarted, &TCPObservation{OpenKind: "connect", Opened: &reused.Time}
		other := first
		other.ID, other.DestinationPort = ulid.Make().String(), 8443
		endBoundary := second
		endBoundary.ID, endBoundary.Time = ulid.Make().String(), at.Add(time.Hour)
		request("POST", "/v1/events", Batch{ID: ulid.Make().String(), Schema: 2, AgentVersion: "lead-test", Events: []Event{first, second, reused, other, endBoundary}}, 200)

		filters := map[string]string{
			"from": at.Format(time.RFC3339), "to": at.Add(time.Hour).Format(time.RFC3339),
			"capture_mode": "full", "source": "live", "destination_ip": "::ffff:" + peerIP, "destination_port": "443",
		}
		query := url.Values{"pagination": {"cursor"}, "limit": {"1"}}
		for key, value := range filters {
			query.Set(key, value)
		}
		type leadPage struct {
			Events []Record `json:"events"`
			Cursor string   `json:"next_cursor"`
		}
		firstPage := readResponse[leadPage](t, request("GET", "/v1/events?"+query.Encode(), nil, 200))
		if len(firstPage.Events) != 1 || firstPage.Events[0].ID != reused.ID || firstPage.Cursor == "" {
			t.Fatalf("unexpected filtered first page: %+v", firstPage)
		}
		counts := readResponse[map[string]int](t, request("GET", "/v1/events/summary?"+query.Encode(), nil, 200))
		if counts[statusObserved] != 1 || counts["normal"]+counts["review"]+counts["alert"] != 2 {
			t.Fatalf("summary did not use the destination filters: %v", counts)
		}
		query.Set("cursor", firstPage.Cursor)
		secondPage := readResponse[leadPage](t, request("GET", "/v1/events?"+query.Encode(), nil, 200))
		if len(secondPage.Events) != 1 || secondPage.Events[0].ID != second.ID || secondPage.Events[0].Status != statusObserved || secondPage.Cursor == "" {
			t.Fatalf("unexpected filtered second page: %+v", secondPage)
		}
		query.Set("cursor", secondPage.Cursor)
		lastPage := readResponse[leadPage](t, request("GET", "/v1/events?"+query.Encode(), nil, 200))
		if len(lastPage.Events) != 1 || lastPage.Events[0].ID != first.ID || lastPage.Cursor != "" {
			t.Fatalf("unexpected filtered last page: %+v", lastPage)
		}
		query.Set("destination_port", "8443")
		request("GET", "/v1/events?"+query.Encode(), nil, 400)
		request("GET", "/v1/events?destination_ip=bad", nil, 400)
		request("GET", "/v1/events?destination_port=65536", nil, 400)

		selection := leadPackSelection{EventIDs: []string{first.ID, other.ID}, Filters: filters, Clue: "核查相同对端"}
		request("POST", "/v1/lead-packs", selection, 409)
		selection.EventIDs = []string{endBoundary.ID}
		request("POST", "/v1/lead-packs", selection, 409)
		selection.EventIDs = []string{reused.ID, first.ID, second.ID}
		review := readResponse[EventReview](t, request("PUT", "/v1/events/"+first.ID+"/review", map[string]any{"verdict": "uncertain", "note": "等待补充记录"}, 200))
		initial := readResponse[leadPack](t, request("POST", "/v1/lead-packs", selection, 201))
		initialBytes := download(initial.DownloadURL, initial.SHA256)
		unpack := func(data []byte) leadPackSnapshot {
			t.Helper()
			archive, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
			check(t, err)
			files := map[string][]byte{}
			for _, file := range archive.File {
				reader, err := file.Open()
				check(t, err)
				files[file.Name], err = io.ReadAll(reader)
				check(t, err)
				check(t, reader.Close())
			}
			var manifest struct {
				PackID string            `json:"pack_id"`
				Files  map[string]string `json:"files_sha256"`
			}
			check(t, json.Unmarshal(files["manifest.json"], &manifest))
			var snap leadPackSnapshot
			check(t, json.Unmarshal(files["lead.json"], &snap))
			if manifest.PackID != snap.Pack.ID || manifest.Files["lead.json"] != digest(files["lead.json"]) ||
				manifest.Files["summary.txt"] != digest(files["summary.txt"]) || len(files["summary.txt"]) == 0 {
				t.Fatal("archive manifest or summary is incomplete")
			}
			return snap
		}
		before := unpack(initialBytes)
		if before.Schema != 3 || len(before.Events) != 3 || before.Events[0].Record.ID != first.ID || before.Events[1].Record.ID != second.ID || before.Events[2].Record.ID != reused.ID ||
			before.Events[0].ProcessIdentity != "instance_identified" || before.Events[2].ProcessIdentity != "instance_identified" ||
			before.Events[0].Record.ProcessStartedAt.Equal(*before.Events[2].Record.ProcessStartedAt) ||
			before.Events[1].ProcessIdentity != "needs_verification" || !slices.Contains(before.Events[1].Missing, "process_started_at") || len(before.DNSFacts) != 0 {
			t.Fatalf("unexpected lead snapshot: %+v", before)
		}
		if before.Scope.SelectedCount != 3 || before.Scope.CaptureCoverage != "unknown" || !before.Scope.FirstSeen.Equal(at) || !before.Scope.LastSeen.Equal(reused.Time) ||
			!slices.Contains(before.Scope.EvidenceGaps, "remote_control_authorization") {
			t.Fatalf("unexpected lead scope: %+v", before.Scope)
		}
		if len(before.Sessions) != 2 || before.Sessions[0].Host != first.Host || before.Sessions[0].Count != 2 ||
			!slices.Equal(before.Sessions[0].EventIDs, []string{first.ID, reused.ID}) || !before.Sessions[0].FirstSeen.Equal(at) || !before.Sessions[0].LastSeen.Equal(reused.Time) ||
			before.Sessions[1].Host != second.Host || before.Sessions[1].Direction != "unknown" || before.Sessions[1].Count != 1 {
			t.Fatalf("unexpected sessions: %+v", before.Sessions)
		}
		audit := readResponse[struct {
			Entries []AccessEntry `json:"entries"`
		}](t, request("GET", "/v1/artifacts/"+initial.ID+"/access", nil, 200))
		if len(audit.Entries) != 1 || !slices.Contains(audit.Entries[0].Fields["lead.json"], "l1_sessions") || slices.Contains(audit.Entries[0].Fields["lead.json"], "revision") {
			t.Fatalf("unexpected archived fields: %+v", audit)
		}

		dns := ContextFact{ID: ulid.Make().String(), Host: first.Host, Time: at.Add(-time.Second), Kind: "dns", PID: first.PID,
			ProcessStartedAt: &started, DNS: &DNSResult{Name: "late.example.test", Type: 1, Answers: []string{peerIP}}}
		unrelated := dns
		unrelated.ID, unrelated.Host = ulid.Make().String(), "lead-other-host"
		request("POST", "/v1/events", ContextBatch{ID: ulid.Make().String(), Schema: 3, Agent: "lead-test", Events: []ContextFact{dns, unrelated}}, 200)

		end := at.Add(time.Hour)
		newReport := func(host string, start, finish time.Time, snapshot, tcp, dns string) ContextFact {
			return ContextFact{ID: ulid.Make().String(), Host: host, Time: finish, Kind: "capture_status", Capture: &CaptureStatus{
				From: start, Mode: captureFull, TCPSnapshot: snapshot, TCPETW: tcp, DNSETW: dns,
			}}
		}
		startedBefore := newReport(first.Host, at.Add(-2*time.Second), at.Add(time.Second), "collecting", "collecting", "stopped")
		lost := newReport(first.Host, at.Add(time.Second), at.Add(3*time.Second), "collecting", "collecting", "collecting")
		lost.Capture.ETWLost, lost.Capture.TCPQueueDropped, lost.Capture.DNSQueueDropped = 3, 2, 1
		stopped := newReport(first.Host, at.Add(4*time.Second), at.Add(5*time.Second), "partial", "stopped", "stopped")
		crossesEnd := newReport(first.Host, end.Add(-time.Second), end.Add(time.Second), "collecting", "collecting", "collecting")
		touchesEnd := newReport(first.Host, end, end.Add(time.Second), "collecting", "collecting", "collecting")
		otherHost := newReport(unrelated.Host, at, at.Add(time.Second), "collecting", "collecting", "collecting")
		targeted := newReport(second.Host, at, at.Add(time.Second), "collecting", "stopped", "collecting")
		targeted.Capture.Mode, targeted.Capture.TargetIP, targeted.Capture.TargetPort = captureTargeted, "::ffff:"+peerIP, 443
		batch := ContextBatch{ID: ulid.Make().String(), Schema: 3, Agent: "capture-test", Events: []ContextFact{
			crossesEnd, startedBefore, targeted, stopped, touchesEnd, lost, otherHost,
		}}
		inserted := readResponse[BatchResult](t, request("POST", "/v1/events", batch, 200))
		if inserted.Inserted != len(batch.Events) || inserted.Duplicates != 0 {
			t.Fatalf("capture reports not all written: %+v", inserted)
		}
		retry := readResponse[BatchResult](t, request("POST", "/v1/events", batch, 200))
		if retry.Inserted != 0 || retry.Duplicates != len(batch.Events) {
			t.Fatalf("capture report retry was not idempotent: %+v", retry)
		}
		bad := newReport(first.Host, at.Add(-61*time.Second), at, "collecting", "collecting", "collecting")
		request("POST", "/v1/events", ContextBatch{ID: ulid.Make().String(), Schema: 3, Agent: "capture-test", Events: []ContextFact{bad}}, 400)
		targetedReports, limited, err := readCaptureReports(ctx, pool, second.Host, captureTargeted, peerIP, 443, at, end, 10)
		check(t, err)
		if limited || len(targetedReports) != 1 || targetedReports[0].ID != targeted.ID || targetedReports[0].Capture.TargetIP != peerIP {
			t.Fatalf("missing normalized targeted scope: %+v", targetedReports)
		}
		latest, limited, err := readCaptureReports(ctx, pool, first.Host, captureFull, "", 0, at, end, 1)
		check(t, err)
		if !limited || len(latest) != 1 || latest[0].ID != crossesEnd.ID {
			t.Fatalf("bounded report query included boundary or missed newest evidence: %+v", latest)
		}

		updated := readResponse[EventReview](t, request("PUT", "/v1/events/"+first.ID+"/review", map[string]any{"verdict": "trusted", "note": "已复核演示记录", "previous_revision": review.Revision}, 200))
		newPack := readResponse[leadPack](t, request("POST", "/v1/lead-packs/"+initial.ID+"/refresh", struct{}{}, 201))
		after := unpack(download(newPack.DownloadURL, newPack.SHA256))
		if newPack.PreviousID == nil || *newPack.PreviousID != initial.ID ||
			len(after.Events[0].DNS) != 1 || !after.Events[0].DNS[0].ProcessVerified || len(after.Events[0].Record.DNSMatches) != 0 ||
			after.Events[0].Domain != dns.DNS.Name || len(after.Events[1].DNS) != 0 || len(after.Events[2].DNS) != 0 || len(after.DNSFacts) != 1 || after.DNSFacts[0].ID != dns.ID ||
			after.Scope.CaptureCoverage != "reported" {
			t.Fatalf("refresh mixed or rewrote evidence: %+v", after)
		}
		details := after.Scope.CaptureDetails
		if details == nil || !details.From.Equal(at) || !details.To.Equal(end) || len(details.Scopes) != 2 {
			t.Fatalf("unexpected coverage window or scope: %+v", details)
		}
		primary, secondary := details.Scopes[0], details.Scopes[1]
		if primary.Host != first.Host || primary.Mode != captureFull || len(primary.Reports) != 4 || len(primary.Intervals) != 6 ||
			secondary.Host != second.Host || len(secondary.Reports) != 0 || len(secondary.Intervals) != 1 || secondary.Intervals[0].Evidence != "unreported" {
			t.Fatalf("coverage from unrelated hosts or modes leaked into the pack: %+v", details.Scopes)
		}
		intervals := primary.Intervals
		if !intervals[0].From.Equal(at) || intervals[0].DNSETW != "stopped" || !intervals[1].ETWLossReported ||
			!intervals[1].TCPQueueLossReported || !intervals[1].DNSQueueLossReported || intervals[2].Evidence != "unreported" ||
			!intervals[2].From.Equal(at.Add(3*time.Second)) || !intervals[2].To.Equal(at.Add(4*time.Second)) ||
			intervals[3].TCPSnapshot != "partial" || intervals[3].TCPETW != "stopped" || !intervals[5].To.Equal(end) {
			t.Fatalf("incorrect stopped, lost or unknown intervals: %+v", intervals)
		}
		if after.Revision == nil || len(after.Revision.Changes) != 1 || !after.Revision.CaptureCoverageChanged {
			t.Fatalf("missing refresh changes: %+v", after.Revision)
		}
		change := after.Revision.Changes[0]
		if change.EventID != first.ID || !slices.Equal(change.DNSAdded, []string{dns.ID}) || change.Review == nil || *change.Review != (leadReviewChange{Before: review.Revision, After: updated.Revision}) {
			t.Fatalf("unexpected refresh changes: %+v", change)
		}

		replacement, conflict := dns, dns
		replacement.ID, replacement.Time = ulid.Make().String(), at.Add(-time.Millisecond)
		conflict.ID, conflict.DNS = ulid.Make().String(), &DNSResult{Name: "conflict.example.test", Type: 1, Answers: []string{peerIP}}
		request("POST", "/v1/events", ContextBatch{ID: ulid.Make().String(), Schema: 3, Agent: "lead-test", Events: []ContextFact{replacement, conflict}}, 200)
		ambiguous := readResponse[leadPack](t, request("POST", "/v1/lead-packs/"+newPack.ID+"/refresh", struct{}{}, 201))
		withConflict := unpack(download(ambiguous.DownloadURL, ambiguous.SHA256))
		if len(withConflict.Events[0].DNS) != 2 || withConflict.Events[0].Domain != "" || withConflict.Revision == nil || len(withConflict.Revision.Changes) != 1 ||
			!slices.Equal(withConflict.Revision.Changes[0].DNSRemoved, []string{dns.ID}) {
			t.Fatalf("ambiguous DNS should remain candidates with a recorded removal: %+v", withConflict)
		}
		if !bytes.Equal(initialBytes, download(initial.DownloadURL, initial.SHA256)) {
			t.Fatal("generating a new version changed the original download")
		}
		history := readResponse[struct{ Packs []leadPack }](t, request("GET", "/v1/lead-packs", nil, 200))
		if len(history.Packs) != 3 || history.Packs[0].ID != ambiguous.ID || history.Packs[1].ID != newPack.ID || history.Packs[2].ID != initial.ID {
			t.Fatalf("lead pack history missing a version: %+v", history)
		}

		legacyPack := before.Pack
		legacyPack.ID = ulid.Make().String()
		legacyEvents := make([]map[string]any, 0, len(before.Events))
		for _, event := range before.Events {
			legacyEvents = append(legacyEvents, map[string]any{"record": event.Record, "dns_candidates_at_export": event.DNS})
		}
		legacyLead, err := json.Marshal(map[string]any{
			"schema_ver": 1, "use": "local_demo", "coverage": "终端实际覆盖未知", "pack": legacyPack,
			"events": legacyEvents, "dns_observations": before.DNSFacts,
		})
		check(t, err)
		oldPack, err := archiveLeadPack(legacyPack.ID, legacyLead, []byte("旧版线索包"))
		check(t, err)
		_, err = store.saveArtifact(ctx, oldPack)
		check(t, err)
		_, err = pool.Exec(ctx, `INSERT INTO lead_packs (pack_id, created_at, selection) VALUES ($1, $2, $3)`,
			legacyPack.ID, legacyPack.CreatedAt, legacyPack.Selection)
		check(t, err)
		legacyURL := "/v1/lead-packs/" + legacyPack.ID + "/download"
		migrated := readResponse[leadPack](t, request("POST", "/v1/lead-packs/"+legacyPack.ID+"/refresh", struct{}{}, 201))
		migratedSnapshot := unpack(download(migrated.DownloadURL, migrated.SHA256))
		if migratedSnapshot.Schema != 3 || migrated.PreviousID == nil || *migrated.PreviousID != legacyPack.ID ||
			!bytes.Equal(oldPack.Content, download(legacyURL, oldPack.SHA256)) {
			t.Fatalf("refresh from v1 did not preserve its download: %+v", migrated)
		}
		legacyAudit := readResponse[struct {
			Entries []AccessEntry `json:"entries"`
		}](t, request("GET", "/v1/artifacts/"+legacyPack.ID+"/access", nil, 200))
		if fields := legacyAudit.Entries[0].Fields["lead.json"]; !slices.Contains(fields, "coverage") || slices.Contains(fields, "l1_sessions") {
			t.Fatalf("v1 audit should list its own fields: %v", fields)
		}
	})

	t.Run("field novelty uses earlier connection times within its frozen window", func(t *testing.T) {
		field, err := loadRules("../rules/field.yaml")
		check(t, err)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		at := time.Date(2027, 2, 1, 12, 0, 0, 0, time.UTC)
		const peer = "203.0.113.50"
		insert := func(opened, observed time.Time, ip string) Record {
			t.Helper()
			e := Event{ID: ulid.Make().String(), Host: "field-novelty-host", Time: observed, PID: 4001,
				SourceIP: "192.168.30.2", SourcePort: 59000, DestinationIP: ip, DestinationPort: 8443,
				Protocol: "TCP", Source: sourceLive, CaptureMode: captureFull, TCP: &TCPObservation{OpenKind: "connect", Opened: &opened}}
			batch := Batch{ID: ulid.Make().String(), Schema: 2, AgentVersion: "field-test", Events: []Event{e}}
			check(t, batch.validate())
			_, err := store.ingest(ctx, batch, field)
			check(t, err)
			rec, err := store.event(ctx, e.ID)
			check(t, err)
			return rec
		}
		outside := at.Add(-time.Duration(field.FirstSeenHours+1) * time.Hour)
		insert(outside, outside, peer)
		future := at.Add(time.Hour)
		cold := insert(future, future, peer)
		if cold.Inputs.DestinationHistory.State != destinationUnavailable || cold.Score != 15 ||
			!strings.Contains(cold.RuleNotes["R-06"], "首次观测未知") {
			t.Fatalf("outside-window history counted: %+v", cold)
		}
		prior := at.Add(-time.Hour)
		insert(prior, at.Add(time.Minute), "203.0.113.51")
		first := insert(at, at, peer)
		if h := first.Inputs.DestinationHistory; h.State != destinationNew || !h.To.Equal(at) || first.Score != 15 ||
			!slices.ContainsFunc(first.Hits, func(hit RuleHit) bool { return hit.ID == "R-06" && hit.Score == 0 }) {
			t.Fatalf("a later or outside-window connection affected novelty: %+v", first)
		}
		next := at.Add(time.Second)
		seen := insert(next, next, peer)
		if seen.Inputs.DestinationHistory.State != destinationSeen ||
			slices.ContainsFunc(seen.Hits, func(hit RuleHit) bool { return hit.ID == "R-06" }) {
			t.Fatalf("known destination scored as new: %+v", seen)
		}
		report, err := runBacktest(backtestSnapshot{Schema: 1, Records: []Record{cold, first, seen}}, field, field)
		check(t, err)
		if report.BaselineVerified != 3 || report.BaselineDifferences != 0 {
			t.Fatalf("frozen history failed to reproduce the field assessments: %+v", report)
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
	report, err := makeReport(ExportSelection{Quarter: "2026-Q4"}, nil, []Record{{Event: e, Decision: d}}, 1)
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
