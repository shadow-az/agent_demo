package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

type ContextFact struct {
	ID               string         `json:"event_id"`
	Host             string         `json:"host_id"`
	Time             time.Time      `json:"ts_utc"`
	Kind             string         `json:"kind"`
	PID              uint32         `json:"pid,omitempty"`
	ProcessStartedAt *time.Time     `json:"process_started_at,omitempty"`
	DNS              *DNSResult     `json:"dns,omitempty"`
	UDP              *UDPEndpoint   `json:"udp,omitempty"`
	Asset            *AssetItem     `json:"asset,omitempty"`
	Capture          *CaptureStatus `json:"capture_status,omitempty"`
}
type DNSResult struct {
	Name    string   `json:"name"`
	Type    uint32   `json:"query_type"`
	Status  uint32   `json:"status"`
	Answers []string `json:"answers"`
}

type DNSAssociation struct {
	Name            string    `json:"name"`
	ID              string    `json:"event_id"`
	At              time.Time `json:"ts_utc"`
	ProcessVerified bool      `json:"process_verified,omitempty"`
}

func (d *Decision) attachDNS(matches []DNSAssociation) {
	d.DNSMatches = matches
	for _, match := range matches {
		d.Domains = append(d.Domains, match.Name)
	}
}

type UDPEndpoint struct {
	IP    string `json:"ip"`
	Port  uint16 `json:"port"`
	Scope uint32 `json:"scope_id,omitempty"`
}
type AssetItem struct {
	Category string            `json:"category"`
	Fields   map[string]string `json:"fields"`
}
type ContextBatch struct {
	ID     string        `json:"batch_id"`
	Schema int           `json:"schema_ver"`
	Agent  string        `json:"agent_ver"`
	Events []ContextFact `json:"events"`
}

var assetFields = map[string]map[string]bool{
	"process":  {"pid": true, "name": true, "path": true, "start_time": true},
	"login":    {"user": true, "type": true, "time": true, "tty": true},
	"device":   {"device_id": true, "description": true, "manufacturer": true},
	"software": {"name": true, "version": true, "publisher": true, "identifying_number": true},
}

func (b *ContextBatch) validate() error {
	if !validID(b.ID) || b.Schema != 3 || strings.TrimSpace(b.Agent) == "" || len(b.Agent) > 40 || len(b.Events) == 0 || len(b.Events) > maxBatchEvents {
		return errors.New("上下文批次的 ID、版本或条数无效")
	}
	for i, e := range b.Events {
		_, off := e.Time.Zone()
		valid := validID(e.ID) && validHost(e.Host) && !e.Time.IsZero() && off == 0 &&
			(e.Capture == nil || e.Kind == "capture_status")
		if e.ProcessStartedAt != nil {
			valid = valid && e.Kind == "dns" && e.PID != 0 && validProcessStart(e.ProcessStartedAt, e.Time)
		}
		switch e.Kind {
		case "dns":
			valid = valid && e.DNS != nil && e.UDP == nil && e.Asset == nil
			if valid {
				d := e.DNS
				valid = len(d.Name) > 0 && len(d.Name) <= 255 && d.Type > 0 && d.Type <= 65535 && len(d.Answers) <= 128 && !strings.ContainsAny(d.Name, "\x00\r\n")
				for index, answer := range d.Answers {
					ip, err := netip.ParseAddr(answer)
					if err != nil || ip.Zone() != "" {
						valid = false
						break
					}
					d.Answers[index] = ip.Unmap().String()
				}
			}
		case "udp_endpoint":
			valid = valid && e.UDP != nil && e.DNS == nil && e.Asset == nil && e.PID != 0
			if valid {
				ip, err := netip.ParseAddr(e.UDP.IP)
				valid = err == nil && ip.Zone() == "" && e.UDP.Port > 0 && (ip.Is6() || e.UDP.Scope == 0)
			}
		case "asset":
			valid = valid && e.Asset != nil && e.DNS == nil && e.UDP == nil
			if valid {
				allowed := assetFields[e.Asset.Category]
				valid = len(e.Asset.Fields) > 0 && allowed != nil
				for k, v := range e.Asset.Fields {
					if !allowed[k] || len(v) > 4096 || strings.ContainsRune(v, 0) {
						valid = false
					}
				}
			}
		case "capture_status":
			valid = valid && e.PID == 0 && e.DNS == nil && e.UDP == nil && e.Asset == nil &&
				e.Capture != nil && e.Capture.validate(e.Time)
		default:
			valid = false
		}
		if !valid {
			return fmt.Errorf("events[%d] 上下文观测字段无效", i)
		}
	}
	return nil
}

// Candidate names share the same host, PID and answer address within the five minutes before the connection.
func dnsCandidates(ctx context.Context, db queries, e Event) ([]DNSAssociation, error) {
	if e.Source != "live" || e.PID == 0 {
		return nil, nil
	}
	rows, err := db.Query(ctx, `SELECT DISTINCT ON (name) lower(rtrim(payload#>>'{dns,name}', '.')) AS name, event_id, ts_utc,
	COALESCE((payload->>'process_started_at')::timestamptz = $5::timestamptz, false) AS process_verified
 FROM context_observations WHERE kind='dns' AND host_id=$1 AND pid=$2
 AND ts_utc BETWEEN $3::timestamptz - interval '5 minutes' AND $3::timestamptz
	AND ($5::timestamptz IS NULL OR ((payload->>'process_started_at') IS NULL AND ts_utc >= date_trunc('milliseconds', $5::timestamptz))
	     OR (payload->>'process_started_at')::timestamptz = $5::timestamptz)
 AND payload#>>'{dns,status}'='0' AND (payload#>'{dns,answers}') ? $4 ORDER BY name, process_verified DESC, ts_utc DESC, event_id DESC`,
		e.Host, int64(e.PID), e.Time, netip.MustParseAddr(e.DestinationIP).Unmap().String(), e.ProcessStartedAt)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (DNSAssociation, error) {
		var match DNSAssociation
		err := row.Scan(&match.Name, &match.ID, &match.At, &match.ProcessVerified)
		match.At = match.At.UTC()
		return match, err
	})
}

func (s Store) ingestContext(ctx context.Context, b ContextBatch) (BatchResult, error) {
	raw, err := json.Marshal(b)
	if err != nil {
		return BatchResult{}, err
	}
	hash := digest(raw)
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return BatchResult{}, err
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(214779)"); err != nil {
		return BatchResult{}, err
	}
	var old string
	err = tx.QueryRow(ctx, "SELECT content_sha256 FROM ingest_batches WHERE batch_id=$1", b.ID).Scan(&old)
	if err == nil {
		if old != hash {
			return BatchResult{}, errConflict
		}
		return BatchResult{Duplicates: len(b.Events)}, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return BatchResult{}, err
	}
	if _, err = tx.Exec(ctx, `INSERT INTO ingest_batches(batch_id,schema_ver,agent_ver,content_sha256,event_count) VALUES($1,3,$2,$3,$4)`, b.ID, b.Agent, hash, len(b.Events)); err != nil {
		return BatchResult{}, err
	}
	var result BatchResult
	for _, e := range b.Events {
		payload, err := json.Marshal(e)
		if err != nil {
			return BatchResult{}, err
		}
		var same bool
		err = tx.QueryRow(ctx, `SELECT payload=$2::jsonb FROM context_observations WHERE event_id=$1
			UNION ALL SELECT false FROM events WHERE event_id=$1`, e.ID, payload).Scan(&same)
		if err == nil {
			if !same {
				return BatchResult{}, errConflict
			}
			result.Duplicates++
			continue
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return BatchResult{}, err
		}
		if _, err = tx.Exec(ctx, `INSERT INTO context_observations(event_id,batch_id,host_id,ts_utc,kind,pid,payload) VALUES($1,$2,$3,$4,$5,$6,$7)`, e.ID, b.ID, e.Host, e.Time, e.Kind, int64(e.PID), payload); err != nil {
			return BatchResult{}, err
		}
		result.Inserted++
	}
	return result, tx.Commit(ctx)
}

func (a API) contextList(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Query()
	kind := p.Get("kind")
	if kind != "dns" && kind != "udp_endpoint" && kind != "asset" {
		apiError(w, 400, "请选择 DNS、UDP 端点或资产类型")
		return
	}
	p.Set("pagination", "cursor")
	f, err := readFilter(p)
	if err != nil {
		apiError(w, 400, err.Error())
		return
	}
	query := strings.TrimSpace(p.Get("q"))
	if len(query) > 255 || strings.ContainsRune(query, 0) {
		apiError(w, 400, "查询关键词最多 255 字节")
		return
	}
	category := p.Get("asset_category")
	if category != "" && (kind != "asset" || assetFields[category] == nil) {
		apiError(w, 400, "资产类别无效")
		return
	}
	group := p.Get("group")
	groups := map[string][]string{
		"dns":          {"answered", "no_ip", "failed"},
		"udp_endpoint": {"any_address", "loopback", "specific"},
	}
	if group != "" && !slices.Contains(groups[kind], group) {
		apiError(w, 400, "观测分组无效")
		return
	}
	filter := struct {
		Filter
		Kind, Query, Category string
		Group                 string `json:",omitempty"`
	}{f, kind, query, category, group}
	after, err := decodeCursor(p.Get("cursor"), filter)
	if err != nil {
		apiError(w, 400, err.Error())
		return
	}
	args := []any{kind, f.From, f.To, f.Host, f.PID, query, category, group}
	sql := `SELECT payload || jsonb_build_object('group', classification.name)
		FROM context_observations CROSS JOIN LATERAL (
			SELECT CASE kind
				WHEN 'dns' THEN CASE
					WHEN (payload#>>'{dns,status}') IS DISTINCT FROM '0' THEN 'failed'
					WHEN jsonb_typeof(payload#>'{dns,answers}') = 'array' THEN
						CASE WHEN jsonb_array_length(payload#>'{dns,answers}') > 0 THEN 'answered' ELSE 'no_ip' END
					ELSE 'no_ip'
				END
				WHEN 'udp_endpoint' THEN CASE
					WHEN (payload#>>'{udp,ip}')::inet IN ('0.0.0.0', '::', '::ffff:0.0.0.0') THEN 'any_address'
					WHEN (payload#>>'{udp,ip}')::inet <<= '127.0.0.0/8' OR (payload#>>'{udp,ip}')::inet <<= '::ffff:127.0.0.0/104'
						OR (payload#>>'{udp,ip}')::inet = '::1' THEN 'loopback'
					ELSE 'specific'
				END
				ELSE payload#>>'{asset,category}'
			END AS name
		) classification WHERE kind=$1 AND ts_utc >= $2 AND ts_utc < $3
		AND ($4='' OR host_id=$4) AND ($5::bigint=0 OR pid=$5 OR payload#>>'{asset,fields,pid}'=$5::text)
		AND ($7='' OR payload#>>'{asset,category}'=$7)
		AND ($8='' OR classification.name=$8)
		AND ($6='' OR CASE kind
			WHEN 'dns' THEN strpos(lower(payload#>>'{dns,name}'),lower($6))>0
			WHEN 'udp_endpoint' THEN strpos(lower(payload#>>'{udp,ip}'),lower($6))>0 OR payload#>>'{udp,port}'=$6
			WHEN 'asset' THEN EXISTS (
				SELECT FROM jsonb_each_text(payload#>'{asset,fields}') AS field
				WHERE strpos(lower(field.value),lower($6))>0
			)
		END)`
	if after != nil {
		sql += ` AND (ts_utc,event_id)<($9::timestamptz,$10::text)`
		args = append(args, after.At, after.ID)
	}
	rows, err := a.store.pool.Query(r.Context(), sql+` ORDER BY ts_utc DESC,event_id DESC LIMIT 101`, args...)
	if err != nil {
		serverError(w, err)
		return
	}
	type contextRow struct {
		ContextFact
		Group string `json:"group"`
	}
	facts, err := pgx.CollectRows(rows, pgx.RowTo[contextRow])
	if err != nil {
		serverError(w, err)
		return
	}
	next := ""
	if len(facts) > 100 {
		facts = facts[:100]
		last := facts[99]
		next = encodeCursor(Record{Event: Event{Time: last.Time, ID: last.ID}}, filter)
	}
	writeJSON(w, 200, map[string]any{"events": facts, "next_cursor": next})
}
