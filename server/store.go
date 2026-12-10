package main

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed schema.sql
var schema string

//go:embed migrations/002_event_exports.sql
var eventExportsSchema string

//go:embed migrations/003_full_tcp.sql
var fullTCPSchema string

//go:embed migrations/004_artifact_access.sql
var artifactAccessSchema string

//go:embed migrations/005_context.sql
var contextSchema string

//go:embed migrations/006_dns_windows.sql
var dnsWindowsSchema string

//go:embed migrations/007_full_assessment.sql
var fullAssessmentSchema string

//go:embed migrations/008_risk_library.sql
var riskLibrarySchema string

//go:embed migrations/009_lead_packs.sql
var leadPackSchema string

//go:embed migrations/010_capture_coverage.sql
var captureCoverageSchema string

var errConflict = errors.New("相同 ID 已存在且内容不同")

type Store struct {
	pool *pgxpool.Pool
}

func (s Store) migrate(ctx context.Context) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(214778)`); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		version integer PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT clock_timestamp())`); err != nil {
		return err
	}
	for index, sql := range []string{schema, eventExportsSchema, fullTCPSchema, artifactAccessSchema, contextSchema, dnsWindowsSchema, fullAssessmentSchema, riskLibrarySchema, leadPackSchema, captureCoverageSchema} {
		version := index + 1
		var applied bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM schema_migrations WHERE version = $1)`, version).Scan(&applied); err != nil {
			return err
		}
		if applied {
			continue
		}
		if _, err := tx.Exec(ctx, sql); err != nil {
			return fmt.Errorf("迁移版本 %d: %w", version, err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO schema_migrations (version) VALUES ($1)`, version); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

func (s Store) ingest(ctx context.Context, batch Batch, rules *RuleSet) (BatchResult, error) {
	body, err := json.Marshal(batch)
	if err != nil {
		return BatchResult{}, err
	}
	fingerprint := digest(body)
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return BatchResult{}, err
	}
	defer tx.Rollback(ctx)
	// Serialize Demo writes across gateway processes so only one event can be first.
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(214779)`); err != nil {
		return BatchResult{}, err
	}
	var previous string
	err = tx.QueryRow(ctx, `SELECT content_sha256 FROM ingest_batches WHERE batch_id = $1`, batch.ID).Scan(&previous)
	switch {
	case err == nil && previous == fingerprint:
		return BatchResult{Duplicates: len(batch.Events)}, nil
	case err == nil:
		return BatchResult{}, fmt.Errorf("%w: batch_id %s", errConflict, batch.ID)
	case !errors.Is(err, pgx.ErrNoRows):
		return BatchResult{}, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO ingest_batches (batch_id, schema_ver, agent_ver, content_sha256, event_count)
		VALUES ($1, $2, $3, $4, $5)`, batch.ID, batch.Schema, batch.AgentVersion, fingerprint, len(batch.Events)); err != nil {
		return BatchResult{}, err
	}
	var result BatchResult
	for _, event := range batch.Events {
		payload, err := json.Marshal(event)
		if err != nil {
			return BatchResult{}, err
		}
		var same bool
		err = tx.QueryRow(ctx, `SELECT payload = $2::jsonb FROM events WHERE event_id = $1
			UNION ALL SELECT false FROM context_observations WHERE event_id = $1`, event.ID, payload).Scan(&same)
		switch {
		case err == nil && same:
			result.Duplicates++
			continue
		case err == nil:
			if batch.Schema == 2 {
				// Merge compatible observations in either delivery order. Identity, tuple and first timestamp are immutable.
				var merged Event
				var status string
				err := tx.QueryRow(ctx, `UPDATE events SET payload=jsonb_set(payload,'{tcp}',(payload->'tcp') || ($2::jsonb->'tcp'))
					WHERE event_id=$1 AND capture_mode='full' AND payload ? 'tcp'
					AND payload - 'tcp' = $2::jsonb - 'tcp'
					AND NOT EXISTS (SELECT FROM jsonb_each(payload->'tcp') a JOIN jsonb_each($2::jsonb->'tcp') b USING(key) WHERE a.value <> b.value)
					AND COALESCE((COALESCE(payload#>>'{tcp,opened_at}',$2::jsonb#>>'{tcp,opened_at}'))::timestamptz <=
						(COALESCE(payload#>>'{tcp,closed_at}',$2::jsonb#>>'{tcp,closed_at}'))::timestamptz,true)
					RETURNING payload, status`, event.ID, payload).Scan(&merged, &status)
				if err != nil && !errors.Is(err, pgx.ErrNoRows) {
					return BatchResult{}, err
				}
				if err == nil {
					if status == statusObserved && merged.fullAssessmentExclusion() == "" {
						decision, err := assessEvent(ctx, tx, merged, rules, captureFull, batch.ID)
						if err != nil {
							return BatchResult{}, err
						}
						if _, err = tx.Exec(ctx, `UPDATE events SET status=$2::jsonb->>'status', decision=$2 WHERE event_id=$1`, event.ID, decision); err != nil {
							return BatchResult{}, err
						}
					}
					result.Duplicates++
					continue
				}
			}
			return BatchResult{}, fmt.Errorf("%w: event_id %s", errConflict, event.ID)
		case !errors.Is(err, pgx.ErrNoRows):
			return BatchResult{}, err
		}

		destination := netip.MustParseAddr(event.DestinationIP)
		mode := captureTargeted
		var addressScope *string
		assessment := Decision{Status: statusObserved, Hits: []RuleHit{}}
		if event.CaptureMode == captureFull {
			mode = captureFull
			scope := peerScope(destination)
			addressScope = &scope
		}
		if mode == captureTargeted || event.fullAssessmentExclusion() == "" {
			assessment, err = assessEvent(ctx, tx, event, rules, mode, batch.ID)
			if err != nil {
				return BatchResult{}, err
			}
		}
		_, err = tx.Exec(ctx, `INSERT INTO events
			(event_id, host_id, ts_utc, destination_ip, destination_port, source, status, payload, decision,
			 environment, batch_id, pid, process_path, source_ip, source_port, protocol, capture_mode, peer_scope)
			VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb->>'status', $8, $7, $9, $10, $11, $12, $13, $14, $15, $16, $17)`,
			event.ID, event.Host, event.Time, destination, int32(event.DestinationPort), event.Source, assessment, payload,
			environmentDemo, batch.ID, int64(event.PID), event.Process, netip.MustParseAddr(event.SourceIP), int32(event.SourcePort), event.Protocol,
			mode, addressScope)
		if err != nil {
			return BatchResult{}, err
		}
		result.Inserted++
	}
	if err := tx.Commit(ctx); err != nil {
		return BatchResult{}, err
	}
	return result, nil
}

func assessEvent(ctx context.Context, db queries, event Event, rules *RuleSet, mode, batchID string) (Decision, error) {
	var seen bool
	err := db.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1 FROM events WHERE source = $1 AND host_id = $2
		  AND destination_ip = $3 AND destination_port = $4 AND capture_mode = $5 AND status <> 'observed'
	)`, event.Source, event.Host, netip.MustParseAddr(event.DestinationIP), int32(event.DestinationPort), mode).Scan(&seen)
	if err != nil {
		return Decision{}, err
	}
	if mode == captureFull {
		event.Time = *event.TCP.Opened
	}
	if _, enabled := rules.Rules["r06"]; enabled && rules.FirstSeenHours > 0 {
		event.destinationHistory, err = readDestinationHistory(ctx, db, event, mode, rules.FirstSeenHours)
		if err != nil {
			return Decision{}, err
		}
	}
	event.dnsMatches, err = dnsCandidates(ctx, db, event)
	if err != nil {
		return Decision{}, err
	}
	if _, enabled := rules.Rules["r05"]; enabled {
		event.dnsRisk, err = assessDNSRisk(ctx, db, event, rules.doh)
		if err != nil {
			return Decision{}, err
		}
	}
	decision := rules.evaluate(event, seen)
	if mode == captureFull {
		decision.AssessmentBatch = batchID
	}
	return decision, nil
}

type Filter struct {
	From, To                          *time.Time
	Host, Source, Status, Environment string
	CaptureMode, PeerScope            string
	PID                               int64  `json:",omitempty"`
	RiskView                          bool   `json:",omitempty"`
	EventID                           string `json:",omitempty"`
	DestinationIP                     string `json:",omitempty"`
	DestinationPort                   int32  `json:",omitempty"`
}

const eventFilters = `($1::timestamptz IS NULL OR e.ts_utc >= $1)
	AND ($2::timestamptz IS NULL OR e.ts_utc < $2)
	AND ($3 = '' OR e.host_id = $3) AND ($4 = '' OR e.source = $4)
	AND ($5 = '' OR e.environment = $5)
	AND (($6 <> '' AND e.capture_mode = $6) OR ($6 = '' AND ($9::boolean OR e.capture_mode = 'targeted')))
	AND ($7 = '' OR e.peer_scope = $7)
	AND ($8::bigint = 0 OR e.pid = $8)
	AND (NOT $9 OR e.status IN ('normal', 'review', 'alert'))
	AND ($10 = '' OR e.event_id = $10)
	AND (NULLIF($11, '') IS NULL OR e.destination_ip = NULLIF($11, '')::inet)
	AND ($12::integer = 0 OR e.destination_port = $12)`

const eventFiltersWithStatus = eventFilters + ` AND ($13 = '' OR e.status = $13)`

func (f Filter) eventArgs() []any {
	return []any{f.From, f.To, f.Host, f.Source, f.Environment, f.CaptureMode, f.PeerScope, f.PID, f.RiskView, f.EventID, f.DestinationIP, f.DestinationPort}
}

func (s Store) summary(ctx context.Context, filter Filter) (map[string]int64, error) {
	args := filter.eventArgs()
	if filter.CaptureMode == captureFull && !filter.RiskView {
		rows, err := s.pool.Query(ctx, `SELECT status, count(*) FROM events e WHERE `+eventFilters+` GROUP BY status`, args...)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		counts := map[string]int64{statusObserved: 0}
		for rows.Next() {
			var status string
			var count int64
			if err := rows.Scan(&status, &count); err != nil {
				return nil, err
			}
			counts[status] = count
		}
		return counts, rows.Err()
	}
	var normal, review, alert int64
	err := s.pool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE status = 'normal'),
		count(*) FILTER (WHERE status = 'review'), count(*) FILTER (WHERE status = 'alert') FROM events e
		WHERE `+eventFilters, args...).
		Scan(&normal, &review, &alert)
	return map[string]int64{"normal": normal, "review": review, "alert": alert}, err
}

type queries interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
	QueryRow(context.Context, string, ...any) pgx.Row
}

const recordLineage = `, e.environment, COALESCE(e.peer_scope, ''),
	CASE WHEN b.batch_id IS NOT NULL THEN jsonb_build_object('batch_id', b.batch_id,
		'schema_ver', b.schema_ver, 'agent_ver', b.agent_ver, 'received_at', b.received_at) END
	FROM events e LEFT JOIN ingest_batches b ON b.batch_id = e.batch_id`

const selectRecord = `SELECT e.payload, e.decision` + recordLineage

func listRecords(ctx context.Context, db queries, filter Filter, offset int64, limit *int, after *eventCursor) ([]Record, error) {
	sql := selectRecord + ` WHERE ` + eventFiltersWithStatus
	args := append(filter.eventArgs(), filter.Status, limit, offset)
	if after != nil {
		sql += ` AND (e.ts_utc, e.event_id) < ($16::timestamptz, $17::text)`
		args = append(args, after.At, after.ID)
	}
	return queryRecords(ctx, db, sql+` ORDER BY e.ts_utc DESC, e.event_id DESC LIMIT $14 OFFSET $15`, args...)
}

func queryRecords(ctx context.Context, db queries, sql string, args ...any) ([]Record, error) {
	rows, err := db.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (Record, error) { return scanRecord(row) })
}

func (s Store) event(ctx context.Context, id string) (Record, error) {
	record, err := scanRecord(s.pool.QueryRow(ctx, selectRecord+` WHERE e.event_id = $1`, id))
	if err == nil && record.CaptureMode == captureFull && record.Status == statusObserved && record.Direction != "inbound" {
		var matches []DNSAssociation
		matches, err = dnsCandidates(ctx, s.pool, record.Event)
		record.attachDNS(matches)
	}
	return record, err
}

func scanRecord(row pgx.Row) (Record, error) {
	var record Record
	if err := row.Scan(&record.Event, &record.Decision, &record.Environment, &record.PeerScope, &record.Batch); err != nil {
		return Record{}, err
	}
	if record.CaptureMode == captureFull {
		record.Direction = "unknown"
		if record.TCP != nil {
			switch record.TCP.OpenKind {
			case "connect":
				record.Direction = "outbound"
			case "accept":
				record.Direction = "inbound"
			}
		}
		if record.Status == statusObserved {
			record.AssessmentExclusion = record.Event.fullAssessmentExclusion()
			if record.AssessmentExclusion == "" {
				record.AssessmentExclusion = "historical"
			}
		}
	} else if record.Thresholds == (Thresholds{}) {
		record.Thresholds = Thresholds{Review: 40, Alert: 70}
	}
	if record.Batch != nil {
		record.Batch.ReceivedAt = record.Batch.ReceivedAt.UTC()
	}
	return record, nil
}

func (s Store) saveArtifact(ctx context.Context, artifact Artifact) (Artifact, error) {
	return saveArtifact(ctx, s.pool, artifact)
}

func saveArtifact(ctx context.Context, db queries, artifact Artifact) (Artifact, error) {
	row := db.QueryRow(ctx, `INSERT INTO artifacts (id, kind, event_id, filename, sha256, content, observation_only)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		ON CONFLICT (event_id, observation_only) WHERE kind = 'evidence' DO NOTHING
		RETURNING id, filename, sha256`,
		artifact.ID, artifact.Kind, artifact.EventID, artifact.Filename, artifact.SHA256, artifact.Content, artifact.ObservationOnly)
	err := row.Scan(&artifact.ID, &artifact.Filename, &artifact.SHA256)
	if errors.Is(err, pgx.ErrNoRows) && artifact.EventID != nil {
		err = db.QueryRow(ctx, `SELECT id, filename, sha256, content FROM artifacts WHERE event_id = $1 AND kind = 'evidence' AND observation_only = $2`, *artifact.EventID, artifact.ObservationOnly).
			Scan(&artifact.ID, &artifact.Filename, &artifact.SHA256, &artifact.Content)
	}
	return artifact, err
}

func (s Store) artifact(ctx context.Context, id, kind string) (Artifact, error) {
	artifact := Artifact{ID: id, Kind: kind}
	err := s.pool.QueryRow(ctx, `SELECT filename, sha256, content FROM artifacts WHERE id = $1 AND kind = $2`, id, kind).
		Scan(&artifact.Filename, &artifact.SHA256, &artifact.Content)
	return artifact, err
}
