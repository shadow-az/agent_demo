package main

import (
	"bytes"
	"cmp"
	"context"
	"encoding/csv"
	"errors"
	"slices"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/oklog/ulid/v2"
)

const (
	quarterlyReport = "quarterly-report"
	dailyRisk       = "outbound-risk-daily"
	exportVersion   = 2
)

var dailyFields = []string{"date_utc", "environment", "source", "status", "event_count"}
var errExportVersion = errors.New("此版本的导出暂不支持重算")

type ExportSelection struct {
	From        time.Time `json:"from_utc"`
	To          time.Time `json:"to_utc"`
	Source      string    `json:"source"`
	Environment string    `json:"environment"`
	Quarter     string    `json:"quarter,omitempty"`
	CaptureMode string    `json:"capture_mode,omitempty"`
}

type RulePolicy struct {
	Version string `json:"rule_version"`
	Thresholds
}

type ExportRun struct {
	ID             string              `json:"export_id"`
	Product        string              `json:"product_code"`
	Version        int                 `json:"product_version"`
	ExportedAt     time.Time           `json:"exported_at"`
	Operator       string              `json:"operator"`
	OperatorSource string              `json:"operator_source"`
	Selection      ExportSelection     `json:"selection"`
	Fields         map[string][]string `json:"fields"`
	Policies       []RulePolicy        `json:"rule_policies"`
	EventCount     int                 `json:"event_count"`
	SHA256         string              `json:"sha256"`
	ReproducedFrom *string             `json:"reproduced_from"`
	DownloadURL    string              `json:"download_url"`
}

func dailyRange(from, to string) (time.Time, time.Time, error) {
	first, firstErr := time.Parse(time.DateOnly, from)
	last, lastErr := time.Parse(time.DateOnly, to)
	if firstErr != nil || lastErr != nil || first.Year() < 1970 || last.Year() > 9998 || last.Before(first) {
		return time.Time{}, time.Time{}, errors.New("起止日期须为有效的 UTC 日期（YYYY-MM-DD），结束日不得早于起始日")
	}
	return first, last.AddDate(0, 0, 1), nil
}

func policiesFor(records []Record) []RulePolicy {
	seen := make(map[RulePolicy]struct{})
	policies := []RulePolicy{}
	for _, record := range records {
		policy := RulePolicy{record.RuleVersion, record.Thresholds}
		if _, exists := seen[policy]; !exists {
			seen[policy] = struct{}{}
			policies = append(policies, policy)
		}
	}
	slices.SortFunc(policies, func(left, right RulePolicy) int {
		if order := cmp.Compare(left.Version, right.Version); order != 0 {
			return order
		}
		if order := cmp.Compare(left.Review, right.Review); order != 0 {
			return order
		}
		return cmp.Compare(left.Alert, right.Alert)
	})
	return policies
}

func (s Store) export(ctx context.Context, operator, product string, selection ExportSelection, originalID *string) (ExportRun, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return ExportRun{}, err
	}
	defer tx.Rollback(ctx)

	var records []Record
	version := exportVersion
	if originalID == nil {
		records, err = listRecords(ctx, tx, Filter{
			From: &selection.From, To: &selection.To, Source: selection.Source, Environment: selection.Environment,
			RiskView: true, CaptureMode: selection.CaptureMode,
		}, 0, nil, nil)
	} else {
		original, err := readExport(ctx, tx, *originalID)
		if err != nil {
			return ExportRun{}, err
		}
		if original.Version < 1 || original.Version > exportVersion {
			return ExportRun{}, errExportVersion
		}
		product, selection, version = original.Product, original.Selection, original.Version
		records, err = queryRecords(ctx, tx, `SELECT e.payload, m.decision`+recordLineage+
			` JOIN export_members m ON m.event_id = e.event_id
			WHERE m.export_id = $1 ORDER BY e.ts_utc DESC, e.event_id DESC`, *originalID)
		if err != nil {
			return ExportRun{}, err
		}
		if len(records) != original.EventCount {
			return ExportRun{}, errors.New("导出记录与事件集合不一致")
		}
	}
	if err != nil {
		return ExportRun{}, err
	}

	run := ExportRun{
		Product: product, Version: version, ExportedAt: time.Now().UTC().Truncate(time.Microsecond),
		Operator: operator, OperatorSource: "gateway_os_account", Selection: selection, Policies: policiesFor(records),
		EventCount: len(records), ReproducedFrom: originalID,
	}
	var artifact Artifact
	switch product {
	case quarterlyReport:
		run.Fields = reportFieldsFor(version)
		artifact, err = makeReport(selection, run.Policies, records, version)
	case dailyRisk:
		run.Fields = map[string][]string{"csv": dailyFields}
		artifact, err = makeDailyCSV(selection, records)
	default:
		return ExportRun{}, errExportVersion
	}
	if err != nil {
		return ExportRun{}, err
	}
	if _, err := saveArtifact(ctx, tx, artifact); err != nil {
		return ExportRun{}, err
	}
	run.ID, run.SHA256 = artifact.ID, artifact.SHA256
	run.setDownloadURL()
	if _, err := tx.Exec(ctx, `INSERT INTO export_runs
		(export_id, product_code, product_version, exported_at, operator_name, operator_source,
		 selection, fields, rule_policies, event_count, reproduced_from)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
		run.ID, run.Product, run.Version, run.ExportedAt, run.Operator, run.OperatorSource,
		run.Selection, run.Fields, run.Policies, run.EventCount, run.ReproducedFrom); err != nil {
		return ExportRun{}, err
	}
	if len(records) > 0 {
		_, err = tx.CopyFrom(ctx, pgx.Identifier{"export_members"}, []string{"export_id", "event_id", "decision"},
			pgx.CopyFromSlice(len(records), func(i int) ([]any, error) {
				event := records[i]
				return []any{run.ID, event.ID, event.Decision}, nil
			}))
		if err != nil {
			return ExportRun{}, err
		}
	}
	return run, tx.Commit(ctx)
}

func readExport(ctx context.Context, db queries, id string) (ExportRun, error) {
	var run ExportRun
	err := db.QueryRow(ctx, `SELECT r.export_id, product_code, product_version, exported_at,
		operator_name, operator_source, selection, fields, rule_policies, event_count, reproduced_from, a.sha256
		FROM export_runs r JOIN artifacts a ON a.id = r.export_id WHERE r.export_id = $1`, id).
		Scan(&run.ID, &run.Product, &run.Version, &run.ExportedAt, &run.Operator, &run.OperatorSource,
			&run.Selection, &run.Fields, &run.Policies, &run.EventCount, &run.ReproducedFrom, &run.SHA256)
	run.ExportedAt = run.ExportedAt.UTC()
	run.setDownloadURL()
	return run, err
}

func (r *ExportRun) setDownloadURL() {
	if r.Product == quarterlyReport {
		r.DownloadURL = "/v1/reports/" + r.ID + "/download"
	} else {
		r.DownloadURL = "/v1/products/exports/" + r.ID + "/download"
	}
}

func makeDailyCSV(selection ExportSelection, records []Record) (Artifact, error) {
	counts := make(map[[4]string]int)
	for _, record := range records {
		key := [4]string{record.Time.UTC().Format(time.DateOnly), record.Environment, record.Source, record.Status}
		counts[key]++
	}
	keys := make([][4]string, 0, len(counts))
	for key := range counts {
		keys = append(keys, key)
	}
	slices.SortFunc(keys, func(left, right [4]string) int { return slices.Compare(left[:], right[:]) })

	var content bytes.Buffer
	writer := csv.NewWriter(&content)
	if err := writer.Write(dailyFields); err != nil {
		return Artifact{}, err
	}
	for _, key := range keys {
		row := append(key[:], strconv.Itoa(counts[key]))
		if err := writer.Write(row); err != nil {
			return Artifact{}, err
		}
	}
	writer.Flush()
	if err := writer.Error(); err != nil {
		return Artifact{}, err
	}
	return Artifact{
		ID: ulid.Make().String(), Kind: "risk_csv",
		Filename: "outbound-risk-" + selection.From.Format(time.DateOnly) + "-" + selection.To.AddDate(0, 0, -1).Format(time.DateOnly) + ".csv",
		SHA256:   digest(content.Bytes()), Content: content.Bytes(),
	}, nil
}
