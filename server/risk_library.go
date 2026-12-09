package main

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/oklog/ulid/v2"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

const (
	riskLibraryKind     = "risk_library"
	riskLibraryVersion  = 2
	riskSampleLifetime  = 90 * 24 * time.Hour
	maxRiskLibraryBytes = 32 << 20
)

//go:embed risk-library.schema.json
var riskLibrarySchemaJSON []byte

var riskLibraryValidator = sync.OnceValues(compileRiskLibrarySchema)

var (
	errNoRiskSamples    = errors.New("没有已确认风险的现场 TCP 样本")
	errRiskLibrarySize  = errors.New("风险样本数据包超过 32 MiB")
	errReviewIneligible = errors.New("只有已判定的现场 TCP 连接可以研判")
	errReviewChanged    = errors.New("这条记录的研判已更新，请重新打开详情")
)

type EventReview struct {
	Revision int64     `json:"revision"`
	Verdict  string    `json:"verdict"`
	Note     string    `json:"note"`
	At       time.Time `json:"reviewed_at"`
	Operator string    `json:"operator"`
}

func validReviewVerdict(verdict string) bool {
	return verdict == "risk" || verdict == "trusted" || verdict == "uncertain"
}

const reviewFields = `revision, verdict, note, reviewed_at, operator_name`

func readEventReview(ctx context.Context, db queries, id string) (*EventReview, error) {
	var review EventReview
	err := db.QueryRow(ctx, `SELECT `+reviewFields+` FROM event_reviews WHERE event_id=$1 ORDER BY revision DESC LIMIT 1`, id).
		Scan(&review.Revision, &review.Verdict, &review.Note, &review.At, &review.Operator)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	review.At = review.At.UTC()
	return &review, err
}

func (s Store) saveReview(ctx context.Context, id, operator, verdict, note string, previousRevision int64) (EventReview, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return EventReview{}, err
	}
	defer tx.Rollback(ctx)
	var locked string
	if err = tx.QueryRow(ctx, `SELECT event_id FROM events WHERE event_id=$1 FOR UPDATE`, id).Scan(&locked); err != nil {
		return EventReview{}, err
	}
	record, err := scanRecord(tx.QueryRow(ctx, selectRecord+` WHERE e.event_id=$1`, id))
	if err != nil {
		return EventReview{}, err
	}
	if record.Source != sourceLive || record.Status == statusObserved {
		return EventReview{}, errReviewIneligible
	}
	current, err := readEventReview(ctx, tx, id)
	if err != nil {
		return EventReview{}, err
	}
	var revision int64
	if current != nil {
		revision = current.Revision
		if current.Verdict == verdict && current.Note == note && current.Operator == operator {
			return *current, nil
		}
	}
	if revision != previousRevision {
		return EventReview{}, errReviewChanged
	}
	review := EventReview{Verdict: verdict, Note: note, Operator: operator}
	err = tx.QueryRow(ctx, `INSERT INTO event_reviews (event_id, verdict, note, operator_name, record)
		VALUES ($1,$2,$3,$4,$5) RETURNING revision, reviewed_at`, id, verdict, note, operator, record).
		Scan(&review.Revision, &review.At)
	if err != nil {
		return EventReview{}, err
	}
	review.At = review.At.UTC()
	return review, tx.Commit(ctx)
}

type RiskSample struct {
	EventID    string           `json:"event_id"`
	Match      *ConnectionScope `json:"match,omitempty"`
	Review     EventReview      `json:"review"`
	Record     Record           `json:"record"`
	ValidUntil *time.Time       `json:"valid_until,omitempty"`
}

type RiskLibrary struct {
	Version     int              `json:"schema_ver"`
	ID          string           `json:"library_id"`
	GeneratedAt time.Time        `json:"generated_at"`
	Samples     []RiskSample     `json:"samples"`
	Revocations []RiskRevocation `json:"revocations,omitempty"`
}

type RiskRevocation struct {
	EventID string      `json:"event_id"`
	Review  EventReview `json:"review"`
}

type LoadedRiskLibrary struct {
	ID, SHA256    string
	byDestination map[string][]RiskSample
}

func riskSampleScope(record Record) *ConnectionScope {
	if record.Process == nil {
		return nil
	}
	addr, err := netip.ParseAddr(record.DestinationIP)
	if err != nil {
		return nil
	}
	scope := ConnectionScope{Host: record.Host, ProcessPath: *record.Process,
		Destination: netip.AddrPortFrom(addr, record.DestinationPort).String()}
	if len(record.Domains) == 1 {
		scope.Domain = record.Domains[0]
	}
	if err := scope.normalize(true); err != nil {
		return nil
	}
	return &scope
}

func compileRiskLibrarySchema() (*jsonschema.Schema, error) {
	const id = "urn:outbound-demo:risk-library:v2"
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(riskLibrarySchemaJSON))
	if err != nil {
		return nil, err
	}
	compiler := jsonschema.NewCompiler()
	compiler.AssertFormat()
	if err := compiler.AddResource(id, doc); err != nil {
		return nil, err
	}
	return compiler.Compile(id)
}

func validateRiskLibrarySchema(data []byte) error {
	validator, err := riskLibraryValidator()
	if err != nil {
		return err
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
	if err != nil {
		return err
	}
	return validator.Validate(doc)
}

func loadRiskLibrary(path string) (*LoadedRiskLibrary, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxRiskLibraryBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxRiskLibraryBytes {
		return nil, errRiskLibrarySize
	}
	var library RiskLibrary
	if err := decodeJSON(bytes.NewReader(data), &library); err != nil {
		return nil, err
	}
	if (library.Version != 1 && library.Version != riskLibraryVersion) || !validID(library.ID) || library.GeneratedAt.IsZero() ||
		(len(library.Samples) == 0 && len(library.Revocations) == 0) || library.Version == 1 && len(library.Revocations) > 0 {
		return nil, errors.New("风险样本包的版本、ID、时间或样本数无效")
	}
	if library.Version == riskLibraryVersion {
		if err := validateRiskLibrarySchema(data); err != nil {
			return nil, fmt.Errorf("风险样本包结构无效: %w", err)
		}
	}
	loaded := LoadedRiskLibrary{ID: library.ID, SHA256: digest(data), byDestination: map[string][]RiskSample{}}
	seen := map[string]bool{}
	for _, revoked := range library.Revocations {
		if seen[revoked.EventID] || revoked.Review.At.After(library.GeneratedAt) {
			return nil, fmt.Errorf("风险样本 %q 的撤销记录重复或时间无效", revoked.EventID)
		}
		seen[revoked.EventID] = true
	}
	for _, sample := range library.Samples {
		if !validID(sample.EventID) || seen[sample.EventID] || sample.EventID != sample.Record.ID ||
			sample.Review.Verdict != "risk" || sample.Review.Revision <= 0 || sample.Review.At.IsZero() ||
			sample.Review.Operator == "" || sample.Review.Note == "" || sample.Record.Source != sourceLive ||
			sample.Record.Status != statusForScore(sample.Record.Score) || sample.Record.Event.validate() != nil {
			return nil, fmt.Errorf("风险样本 %q 缺少有效现场记录或人工确认", sample.EventID)
		}
		if library.Version == riskLibraryVersion && (sample.ValidUntil == nil || !sample.ValidUntil.After(sample.Review.At) || sample.Review.At.After(library.GeneratedAt)) ||
			library.Version == 1 && sample.ValidUntil != nil {
			return nil, fmt.Errorf("风险样本 %q 的有效期无效", sample.EventID)
		}
		seen[sample.EventID] = true
		if sample.Match != nil {
			expected := riskSampleScope(sample.Record)
			if expected == nil || *sample.Match != *expected {
				return nil, fmt.Errorf("风险样本 %s 的匹配范围与确认时的连接不一致", sample.EventID)
			}
			endpoint := sample.Match.Destination
			loaded.byDestination[endpoint] = append(loaded.byDestination[endpoint], sample)
		}
	}
	return &loaded, nil
}

type RiskLibraryExport struct {
	Artifact
	SampleCount  int    `json:"sample_count"`
	Matchable    int    `json:"matchable_count"`
	DownloadURL  string `json:"download_url"`
	RevokedCount int    `json:"revoked_count"`
}

func (s Store) exportRiskLibrary(ctx context.Context, operator string) (RiskLibraryExport, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return RiskLibraryExport{}, err
	}
	defer tx.Rollback(ctx)
	rows, err := tx.Query(ctx, `SELECT event_id, `+reviewFields+`, record FROM (
		SELECT DISTINCT ON (event_id) event_id, `+reviewFields+`, record
		FROM event_reviews ORDER BY event_id, revision DESC
	) latest WHERE verdict='risk' OR EXISTS (
		SELECT 1 FROM event_reviews previous WHERE previous.event_id=latest.event_id AND previous.verdict='risk' AND previous.revision<latest.revision
	) ORDER BY event_id`)
	if err != nil {
		return RiskLibraryExport{}, err
	}
	reviewed, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (RiskSample, error) {
		var sample RiskSample
		review := &sample.Review
		err := row.Scan(&sample.EventID, &review.Revision, &review.Verdict, &review.Note, &review.At, &review.Operator, &sample.Record)
		review.At = review.At.UTC()
		return sample, err
	})
	if err != nil {
		return RiskLibraryExport{}, err
	}
	if len(reviewed) == 0 {
		return RiskLibraryExport{}, errNoRiskSamples
	}
	var generatedAt time.Time
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&generatedAt); err != nil {
		return RiskLibraryExport{}, err
	}
	library := RiskLibrary{Version: riskLibraryVersion, ID: ulid.Make().String(), GeneratedAt: generatedAt.UTC(), Samples: []RiskSample{}}
	matched := 0
	for _, sample := range reviewed {
		if sample.Review.Verdict != "risk" {
			library.Revocations = append(library.Revocations, RiskRevocation{EventID: sample.EventID, Review: sample.Review})
			continue
		}
		validUntil := sample.Review.At.Add(riskSampleLifetime)
		sample.ValidUntil = &validUntil
		sample.Match = riskSampleScope(sample.Record)
		library.Samples = append(library.Samples, sample)
		if sample.Match != nil && library.GeneratedAt.Before(validUntil) {
			matched++
		}
	}
	data, err := json.Marshal(library)
	if err != nil {
		return RiskLibraryExport{}, err
	}
	if len(data) > maxRiskLibraryBytes {
		return RiskLibraryExport{}, errRiskLibrarySize
	}
	artifact := Artifact{ID: library.ID, Kind: riskLibraryKind, Filename: "tcp-risk-library-" + library.ID + ".json", SHA256: digest(data), Content: data}
	artifact, err = saveArtifact(ctx, tx, artifact)
	if err != nil {
		return RiskLibraryExport{}, err
	}
	if err := logAccess(ctx, tx, artifact, "library_exported", operator); err != nil {
		return RiskLibraryExport{}, err
	}
	return RiskLibraryExport{Artifact: artifact, SampleCount: len(library.Samples), Matchable: matched,
		DownloadURL: "/v1/risk-library/exports/" + artifact.ID + "/download", RevokedCount: len(library.Revocations)}, tx.Commit(ctx)
}
