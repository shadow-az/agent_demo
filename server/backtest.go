package main

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type backtestSnapshot struct {
	Schema  int      `json:"schema_ver"`
	Records []Record `json:"records"`
}

type backtestEntry struct {
	EventID     string       `json:"event_id"`
	Reviewed    *EventReview `json:"review,omitempty"`
	Archived    Decision     `json:"archived"`
	BaselineOK  *bool        `json:"baseline_reproduced,omitempty"`
	Candidate   *Decision    `json:"candidate,omitempty"`
	Explanation string       `json:"evidence_gap,omitempty"`
}

type backtestReport struct {
	SnapshotSHA256       string             `json:"snapshot_sha256"`
	CandidateVersion     string             `json:"candidate_version"`
	CandidateSHA256      string             `json:"candidate_sha256"`
	WarninglistSnapshots []WarninglistMatch `json:"warninglist_snapshots,omitempty"`
	Compared             int                `json:"compared"`
	BaselineVerified     int                `json:"baseline_verified"`
	BaselineDifferences  int                `json:"baseline_differences"`
	Transitions          map[string]int     `json:"transitions"`
	Labels               map[string]int     `json:"labels"`
	ReviewedAlerts       map[string]int     `json:"reviewed_alerts"`
	Entries              []backtestEntry    `json:"entries"`
}

func backtest(args []string) error {
	flags := flag.NewFlagSet("backtest", flag.ContinueOnError)
	baselinePath := flags.String("baseline", "rules/demo.yaml", "历史规则 YAML，用于核对原判定")
	candidatePath := flags.String("candidate", "rules/field.yaml", "待回测规则 YAML")
	input := flags.String("input", "", "使用快照 JSON，省略时从本机数据库只读采样")
	snapshotPath := flags.String("snapshot", "", "保存本轮样本快照 JSON")
	output := flags.String("output", "", "输出报告 JSON，省略时写到标准输出")
	csvPath := flags.String("csv", "", "另存逐条对照 CSV")
	limit := flags.Int("per-status", 20, "从普通、待研判、预警各抽取的上限，优先选已研判连接")
	fromText := flags.String("from", "", "UTC RFC3339，包含该时刻")
	toText := flags.String("to", "", "UTC RFC3339，早于该时刻")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || *limit < 1 || *limit > 200 || *input != "" && (*fromText != "" || *toText != "") {
		return errors.New("backtest 参数无效，时间范围仅用于数据库采样，每档上限为 1 至 200")
	}
	baseline, err := loadRules(*baselinePath)
	if err != nil {
		return fmt.Errorf("读取原规则: %w", err)
	}
	candidate, err := loadRules(*candidatePath)
	if err != nil {
		return fmt.Errorf("读取候选规则: %w", err)
	}
	var data []byte
	if *input != "" {
		data, err = os.ReadFile(*input)
	} else {
		from, err := backtestTime(*fromText)
		if err != nil {
			return err
		}
		to, err := backtestTime(*toText)
		if err != nil || from != nil && to != nil && !from.Before(*to) {
			return errors.New("backtest 时间范围无效")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		snapshot, err := readBacktestSnapshot(ctx, from, to, *limit)
		if err != nil {
			return err
		}
		data, err = json.MarshalIndent(snapshot, "", "  ")
		if err != nil {
			return err
		}
	}
	if err != nil {
		return err
	}
	var snapshot backtestSnapshot
	if err := decodeJSON(bytes.NewReader(data), &snapshot); err != nil {
		return fmt.Errorf("读取回测快照: %w", err)
	}
	if snapshot.Schema != 1 || len(snapshot.Records) == 0 {
		return errors.New("回测快照需要 schema_ver 1 及已判定的现场全机出站记录")
	}
	report, err := runBacktest(snapshot, baseline, candidate)
	if err != nil {
		return err
	}
	report.SnapshotSHA256 = digest(data)
	if *snapshotPath != "" {
		if err := os.WriteFile(*snapshotPath, data, 0600); err != nil {
			return err
		}
	}
	if *csvPath != "" {
		if err := os.WriteFile(*csvPath, report.csv(), 0600); err != nil {
			return err
		}
	}
	if *output == "" {
		encoder := json.NewEncoder(os.Stdout)
		encoder.SetIndent("", "  ")
		return encoder.Encode(report)
	}
	data, err = json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(*output, data, 0600)
}

func backtestTime(text string) (*time.Time, error) {
	if text == "" {
		return nil, nil
	}
	at, err := time.Parse(time.RFC3339, text)
	return &at, err
}

func readBacktestSnapshot(ctx context.Context, from, to *time.Time, limit int) (backtestSnapshot, error) {
	dsn := os.Getenv("DEMO_DATABASE_URL")
	if dsn == "" {
		dsn = defaultDatabase
	}
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return backtestSnapshot{}, err
	}
	defer pool.Close()
	tx, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return backtestSnapshot{}, err
	}
	defer tx.Rollback(ctx)
	var hasReviews bool
	if err := tx.QueryRow(ctx, `SELECT to_regclass('event_reviews') IS NOT NULL`).Scan(&hasReviews); err != nil {
		return backtestSnapshot{}, err
	}
	review, join := `NULL::jsonb`, ""
	if hasReviews {
		review = `r.review`
		join = ` LEFT JOIN LATERAL (SELECT jsonb_build_object('revision',revision,'verdict',verdict,'note',note,
			'reviewed_at',reviewed_at,'operator',operator_name) AS review FROM event_reviews
			WHERE event_id=e.event_id ORDER BY revision DESC LIMIT 1) r ON true`
	}
	snapshot := backtestSnapshot{Schema: 1}
	for _, status := range []string{"normal", "review", "alert"} {
		rows, err := tx.Query(ctx, `WITH endpoint_sample AS (
			SELECT e.payload,e.decision,`+review+` AS review,e.event_id,e.ts_utc,
			row_number() OVER (PARTITION BY e.host_id,e.process_path,e.destination_ip,e.destination_port
				ORDER BY (`+review+` IS NULL),e.ts_utc DESC,e.event_id DESC) AS repeat_number
			FROM events e`+join+` WHERE e.source='live' AND e.capture_mode='full' AND e.status=$1
			AND e.payload#>>'{tcp,open_kind}'='connect'
			AND ($2::timestamptz IS NULL OR e.ts_utc >= $2) AND ($3::timestamptz IS NULL OR e.ts_utc < $3)
		), rule_sample AS (
			SELECT *,row_number() OVER (PARTITION BY jsonb_path_query_array(decision,'$.hits[*].id')
				ORDER BY (review IS NULL),repeat_number,ts_utc DESC,event_id DESC) AS rule_number FROM endpoint_sample
		) SELECT payload,decision,review FROM rule_sample
		ORDER BY (review IS NULL),rule_number,repeat_number,ts_utc DESC,event_id DESC LIMIT $4`, status, from, to, limit)
		if err != nil {
			return backtestSnapshot{}, err
		}
		records, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (Record, error) {
			var rec Record
			err := row.Scan(&rec.Event, &rec.Decision, &rec.Review)
			return rec, err
		})
		if err != nil {
			return backtestSnapshot{}, err
		}
		snapshot.Records = append(snapshot.Records, records...)
	}
	return snapshot, tx.Commit(ctx)
}

func frozenBacktestInputs(rec Record, baseline *RuleSet, baselineMatched bool) (AssessmentInputs, bool) {
	if rec.Inputs != nil {
		return *rec.Inputs, true
	}
	var inputs AssessmentInputs
	var firstHit bool
	for _, hit := range rec.Hits {
		switch hit.ID {
		case "R-05":
			inputs.HostDNSRisk = hit.Reason
		case "R-06":
			firstHit = true
		}
	}
	if firstHit {
		return inputs, true
	}
	dest := netip.AddrPortFrom(netip.MustParseAddr(rec.DestinationIP), rec.DestinationPort)
	if baselineMatched && !baseline.known[dest] && slices.Contains(rec.EnabledRules, "R-06") {
		inputs.DestinationSeen = true
		return inputs, true
	}
	return inputs, false
}

func runBacktest(snapshot backtestSnapshot, baseline, candidate *RuleSet) (backtestReport, error) {
	report := backtestReport{CandidateVersion: candidate.Version, CandidateSHA256: candidate.ruleSHA256,
		Transitions: map[string]int{}, Labels: map[string]int{}, ReviewedAlerts: map[string]int{}}
	for _, list := range candidate.warninglists {
		report.WarninglistSnapshots = append(report.WarninglistSnapshots, list.info)
	}
	ids := map[string]bool{}
	for _, rec := range snapshot.Records {
		if rec.Event.validate() != nil || rec.Source != sourceLive || rec.CaptureMode != captureFull || rec.fullAssessmentExclusion() != "" || ids[rec.ID] ||
			!slices.Contains([]string{"normal", "review", "alert"}, rec.Status) || rec.Review != nil && !validReviewVerdict(rec.Review.Verdict) {
			return backtestReport{}, fmt.Errorf("无效或重复的回测记录 %s", rec.ID)
		}
		ids[rec.ID] = true
		entry := backtestEntry{EventID: rec.ID, Reviewed: rec.Review, Archived: rec.Decision}
		label := "unreviewed"
		if rec.Review != nil {
			label = rec.Review.Verdict
		}
		report.Labels[label]++
		baselineMatched := rec.RuleSHA256 == baseline.ruleSHA256 || rec.RuleSHA256 == "" && rec.RuleVersion == baseline.Version
		inputs, seenKnown := frozenBacktestInputs(rec, baseline, baselineMatched)
		e := rec.Event
		e.Time, e.dnsMatches, e.dnsRisk = *rec.TCP.Opened, rec.DNSMatches, inputs.HostDNSRisk
		e.destinationHistory = inputs.DestinationHistory
		e.policyTime = inputs.PolicyTime
		if e.policyTime.IsZero() {
			e.policyTime = e.Time
		}
		if baselineMatched && (seenKnown || baseline.known[netip.AddrPortFrom(netip.MustParseAddr(rec.DestinationIP), rec.DestinationPort)]) {
			old := baseline.evaluate(e, inputs.DestinationSeen)
			ok := old.Score == rec.Score && old.Status == rec.Status && slices.Equal(old.Hits, rec.Hits)
			entry.BaselineOK = &ok
			if ok {
				report.BaselineVerified++
			} else {
				report.BaselineDifferences++
			}
		}
		new := candidate.evaluate(e, inputs.DestinationSeen)
		if !seenKnown {
			alternate := candidate.evaluate(e, true)
			if new.Score != alternate.Score || new.Status != alternate.Status || !slices.Equal(new.Hits, alternate.Hits) {
				entry.Explanation = "历史记录缺少判定时目的地址是否已见的依据"
				report.Entries = append(report.Entries, entry)
				continue
			}
			new.Inputs = nil
		}
		var gaps []string
		if e.ProcessStartedAt == nil {
			gaps = append(gaps, "历史记录缺少进程实例，DNS 仅保留原候选")
		}
		if _, enabled := candidate.Rules["r06"]; enabled && candidate.FirstSeenHours > 0 &&
			candidate.destinationHistoryState(e) == "" && !candidate.known[netip.AddrPortFrom(netip.MustParseAddr(e.DestinationIP), e.DestinationPort)] {
			gaps = append(gaps, "历史记录缺少匹配的首次观测窗口快照")
		}
		entry.Explanation = strings.Join(gaps, "；")
		entry.Candidate = &new
		report.Compared++
		report.Transitions[rec.Status+" -> "+new.Status]++
		if label == "trusted" || label == "risk" {
			if rec.Status == "alert" {
				report.ReviewedAlerts["archived_"+label]++
			}
			if new.Status == "alert" {
				report.ReviewedAlerts["candidate_"+label]++
			}
		}
		report.Entries = append(report.Entries, entry)
	}
	return report, nil
}

func (r backtestReport) csv() []byte {
	var buffer bytes.Buffer
	buffer.WriteString("\uFEFF")
	w := csv.NewWriter(&buffer)
	rows := [][]string{{"事件 ID", "人工结论", "原分", "原状态", "新分", "新状态", "MISP 参考命中数", "依据缺口"}}
	for _, e := range r.Entries {
		label, score, status, matched := "unreviewed", "", "", ""
		if e.Reviewed != nil {
			label = e.Reviewed.Verdict
		}
		if e.Candidate != nil {
			score = strconv.Itoa(e.Candidate.Score)
			status = e.Candidate.Status
			matched = strconv.Itoa(len(e.Candidate.Warninglists))
		}
		rows = append(rows, []string{e.EventID, label, strconv.Itoa(e.Archived.Score), e.Archived.Status, score, status, matched, e.Explanation})
	}
	_ = w.WriteAll(rows)
	return buffer.Bytes()
}
