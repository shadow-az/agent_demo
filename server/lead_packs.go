package main

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/oklog/ulid/v2"
)

const leadPackKind = "lead_pack"
const maxLeadPackEvents = 50

var errLeadPackSelection = errors.New("部分所选连接不存在或已不在原筛选范围内，请刷新并重新选择")

type leadPackSelection struct {
	EventIDs []string          `json:"event_ids"`
	Filters  map[string]string `json:"filters"`
	Clue     string            `json:"clue"`
}

func (s *leadPackSelection) validate() (Filter, error) {
	if len(s.EventIDs) == 0 || len(s.EventIDs) > maxLeadPackEvents {
		return Filter{}, fmt.Errorf("请选择 1 至 %d 条连接", maxLeadPackEvents)
	}
	seen := make(map[string]bool, len(s.EventIDs))
	for _, id := range s.EventIDs {
		if !validID(id) || seen[id] {
			return Filter{}, errors.New("所选连接包含无效或重复的事件 ID")
		}
		seen[id] = true
	}
	s.Clue = strings.TrimSpace(s.Clue)
	if strings.ContainsRune(s.Clue, 0) || len(s.Clue) > 2048 {
		return Filter{}, errors.New("线索说明无效或超过 2048 字节")
	}
	params := make(url.Values, len(s.Filters)+1)
	for key, value := range s.Filters {
		switch key {
		case "from", "to", "host_id", "pid", "event_id", "source", "status", "environment", "capture_mode",
			"peer_scope", "view", "destination_ip", "destination_port":
			params.Set(key, value)
		default:
			return Filter{}, fmt.Errorf("线索包不支持筛选项 %q", key)
		}
	}
	// Validate a complete time window against the same rules used by the event list.
	params.Set("pagination", "cursor")
	return readFilter(params)
}

type leadPack struct {
	ID          string            `json:"id"`
	PreviousID  *string           `json:"previous_pack_id,omitempty"`
	CreatedAt   time.Time         `json:"created_at"`
	Selection   leadPackSelection `json:"selection"`
	SHA256      string            `json:"sha256,omitempty"`
	DownloadURL string            `json:"download_url,omitempty"`
}

func (p *leadPack) setDownloadURL() {
	p.DownloadURL = "/v1/lead-packs/" + p.ID + "/download"
}

type leadPackEvent struct {
	Record          Record           `json:"record"`
	ProcessIdentity string           `json:"process_identity"`
	DNS             []DNSAssociation `json:"dns_candidates_at_export"`
	Domain          string           `json:"associated_domain_at_export,omitempty"`
	Missing         []string         `json:"missing_fields,omitempty"`
}

type leadPackSnapshot struct {
	Schema   int               `json:"schema_ver"`
	Use      string            `json:"use"`
	Scope    leadPackScope     `json:"evidence_scope"`
	Sessions []leadPackSession `json:"l1_sessions"`
	Pack     leadPack          `json:"pack"`
	Events   []leadPackEvent   `json:"events"`
	DNSFacts []ContextFact     `json:"dns_observations"`
	Revision *leadPackRevision `json:"revision,omitempty"`
}

func (s Store) exportLeadPack(ctx context.Context, selection leadPackSelection, filter Filter, previous *leadPackSnapshot) (leadPack, error) {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
	if err != nil {
		return leadPack{}, err
	}
	defer tx.Rollback(ctx)

	sql := selectRecord + ` WHERE e.event_id = ANY($1::text[])`
	args := []any{selection.EventIDs}
	if previous == nil {
		sql = selectRecord + ` WHERE ` + eventFiltersWithStatus + ` AND e.event_id = ANY($14::text[])`
		args = append(filter.eventArgs(), filter.Status, selection.EventIDs)
	}
	records, err := queryRecords(ctx, tx, sql+` ORDER BY e.ts_utc, e.event_id`, args...)
	if err != nil {
		return leadPack{}, err
	}
	if len(records) != len(selection.EventIDs) {
		return leadPack{}, errLeadPackSelection
	}

	createdAt := time.Now().UTC().Truncate(time.Microsecond)
	pack := leadPack{ID: ulid.Make().String(), CreatedAt: createdAt, Selection: selection}
	if previous != nil {
		pack.PreviousID = &previous.Pack.ID
	}
	snapshot := leadPackSnapshot{
		Schema: 3, Use: "local_demo", Pack: pack,
		Scope: leadPackScope{
			SelectedCount: len(records), FirstSeen: records[0].Time.UTC(), LastSeen: records[len(records)-1].Time.UTC(),
			CaptureCoverage: "unknown", EvidenceGaps: []string{"traffic_bytes", "process_signature", "remote_control_authorization"},
		},
		Sessions: groupLeadSessions(records), Events: make([]leadPackEvent, 0, len(records)), DNSFacts: []ContextFact{},
	}
	details, reported, err := readLeadCaptureDetails(ctx, tx, *filter.From, *filter.To, snapshot.Sessions)
	if err != nil {
		return leadPack{}, err
	}
	snapshot.Scope.CaptureDetails = details
	if reported {
		snapshot.Scope.CaptureCoverage = "reported"
	}
	dnsIDs := map[string]bool{}
	for _, record := range records {
		entry, err := snapshotLeadEvent(ctx, tx, record)
		if err != nil {
			return leadPack{}, err
		}
		for _, matches := range [][]DNSAssociation{entry.DNS, record.DNSMatches} {
			for _, match := range matches {
				dnsIDs[match.ID] = true
			}
		}
		snapshot.Events = append(snapshot.Events, entry)
	}
	if len(dnsIDs) > 0 {
		ids := make([]string, 0, len(dnsIDs))
		for id := range dnsIDs {
			ids = append(ids, id)
		}
		rows, err := tx.Query(ctx, `SELECT payload FROM context_observations WHERE kind='dns' AND event_id=ANY($1::text[]) ORDER BY ts_utc,event_id`, ids)
		if err != nil {
			return leadPack{}, err
		}
		snapshot.DNSFacts, err = pgx.CollectRows(rows, pgx.RowTo[ContextFact])
		if err != nil {
			return leadPack{}, err
		}
	}
	if previous != nil {
		snapshot.Revision = compareLeadEvidence(previous.Events, snapshot.Events)
		snapshot.Revision.CaptureCoverageChanged = !reflect.DeepEqual(previous.Scope.CaptureDetails, snapshot.Scope.CaptureDetails)
	}
	artifact, err := makeLeadPack(snapshot)
	if err != nil {
		return leadPack{}, err
	}
	if _, err := saveArtifact(ctx, tx, artifact); err != nil {
		return leadPack{}, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO lead_packs (pack_id, previous_pack_id, created_at, selection) VALUES ($1, $2, $3, $4)`,
		pack.ID, pack.PreviousID, pack.CreatedAt, pack.Selection); err != nil {
		return leadPack{}, err
	}
	pack.SHA256 = artifact.SHA256
	pack.setDownloadURL()
	return pack, tx.Commit(ctx)
}

func snapshotLeadEvent(ctx context.Context, db queries, record Record) (leadPackEvent, error) {
	entry := leadPackEvent{Record: record, DNS: []DNSAssociation{}, ProcessIdentity: "needs_verification"}
	if record.Host != "" && record.PID != 0 && record.ProcessStartedAt != nil {
		entry.ProcessIdentity = "instance_identified"
	}
	for _, field := range []struct {
		name    string
		missing bool
	}{
		{"process_path", record.Process == nil || *record.Process == ""},
		{"process_started_at", record.ProcessStartedAt == nil},
		{"direction", record.Direction == "" || record.Direction == "unknown"},
		{"tcp.opened_at", record.TCP == nil || record.TCP.Opened == nil},
		{"tcp.closed_at", record.TCP == nil || record.TCP.Closed == nil},
		{"batch", record.Batch == nil},
	} {
		if field.missing {
			entry.Missing = append(entry.Missing, field.name)
		}
	}
	if record.Source == sourceLive && record.Status != statusObserved {
		review, err := readEventReview(ctx, db, record.ID)
		if err != nil {
			return entry, err
		}
		entry.Record.Review = review
	}
	if record.Source == sourceLive && record.Direction != "inbound" {
		event := record.Event
		if event.TCP != nil && event.TCP.Opened != nil {
			event.Time = *event.TCP.Opened
		}
		matches, err := dnsCandidates(ctx, db, event)
		if err != nil {
			return entry, err
		}
		if len(matches) > 0 {
			entry.DNS = matches
			if len(matches) == 1 && matches[0].ProcessVerified {
				entry.Domain = matches[0].Name
			}
		} else {
			entry.Missing = append(entry.Missing, "dns_candidates")
		}
	}
	return entry, nil
}

func makeLeadPack(snapshot leadPackSnapshot) (Artifact, error) {
	data, err := json.MarshalIndent(snapshot, "", "  ")
	if err != nil {
		return Artifact{}, err
	}
	return archiveLeadPack(snapshot.Pack.ID, data, []byte(leadPackSummary(snapshot)))
}

func archiveLeadPack(id string, data, summary []byte) (Artifact, error) {
	manifest, err := json.MarshalIndent(map[string]any{
		"schema_ver": 1, "pack_id": id,
		"files_sha256": map[string]string{"lead.json": digest(data), "summary.txt": digest(summary)},
	}, "", "  ")
	if err != nil {
		return Artifact{}, err
	}
	var content bytes.Buffer
	archive := zip.NewWriter(&content)
	for _, file := range []struct {
		name string
		data []byte
	}{{"summary.txt", summary}, {"lead.json", data}, {"manifest.json", manifest}} {
		entry, err := archive.Create(file.name)
		if err != nil {
			return Artifact{}, err
		}
		if _, err := entry.Write(file.data); err != nil {
			return Artifact{}, err
		}
	}
	if err := archive.Close(); err != nil {
		return Artifact{}, err
	}
	return Artifact{ID: id, Kind: leadPackKind, Filename: "lead-" + id + ".zip", SHA256: digest(content.Bytes()), Content: content.Bytes()}, nil
}

func leadPackSummary(snapshot leadPackSnapshot) string {
	var summary strings.Builder
	pack := snapshot.Pack
	fmt.Fprintf(&summary, "事件线索包（本机 Demo）\n包 ID  %s\n生成时间 UTC  %s\n", pack.ID, pack.CreatedAt.Format(time.RFC3339Nano))
	if pack.PreviousID != nil {
		fmt.Fprintf(&summary, "上一版  %s\n", *pack.PreviousID)
	}
	if pack.Selection.Clue != "" {
		fmt.Fprintf(&summary, "\n线索说明\n%s\n", pack.Selection.Clue)
	}
	fmt.Fprintln(&summary, "\n筛选范围（时间起点包含，终点不含）")
	keys := make([]string, 0, len(pack.Selection.Filters))
	for key := range pack.Selection.Filters {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	for _, key := range keys {
		fmt.Fprintf(&summary, "%s  %s\n", key, pack.Selection.Filters[key])
	}
	scope := snapshot.Scope
	coverage := "未知"
	if scope.CaptureCoverage == "reported" {
		coverage = "见采集状态和缺口"
	}
	fmt.Fprintf(&summary, "\n证据范围\n入包连接记录  %d 条\n首末观测 UTC  %s 至 %s\n终端实际采集覆盖  %s\n证据缺口  流量字节数、进程签名、远控授权\n",
		scope.SelectedCount, scope.FirstSeen.Format(time.RFC3339Nano), scope.LastSeen.Format(time.RFC3339Nano), coverage)
	writeLeadCaptureSummary(&summary, scope.CaptureDetails)
	directions := map[string]string{"outbound": "出站", "inbound": "入站", "unknown": "方向未知"}
	modes := map[string]string{captureFull: "全机 TCP", captureTargeted: "固定目标"}
	fmt.Fprintln(&summary, "\nL1 会话汇总（所选连接记录）")
	for _, session := range snapshot.Sessions {
		fmt.Fprintf(&summary, "%s / %s / %s / %s / %s / %s\n  %d 条 / 首末观测 UTC %s 至 %s\n  事件 ID  %s\n",
			session.Host, leadPeer(session.Address, session.Port, session.Scope), directions[session.Direction],
			sourceLabel(session.Source), environmentLabel(session.Environment), modes[session.CaptureMode], session.Count,
			session.FirstSeen.Format(time.RFC3339Nano), session.LastSeen.Format(time.RFC3339Nano), strings.Join(session.EventIDs, "、"))
	}
	if snapshot.Revision != nil {
		fmt.Fprintln(&summary, "\n相对上一版的证据变化")
		if snapshot.Revision.CaptureCoverageChanged {
			fmt.Fprintln(&summary, "采集覆盖证据或核查说明有更新，可按上一版对照。")
		}
		if len(snapshot.Revision.Changes) == 0 {
			fmt.Fprintln(&summary, "DNS 候选和人工复核修订号与上一版一致。")
		}
		for _, change := range snapshot.Revision.Changes {
			fmt.Fprintln(&summary, change.EventID)
			if len(change.DNSAdded) > 0 {
				fmt.Fprintln(&summary, "  新增 DNS 候选  "+strings.Join(change.DNSAdded, "、"))
			}
			if len(change.DNSRemoved) > 0 {
				fmt.Fprintln(&summary, "  移出 DNS 候选  "+strings.Join(change.DNSRemoved, "、"))
			}
			if change.Review != nil {
				fmt.Fprintf(&summary, "  人工复核修订  %d → %d（0 表示无复核）\n", change.Review.Before, change.Review.After)
			}
		}
	}
	fmt.Fprintln(&summary, "\n连接时间线（UTC）")
	statuses := map[string]string{"observed": "仅观测", "normal": "普通", "review": "待研判", "alert": "预警"}
	verdicts := map[string]string{"risk": "确认有风险", "trusted": "确认可信", "uncertain": "证据不足"}
	missingLabels := map[string]string{
		"process_path": "进程路径", "process_started_at": "进程启动时间", "direction": "连接方向",
		"tcp.opened_at": "连接建立时间", "tcp.closed_at": "连接断开时间", "batch": "首次上报批次", "dns_candidates": "DNS 候选记录",
	}
	for _, entry := range snapshot.Events {
		r := entry.Record
		start := "未知"
		if r.ProcessStartedAt != nil {
			start = r.ProcessStartedAt.Format(time.RFC3339Nano)
		}
		path := "未知"
		if r.Process != nil && *r.Process != "" {
			path = *r.Process
		}
		peer := leadPeer(r.DestinationIP, r.DestinationPort, r.DestinationScope)
		identity := "待核验"
		if entry.ProcessIdentity == "instance_identified" {
			identity = "已记录进程实例"
		}
		fmt.Fprintf(&summary, "\n%s  %s\n  直接观测  %s / %s / 对端 %s\n  进程归属  %s / PID %d / 启动 %s / 路径 %s\n",
			r.Time.Format(time.RFC3339Nano), r.ID, r.Host, directions[leadDirection(r)], peer, identity, r.PID, start, path)
		if r.TCP != nil && r.TCP.Opened != nil {
			fmt.Fprintf(&summary, "  连接建立  %s（ETW %s）\n", r.TCP.Opened.Format(time.RFC3339Nano), r.TCP.OpenKind)
		}
		if r.Status != statusObserved {
			fmt.Fprintf(&summary, "  原规则判定  %s / %d 分 / %s\n", statuses[r.Status], r.Score, r.RuleVersion)
		} else {
			fmt.Fprintln(&summary, "  观测状态  仅观测")
		}
		for _, id := range []string{"R-05", "R-06"} {
			if reason := r.RuleNotes[id]; reason != "" {
				fmt.Fprintf(&summary, "  %s 依据  %s\n", id, reason)
			}
		}
		for _, match := range r.Warninglists {
			kind := "MISP 对端参考"
			if match.Category == "known" {
				kind = "MISP 共享基础设施"
			}
			fmt.Fprintf(&summary, "  %s  %s / %s / 版本 %d / SHA-256 %s\n", kind, match.Name, match.Entry, match.Version, match.SHA256)
		}
		for _, match := range r.RemoteTools {
			fmt.Fprintf(&summary, "  远控工具通信参考  %s / %s / %s / DNS 记录 %s\n    来源 %s / 更新日期 %s\n",
				match.Name, match.Executable, match.Domain, match.DNSEventID, match.Source, match.SourceUpdated)
		}
		if entry.Domain != "" {
			fmt.Fprintf(&summary, "  DNS 规则关联  %s / DNS 记录 %s\n", entry.Domain, entry.DNS[0].ID)
		}
		for _, dns := range entry.DNS {
			identity := "进程实例待核验"
			if dns.ProcessVerified {
				identity = "同一进程实例"
			}
			fmt.Fprintf(&summary, "  DNS 候选  %s / %s / %s\n", dns.Name, dns.ID, identity)
		}
		if r.Review != nil {
			fmt.Fprintf(&summary, "  人工复核  %s / 修订 %d\n", verdicts[r.Review.Verdict], r.Review.Revision)
		}
		if len(entry.Missing) > 0 {
			labels := make([]string, 0, len(entry.Missing))
			for _, field := range entry.Missing {
				labels = append(labels, missingLabels[field])
			}
			fmt.Fprintln(&summary, "  缺项  "+strings.Join(labels, "、"))
		}
	}
	fmt.Fprintln(&summary, "\nlead.json 提供完整快照、事件来源、DNS 观测记录与采集状态报告。manifest.json 提供文件摘要。")
	return summary.String()
}

func (a API) createLeadPack(w http.ResponseWriter, r *http.Request) {
	var selection leadPackSelection
	if !a.readOperatorJSON(w, r, &selection) {
		return
	}
	filter, err := selection.validate()
	if err != nil {
		apiError(w, http.StatusBadRequest, err.Error())
		return
	}
	a.writeLeadPack(w, r, selection, filter, nil)
}

func (a API) refreshLeadPack(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !validID(id) {
		apiError(w, http.StatusBadRequest, "线索包 ID 无效")
		return
	}
	if !a.readOperatorJSON(w, r, new(struct{})) {
		return
	}
	artifact, err := a.store.artifact(r.Context(), id, leadPackKind)
	if errors.Is(err, pgx.ErrNoRows) {
		apiError(w, http.StatusNotFound, "找不到该线索包")
		return
	}
	if err != nil {
		serverError(w, err)
		return
	}
	var previous leadPackSnapshot
	if err := decodeLeadArchive(artifact.Content, &previous); err != nil {
		serverError(w, err)
		return
	}
	if previous.Pack.ID != id || len(previous.Pack.Selection.EventIDs) == 0 {
		serverError(w, errors.New("线索包存档缺少原始选择"))
		return
	}
	filter, err := previous.Pack.Selection.validate()
	if err != nil {
		serverError(w, fmt.Errorf("线索包存档的核查范围无效: %w", err))
		return
	}
	a.writeLeadPack(w, r, previous.Pack.Selection, filter, &previous)
}

func (a API) writeLeadPack(w http.ResponseWriter, r *http.Request, selection leadPackSelection, filter Filter, previous *leadPackSnapshot) {
	pack, err := a.store.exportLeadPack(r.Context(), selection, filter, previous)
	if errors.Is(err, errLeadPackSelection) {
		apiError(w, http.StatusConflict, err.Error())
	} else if err != nil {
		serverError(w, err)
	} else {
		writeJSON(w, http.StatusCreated, pack)
	}
}

func (a API) listLeadPacks(w http.ResponseWriter, r *http.Request) {
	rows, err := a.store.pool.Query(r.Context(), `SELECT p.pack_id, p.previous_pack_id, p.created_at, p.selection, a.sha256
		FROM lead_packs p JOIN artifacts a ON a.id=p.pack_id ORDER BY p.created_at DESC, p.pack_id DESC LIMIT 20`)
	if err != nil {
		serverError(w, err)
		return
	}
	packs, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (leadPack, error) {
		var pack leadPack
		err := row.Scan(&pack.ID, &pack.PreviousID, &pack.CreatedAt, &pack.Selection, &pack.SHA256)
		pack.setDownloadURL()
		return pack, err
	})
	if err != nil {
		serverError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"packs": packs})
}
