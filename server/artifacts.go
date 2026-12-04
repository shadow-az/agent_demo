package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"time"

	"github.com/oklog/ulid/v2"
	"github.com/xuri/excelize/v2"
)

type Artifact struct {
	ObservationOnly bool    `json:"-"`
	ID              string  `json:"id"`
	Kind            string  `json:"-"`
	EventID         *string `json:"event_id,omitempty"`
	Filename        string  `json:"filename"`
	SHA256          string  `json:"sha256"`
	Content         []byte  `json:"-"`
}

func digest(content []byte) string {
	sum := sha256.Sum256(content)
	return hex.EncodeToString(sum[:])
}

func makeEvidence(record Record) (Artifact, error) {
	var content bytes.Buffer
	writer := zip.NewWriter(&content)
	type evidenceEntry struct {
		name  string
		value any
	}
	entries := []evidenceEntry{
		{"event.json", record.Event},
		{"process.json", map[string]any{"pid": record.PID, "process_path": record.Process}},
		{"decision.json", record.Decision},
	}
	if record.AssessmentBatch != "" {
		entries = append(entries, evidenceEntry{"lineage.json", map[string]any{"first_batch": record.Batch, "assessment_batch_id": record.AssessmentBatch}})
	}
	files := make(map[string]string, len(entries))
	write := func(name string, value any) error {
		data, err := json.MarshalIndent(value, "", "  ")
		if err != nil {
			return err
		}
		entry, err := writer.Create(name)
		if err != nil {
			return err
		}
		if _, err := entry.Write(data); err != nil {
			return err
		}
		files[name] = digest(data)
		return nil
	}
	for _, entry := range entries {
		if err := write(entry.name, entry.value); err != nil {
			return Artifact{}, err
		}
	}
	manifest := struct {
		Schema  int               `json:"schema_ver"`
		EventID string            `json:"event_id"`
		Files   map[string]string `json:"files_sha256"`
	}{1, record.ID, files}
	if err := write("manifest.json", manifest); err != nil {
		return Artifact{}, err
	}
	if err := writer.Close(); err != nil {
		return Artifact{}, err
	}
	return Artifact{
		ID: ulid.Make().String(), Kind: "evidence", EventID: &record.ID,
		ObservationOnly: record.Status == statusObserved,
		Filename:        "evidence-" + record.ID + ".zip", SHA256: digest(content.Bytes()), Content: content.Bytes(),
	}, nil
}

func quarterRange(value string) (time.Time, time.Time, error) {
	if len(value) != 7 || value[4:6] != "-Q" || value[6] < '1' || value[6] > '4' {
		return time.Time{}, time.Time{}, errors.New("季度格式应为 YYYY-Q1 至 YYYY-Q4")
	}
	year, err := strconv.Atoi(value[:4])
	if err != nil || year < 1970 || year > 9998 || fmt.Sprintf("%04d", year) != value[:4] {
		return time.Time{}, time.Time{}, errors.New("季度年份无效")
	}
	start := time.Date(year, time.Month(1+3*(value[6]-'1')), 1, 0, 0, 0, 0, time.UTC)
	return start, start.AddDate(0, 3, 0), nil
}

func sourceLabel(source string) string {
	switch source {
	case sourceLive:
		return "现场 TCP"
	case sourceReplay:
		return "样例回放"
	default:
		return "全部来源"
	}
}

func statusLabel(status string) string {
	switch status {
	case "alert":
		return "预警"
	case "review":
		return "待研判"
	default:
		return "普通"
	}
}

const (
	summarySheet  = "统计摘要"
	detailSheet   = "事件明细"
	appendixSheet = "口径附录"
)

var reportFields = map[string][]string{
	summarySheet: {"季度", "来源筛选", "口径", "来源", "事件总数", "普通", "待研判", "预警", "规则", "明细命中次数"},
	detailSheet: {"事件 ID", "主机", "时间 UTC", "PID", "进程路径", "目的 IP", "目的端口", "来源", "状态",
		"分值", "命中规则", "规则版本", "采集环境"},
	appendixSheet: {"统计起点 UTC（含）", "统计终点 UTC（不含）", "来源", "采集环境", "规则版本", "待研判下限", "预警下限"},
}

func reportFieldsFor(version int) map[string][]string {
	if version == 1 {
		return reportFields
	}
	fields := maps.Clone(reportFields)
	fields[detailSheet] = append(slices.Clone(fields[detailSheet]), "采集模式")
	fields[appendixSheet] = append(slices.Clone(fields[appendixSheet]), "采集模式筛选")
	return fields
}

func captureModeLabel(mode string) string {
	switch mode {
	case captureFull:
		return "全机出站"
	case captureTargeted:
		return "固定目标"
	default:
		return "全部已判定"
	}
}

func environmentLabel(environment string) string {
	switch environment {
	case environmentDemo:
		return "演示"
	case environmentUnknown:
		return "历史未知"
	default:
		return "全部环境"
	}
}

func makeReport(selection ExportSelection, policies []RulePolicy, records []Record, version int) (Artifact, error) {
	book := excelize.NewFile()
	defer book.Close()
	const summary, details, appendix = summarySheet, detailSheet, appendixSheet
	if err := book.SetSheetName("Sheet1", summary); err != nil {
		return Artifact{}, err
	}
	if _, err := book.NewSheet(details); err != nil {
		return Artifact{}, err
	}
	if _, err := book.NewSheet(appendix); err != nil {
		return Artifact{}, err
	}
	header, err := book.NewStyle(&excelize.Style{
		Font: &excelize.Font{Bold: true, Color: "#FFFFFF"},
		Fill: excelize.Fill{Type: "pattern", Pattern: 1, Color: []string{"#123832"}},
	})
	if err != nil {
		return Artifact{}, err
	}
	for _, sheet := range []string{summary, details} {
		if err := book.SetColWidth(sheet, "A", "M", 18); err != nil {
			return Artifact{}, err
		}
	}
	if err := book.SetColWidth(details, "A", "A", 30); err != nil {
		return Artifact{}, err
	}
	if err := book.SetColWidth(details, "E", "E", 45); err != nil {
		return Artifact{}, err
	}
	if err := book.SetColWidth(details, "C", "C", 29); err != nil {
		return Artifact{}, err
	}
	if err := book.SetColWidth(appendix, "A", "C", 29); err != nil {
		return Artifact{}, err
	}

	type counts struct{ normal, review, alert int }
	totals := map[string]counts{}
	ruleHits := map[string]int{}
	// Decisions written before rule inventories were recorded used these three rules.
	legacyRules := []string{"R-01", "R-04", "R-06"}
	includeRules := func(ids []string) {
		for _, id := range ids {
			if _, ok := ruleHits[id]; !ok {
				ruleHits[id] = 0
			}
		}
	}
	if len(records) == 0 {
		includeRules(legacyRules)
	}
	detailFields := reportFieldsFor(version)[details]
	detailHeader := make([]any, len(detailFields))
	for i, field := range detailFields {
		detailHeader[i] = field
	}
	rows := [][]any{detailHeader}
	for _, record := range records {
		if len(record.EnabledRules) == 0 {
			includeRules(legacyRules)
		} else {
			includeRules(record.EnabledRules)
		}
		count := totals[record.Source]
		switch record.Status {
		case "alert":
			count.alert++
		case "review":
			count.review++
		default:
			count.normal++
		}
		totals[record.Source] = count
		if record.Status == "normal" {
			continue
		}
		var hitNames string
		for i, rule := range record.Hits {
			if i > 0 {
				hitNames += ", "
			}
			hitNames += rule.ID
			ruleHits[rule.ID]++
		}
		process := ""
		if record.Process != nil {
			process = *record.Process
		}
		row := []any{record.ID, record.Host, record.Time.UTC().Format(time.RFC3339Nano),
			record.PID, process, record.DestinationIP, record.DestinationPort, sourceLabel(record.Source),
			statusLabel(record.Status), record.Score, hitNames, record.RuleVersion, environmentLabel(record.Environment)}
		if version >= 2 {
			mode := record.CaptureMode
			if mode == "" {
				mode = captureTargeted
			}
			row = append(row, captureModeLabel(mode))
		}
		rows = append(rows, row)
	}
	overview := [][]any{
		{"季度", selection.Quarter}, {"来源筛选", sourceLabel(selection.Source)}, {"口径", "UTC，按唯一事件计数"},
		{"来源", "事件总数", "普通", "待研判", "预警"},
	}
	for _, name := range []string{sourceLive, sourceReplay} {
		if selection.Source != "" && selection.Source != name {
			continue
		}
		c := totals[name]
		overview = append(overview, []any{sourceLabel(name), c.normal + c.review + c.alert, c.normal, c.review, c.alert})
	}
	overview = append(overview, nil, []any{"规则", "明细命中次数"})
	ruleHeader := len(overview)
	for _, rule := range slices.Sorted(maps.Keys(ruleHits)) {
		overview = append(overview, []any{rule, ruleHits[rule]})
	}
	appendixRows := [][]any{
		{"统计起点 UTC（含）", selection.From.Format(time.RFC3339)},
		{"统计终点 UTC（不含）", selection.To.Format(time.RFC3339)},
		{"来源", sourceLabel(selection.Source)},
		{"采集环境", environmentLabel(selection.Environment)},
		nil, {"规则版本", "待研判下限", "预警下限"},
	}
	if len(policies) == 0 {
		appendixRows = append(appendixRows, []any{"无匹配事件", reviewThreshold, alertThreshold})
	}
	for _, policy := range policies {
		appendixRows = append(appendixRows, []any{policy.Version, policy.Review, policy.Alert})
	}
	detailLast := "M1"
	if version >= 2 {
		appendixRows[4] = []any{"采集模式筛选", captureModeLabel(selection.CaptureMode)}
		detailLast = "N1"
		if err := book.SetColWidth(details, "N", "N", 18); err != nil {
			return Artifact{}, err
		}
	}
	for _, block := range []struct {
		sheet string
		data  [][]any
	}{{summary, overview}, {details, rows}, {appendix, appendixRows}} {
		for i, row := range block.data {
			if len(row) == 0 {
				continue
			}
			if err := book.SetSheetRow(block.sheet, "A"+strconv.Itoa(i+1), &row); err != nil {
				return Artifact{}, err
			}
		}
	}
	for _, band := range []struct{ sheet, first, last string }{
		{summary, "A4", "E4"}, {summary, fmt.Sprint("A", ruleHeader), fmt.Sprint("B", ruleHeader)},
		{details, "A1", detailLast}, {appendix, "A6", "C6"},
	} {
		if err := book.SetCellStyle(band.sheet, band.first, band.last, header); err != nil {
			return Artifact{}, err
		}
	}
	buffer, err := book.WriteToBuffer()
	if err != nil {
		return Artifact{}, err
	}
	return Artifact{
		ID: ulid.Make().String(), Kind: "report", Filename: "outbound-" + selection.Quarter + ".xlsx",
		SHA256: digest(buffer.Bytes()), Content: buffer.Bytes(),
	}, nil
}
