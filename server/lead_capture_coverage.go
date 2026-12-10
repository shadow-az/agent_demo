package main

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"
)

type leadCaptureDetails struct {
	From   time.Time          `json:"from_utc"`
	To     time.Time          `json:"to_utc"`
	Scopes []leadCaptureScope `json:"scopes"`
}

type leadCaptureKey struct {
	Host       string `json:"host_id"`
	Mode       string `json:"capture_mode"`
	TargetIP   string `json:"target_ip,omitempty"`
	TargetPort uint16 `json:"target_port,omitempty"`
}

type leadCaptureScope struct {
	leadCaptureKey
	ReportLimitReached bool                  `json:"report_limit_reached,omitempty"`
	Intervals          []leadCaptureInterval `json:"intervals"`
	Reports            []ContextFact         `json:"reports"`
}

type leadCaptureInterval struct {
	From                 time.Time `json:"from_utc"`
	To                   time.Time `json:"to_utc"`
	Evidence             string    `json:"evidence"`
	TCPSnapshot          string    `json:"tcp_snapshot"`
	TCPETW               string    `json:"tcp_etw"`
	DNSETW               string    `json:"dns_etw"`
	ETWLossReported      bool      `json:"etw_loss_reported,omitempty"`
	TCPQueueLossReported bool      `json:"tcp_queue_loss_reported,omitempty"`
	DNSQueueLossReported bool      `json:"dns_queue_loss_reported,omitempty"`
}

func readLeadCaptureDetails(ctx context.Context, db queries, from, to time.Time, sessions []leadPackSession) (*leadCaptureDetails, bool, error) {
	details := &leadCaptureDetails{From: from.UTC(), To: to.UTC(), Scopes: []leadCaptureScope{}}
	seen := map[leadCaptureKey]bool{}
	var keys []leadCaptureKey
	for _, session := range sessions {
		if session.Source != sourceLive {
			continue
		}
		key := leadCaptureKey{Host: session.Host, Mode: session.CaptureMode}
		if key.Mode == captureTargeted {
			key.TargetIP, key.TargetPort = session.Address, session.Port
		}
		if !seen[key] {
			seen[key] = true
			keys = append(keys, key)
		}
	}
	if len(keys) == 0 {
		return details, false, nil
	}
	slices.SortFunc(keys, func(a, b leadCaptureKey) int {
		return cmp.Or(cmp.Compare(a.Host, b.Host), cmp.Compare(a.Mode, b.Mode),
			cmp.Compare(a.TargetIP, b.TargetIP), cmp.Compare(a.TargetPort, b.TargetPort))
	})
	// A single scope can report a full day at 15-second cadence. Bound the ZIP
	// when a selection spans many host, mode and target combinations.
	limit := min(6000, 24000/len(keys))
	reported := false
	for _, key := range keys {
		reports, limited, err := readCaptureReports(ctx, db, key.Host, key.Mode, key.TargetIP, key.TargetPort, details.From, details.To, limit)
		if err != nil {
			return nil, false, err
		}
		if reports == nil {
			reports = []ContextFact{}
		}
		slices.SortFunc(reports, func(a, b ContextFact) int {
			return cmp.Or(a.Capture.From.Compare(b.Capture.From), a.Time.Compare(b.Time), cmp.Compare(a.ID, b.ID))
		})
		details.Scopes = append(details.Scopes, leadCaptureScope{
			leadCaptureKey: key, Reports: reports, ReportLimitReached: limited,
			Intervals: summarizeCaptureIntervals(details.From, details.To, reports, limited),
		})
		reported = reported || len(reports) > 0
	}
	return details, reported, nil
}

type captureBoundary struct {
	at     time.Time
	delta  int
	report *CaptureStatus
}

type captureStateCounts map[string]int

func (counts captureStateCounts) update(state string, delta int) {
	counts[state] += delta
	if counts[state] == 0 {
		delete(counts, state)
	}
}

func (counts captureStateCounts) state() string {
	if len(counts) == 1 {
		for value := range counts {
			return value
		}
	}
	return "unknown"
}

type activeCaptureReports struct {
	snapshot, tcp, dns          captureStateCounts
	etwLoss, tcpQueue, dnsQueue int
}

func (active *activeCaptureReports) update(boundary captureBoundary) {
	if boundary.report == nil {
		return
	}
	report, delta := boundary.report, boundary.delta
	active.snapshot.update(report.TCPSnapshot, delta)
	active.tcp.update(report.TCPETW, delta)
	active.dns.update(report.DNSETW, delta)
	if report.ETWLost > 0 {
		active.etwLoss += delta
	}
	if report.TCPQueueDropped > 0 {
		active.tcpQueue += delta
	}
	if report.DNSQueueDropped > 0 {
		active.dnsQueue += delta
	}
}

func (active activeCaptureReports) interval(from, to time.Time) leadCaptureInterval {
	evidence := "reported"
	switch {
	case len(active.snapshot) == 0:
		evidence = "unreported"
	case len(active.snapshot) > 1 || len(active.tcp) > 1 || len(active.dns) > 1:
		evidence = "conflict"
	}
	return leadCaptureInterval{
		From: from, To: to, Evidence: evidence,
		TCPSnapshot: active.snapshot.state(), TCPETW: active.tcp.state(), DNSETW: active.dns.state(),
		ETWLossReported: active.etwLoss > 0, TCPQueueLossReported: active.tcpQueue > 0, DNSQueueLossReported: active.dnsQueue > 0,
	}
}

func summarizeCaptureIntervals(from, to time.Time, reports []ContextFact, limited bool) []leadCaptureInterval {
	boundaries := make([]captureBoundary, 0, 2*len(reports)+1)
	boundaries = append(boundaries, captureBoundary{at: to})
	visibleFrom := from
	if limited && len(reports) > 0 {
		// Reports omitted by the end-time-based limit could disagree with a
		// retained report before the earliest retained end. Treat that part
		// of the query window as unknown while retaining the raw evidence.
		visibleFrom = reports[0].Time.UTC()
		for _, report := range reports[1:] {
			if report.Time.Before(visibleFrom) {
				visibleFrom = report.Time.UTC()
			}
		}
		if visibleFrom.Before(from) {
			visibleFrom = from
		}
	}
	for _, report := range reports {
		start, end := report.Capture.From.UTC(), report.Time.UTC()
		if start.Before(visibleFrom) {
			start = visibleFrom
		}
		if end.After(to) {
			end = to
		}
		if start.Before(end) {
			boundaries = append(boundaries, captureBoundary{start, 1, report.Capture}, captureBoundary{end, -1, report.Capture})
		}
	}
	slices.SortFunc(boundaries, func(a, b captureBoundary) int { return a.at.Compare(b.at) })
	active := activeCaptureReports{snapshot: captureStateCounts{}, tcp: captureStateCounts{}, dns: captureStateCounts{}}
	intervals := make([]leadCaptureInterval, 0)
	start := from
	if visibleFrom.After(from) {
		start = visibleFrom
		if start.After(to) {
			start = to
		}
		span := active.interval(from, start)
		span.Evidence = "limited"
		intervals = append(intervals, span)
	}
	for _, boundary := range boundaries {
		if start.Before(boundary.at) {
			span := active.interval(start, boundary.at)
			if n := len(intervals); n == 0 || !mergeCaptureInterval(&intervals[n-1], span) {
				intervals = append(intervals, span)
			}
			start = boundary.at
		}
		active.update(boundary)
	}
	return intervals
}

func mergeCaptureInterval(previous *leadCaptureInterval, next leadCaptureInterval) bool {
	if previous.ETWLossReported || previous.TCPQueueLossReported || previous.DNSQueueLossReported {
		return false
	}
	if !previous.To.Equal(next.From) {
		return false
	}
	priorWithoutTimes := *previous
	priorWithoutTimes.From, priorWithoutTimes.To = next.From, next.To
	if priorWithoutTimes != next {
		return false
	}
	previous.To = next.To
	return true
}

func writeLeadCaptureSummary(summary *strings.Builder, details *leadCaptureDetails) {
	fmt.Fprintln(summary, "\n终端采集状态（UTC，区间起点包含、终点不含）")
	if details == nil || len(details.Scopes) == 0 {
		fmt.Fprintln(summary, "本包暂无可核对的现场主机采集范围。")
		return
	}
	fmt.Fprintf(summary, "核查时间窗  %s 至 %s\n", details.From.Format(time.RFC3339Nano), details.To.Format(time.RFC3339Nano))
	fmt.Fprintln(summary, "以下状态来自所选现场主机的 Agent 报告。未上报的时段为未知。ETW 是共享通道，报告的丢失只定位到采样时窗。")
	states := map[string]string{"collecting": "采集中", "partial": "部分采集", "stopped": "停采或不可用", "unknown": "未知"}
	evidence := map[string]string{"reported": "已上报", "unreported": "未上报", "conflict": "重叠报告冲突", "limited": "报告受导出上限限制"}
	for _, scope := range details.Scopes {
		label := "全机 TCP"
		if scope.Mode == captureTargeted {
			label = "固定目标 " + leadPeer(scope.TargetIP, scope.TargetPort, 0)
		}
		fmt.Fprintf(summary, "\n主机 %s / %s\n", scope.Host, label)
		if scope.ReportLimitReached {
			fmt.Fprintln(summary, "已达到报告上限，最早保留报告结束之前的覆盖按未知处理。")
		}
		for _, span := range scope.Intervals {
			fmt.Fprintf(summary, "  %s 至 %s  %s / TCP 快照 %s / TCP ETW %s / DNS ETW %s\n",
				span.From.Format(time.RFC3339Nano), span.To.Format(time.RFC3339Nano), evidence[span.Evidence],
				states[span.TCPSnapshot], states[span.TCPETW], states[span.DNSETW])
		}
		for _, report := range scope.Reports {
			capture := report.Capture
			if capture.ETWLost > 0 || capture.TCPQueueDropped > 0 || capture.DNSQueueDropped > 0 {
				fmt.Fprintf(summary, "  丢失报告原时窗 %s 至 %s  ETW 共享丢失 %d / TCP 队列丢弃 %d / DNS 队列丢弃 %d / 记录 %s\n",
					capture.From.UTC().Format(time.RFC3339Nano), report.Time.UTC().Format(time.RFC3339Nano),
					capture.ETWLost, capture.TCPQueueDropped, capture.DNSQueueDropped, report.ID)
			}
		}
	}
}
