package main

import (
	"slices"
	"testing"
	"time"
)

func TestCaptureIntervalsClipAndKeepConflictsAndLoss(t *testing.T) {
	start := time.Date(2026, 12, 10, 1, 0, 0, 0, time.UTC)
	at := func(second int) time.Time { return start.Add(time.Duration(second) * time.Second) }
	report := func(from, to int, state CaptureStatus) ContextFact {
		state.From = at(from)
		return ContextFact{Time: at(to), Capture: &state}
	}
	collecting := CaptureStatus{TCPSnapshot: "collecting", TCPETW: "collecting", DNSETW: "collecting"}
	degraded := CaptureStatus{TCPSnapshot: "partial", TCPETW: "stopped", DNSETW: "collecting", ETWLost: 2, DNSQueueDropped: 1}
	// Deliberately return reports in reverse order, as the SQL limit does.
	reports := []ContextFact{
		report(8, 12, collecting), report(4, 7, degraded), report(3, 5, collecting), report(-5, 3, collecting),
	}
	want := []leadCaptureInterval{
		{From: at(0), To: at(4), Evidence: "reported", TCPSnapshot: "collecting", TCPETW: "collecting", DNSETW: "collecting"},
		{From: at(4), To: at(5), Evidence: "conflict", TCPSnapshot: "unknown", TCPETW: "unknown", DNSETW: "collecting", ETWLossReported: true, DNSQueueLossReported: true},
		{From: at(5), To: at(7), Evidence: "reported", TCPSnapshot: "partial", TCPETW: "stopped", DNSETW: "collecting", ETWLossReported: true, DNSQueueLossReported: true},
		{From: at(7), To: at(8), Evidence: "unreported", TCPSnapshot: "unknown", TCPETW: "unknown", DNSETW: "unknown"},
		{From: at(8), To: at(10), Evidence: "reported", TCPSnapshot: "collecting", TCPETW: "collecting", DNSETW: "collecting"},
	}
	if got := summarizeCaptureIntervals(at(0), at(10), reports, false); !slices.Equal(got, want) {
		t.Fatalf("intervals = %+v, want %+v", got, want)
	}

	// Omitted reports could end before the oldest retained end, so coverage
	// before that boundary must be unknown even if one retained report overlaps.
	wantLimited := []leadCaptureInterval{
		{From: at(0), To: at(3), Evidence: "limited", TCPSnapshot: "unknown", TCPETW: "unknown", DNSETW: "unknown"},
		{From: at(3), To: at(4), Evidence: "reported", TCPSnapshot: "collecting", TCPETW: "collecting", DNSETW: "collecting"},
	}
	wantLimited = append(wantLimited, want[1:]...)
	if got := summarizeCaptureIntervals(at(0), at(10), reports, true); !slices.Equal(got, wantLimited) {
		t.Fatalf("limited intervals = %+v, want %+v", got, wantLimited)
	}
}
