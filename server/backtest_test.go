package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/oklog/ulid/v2"
)

func TestFieldBacktestUsesFrozenEvidence(t *testing.T) {
	old, err := loadRules("../rules/demo.yaml")
	check(t, err)
	field, err := loadRules("../rules/field.yaml")
	check(t, err)
	at := time.Date(2026, 12, 4, 1, 0, 0, 0, time.UTC)
	event := Event{ID: ulid.Make().String(), Host: "test-host", Time: at, PID: 800, SourceIP: "192.0.2.8",
		SourcePort: 50180, DestinationIP: "8.8.8.8", DestinationPort: 8443, Protocol: "TCP", Source: sourceLive,
		CaptureMode: captureFull, TCP: &TCPObservation{OpenKind: "connect", Opened: &at}}
	archived := old.evaluate(event, false)
	if archived.Score != 100 {
		t.Fatalf("initial fixture does not exercise stacked weak evidence: %+v", archived)
	}
	snapshot := backtestSnapshot{Schema: 1, Records: []Record{{Event: event, Decision: archived}}}
	report, err := runBacktest(snapshot, old, field)
	check(t, err)
	got := report.Entries[0].Candidate
	if report.BaselineVerified != 1 || report.Transitions["alert -> normal"] != 1 || got == nil || got.Score != 15 ||
		len(got.Warninglists) != 1 || got.Policy != nil {
		t.Fatalf("weak evidence or MISP tags altered the policy: %+v, %+v", report, got)
	}
	if !strings.Contains(string(report.csv()), "100,alert,15,normal,1") {
		t.Fatal("CSV omitted the score transition")
	}
}

func TestFieldDNSRequiresVerifiedTargetProcess(t *testing.T) {
	field, err := loadRules("../rules/field.yaml")
	check(t, err)
	e := replayBatch(time.Now().UTC()).Events[0]
	e.Source = sourceLive
	e.dnsRisk = "unrelated host-wide DNS anomaly"
	e.dnsMatches = []DNSAssociation{{Name: strings.Repeat("a", 42) + ".example.test", ID: ulid.Make().String()}}
	if d := field.evaluate(e, true); d.Score != 0 {
		t.Fatalf("unverified DNS was scored for this connection: %+v", d)
	}
	e.dnsMatches[0].ProcessVerified = true
	if d := field.evaluate(e, true); d.Score != 35 || len(d.Hits) != 1 || d.Hits[0].ID != "R-05" || !strings.Contains(d.Hits[0].Reason, e.dnsMatches[0].ID) {
		t.Fatalf("verified DNS evidence missing from decision: %+v", d)
	}
	e.dnsMatches = append(e.dnsMatches, DNSAssociation{Name: "other.example.test"})
	if d := field.evaluate(e, true); d.Score != 0 {
		t.Fatalf("ambiguous DNS attributed to connection: %+v", d)
	}
}

func TestLibraryVersionAndExpiry(t *testing.T) {
	at := time.Date(2026, 12, 4, 1, 0, 0, 0, time.UTC)
	e := replayBatch(at).Events[0]
	e.Source = sourceLive
	rules, err := loadRules("../rules/demo.yaml")
	check(t, err)
	rec := Record{Event: e, Decision: rules.evaluate(e, true)}
	sample := RiskSample{EventID: e.ID, Match: riskSampleScope(rec), Record: rec,
		Review: EventReview{Revision: 1, Verdict: "risk", Note: "controlled test fixture", At: at, Operator: "test"}}
	path := filepath.Join(t.TempDir(), "library.json")
	write := func(version int) {
		t.Helper()
		data, err := json.Marshal(RiskLibrary{Version: version, ID: ulid.Make().String(), GeneratedAt: at, Samples: []RiskSample{sample}})
		check(t, err)
		check(t, os.WriteFile(path, data, 0600))
	}
	write(1)
	rules.loadedLibrary, err = loadRiskLibrary(path)
	check(t, err)
	e.policyTime = at.Add(2 * riskSampleLifetime)
	if got := rules.evaluate(e, true); got.Policy == nil {
		t.Fatal("v1 sample could not be reused")
	}
	write(2)
	if _, err := loadRiskLibrary(path); err == nil {
		t.Fatal("v2 sample without an expiry passed schema validation")
	}
	expires := at.Add(riskSampleLifetime)
	sample.ValidUntil = &expires
	write(2)
	rules.loadedLibrary, err = loadRiskLibrary(path)
	check(t, err)
	e.policyTime = expires.Add(-time.Second)
	if got := rules.evaluate(e, true); got.Policy == nil || got.Policy.ExpiresAt == nil {
		t.Fatal("v2 sample did not match while valid")
	}
	e.policyTime = expires
	if got := rules.evaluate(e, true); got.Policy != nil {
		t.Fatal("v2 sample matched at expiry")
	}
}
