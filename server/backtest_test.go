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
	if d := field.evaluate(e, true); d.Score != 0 || !strings.Contains(d.RuleNotes["R-05"], "缺少同一进程实例") {
		t.Fatalf("unverified DNS was scored for this connection: %+v", d)
	}
	e.dnsMatches[0].ProcessVerified = true
	if d := field.evaluate(e, true); d.Score != 35 || len(d.Hits) != 1 || d.Hits[0].ID != "R-05" || !strings.Contains(d.Hits[0].Reason, e.dnsMatches[0].ID) {
		t.Fatalf("verified DNS evidence missing from decision: %+v", d)
	}
	e.dnsMatches = append(e.dnsMatches, DNSAssociation{Name: "other.example.test"})
	if d := field.evaluate(e, true); d.Score != 0 || !strings.Contains(d.RuleNotes["R-05"], "多个 DNS 候选") {
		t.Fatalf("ambiguous DNS attributed to connection: %+v", d)
	}
}

func TestFieldCommunityReferencesKeepOriginalScore(t *testing.T) {
	field, err := loadRules("../rules/field.yaml")
	check(t, err)
	withoutReferences := *field
	withoutReferences.RemoteToolRefs = nil
	withoutReferences.warninglists = nil

	for _, fixture := range []struct {
		name, executable, ip, domain, tool, provider string
		verified, ambiguous                          bool
	}{
		{"AnyDesk with verified DNS", "AnyDesk.EXE", "104.16.0.1", "relay-test.net.anydesk.com.", "AnyDesk", "Cloudflare", true, false},
		{"TeamViewer with verified DNS", "TeamViewer_Service.exe", "151.101.1.1", "client.teamviewer.com", "TeamViewer", "Fastly", true, false},
		{"browser viewing a vendor site", "browser.exe", "104.16.0.1", "relay-test.net.anydesk.com", "", "Cloudflare", true, false},
		{"DNS process not verified", "anydesk.exe", "104.16.0.1", "relay-test.net.anydesk.com", "", "Cloudflare", false, false},
		{"multiple plausible domains", "anydesk.exe", "104.16.0.1", "relay-test.net.anydesk.com", "", "Cloudflare", true, true},
		{"domain suffix across a label boundary", "anydesk.exe", "104.16.0.1", "evilnet.anydesk.com", "", "Cloudflare", true, false},
		{"TeamViewer domain as prefix", "teamviewer.exe", "151.101.1.1", "client.teamviewer.com.example.test", "", "Fastly", true, false},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			e := replayBatch(time.Date(2026, 12, 4, 1, 0, 0, 0, time.UTC)).Events[0]
			e.Source, e.DestinationIP = sourceLive, fixture.ip
			started := e.Time.Add(-time.Minute)
			process := `C:\Demo\` + fixture.executable
			e.Process, e.ProcessStartedAt = &process, &started
			dnsID := ulid.Make().String()
			e.dnsMatches = []DNSAssociation{{Name: fixture.domain, ID: dnsID, ProcessVerified: fixture.verified}}
			if fixture.ambiguous {
				e.dnsMatches = append(e.dnsMatches, DNSAssociation{Name: "other.example.test", ProcessVerified: true})
			}
			d := field.evaluate(e, true)
			baseline := withoutReferences.evaluate(e, true)
			if d.Score != baseline.Score || d.Status != baseline.Status || d.Policy != nil {
				t.Fatalf("community references affected the decision: %+v vs %+v", d, baseline)
			}
			if len(d.Warninglists) != 1 || !strings.Contains(d.Warninglists[0].Name, fixture.provider) ||
				d.Warninglists[0].Category != "known" || !strings.Contains(d.Warninglists[0].Entry, "/") {
				t.Fatalf("missing CDN reference: %+v", d.Warninglists)
			}
			if fixture.tool == "" {
				if len(d.RemoteTools) != 0 {
					t.Fatalf("matched a tool with insufficient evidence: %+v", d.RemoteTools)
				}
				return
			}
			if len(d.RemoteTools) != 1 || d.RemoteTools[0].Name != fixture.tool || d.RemoteTools[0].DNSEventID != dnsID ||
				d.RemoteTools[0].Domain != domainName(fixture.domain) {
				t.Fatalf("missing same-process tool reference: %+v", d.RemoteTools)
			}
			snapshot := leadPackSnapshot{Events: []leadPackEvent{{Record: Record{Event: e, Decision: d}}}}
			summary := leadPackSummary(snapshot)
			if !strings.Contains(summary, fixture.provider) || !strings.Contains(summary, d.RemoteTools[0].Source) || !strings.Contains(summary, dnsID) {
				t.Fatalf("lead summary lost reference provenance: %s", summary)
			}
		})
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
