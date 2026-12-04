package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestConnectionPolicyScopeAndPriority(t *testing.T) {
	const config = `version: list-test
remote_control_ports: [3389]
allowlist:
  - id: authorized-rdp
    reason: 核准的远程维护
    host_id: office-laptop
    process_path: C:/Windows/System32/mstsc.exe
    destination: "192.0.2.49:3389"
    domain: Work.Example.Test.
denylist:
  - id: blocked-rdp
    reason: 停用的对端
    destination: "192.0.2.50:3389"
rules:
  r04: {name: 远程控制, score: 75}
`
	path := filepath.Join(t.TempDir(), "list.yaml")
	load := func(data string) (*RuleSet, error) {
		t.Helper()
		check(t, os.WriteFile(path, []byte(data), 0600))
		return loadRules(path)
	}
	rules, err := load(config)
	check(t, err)
	e := replayBatch(time.Now().UTC()).Events[0]
	e.Source, e.Host, e.DestinationIP, e.DestinationPort = sourceLive, "office-laptop", "192.0.2.49", 3389
	pathValue := `c:\WINDOWS\system32\mstsc.exe`
	e.Process = &pathValue
	e.dnsMatches = []DNSAssociation{{Name: "work.example.test"}}
	if got := rules.evaluate(e, true); got.Status != "normal" || got.Score != 0 || got.Policy == nil ||
		got.Policy.ID != "authorized-rdp" || got.Policy.RuleScore != 75 || len(got.Hits) != 1 || got.RuleSHA256 == "" {
		t.Fatalf("trusted connection did not preserve the original rule basis: %+v", got)
	}
	ambiguous := e
	ambiguous.dnsMatches = append(ambiguous.dnsMatches, DNSAssociation{Name: "other.example.test"})
	if got := rules.evaluate(ambiguous, true); got.Status != "alert" || got.Policy != nil {
		t.Fatalf("ambiguous DNS was used for a trust exception: %+v", got)
	}
	otherHost := e
	otherHost.Host = "unrelated-host"
	if got := rules.evaluate(otherHost, true); got.Status != "alert" || got.Policy != nil {
		t.Fatalf("allowlist affected an unrelated host: %+v", got)
	}
	conflicting, err := load(strings.ReplaceAll(config, "192.0.2.50:3389", "192.0.2.49:3389"))
	check(t, err)
	if got := conflicting.evaluate(e, true); got.Status != "alert" || got.Score != 100 || got.Policy == nil || got.Policy.Kind != "denylist" {
		t.Fatalf("denylist did not win over allowlist: %+v", got)
	}
	if _, err := load(strings.ReplaceAll(config, "    host_id: office-laptop\n", "")); err == nil {
		t.Fatal("allowed a trust exception without host scope")
	}
}
