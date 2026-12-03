package main

import (
	"testing"
	"time"
)

func TestBusinessPortAndProxyExceptions(t *testing.T) {
	r, err := loadRules("../rules/demo.yaml")
	check(t, err)
	e := replayBatch(time.Now().UTC()).Events[3]
	r.BusinessGroups = []BusinessGroup{{"business", []string{e.Host}, []string{"192.0.2.40:8443"}}}
	check(t, r.indexGroups())
	d := r.evaluate(e, true)
	if d.Score != 40 || d.Status != "review" || len(d.Hits) != 1 || d.Hits[0].Reason == "" {
		t.Fatalf("discount: %+v", d)
	}
	e.Host = "other"
	if d = r.evaluate(e, true); d.Score != 60 {
		t.Fatalf("cross-host discount: %+v", d)
	}
	proc := `C:\Tools\MiHomo.exe`
	e.Process = &proc
	e.DestinationPort = 443
	if d = r.evaluate(e, true); d.Score != 70 || d.Hits[0].ID != "R-02" {
		t.Fatalf("proxy: %+v", d)
	}
	r.AuthorizedProxies = []AuthorizedProxy{{e.Host, proc}}
	if d = r.evaluate(e, true); d.Score != 0 {
		t.Fatalf("authorized proxy: %+v", d)
	}
	alt := `C:\Tools\approved-name-tunnel.exe`
	e.Process = &alt
	r.ProxyPaths = []string{processPath(alt)}
	if d = r.evaluate(e, true); d.Score != 70 || d.Hits[0].ID != "R-02" {
		t.Fatalf("paths can identify a proxy with another file name: %+v", d)
	}
	e.Process = nil
	e.SourcePort = 1080
	if d = r.evaluate(e, true); d.Score != 0 {
		t.Fatal("a local port alone is not evidence of forwarding")
	}
}

func TestCloudRuleDomainBoundaryAndBusinessException(t *testing.T) {
	rules, err := loadRules("../rules/demo.yaml")
	check(t, err)
	e := replayBatch(time.Now().UTC()).Events[0]
	for name, want := range map[string]int{
		"sync.drive.example.test":        65,
		"notdrive.example.test":          0,
		"office.drive.example.test":      0,
		"sync.office.drive.example.test": 0,
	} {
		e.dnsMatches = []DNSAssociation{{Name: name}}
		if decision := rules.evaluate(e, true); decision.Score != want {
			t.Errorf("%s score = %d, want %d", name, decision.Score, want)
		}
	}
}
