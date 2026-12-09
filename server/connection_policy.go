package main

import (
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"
	"time"
)

type ConnectionScope struct {
	Host        string `yaml:"host_id,omitempty" json:"host_id,omitempty"`
	ProcessPath string `yaml:"process_path,omitempty" json:"process_path,omitempty"`
	Destination string `yaml:"destination" json:"destination"`
	Domain      string `yaml:"domain,omitempty" json:"domain,omitempty"`
}

type ConnectionPolicy struct {
	ID              string     `yaml:"id"`
	Reason          string     `yaml:"reason"`
	ExpiresAt       *time.Time `yaml:"expires_at"`
	ConnectionScope `yaml:",inline"`
}

type PolicyMatch struct {
	Kind          string          `json:"kind"`
	ID            string          `json:"id"`
	Reason        string          `json:"reason"`
	Scope         ConnectionScope `json:"match"`
	RuleScore     int             `json:"score_before_policy"`
	LibraryID     string          `json:"library_id,omitempty"`
	LibrarySHA256 string          `json:"library_sha256,omitempty"`
	ExpiresAt     *time.Time      `json:"expires_at,omitempty"`
}

func (scope *ConnectionScope) normalize(requireHostAndProcess bool) error {
	if (requireHostAndProcess || scope.Host != "") && !validHost(scope.Host) {
		return errors.New("需要有效的主机 ID")
	}
	scope.ProcessPath = processPath(strings.TrimSpace(scope.ProcessPath))
	if (requireHostAndProcess || scope.ProcessPath != "") && (!isExecutablePath(scope.ProcessPath) || strings.ContainsRune(scope.ProcessPath, 0)) {
		return errors.New("需要完整的可执行文件路径")
	}
	endpoint, err := netip.ParseAddrPort(scope.Destination)
	if err != nil || endpoint.Port() == 0 || endpoint.Addr().Zone() != "" {
		return errors.New("目的地址须为精确的 IP 和端口")
	}
	scope.Destination = netip.AddrPortFrom(endpoint.Addr().Unmap(), endpoint.Port()).String()
	if scope.Domain != "" {
		scope.Domain = domainName(scope.Domain)
		if scope.Domain == "" || len(scope.Domain) > 253 || strings.ContainsAny(scope.Domain, "*/: \t\r\n\x00") ||
			strings.HasPrefix(scope.Domain, ".") || strings.Contains(scope.Domain, "..") {
			return errors.New("域名须为精确的 DNS 候选名")
		}
	}
	return nil
}

func (scope ConnectionScope) matches(event Event, destination string) bool {
	return scope.Destination == destination && (scope.Host == "" || scope.Host == event.Host) &&
		(scope.ProcessPath == "" || (event.Process != nil && scope.ProcessPath == processPath(*event.Process))) &&
		(scope.Domain == "" || (len(event.dnsMatches) == 1 && scope.Domain == event.dnsMatches[0].Name))
}

func (r *RuleSet) loadConnectionPolicies(rulesPath string) error {
	ids := map[string]bool{}
	for _, list := range []struct {
		name     string
		policies []ConnectionPolicy
	}{{"allowlist", r.Allowlist}, {"denylist", r.Denylist}} {
		seen := map[ConnectionScope]bool{}
		for i := range list.policies {
			entry := &list.policies[i]
			entry.Reason = strings.TrimSpace(entry.Reason)
			if !validHost(entry.ID) || ids[entry.ID] || entry.Reason == "" || len(entry.Reason) > 2048 {
				return fmt.Errorf("%s 条目 %q 需要唯一 ID 和有效说明", list.name, entry.ID)
			}
			if err := entry.normalize(list.name == "allowlist"); err != nil {
				return fmt.Errorf("%s 条目 %s: %w", list.name, entry.ID, err)
			}
			if entry.ExpiresAt != nil {
				_, offset := entry.ExpiresAt.Zone()
				if entry.ExpiresAt.IsZero() || offset != 0 {
					return fmt.Errorf("%s 条目 %s 的 expires_at 必须是 UTC 时间", list.name, entry.ID)
				}
			}
			if seen[entry.ConnectionScope] {
				return fmt.Errorf("%s 条目 %s 与已有条目的匹配范围相同", list.name, entry.ID)
			}
			seen[entry.ConnectionScope], ids[entry.ID] = true, true
		}
	}
	if r.RiskLibraryPath != "" {
		libraryPath := r.RiskLibraryPath
		if !filepath.IsAbs(libraryPath) {
			libraryPath = filepath.Join(filepath.Dir(rulesPath), libraryPath)
		}
		library, err := loadRiskLibrary(libraryPath)
		if err != nil {
			return fmt.Errorf("读取风险样本库: %w", err)
		}
		r.loadedLibrary = library
	}
	return nil
}

func (r *RuleSet) applyConnectionPolicy(event Event, destination netip.AddrPort, decision *Decision) {
	endpoint := destination.String()
	for _, entry := range r.Denylist {
		if entry.matches(event, endpoint) && (entry.ExpiresAt == nil || event.policyTime.Before(*entry.ExpiresAt)) {
			decision.Policy = &PolicyMatch{Kind: "denylist", ID: entry.ID, Reason: entry.Reason, Scope: entry.ConnectionScope, RuleScore: decision.Score, ExpiresAt: entry.ExpiresAt}
			decision.Hits = append(decision.Hits, RuleHit{ID: "P-DENY", Name: "黑名单", Score: 100 - decision.Score, Reason: entry.Reason})
			decision.Score = 100
			return
		}
	}
	for _, entry := range r.Allowlist {
		if entry.matches(event, endpoint) && (entry.ExpiresAt == nil || event.policyTime.Before(*entry.ExpiresAt)) {
			decision.Policy = &PolicyMatch{Kind: "allowlist", ID: entry.ID, Reason: entry.Reason, Scope: entry.ConnectionScope, RuleScore: decision.Score, ExpiresAt: entry.ExpiresAt}
			decision.Score = 0
			return
		}
	}
	if library := r.loadedLibrary; library != nil {
		for _, sample := range library.byDestination[endpoint] {
			if sample.ValidUntil != nil && (event.policyTime.Before(sample.Review.At) || !event.policyTime.Before(*sample.ValidUntil)) {
				continue
			}
			if sample.Match.matches(event, endpoint) {
				decision.Policy = &PolicyMatch{Kind: "risk_library", ID: sample.EventID, Reason: sample.Review.Note, Scope: *sample.Match,
					RuleScore: decision.Score, LibraryID: library.ID, LibrarySHA256: library.SHA256, ExpiresAt: sample.ValidUntil}
				decision.Hits = append(decision.Hits, RuleHit{ID: "P-REF", Name: "已确认风险样本", Score: max(0, reviewThreshold-decision.Score)})
				decision.Score = max(decision.Score, reviewThreshold)
				return
			}
		}
	}
}
