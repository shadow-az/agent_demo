package main

import (
	"fmt"
	"net/url"
	"path"
	"slices"
	"strings"
	"time"
)

type remoteToolReference struct {
	Name          string   `yaml:"name"`
	Executables   []string `yaml:"executables"`
	DNSPatterns   []string `yaml:"dns_patterns"`
	Source        string   `yaml:"source"`
	SourceUpdated string   `yaml:"source_updated"`
}

type RemoteToolMatch struct {
	Name          string `json:"name"`
	Executable    string `json:"executable"`
	Domain        string `json:"domain"`
	Pattern       string `json:"pattern"`
	DNSEventID    string `json:"dns_event_id"`
	Source        string `json:"source"`
	SourceUpdated string `json:"source_updated"`
}

func (ref *remoteToolReference) normalize() error {
	ref.Name = strings.TrimSpace(ref.Name)
	if ref.Name == "" || len(ref.Executables) == 0 || len(ref.DNSPatterns) == 0 {
		return fmt.Errorf("必须配置工具名称、可执行文件名和域名")
	}
	source, err := url.Parse(ref.Source)
	if err != nil || source.Scheme != "https" || source.Hostname() == "" || source.User != nil {
		return fmt.Errorf("%s 的来源须为 HTTPS URL", ref.Name)
	}
	if _, err := time.Parse(time.DateOnly, ref.SourceUpdated); err != nil {
		return fmt.Errorf("%s 的来源更新日期无效", ref.Name)
	}
	for i, executable := range ref.Executables {
		executable = strings.ToLower(strings.TrimSpace(executable))
		if len(executable) <= 4 || !strings.HasSuffix(executable, ".exe") || strings.ContainsAny(executable, `\/:*?`) {
			return fmt.Errorf("%s 的可执行文件名无效 %q", ref.Name, executable)
		}
		ref.Executables[i] = executable
	}
	for i, pattern := range ref.DNSPatterns {
		pattern = domainName(pattern)
		domain := strings.TrimPrefix(pattern, "*.")
		labels := strings.Split(domain, ".")
		if len(domain) > 253 || len(labels) < 2 || slices.ContainsFunc(labels, func(label string) bool {
			return len(label) > 63 || !validHost(label) || strings.ContainsRune(label, '_') ||
				strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-")
		}) {
			return fmt.Errorf("%s 的域名模式无效 %q", ref.Name, pattern)
		}
		ref.DNSPatterns[i] = pattern
	}
	return nil
}

func (r *RuleSet) remoteToolMatches(e Event) []RemoteToolMatch {
	if len(r.RemoteToolRefs) == 0 || e.Process == nil || e.ProcessStartedAt == nil ||
		len(e.dnsMatches) != 1 || !e.dnsMatches[0].ProcessVerified {
		return nil
	}
	executable := path.Base(processPath(*e.Process))
	dns := e.dnsMatches[0]
	domain := domainName(dns.Name)
	var matches []RemoteToolMatch
	for _, ref := range r.RemoteToolRefs {
		if !slices.Contains(ref.Executables, executable) {
			continue
		}
		for _, pattern := range ref.DNSPatterns {
			suffix, wildcard := strings.CutPrefix(pattern, "*.")
			if (!wildcard && domain == pattern) || (wildcard && strings.HasSuffix(domain, "."+suffix)) {
				matches = append(matches, RemoteToolMatch{
					Name: ref.Name, Executable: executable, Domain: domain, Pattern: pattern, DNSEventID: dns.ID,
					Source: ref.Source, SourceUpdated: ref.SourceUpdated,
				})
				break
			}
		}
	}
	return matches
}
