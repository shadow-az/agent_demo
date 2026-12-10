package main

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
)

type WarninglistMatch struct {
	Name     string `json:"name"`
	Version  int    `json:"version"`
	SHA256   string `json:"sha256"`
	Entry    string `json:"entry,omitempty"`
	Source   string `json:"source,omitempty"`
	Category string `json:"category,omitempty"`
}

type warninglist struct {
	info     WarninglistMatch
	addrs    map[netip.Addr]bool
	prefixes []netip.Prefix
}

func loadWarninglists(rulesPath string, paths []string) ([]warninglist, error) {
	lists := make([]warninglist, 0, len(paths))
	for _, filename := range paths {
		if !filepath.IsAbs(filename) {
			filename = filepath.Join(filepath.Dir(rulesPath), filename)
		}
		data, err := os.ReadFile(filename)
		if err != nil {
			return nil, err
		}
		var source struct {
			Name     string   `json:"name"`
			Version  int      `json:"version"`
			Entries  []string `json:"list"`
			Source   string   `json:"source"`
			Category string   `json:"category"`
		}
		if err = json.Unmarshal(data, &source); err != nil {
			return nil, fmt.Errorf("MISP 列表 %s: %w", filename, err)
		}
		if source.Name == "" || source.Version <= 0 || len(source.Entries) == 0 {
			return nil, fmt.Errorf("MISP 列表 %s 缺少名称、版本或条目", filename)
		}
		list := warninglist{
			info: WarninglistMatch{
				Name: source.Name, Version: source.Version, SHA256: digest(data), Source: source.Source, Category: source.Category,
			},
			addrs: make(map[netip.Addr]bool, len(source.Entries)),
		}
		for _, entry := range source.Entries {
			if ip, err := netip.ParseAddr(entry); err == nil && ip.Zone() == "" {
				list.addrs[ip.Unmap()] = true
				continue
			}
			if prefix, err := netip.ParsePrefix(entry); err == nil && !prefix.Addr().Is4In6() {
				list.prefixes = append(list.prefixes, prefix.Masked())
				continue
			}
			return nil, fmt.Errorf("MISP 地址列表 %s 包含无效地址或 CIDR %s", filename, strconv.Quote(entry))
		}
		slices.SortStableFunc(list.prefixes, func(a, b netip.Prefix) int { return b.Bits() - a.Bits() })
		lists = append(lists, list)
	}
	return lists, nil
}

func (r *RuleSet) warninglistMatches(addr netip.Addr) []WarninglistMatch {
	var matches []WarninglistMatch
	for _, list := range r.warninglists {
		match := list.info
		if list.addrs[addr] {
			match.Entry = addr.String()
		} else {
			for _, prefix := range list.prefixes {
				if prefix.Contains(addr) {
					match.Entry = prefix.String()
					break
				}
			}
		}
		if match.Entry != "" {
			matches = append(matches, match)
		}
	}
	return matches
}
