package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/oklog/ulid/v2"
	"gopkg.in/yaml.v3"
)

const (
	sourceLive         = "live"
	sourceReplay       = "replay"
	captureTargeted    = "targeted"
	captureFull        = "full"
	scopeLoopback      = "loopback"
	scopePrivate       = "private_link_local"
	scopeOther         = "other"
	statusObserved     = "observed"
	environmentDemo    = "demo"
	environmentUnknown = "unknown"
	reviewThreshold    = 40
	alertThreshold     = 70
	maxBatchBytes      = 1 << 20
	maxBatchEvents     = 200
)

type Event struct {
	dnsMatches         []DNSAssociation
	dnsRisk            string
	policyTime         time.Time
	destinationHistory *DestinationHistory
	ID                 string          `json:"event_id"`
	Host               string          `json:"host_id"`
	Time               time.Time       `json:"ts_utc"`
	PID                uint32          `json:"pid"`
	Process            *string         `json:"process_path"`
	ProcessStartedAt   *time.Time      `json:"process_started_at,omitempty"`
	SourceIP           string          `json:"src_ip"`
	SourcePort         uint16          `json:"src_port"`
	DestinationIP      string          `json:"dst_ip"`
	DestinationPort    uint16          `json:"dst_port"`
	Protocol           string          `json:"protocol"`
	Source             string          `json:"source"`
	CaptureMode        string          `json:"capture_mode,omitempty"`
	SourceScope        uint32          `json:"src_scope_id,omitempty"`
	DestinationScope   uint32          `json:"dst_scope_id,omitempty"`
	TCP                *TCPObservation `json:"tcp,omitempty"`
}

type TCPObservation struct {
	Snapshot bool       `json:"snapshot,omitempty"`
	OpenKind string     `json:"open_kind,omitempty"`
	Opened   *time.Time `json:"opened_at,omitempty"`
	Closed   *time.Time `json:"closed_at,omitempty"`
}

func (o TCPObservation) valid() bool {
	if !o.Snapshot && o.Opened == nil && o.Closed == nil {
		return false
	}
	if (o.OpenKind != "") != (o.Opened != nil) {
		return false
	}
	if o.OpenKind != "" && o.OpenKind != "connect" && o.OpenKind != "accept" {
		return false
	}
	for _, t := range []*time.Time{o.Opened, o.Closed} {
		if t != nil {
			_, offset := t.Zone()
			if t.IsZero() || offset != 0 {
				return false
			}
		}
	}
	return o.Opened == nil || o.Closed == nil || !o.Closed.Before(*o.Opened)
}

type Batch struct {
	ID           string  `json:"batch_id"`
	Schema       int     `json:"schema_ver"`
	AgentVersion string  `json:"agent_ver"`
	Events       []Event `json:"events"`
}

type BatchResult struct {
	Inserted   int `json:"inserted"`
	Duplicates int `json:"duplicates"`
}

type RuleHit struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Score  int    `json:"score"`
	Reason string `json:"reason,omitempty"`
}

type Decision struct {
	AssessmentBatch string             `json:"assessment_batch_id,omitempty"`
	Domains         []string           `json:"dns_candidates,omitempty"`
	DNSMatches      []DNSAssociation   `json:"dns_matches,omitempty"`
	RuleVersion     string             `json:"rule_version"`
	RuleSHA256      string             `json:"rule_sha256,omitempty"`
	Policy          *PolicyMatch       `json:"policy_match,omitempty"`
	Inputs          *AssessmentInputs  `json:"assessment_inputs,omitempty"`
	Warninglists    []WarninglistMatch `json:"warninglist_matches,omitempty"`
	RemoteTools     []RemoteToolMatch  `json:"remote_tool_matches,omitempty"`
	RuleNotes       map[string]string  `json:"rule_notes,omitempty"`
	EnabledRules    []string           `json:"enabled_rules,omitempty"`
	Hits            []RuleHit          `json:"hits"`
	Score           int                `json:"score"`
	Status          string             `json:"status"`
	Thresholds      Thresholds         `json:"thresholds"`
}

type AssessmentInputs struct {
	DestinationSeen    bool                `json:"destination_seen"`
	HostDNSRisk        string              `json:"host_dns_risk,omitempty"`
	PolicyTime         time.Time           `json:"policy_time,omitempty"`
	DestinationHistory *DestinationHistory `json:"destination_history,omitempty"`
}

func (e Event) fullAssessmentExclusion() string {
	switch {
	case e.TCP == nil || e.TCP.Opened == nil:
		return "missing_connect"
	case e.TCP.OpenKind == "accept":
		return "inbound"
	case e.TCP.OpenKind != "connect":
		return "missing_connect"
	}
	local, peer := netip.MustParseAddr(e.SourceIP), netip.MustParseAddr(e.DestinationIP)
	switch {
	case local.IsLoopback() || peer.IsLoopback():
		return "loopback"
	case local == peer:
		return "same_address"
	case !local.IsGlobalUnicast() || !peer.IsGlobalUnicast():
		return "address_scope"
	default:
		return ""
	}
}

type Thresholds struct {
	Review int `json:"review"`
	Alert  int `json:"alert"`
}

type BatchLineage struct {
	ID         string    `json:"batch_id"`
	Schema     int       `json:"schema_ver"`
	Agent      string    `json:"agent_ver"`
	ReceivedAt time.Time `json:"received_at"`
}

type Record struct {
	Event
	Decision
	Environment         string        `json:"environment"`
	Batch               *BatchLineage `json:"batch"`
	PeerScope           string        `json:"peer_scope,omitempty"`
	Direction           string        `json:"direction,omitempty"`
	AssessmentExclusion string        `json:"assessment_exclusion,omitempty"`
	Review              *EventReview  `json:"review,omitempty"`
}

type ruleDefinition struct {
	Name  string `yaml:"name"`
	Score int    `yaml:"score"`
}

type RuleSet struct {
	Version           string                    `yaml:"version"`
	ScoringProfile    string                    `yaml:"scoring_profile"`
	FirstSeenHours    int                       `yaml:"first_seen_window_hours"`
	WarninglistPaths  []string                  `yaml:"warninglist_paths"`
	RemoteToolRefs    []remoteToolReference     `yaml:"remote_tool_references"`
	CommonPorts       []uint16                  `yaml:"common_ports"`
	RemotePorts       []uint16                  `yaml:"remote_control_ports"`
	RemoteProcesses   []string                  `yaml:"remote_control_processes"`
	RemotePaths       []string                  `yaml:"remote_control_paths"`
	OperationsHosts   []string                  `yaml:"it_operations_hosts"`
	BusinessGroups    []BusinessGroup           `yaml:"business_groups"`
	ProxyProcesses    []string                  `yaml:"proxy_processes"`
	ProxyPaths        []string                  `yaml:"proxy_paths"`
	CloudDomains      []string                  `yaml:"cloud_domains"`
	BusinessDomains   []string                  `yaml:"business_domains"`
	DOHEndpoints      []string                  `yaml:"doh_endpoints"`
	AuthorizedProxies []AuthorizedProxy         `yaml:"authorized_proxies"`
	KnownDestinations []string                  `yaml:"known_destinations"`
	Allowlist         []ConnectionPolicy        `yaml:"allowlist"`
	Denylist          []ConnectionPolicy        `yaml:"denylist"`
	RiskLibraryPath   string                    `yaml:"risk_library_path"`
	Rules             map[string]ruleDefinition `yaml:"rules"`
	known             map[netip.AddrPort]bool
	discount          map[string]map[netip.AddrPort]string
	doh               map[netip.AddrPort]bool
	ruleSHA256        string
	loadedLibrary     *LoadedRiskLibrary
	warninglists      []warninglist
}

type BusinessGroup struct {
	Name         string   `yaml:"name"`
	Hosts        []string `yaml:"hosts"`
	Destinations []string `yaml:"destinations"`
}
type AuthorizedProxy struct {
	Host string `yaml:"host"`
	Path string `yaml:"path"`
}

func processPath(path string) string { return strings.ToLower(strings.ReplaceAll(path, `\`, "/")) }

func isExecutablePath(value string) bool {
	return len(value) >= 7 && value[1:3] == ":/" && strings.HasSuffix(value, ".exe") && !strings.ContainsAny(value, "*?")
}

func (r *RuleSet) indexGroups() error {
	r.discount = map[string]map[netip.AddrPort]string{}
	for _, g := range r.BusinessGroups {
		if strings.TrimSpace(g.Name) == "" || len(g.Hosts) == 0 || len(g.Destinations) == 0 {
			return errors.New("业务组必须配置名称、主机和目的端点")
		}
		for _, host := range g.Hosts {
			if !validHost(host) {
				return fmt.Errorf("业务组主机无效 %q", host)
			}
			if r.discount[host] == nil {
				r.discount[host] = map[netip.AddrPort]string{}
			}
			for _, v := range g.Destinations {
				ap, err := netip.ParseAddrPort(v)
				if err != nil || ap.Port() == 0 || ap.Addr().Zone() != "" {
					return fmt.Errorf("业务组端点无效 %q", v)
				}
				ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
				if _, ok := r.discount[host][ap]; ok {
					return fmt.Errorf("业务组重复覆盖 %s %s", host, ap)
				}
				r.discount[host][ap] = g.Name
			}
		}
	}
	for _, a := range r.AuthorizedProxies {
		p := processPath(a.Path)
		if !validHost(a.Host) || !isExecutablePath(p) {
			return fmt.Errorf("授权代理必须指定主机和完整 exe 路径")
		}
	}
	return nil
}

func domainName(s string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), "."))
}
func inDomainList(name string, list []string) bool {
	name = domainName(name)
	return slices.ContainsFunc(list, func(v string) bool { return name == v || strings.HasSuffix(name, "."+v) })
}

func validID(id string) bool {
	parsed, err := ulid.ParseStrict(id)
	return err == nil && id == parsed.String()
}

func validHost(host string) bool {
	if len(host) < 1 || len(host) > 64 {
		return false
	}
	for _, r := range host {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("._-", r)) {
			return false
		}
	}
	return true
}

func validSource(source string) bool {
	return source == sourceLive || source == sourceReplay
}

func validEnvironment(environment string) bool {
	return environment == "" || environment == environmentDemo || environment == environmentUnknown
}

func peerScope(address netip.Addr) string {
	switch {
	case address.IsLoopback():
		return scopeLoopback
	case address.IsPrivate() || address.IsLinkLocalUnicast():
		return scopePrivate
	default:
		return scopeOther
	}
}

func (b *Batch) validate() error {
	if !validID(b.ID) || (b.Schema != 1 && b.Schema != 2) || strings.TrimSpace(b.AgentVersion) == "" || len(b.AgentVersion) > 40 {
		return errors.New("batch_id 必须是 ULID，schema_ver 必须为 1 或 2，且需要 agent_ver")
	}
	if len(b.Events) == 0 || len(b.Events) > maxBatchEvents {
		return errors.New("每批必须包含 1 至 200 条事件")
	}
	for i := range b.Events {
		e := &b.Events[i]
		if b.Schema == 1 && e.TCP != nil || b.Schema == 2 && (e.CaptureMode != captureFull || e.TCP == nil || !e.TCP.valid()) {
			return fmt.Errorf("events[%d] TCP 生命周期字段与版本或采集模式不符", i)
		}
		if err := b.Events[i].validate(); err != nil {
			return fmt.Errorf("events[%d] %w", i, err)
		}
	}
	return nil
}

func (e *Event) validate() error {
	if !validID(e.ID) || !validHost(e.Host) || !validSource(e.Source) {
		return errors.New("event_id、host_id 或 source 无效")
	}
	switch e.CaptureMode {
	case "":
		if e.SourceScope != 0 || e.DestinationScope != 0 {
			return errors.New("接口范围 ID 仅适用于全机 IPv6 快照")
		}
	case captureFull:
		if e.Source != sourceLive {
			return errors.New("全机 TCP 事件必须来自现场快照")
		}
	default:
		return errors.New("采集模式无效")
	}
	_, offset := e.Time.Zone()
	if e.Time.IsZero() || offset != 0 {
		return errors.New("ts_utc 必须为 UTC 时间")
	}
	e.Time = e.Time.UTC()
	processObservedAt := e.Time
	if e.TCP != nil && e.TCP.Opened != nil && e.TCP.Opened.Before(processObservedAt) {
		processObservedAt = *e.TCP.Opened
	}
	if !validProcessStart(e.ProcessStartedAt, processObservedAt) {
		return errors.New("process_started_at 必须为观测时已存在的 UTC 进程启动时间")
	}
	if e.PID == 0 || e.SourcePort == 0 || e.DestinationPort == 0 || e.Protocol != "TCP" {
		return errors.New("需要有效的 PID、TCP 协议和两端端口")
	}
	src, srcErr := netip.ParseAddr(e.SourceIP)
	dst, dstErr := netip.ParseAddr(e.DestinationIP)
	if srcErr != nil || dstErr != nil || src.Zone() != "" || dst.Zone() != "" || src.Unmap().BitLen() != dst.Unmap().BitLen() {
		return errors.New("两端 IP 必须有效且属于同一地址族")
	}
	e.SourceIP, e.DestinationIP = src.Unmap().String(), dst.Unmap().String()
	if src.Unmap().Is4() && (e.SourceScope != 0 || e.DestinationScope != 0) {
		return errors.New("IPv4 端点没有接口范围 ID")
	}
	if e.Process != nil && (len(*e.Process) > 4096 || strings.ContainsRune(*e.Process, 0)) {
		return errors.New("process_path 无效或超长")
	}
	return nil
}

func validProcessStart(start *time.Time, observedAt time.Time) bool {
	if start == nil {
		return true
	}
	_, offset := start.Zone()
	return offset == 0 && !start.IsZero() && !start.Truncate(time.Millisecond).After(observedAt)
}

func loadRules(path string) (*RuleSet, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var rules RuleSet
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(&rules); err != nil {
		return nil, err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return nil, errors.New("规则文件必须只包含一个 YAML 文档")
	}
	if strings.TrimSpace(rules.Version) == "" || len(rules.Rules) == 0 {
		return nil, errors.New("规则包需要版本和至少一条规则")
	}
	if rules.ScoringProfile != "" && rules.ScoringProfile != "evidence" {
		return nil, fmt.Errorf("未知评分方式 %q", rules.ScoringProfile)
	}
	if rules.FirstSeenHours < 0 || rules.FirstSeenHours > 180*24 {
		return nil, errors.New("首次观测窗口须为 0 至 4320 小时")
	}
	rules.warninglists, err = loadWarninglists(path, rules.WarninglistPaths)
	if err != nil {
		return nil, fmt.Errorf("读取误报参考列表: %w", err)
	}
	for i := range rules.RemoteToolRefs {
		if err := rules.RemoteToolRefs[i].normalize(); err != nil {
			return nil, fmt.Errorf("远控工具参考: %w", err)
		}
	}
	for key, rule := range rules.Rules {
		if !slices.ContainsFunc(ruleChecks, func(check ruleCheck) bool { return check.key == key }) {
			return nil, fmt.Errorf("未实现的规则 %s", key)
		}
		if strings.TrimSpace(rule.Name) == "" || rule.Score < 1 || rule.Score > 100 {
			return nil, fmt.Errorf("规则 %s 的名称或分值无效", key)
		}
	}
	for _, host := range rules.OperationsHosts {
		if !validHost(host) {
			return nil, fmt.Errorf("运维主机 ID 无效 %q", host)
		}
	}
	for _, names := range [][]string{rules.RemoteProcesses, rules.ProxyProcesses} {
		for i, name := range names {
			name = strings.ToLower(strings.TrimSpace(name))
			if len(name) <= 4 || !strings.HasSuffix(name, ".exe") || strings.ContainsAny(name, `\/*?`) {
				return nil, fmt.Errorf("进程族必须指定可执行文件名 %q", name)
			}
			names[i] = name
		}
	}
	if err := rules.indexGroups(); err != nil {
		return nil, err
	}
	if err := rules.loadConnectionPolicies(path); err != nil {
		return nil, err
	}
	rules.ruleSHA256 = digest(data)
	for _, paths := range [][]string{rules.ProxyPaths, rules.RemotePaths} {
		for i, value := range paths {
			normalized := processPath(value)
			if !isExecutablePath(normalized) {
				return nil, fmt.Errorf("工具路径必须是完整 exe 路径 %q", value)
			}
			paths[i] = normalized
		}
	}
	for _, list := range [][]string{rules.CloudDomains, rules.BusinessDomains} {
		for i, v := range list {
			v = domainName(v)
			if v == "" || len(v) > 253 || strings.ContainsAny(v, "*/: \t") || strings.HasPrefix(v, ".") || strings.Contains(v, "..") {
				return nil, fmt.Errorf("域名库条目无效 %q", v)
			}
			list[i] = v
		}
	}
	rules.known = make(map[netip.AddrPort]bool)
	for _, value := range rules.KnownDestinations {
		addr, err := netip.ParseAddrPort(value)
		if err != nil || addr.Addr().Zone() != "" || addr.Port() == 0 {
			return nil, fmt.Errorf("基线目的地址无效 %q", value)
		}
		rules.known[netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port())] = true
	}
	rules.doh = make(map[netip.AddrPort]bool)
	for _, value := range rules.DOHEndpoints {
		endpoint, err := netip.ParseAddrPort(value)
		if err != nil || endpoint.Addr().Zone() != "" || endpoint.Port() == 0 {
			return nil, fmt.Errorf("DoH 端点无效 %q", value)
		}
		rules.doh[netip.AddrPortFrom(endpoint.Addr().Unmap(), endpoint.Port())] = true
	}
	return &rules, nil
}

type ruleCheck struct {
	key, id string
	match   func(r *RuleSet, event Event, known, seen bool) bool
}

var ruleChecks = []ruleCheck{
	{"r01", "R-01", func(r *RuleSet, e Event, known, _ bool) bool {
		return !known && !slices.Contains(r.CommonPorts, e.DestinationPort)
	}},
	{"r02", "R-02", func(r *RuleSet, e Event, _, _ bool) bool {
		if e.Process == nil {
			return false
		}
		p := processPath(*e.Process)
		if !slices.Contains(r.ProxyProcesses, path.Base(p)) && !slices.Contains(r.ProxyPaths, p) {
			return false
		}
		return !slices.ContainsFunc(r.AuthorizedProxies, func(a AuthorizedProxy) bool { return a.Host == e.Host && processPath(a.Path) == p })
	}},
	{"r03", "R-03", func(r *RuleSet, e Event, _, _ bool) bool {
		if len(e.dnsMatches) != 1 {
			return false
		}
		name := e.dnsMatches[0].Name
		return inDomainList(name, r.CloudDomains) && !inDomainList(name, r.BusinessDomains)
	}},
	{"r04", "R-04", func(r *RuleSet, e Event, _, _ bool) bool {
		if slices.Contains(r.OperationsHosts, e.Host) {
			return false
		}
		if slices.Contains(r.RemotePorts, e.DestinationPort) {
			return true
		}
		if e.Process == nil {
			return false
		}
		name := strings.ToLower(path.Base(strings.ReplaceAll(*e.Process, `\`, "/")))
		return slices.Contains(r.RemoteProcesses, name) || slices.Contains(r.RemotePaths, processPath(*e.Process))
	}},
	{"r05", "R-05", func(_ *RuleSet, e Event, _, _ bool) bool { return e.dnsRisk != "" }},
	{"r06", "R-06", func(r *RuleSet, e Event, known, seen bool) bool {
		if known {
			return false
		}
		if r.FirstSeenHours > 0 {
			return r.destinationHistoryState(e) == destinationNew
		}
		return !seen
	}},
}

func (r *RuleSet) evaluate(event Event, seen bool) Decision {
	destination := netip.AddrPortFrom(netip.MustParseAddr(event.DestinationIP), event.DestinationPort)
	known := r.known[destination]
	decision := Decision{RuleVersion: r.Version, RuleSHA256: r.ruleSHA256, Hits: []RuleHit{}, Thresholds: Thresholds{reviewThreshold, alertThreshold}}
	decision.attachDNS(event.dnsMatches)
	if event.Source == sourceLive {
		if event.policyTime.IsZero() {
			event.policyTime = time.Now().UTC()
		}
		decision.Inputs = &AssessmentInputs{DestinationSeen: seen, HostDNSRisk: event.dnsRisk, PolicyTime: event.policyTime,
			DestinationHistory: event.destinationHistory}
		decision.Warninglists = r.warninglistMatches(destination.Addr())
		decision.RemoteTools = r.remoteToolMatches(event)
	}
	if r.ScoringProfile == "evidence" {
		event.dnsRisk = linkedDNSRisk(event.dnsMatches)
		if _, enabled := r.Rules["r05"]; enabled && event.dnsRisk == "" {
			decision.addRuleNote("R-05", missingDNSReason(event.dnsMatches))
		}
	}
	if _, enabled := r.Rules["r06"]; enabled && r.FirstSeenHours > 0 {
		decision.addRuleNote("R-06", r.destinationHistoryReason(event, known))
	}
	rarityIndex := -1
	for _, check := range ruleChecks {
		rule, enabled := r.Rules[check.key]
		if !enabled {
			continue
		}
		decision.EnabledRules = append(decision.EnabledRules, check.id)
		if !check.match(r, event, known, seen) {
			continue
		}
		hit := RuleHit{ID: check.id, Name: rule.Name, Score: rule.Score}
		if group := r.discount[event.Host][destination]; check.key == "r01" && group != "" {
			hit.Score = max(0, hit.Score-20)
			hit.Reason = "业务组 " + group + " 白名单，基础分减 20"
		}
		if check.key == "r05" {
			hit.Reason = event.dnsRisk
		}
		if r.ScoringProfile == "evidence" {
			switch check.key {
			case "r01", "r06":
				if rarityIndex < 0 {
					rarityIndex = len(decision.Hits)
				} else if previous := &decision.Hits[rarityIndex]; hit.Score > previous.Score {
					decision.Score -= previous.Score
					previous.Score, previous.Reason = 0, "与同一目的端点的首次访问线索合并计分"
				} else {
					hit.Score, hit.Reason = 0, "与同一目的端点的非常规端口线索合并计分"
				}
			case "r02", "r04":
				paths := r.RemotePaths
				if check.key == "r02" {
					paths = r.ProxyPaths
				}
				if event.ProcessStartedAt == nil || event.Process == nil || !slices.Contains(paths, processPath(*event.Process)) {
					hit.Score, hit.Reason = min(hit.Score, 20), "端口或进程名称线索，尚无指定路径及进程实例共同支持"
				} else {
					hit.Reason = "命中指定工具路径，并采集到进程实例启动时间"
				}
			}
		}
		decision.Hits = append(decision.Hits, hit)
		decision.Score += hit.Score
	}
	decision.Score = min(decision.Score, 100)
	if event.Source == sourceLive {
		r.applyConnectionPolicy(event, destination, &decision)
	}
	decision.Status = statusForScore(decision.Score)
	return decision
}

func (d *Decision) addRuleNote(id, reason string) {
	if d.RuleNotes == nil {
		d.RuleNotes = map[string]string{}
	}
	d.RuleNotes[id] = reason
}

func statusForScore(score int) string {
	switch {
	case score >= alertThreshold:
		return "alert"
	case score >= reviewThreshold:
		return "review"
	default:
		return "normal"
	}
}

func decodeJSON(reader io.Reader, result any) error {
	decoder := json.NewDecoder(reader)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(result); err != nil {
		return err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return errors.New("请求必须只包含一个 JSON 对象")
	}
	return nil
}
