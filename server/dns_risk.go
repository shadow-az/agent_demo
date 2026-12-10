package main

import (
	"context"
	"fmt"
	"math"
	"net/netip"
	"strings"
	"time"
)

type dnsHour struct {
	queries, notFound int
	long, random, doh bool
}

func (h dnsHour) reasons() string {
	var reasons []string
	if h.long {
		reasons = append(reasons, "超长子域标签")
	}
	if h.random {
		reasons = append(reasons, "高熵子域标签")
	}
	if h.notFound*10 > h.queries*3 {
		reasons = append(reasons, fmt.Sprintf("NXDOMAIN %d/%d", h.notFound, h.queries))
	}
	if h.doh {
		reasons = append(reasons, "已知 DoH 端点")
	}
	return strings.Join(reasons, "、")
}

func (h *dnsHour) addName(name string) {
	labels := strings.Split(domainName(name), ".")
	for i := 0; i+2 < len(labels); i++ {
		label := labels[i]
		h.long = h.long || len(label) >= 40
		h.random = h.random || highEntropyLabel(label)
	}
}

func highEntropyLabel(label string) bool {
	if len(label) < 20 {
		return false
	}
	var counts [36]int
	letters, digits := false, false
	for _, char := range label {
		switch {
		case char >= 'a' && char <= 'z':
			counts[char-'a']++
			letters = true
		case char >= '0' && char <= '9':
			counts[26+char-'0']++
			digits = true
		default:
			return false
		}
	}
	if !letters || !digits {
		return false
	}
	var entropy float64
	for _, count := range counts {
		if count != 0 {
			fraction := float64(count) / float64(len(label))
			entropy -= fraction * math.Log2(fraction)
		}
	}
	return entropy >= 3.8
}

func linkedDNSRisk(matches []DNSAssociation) string {
	if len(matches) != 1 || !matches[0].ProcessVerified {
		return ""
	}
	var linked dnsHour
	linked.addName(matches[0].Name)
	if reason := linked.reasons(); reason != "" {
		return fmt.Sprintf("同一进程实例的唯一目标 DNS（%s）: %s", matches[0].ID, reason)
	}
	return ""
}

func missingDNSReason(matches []DNSAssociation) string {
	switch {
	case len(matches) == 0:
		return "连接前的关联窗口内没有匹配对端的 DNS 记录"
	case len(matches) > 1:
		return "有多个 DNS 候选域名，目标域名无法唯一确认"
	case !matches[0].ProcessVerified:
		return "匹配到 DNS 候选，缺少同一进程实例的核验依据"
	default:
		return "已核验同一进程实例的唯一候选域名，未命中子域异常特征"
	}
}

// Freeze the assessment from the two complete UTC hours before the TCP event.
func assessDNSRisk(ctx context.Context, db queries, event Event, doh map[netip.AddrPort]bool) (string, error) {
	if event.Source != "live" {
		return "", nil
	}
	end := event.Time.UTC().Truncate(time.Hour)
	start := end.Add(-2 * time.Hour)
	var hours [2]dnsHour
	rows, err := db.Query(ctx, `SELECT ts_utc, payload#>>'{dns,name}', (payload#>>'{dns,status}')::bigint
		FROM context_observations WHERE kind='dns' AND host_id=$1 AND ts_utc >= $2 AND ts_utc < $3`, event.Host, start, end)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	for rows.Next() {
		var at time.Time
		var name string
		var status int64
		if err := rows.Scan(&at, &name, &status); err != nil {
			return "", err
		}
		h := &hours[int(at.Sub(start)/time.Hour)]
		h.queries++
		if status == 9003 || status == 3 {
			h.notFound++
		}
		h.addName(name)
	}
	if err := rows.Err(); err != nil {
		return "", err
	}
	for endpoint := range doh {
		for i := range hours {
			if hours[i].doh {
				continue
			}
			at := start.Add(time.Duration(i) * time.Hour)
			err := db.QueryRow(ctx, `SELECT EXISTS (SELECT FROM events WHERE host_id=$1 AND source='live'
				AND destination_ip=$2 AND destination_port=$3 AND ts_utc >= $4 AND ts_utc < $5
				AND (capture_mode='targeted' OR payload#>>'{tcp,open_kind}'='connect'))`,
				event.Host, endpoint.Addr(), int32(endpoint.Port()), at, at.Add(time.Hour)).Scan(&hours[i].doh)
			if err != nil {
				return "", err
			}
		}
	}
	first, second := hours[0].reasons(), hours[1].reasons()
	if first == "" || second == "" {
		return "", nil
	}
	return fmt.Sprintf("UTC %s 至 %s 连续两小时命中（%s / %s）", start.Format("2006-01-02 15:04"), end.Format("2006-01-02 15:04"), first, second), nil
}
