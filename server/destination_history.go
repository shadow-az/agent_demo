package main

import (
	"context"
	"fmt"
	"net/netip"
	"time"
)

const (
	destinationUnavailable = "history_unavailable"
	destinationSeen        = "seen_in_window"
	destinationNew         = "new_in_window"
)

type DestinationHistory struct {
	WindowHours int       `json:"window_hours"`
	From        time.Time `json:"from_utc"`
	To          time.Time `json:"to_utc"`
	State       string    `json:"state"`
}

func readDestinationHistory(ctx context.Context, db queries, event Event, mode string, hours int) (*DestinationHistory, error) {
	history := &DestinationHistory{WindowHours: hours, To: event.Time.UTC()}
	history.From = history.To.Add(-time.Duration(hours) * time.Hour)
	const scope = ` FROM events
		WHERE source=$1 AND host_id=$2 AND capture_mode=$3 AND status <> 'observed'
		AND COALESCE((payload#>>'{tcp,opened_at}')::timestamptz, ts_utc) >= $4
		AND COALESCE((payload#>>'{tcp,opened_at}')::timestamptz, ts_utc) < $5`
	var seen, hasHistory bool
	err := db.QueryRow(ctx, `SELECT EXISTS (SELECT 1`+scope+` AND destination_ip=$6 AND destination_port=$7),
		EXISTS (SELECT 1`+scope+`)`, event.Source, event.Host, mode, history.From, history.To,
		netip.MustParseAddr(event.DestinationIP), int32(event.DestinationPort)).Scan(&seen, &hasHistory)
	if err != nil {
		return nil, err
	}
	switch {
	case seen:
		history.State = destinationSeen
	case hasHistory:
		history.State = destinationNew
	default:
		history.State = destinationUnavailable
	}
	return history, nil
}

func (r *RuleSet) destinationHistoryState(event Event) string {
	history := event.destinationHistory
	if history == nil || history.WindowHours != r.FirstSeenHours || !history.To.Equal(event.Time) ||
		!history.From.Equal(event.Time.Add(-time.Duration(r.FirstSeenHours)*time.Hour)) {
		return ""
	}
	return history.State
}

func (r *RuleSet) destinationHistoryReason(event Event, known bool) string {
	if known {
		return "目的端点已登记"
	}
	switch r.destinationHistoryState(event) {
	case destinationSeen:
		return fmt.Sprintf("连接前 %d 小时的历史记录中已有同一目的端点", r.FirstSeenHours)
	case destinationNew:
		return fmt.Sprintf("连接前 %d 小时的同主机、同模式记录中未见同一目的端点", r.FirstSeenHours)
	case destinationUnavailable:
		return fmt.Sprintf("连接前 %d 小时缺少同主机、同模式的可用历史，首次观测未知", r.FirstSeenHours)
	default:
		return "缺少与当前规则窗口匹配的历史快照，首次观测未知"
	}
}
