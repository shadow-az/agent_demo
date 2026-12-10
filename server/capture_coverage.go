package main

import (
	"context"
	"net/netip"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
)

const maxCaptureReportDuration = time.Minute

// CaptureStatus reports the interval [From, ContextFact.Time). The ETW count is
// shared by the subscribed channels and cannot be assigned to individual events.
type CaptureStatus struct {
	From            time.Time `json:"from_utc"`
	Mode            string    `json:"capture_mode"`
	TargetIP        string    `json:"target_ip,omitempty"`
	TargetPort      uint16    `json:"target_port,omitempty"`
	TCPSnapshot     string    `json:"tcp_snapshot"`
	TCPETW          string    `json:"tcp_etw"`
	DNSETW          string    `json:"dns_etw"`
	ETWLost         uint64    `json:"etw_lost"`
	TCPQueueDropped uint64    `json:"tcp_queue_dropped"`
	DNSQueueDropped uint64    `json:"dns_queue_dropped"`
}

func captureStreamStatus(state string) bool {
	return state == "collecting" || state == "stopped" || state == "unknown"
}

func (r *CaptureStatus) validate(end time.Time) bool {
	_, offset := r.From.Zone()
	duration := end.Sub(r.From)
	if r.From.IsZero() || offset != 0 || duration < time.Microsecond || duration > maxCaptureReportDuration ||
		(!captureStreamStatus(r.TCPSnapshot) && r.TCPSnapshot != "partial") ||
		!captureStreamStatus(r.TCPETW) || !captureStreamStatus(r.DNSETW) {
		return false
	}
	r.From = r.From.UTC()
	switch r.Mode {
	case captureFull:
		return r.TargetIP == "" && r.TargetPort == 0
	case captureTargeted:
		ip, err := netip.ParseAddr(r.TargetIP)
		if err != nil || ip.Zone() != "" || r.TargetPort == 0 || r.TCPETW != "stopped" {
			return false
		}
		r.TargetIP = ip.Unmap().String()
		return true
	default:
		return false
	}
}

// readCaptureReports keeps the newest evidence when a scope exceeds the export budget.
// The upper timestamp bound lets the scope/time index use the maximum report duration.
func readCaptureReports(ctx context.Context, db queries, host, mode, targetIP string, targetPort uint16, from, to time.Time, limit int) ([]ContextFact, bool, error) {
	port := ""
	if targetPort != 0 {
		port = strconv.FormatUint(uint64(targetPort), 10)
	}
	rows, err := db.Query(ctx, `SELECT payload FROM context_observations WHERE kind = 'capture_status'
		AND host_id = $1 AND payload #>> '{capture_status,capture_mode}' = $2
		AND COALESCE(payload #>> '{capture_status,target_ip}', '') = $3
		AND COALESCE(payload #>> '{capture_status,target_port}', '') = $4
		AND ts_utc > $5 AND ts_utc <= $6
		AND (payload #>> '{capture_status,from_utc}')::timestamptz < $7
		ORDER BY ts_utc DESC, event_id DESC LIMIT $8`, host, mode, targetIP, port, from, to.Add(maxCaptureReportDuration), to, limit+1)
	if err != nil {
		return nil, false, err
	}
	reports, err := pgx.CollectRows(rows, pgx.RowTo[ContextFact])
	if err != nil {
		return nil, false, err
	}
	limited := len(reports) > limit
	if limited {
		reports = reports[:limit]
	}
	return reports, limited, nil
}
