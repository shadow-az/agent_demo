package main

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"net/netip"
	"slices"
	"strconv"
	"time"
)

type leadPackScope struct {
	SelectedCount   int                 `json:"selected_record_count"`
	FirstSeen       time.Time           `json:"first_observed_at"`
	LastSeen        time.Time           `json:"last_observed_at"`
	CaptureCoverage string              `json:"capture_coverage"`
	CaptureDetails  *leadCaptureDetails `json:"capture_details,omitempty"`
	EvidenceGaps    []string            `json:"evidence_gaps"`
}

type leadSessionKey struct {
	Host        string `json:"host_id"`
	Address     string `json:"peer_ip"`
	Port        uint16 `json:"peer_port"`
	Scope       uint32 `json:"peer_scope_id,omitempty"`
	Source      string `json:"source"`
	Environment string `json:"environment"`
	CaptureMode string `json:"capture_mode"`
	Direction   string `json:"direction"`
}

type leadPackSession struct {
	leadSessionKey
	Count     int       `json:"record_count"`
	FirstSeen time.Time `json:"first_observed_at"`
	LastSeen  time.Time `json:"last_observed_at"`
	EventIDs  []string  `json:"event_ids"`
}

func leadDirection(record Record) string {
	if record.Direction == "" {
		return "unknown"
	}
	return record.Direction
}

func leadPeer(address string, port uint16, scope uint32) string {
	ip := netip.MustParseAddr(address).Unmap()
	if ip.Is6() && scope != 0 {
		ip = ip.WithZone(strconv.FormatUint(uint64(scope), 10))
	}
	return netip.AddrPortFrom(ip, port).String()
}

// Records are supplied in observation time and event ID order.
func groupLeadSessions(records []Record) []leadPackSession {
	sessions := make([]leadPackSession, 0)
	indices := make(map[leadSessionKey]int)
	for _, record := range records {
		mode := record.CaptureMode
		if mode == "" {
			mode = captureTargeted
		}
		key := leadSessionKey{
			Host: record.Host, Address: netip.MustParseAddr(record.DestinationIP).Unmap().String(),
			Port: record.DestinationPort, Scope: record.DestinationScope, Source: record.Source,
			Environment: record.Environment, CaptureMode: mode, Direction: leadDirection(record),
		}
		index, exists := indices[key]
		if !exists {
			index = len(sessions)
			indices[key] = index
			sessions = append(sessions, leadPackSession{leadSessionKey: key, FirstSeen: record.Time.UTC()})
		}
		session := &sessions[index]
		session.LastSeen = record.Time.UTC()
		session.EventIDs = append(session.EventIDs, record.ID)
		session.Count++
	}
	return sessions
}

type leadReviewChange struct {
	Before int64 `json:"before"`
	After  int64 `json:"after"`
}

type leadEvidenceChange struct {
	EventID    string            `json:"event_id"`
	DNSAdded   []string          `json:"dns_added_event_ids,omitempty"`
	DNSRemoved []string          `json:"dns_removed_event_ids,omitempty"`
	Review     *leadReviewChange `json:"review_revision,omitempty"`
}

type leadPackRevision struct {
	Changes                []leadEvidenceChange `json:"changes"`
	CaptureCoverageChanged bool                 `json:"capture_coverage_changed,omitempty"`
}

func compareLeadEvidence(before, after []leadPackEvent) *leadPackRevision {
	previous := make(map[string]leadPackEvent, len(before))
	for _, entry := range before {
		previous[entry.Record.ID] = entry
	}
	revision := &leadPackRevision{Changes: []leadEvidenceChange{}}
	for _, entry := range after {
		old := previous[entry.Record.ID]
		change := leadEvidenceChange{
			EventID:    entry.Record.ID,
			DNSAdded:   leadDNSDifference(entry.DNS, old.DNS),
			DNSRemoved: leadDNSDifference(old.DNS, entry.DNS),
		}
		oldReview, newReview := leadReviewNumber(old.Record.Review), leadReviewNumber(entry.Record.Review)
		if oldReview != newReview {
			change.Review = &leadReviewChange{Before: oldReview, After: newReview}
		}
		if len(change.DNSAdded)+len(change.DNSRemoved) > 0 || change.Review != nil {
			revision.Changes = append(revision.Changes, change)
		}
	}
	return revision
}

func leadDNSDifference(candidates, prior []DNSAssociation) []string {
	var ids []string
	for _, candidate := range candidates {
		if !slices.ContainsFunc(prior, func(match DNSAssociation) bool { return match.ID == candidate.ID }) {
			ids = append(ids, candidate.ID)
		}
	}
	return ids
}

func leadReviewNumber(review *EventReview) int64 {
	if review == nil {
		return 0
	}
	return review.Revision
}

func decodeLeadArchive(content []byte, destination any) error {
	archive, err := zip.NewReader(bytes.NewReader(content), int64(len(content)))
	if err != nil {
		return err
	}
	lead, err := archive.Open("lead.json")
	if err != nil {
		return err
	}
	defer lead.Close()
	return json.NewDecoder(lead).Decode(destination)
}
