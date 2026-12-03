package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/oklog/ulid/v2"
)

var assetQueries = []struct{ category, sql string }{
	{"process", "SELECT pid, name, path, start_time FROM processes"},
	{"login", "SELECT user, type, time, tty FROM logged_in_users"},
	{"device", "SELECT device_id, description, manufacturer FROM drivers WHERE device_id LIKE 'USB%'"},
	{"software", "SELECT name, version, publisher, identifying_number FROM programs"},
}

// The launcher runs osquery separately under its own token. Only the single Agent queue writer promotes ready batches.
func collectAssets(ctx context.Context, exe, host, inbox string) error {
	pending, err := filepath.Glob(filepath.Join(inbox, "*.ready"))
	if err != nil {
		return err
	}
	if len(pending) > 0 {
		return errors.New("资产暂存批次仍待 Agent 接收")
	}
	for _, q := range assetQueries {
		timeout, cancel := context.WithTimeout(ctx, 30*time.Second)
		at := time.Now().UTC()
		raw, err := exec.CommandContext(timeout, exe, "--json", "--disable_extensions=true", "--disable_events=true", "--ephemeral", q.sql).Output()
		cancel()
		if err != nil {
			return fmt.Errorf("osquery %s: %w", q.category, err)
		}
		var rows []map[string]string
		if err = json.Unmarshal(raw, &rows); err != nil {
			return fmt.Errorf("osquery %s JSON: %w", q.category, err)
		}
		events := []ContextFact{}
		size := 0
		flush := func() error {
			if len(events) == 0 {
				return nil
			}
			b := ContextBatch{ulid.Make().String(), 3, "osquery/5.24", events}
			if err := b.validate(); err != nil {
				return err
			}
			body, err := json.Marshal(b)
			if err != nil {
				return err
			}
			if len(body) > maxBatchBytes {
				return errors.New("资产批次超限")
			}
			path := filepath.Join(inbox, b.ID)
			if err = os.WriteFile(path+".tmp", body, 0600); err != nil {
				return err
			}
			if err = os.Rename(path+".tmp", path+".ready"); err != nil {
				return err
			}
			events = nil
			size = 0
			return nil
		}
		for _, fields := range rows {
			e := ContextFact{ID: ulid.Make().String(), Time: at, Host: host, Kind: "asset", Asset: &AssetItem{q.category, fields}}
			data, err := json.Marshal(e)
			if err != nil {
				return err
			}
			if len(events) == maxBatchEvents || size+len(data) > maxBatchBytes-1024 {
				if err = flush(); err != nil {
					return err
				}
			}
			events = append(events, e)
			size += len(data) + 1
		}
		if err = flush(); err != nil {
			return err
		}
		log.Printf("asset category=%s items=%d", q.category, len(rows))
	}
	return nil
}
func assetWorker(args []string) error {
	flags := flag.NewFlagSet("inventory", flag.ContinueOnError)
	exe := flags.String("osquery", "", "osqueryi.exe path")
	host := flags.String("host-id", "", "Agent host identifier")
	inbox := flags.String("inbox", "", "Agent asset staging directory")
	once := flags.Bool("once", false, "collect once")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if !validHost(*host) || *exe == "" || *inbox == "" || flags.NArg() != 0 {
		return errors.New("inventory requires -host-id, -osquery and -inbox")
	}
	absolute, err := filepath.Abs(*exe)
	if err != nil {
		return err
	}
	timeout, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	version, err := exec.CommandContext(timeout, absolute, "--version").Output()
	cancel()
	if err != nil || !strings.Contains(string(bytes.TrimSpace(version)), "5.24.") {
		return errors.New("资产采集需要 osquery 5.24.x")
	}
	if err = os.MkdirAll(*inbox, 0700); err != nil {
		return err
	}
	for {
		err = collectAssets(context.Background(), absolute, *host, *inbox)
		if *once {
			return err
		}
		if err != nil {
			log.Printf("asset snapshot: %v", err)
		}
		time.Sleep(15 * time.Minute)
	}
}
