package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/oklog/ulid/v2"
)

func replay(args []string) error {
	now := time.Now().UTC()
	flags := flag.NewFlagSet("replay", flag.ContinueOnError)
	quarter := flags.String("quarter", fmt.Sprintf("%d-Q%d", now.Year(), (int(now.Month())-1)/3+1), "目标季度 YYYY-Qn")
	gateway := flags.String("gateway", "http://"+defaultListen, "网关 URL")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("replay 收到了未知参数")
	}
	start, _, err := quarterRange(*quarter)
	if err != nil {
		return err
	}
	batch := replayBatch(start)
	data, err := json.Marshal(batch)
	if err != nil {
		return err
	}
	client := http.Client{Timeout: 10 * time.Second}
	resp, err := client.Post(strings.TrimRight(*gateway, "/")+"/v1/events", "application/json", bytes.NewReader(data))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: %s", resp.Status, body)
	}
	_, err = os.Stdout.Write(body)
	return err
}

func replayBatch(start time.Time) Batch {
	makeID := func(at time.Time, ordinal int) string {
		entropy := sha256.Sum256([]byte(fmt.Sprintf("outbound-demo-replay/%s/%d", start.Format(time.DateOnly), ordinal)))
		return ulid.MustNew(ulid.Timestamp(at), bytes.NewReader(entropy[:])).String()
	}
	batch := Batch{ID: makeID(start, 0), Schema: 1, AgentVersion: "demo-replay/1"}
	fixtures := []struct {
		destination string
		port        uint16
		process     string
	}{
		{"192.0.2.10", 443, `C:\Program Files\Demo\browser.exe`},
		{"192.0.2.20", 443, `C:\Program Files\Demo\updater.exe`},
		{"192.0.2.30", 3389, `C:\Windows\System32\mstsc.exe`},
		{"192.0.2.40", 8443, `C:\Program Files\Demo\client.exe`},
	}
	for i, fixture := range fixtures {
		at := start.Add(time.Duration(i) * time.Minute)
		process := fixture.process
		batch.Events = append(batch.Events, Event{
			ID: makeID(at, i+1), Host: "sample-win-" + start.Format("2006-01"), Time: at, PID: uint32(4100 + i), Process: &process,
			SourceIP: "192.0.2.200", SourcePort: uint16(49000 + i), DestinationIP: fixture.destination,
			DestinationPort: fixture.port, Protocol: "TCP", Source: sourceReplay,
		})
	}
	return batch
}

func verifyEvidence(args []string) error {
	flags := flag.NewFlagSet("verify-evidence", flag.ContinueOnError)
	expected := flags.String("expected-sha256", "", "服务器发布的 SHA-256")
	if err := flags.Parse(args); err != nil {
		return err
	}
	hash, err := hex.DecodeString(*expected)
	if err != nil || len(hash) != sha256.Size || flags.NArg() != 1 {
		return errors.New("用法：verify-evidence -expected-sha256 <摘要> <证据包.zip>")
	}
	file, err := os.Open(flags.Arg(0))
	if err != nil {
		return err
	}
	defer file.Close()
	hasher := sha256.New()
	if _, err := io.Copy(hasher, file); err != nil {
		return err
	}
	if !bytes.Equal(hash, hasher.Sum(nil)) {
		return errors.New("证据包 SHA-256 不匹配")
	}
	fmt.Println("证据包 SHA-256 校验通过")
	return nil
}
