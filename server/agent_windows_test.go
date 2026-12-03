package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Hold a real socket across hard Agent restarts. All uploads go to this test's loopback gateway.
func TestAgentQueueAndRestart(t *testing.T) {
	exe := os.Getenv("DEMO_TEST_AGENT_EXE")
	if exe == "" {
		t.Skip("set DEMO_TEST_AGENT_EXE to the built Windows Agent")
	}
	queue := t.TempDir()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	check(t, err)
	defer listener.Close()
	client, err := net.Dial("tcp4", listener.Addr().String())
	check(t, err)
	defer client.Close()
	peer, err := listener.Accept()
	check(t, err)
	defer peer.Close()

	var allow atomic.Bool
	var refused atomic.Int32
	var attempts atomic.Int32
	var mu sync.Mutex
	delivered := map[string]string{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		switch string(body) {
		case `{"fixture":"permanent"}`:
			refused.Add(1)
			w.WriteHeader(400)
		default:
			tries := attempts.Add(1)
			if !allow.Load() {
				if tries == 1 {
					w.WriteHeader(429)
				} else if tries == 2 {
					w.WriteHeader(503)
				} else {
					io.WriteString(w, `{"inserted":0,"duplicates":0}`)
				}
				return
			}
			var batch Batch
			if json.Unmarshal(body, &batch) != nil || len(batch.Events) != 1 {
				t.Error("unexpected live payload")
				w.WriteHeader(400)
				return
			}
			mu.Lock()
			delivered[batch.Events[0].ID] = string(body)
			mu.Unlock()
			io.WriteString(w, `{"inserted":1,"duplicates":0}`)
		}
	}))
	defer server.Close()

	check(t, os.WriteFile(filepath.Join(queue, "000-broken.json"), []byte("{"), 0600))
	check(t, os.WriteFile(filepath.Join(queue, "001-refused.json"), []byte(`{"fixture":"permanent"}`), 0600))
	stop := func() {}
	defer func() { stop() }()
	start := func() {
		cmd := exec.Command(exe, "--host-id", "restart-test", "--queue", queue,
			"--target-port", strconv.Itoa(listener.Addr().(*net.TCPAddr).Port),
			"--gateway-port", strconv.Itoa(server.Listener.Addr().(*net.TCPAddr).Port))
		check(t, cmd.Start())
		stop = func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }
	}
	wait := func(description string, condition func() bool) {
		t.Helper()
		deadline := time.Now().Add(15 * time.Second)
		for !condition() {
			if time.Now().After(deadline) {
				t.Fatal(description)
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	start()
	wait("bad batches blocked delivery", func() bool { return refused.Load() == 1 && attempts.Load() >= 4 })
	rejects, err := os.ReadDir(filepath.Join(queue, "rejected"))
	check(t, err)
	if len(rejects) != 2 {
		t.Fatalf("rejected files: %v", rejects)
	}
	queued, err := filepath.Glob(filepath.Join(queue, "*.json"))
	check(t, err)
	if len(queued) != 1 {
		t.Fatalf("queued files: %v", queued)
	}
	body, err := os.ReadFile(queued[0])
	check(t, err)
	var original Batch
	check(t, json.Unmarshal(body, &original))
	if len(original.Events) != 1 || original.Events[0].PID != uint32(os.Getpid()) ||
		int(original.Events[0].SourcePort) != client.LocalAddr().(*net.TCPAddr).Port {
		t.Fatal("live connection attribution mismatch")
	}
	stop()
	// Simulate interruption between the atomic checkpoint and publishing its outbound batch.
	path := filepath.Join(queue, "connections.state")
	stateBody, err := os.ReadFile(path)
	check(t, err)
	var state map[string]json.RawMessage
	check(t, json.Unmarshal(stateBody, &state))
	state["pending"] = body
	stateBody, err = json.Marshal(state)
	check(t, err)
	check(t, os.WriteFile(path, stateBody, 0600))
	check(t, os.Remove(queued[0]))
	allow.Store(true)
	start()
	wait("recovered batch was not acknowledged", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return delivered[original.Events[0].ID] == string(body)
	})
	wait("acknowledged file still queued", func() bool { _, err := os.Stat(queued[0]); return os.IsNotExist(err) })
	stop()
	start()
	time.Sleep(4500 * time.Millisecond)
	client2, err := net.Dial("tcp4", listener.Addr().String())
	check(t, err)
	defer client2.Close()
	wait("new socket after reboot was missed", func() bool { mu.Lock(); defer mu.Unlock(); return len(delivered) >= 2 })
	mu.Lock()
	defer mu.Unlock()
	if len(delivered) != 2 {
		t.Fatalf("two sockets yielded %d event IDs", len(delivered))
	}
	for id, data := range delivered {
		if id == original.Events[0].ID {
			continue
		}
		var b Batch
		check(t, json.Unmarshal([]byte(data), &b))
		if int(b.Events[0].SourcePort) != client2.LocalAddr().(*net.TCPAddr).Port {
			t.Fatal("duplicate of first socket on restart")
		}
	}
}

func TestAgentHostIdentity(t *testing.T) {
	exe := os.Getenv("DEMO_TEST_AGENT_EXE")
	if exe == "" {
		t.Skip("set DEMO_TEST_AGENT_EXE")
	}
	t.Setenv("DEMO_HOST_ID", "")
	first, err := exec.Command(exe, "--print-host-id").Output()
	check(t, err)
	second, err := exec.Command(exe, "--print-host-id").Output()
	check(t, err)
	id := strings.TrimSpace(string(first))
	if len(id) != 64 || !validHost(id) || !bytes.Equal(first, second) {
		t.Fatal("unstable host fingerprint")
	}
	t.Setenv("DEMO_HOST_ID", "explicit-demo")
	explicit, err := exec.Command(exe, "--print-host-id").Output()
	check(t, err)
	if strings.TrimSpace(string(explicit)) != "explicit-demo" {
		t.Fatal("explicit host ID ignored")
	}
}
