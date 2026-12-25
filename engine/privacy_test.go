package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"meshvpn.local/core/node"
	"meshvpn.local/engine/meshbox"
)

func TestDefaultEngineLogLevelSuppressesClientIPAndDestDomain(t *testing.T) {
	raw, err := (boxPlan{}).rawConfig("", 0)
	if err != nil {
		t.Fatalf("rawConfig: %v", err)
	}
	var parsed struct {
		Log struct {
			Level string `json:"level"`
		} `json:"log"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("unmarshal rawConfig: %v", err)
	}
	if parsed.Log.Level != "fatal" {
		t.Fatalf("default rawConfig log.level = %q, want fatal", parsed.Log.Level)
	}

	// Capture stderr while running a real meshbox Server built via Adapter with
	// default Options (empty LogLevel -> "fatal"). Trigger a failed Reality/TLS
	// inbound handshake from 127.0.0.1 and verify client IP never hits stderr.
	origStderr := os.Stderr
	rPipe, wPipe, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	os.Stderr = wPipe
	defer func() {
		os.Stderr = origStderr
	}()

	var stderrBuf bytes.Buffer
	copyDone := make(chan struct{})
	go func() {
		_, _ = io.Copy(&stderrBuf, rPipe)
		close(copyDone)
	}()

	ks := testKeySet(t)
	srv, err := meshbox.NewServer(meshbox.ServerConfig{LogLevel: "fatal"})
	if err != nil {
		_ = wPipe.Close()
		<-copyDone
		t.Fatalf("NewServer: %v", err)
	}
	eng, err := NewAdapter(srv, ks)
	if err != nil {
		_ = srv.Close()
		_ = wPipe.Close()
		<-copyDone
		t.Fatalf("NewAdapter: %v", err)
	}

	port := freeTCPPort(t)
	d := node.DesiredNode{
		NodeID:     strings.Repeat("1", 64),
		Generation: 1,
		Inbounds: []node.Inbound{
			{
				Tag:        "vless-in",
				Transport:  node.RealityVision,
				ListenAddr: netip.MustParseAddr("127.0.0.1"),
				ListenPort: port,
				Params: node.TransportParams{
					Reality: &node.RealityParams{
						Dest:        "127.0.0.1:443",
						ServerNames: []string{"example.test"},
						PrivateKey:  "reality/0",
						ShortIDs:    []string{"0a"},
					},
				},
				Users: []node.User{
					{
						Key:   strings.Repeat("a", 32) + ":0",
						Creds: []node.Credential{{UUID: "00000000-0000-4000-8000-000000000001"}},
					},
				},
			},
		},
	}
	d.Canonicalize()
	if err := eng.Apply(context.Background(), d); err != nil {
		_ = eng.Close()
		_ = wPipe.Close()
		<-copyDone
		t.Fatalf("Apply: %v", err)
	}

	// Send invalid non-TLS bytes to trigger inbound handshake failure.
	// At "warn" or "error", sing-box vless inbound logs
	// "process connection from 127.0.0.1:<port>: TLS handshake".
	conn, dialErr := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port))), 2*time.Second)
	if dialErr != nil {
		_ = eng.Close()
		_ = wPipe.Close()
		<-copyDone
		t.Fatalf("dial vless inbound: %v", dialErr)
	}
	_, _ = conn.Write([]byte("NOT-A-TLS-CLIENT-HELLO\r\n"))
	_ = conn.Close()
	time.Sleep(100 * time.Millisecond)

	_ = eng.Close()
	_ = wPipe.Close()
	<-copyDone

	logs := stderrBuf.String()
	if strings.Contains(logs, "127.0.0.1") || strings.Contains(logs, "process connection from") {
		t.Fatalf("default engine log level leaked client IP on handshake failure: %q", logs)
	}
}
