package engine

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"meshvpn.local/core/node"
)

// TestSeatUsageFailoverAndRebuild checks the per-seat byte counters of a
// gateway seat whose outbound is a urltest failover group: traffic is counted
// once under the seat tag (the group) although the first member is dead and
// the connection is carried by the second, and the counters keep growing
// across an engine rebuild (a DesiredNode change of the same seat).
func TestSeatUsageFailoverAndRebuild(t *testing.T) {
	t.Parallel()
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, strings.Repeat("x", 4096))
	}))
	t.Cleanup(target.Close)
	probe := startProbeSink(t)
	provPort := startProvider(t)

	gw, _ := newChainAdapter(t, Options{AllowPrivateExt: true, ExtProbeTarget: probe})
	exitAddr := netip.MustParseAddr("fd12:3456:789a:bcde:f012:3456:789a:bcde")
	const tag = "ext-ffeeddccbbaa99887766554433221100"
	hyPort := freeUDPPort(t)
	const password = "usage-pass-1"
	desired := node.DesiredNode{
		NodeID: strings.Repeat("e", 64), Generation: 1,
		Inbounds: []node.Inbound{{
			Tag: "hy2-in", Transport: node.Hysteria2, ListenPort: hyPort,
			Params: node.TransportParams{Hysteria2: &node.Hysteria2Params{Cert: "hy2/tls"}},
			Users: []node.User{{
				Key: strings.Repeat("a", 32) + ":0", Creds: []node.Credential{{Password: password}},
			}},
		}},
		ExtOutbounds: []node.ExtOutbound{{
			Tag: tag, Resource: strings.Repeat("8b", 16), Seat: 0, ExitAddr: exitAddr, ExitPort: 1080,
			AllowedUsers: []string{strings.Repeat("a", 32) + ":0"},
			Endpoints: []node.ExtEndpoint{
				// Member 0 is dead: the group must fail over to member 1.
				{Ref: strings.Repeat("01", 16), Protocol: "shadowsocks", Host: "127.0.0.1", Port: 1,
					Creds: map[string]any{"method": providerMethod, "password": providerPassword}},
				{Ref: strings.Repeat("02", 16), Protocol: "shadowsocks", Host: "127.0.0.1", Port: provPort,
					Creds: map[string]any{"method": providerMethod, "password": providerPassword}},
			},
		}},
	}
	ctx := context.Background()
	if err := gw.Apply(ctx, desired); err != nil {
		t.Fatalf("gateway Apply: %v", err)
	}
	client := startGatewayClient(t, hyPort, password, exitAddr, 1080)
	fetch := func() {
		t.Helper()
		eventually(t, 15*time.Second, func() error {
			code, body, err := getBody(client, target.URL)
			if err != nil || code != http.StatusOK || len(body) != 4096 {
				return fmt.Errorf("GET through the seat: code=%d len=%d: %w", code, len(body), err)
			}
			return nil
		})
	}
	fetch()
	before := gw.SeatUsage()[tag]
	if before.Up <= 0 || before.Down < 4096 {
		t.Fatalf("seat counters after failover fetch: %+v", before)
	}
	if _, ok := gw.SeatUsage()[tag+"-0"]; ok {
		t.Fatal("urltest member counted under its own tag")
	}

	// Rebuild: a changed AllowedUsers set changes the box plan and rebuilds
	// the engine; the counters must neither reset nor drop.
	desired.Generation = 2
	desired.ExtOutbounds[0].AllowedUsers = []string{strings.Repeat("a", 32) + ":0", strings.Repeat("b", 32) + ":0"}
	if err := gw.Apply(ctx, desired); err != nil {
		t.Fatalf("gateway Apply rebuild: %v", err)
	}
	if u := gw.SeatUsage()[tag]; u.Up < before.Up || u.Down < before.Down {
		t.Fatalf("counters dropped across rebuild: before %+v after %+v", before, u)
	}
	fetch()
	after := gw.SeatUsage()[tag]
	if after.Up <= before.Up || after.Down < before.Down+4096 {
		t.Fatalf("counters did not grow after rebuild: before %+v after %+v", before, after)
	}
	if c := gw.SeatCounters()[tag]; c.Up == 0 || c.Down < 4096 {
		t.Fatalf("SeatCounters %+v", c)
	}
}
