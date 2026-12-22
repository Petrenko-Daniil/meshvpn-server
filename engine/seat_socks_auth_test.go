package engine

import (
	"encoding/json"
	"testing"

	"meshvpn.local/core/node"
)

// renderInbounds renders plan with a fixed gateway port and returns the
// inbounds keyed by tag.
func renderInbounds(t *testing.T, p boxPlan) map[string]map[string]any {
	t.Helper()
	raw, err := p.rawConfig("error", 1080)
	if err != nil {
		t.Fatalf("rawConfig: %v", err)
	}
	var cfg struct {
		Inbounds []map[string]any `json:"inbounds"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	out := make(map[string]map[string]any, len(cfg.Inbounds))
	for _, in := range cfg.Inbounds {
		tag, _ := in["tag"].(string)
		out[tag] = in
	}
	return out
}

func TestSeatInboundPasswordOptIn(t *testing.T) {
	base := boxPlan{
		Gateway:      true,
		ExtGuard:     true,
		Seats:        []seatPlan{{Inbound: "__seat-a", Tag: "a"}},
		seatPorts:    map[string]uint16{"__seat-a": 2001},
		extGuardPort: 2002,
	}

	// Default: no password, nothing changes on any inbound.
	in := renderInbounds(t, base)
	for tag, ib := range in {
		if _, ok := ib["users"]; ok {
			t.Fatalf("inbound %q has users without a configured password", tag)
		}
	}

	// Opt-in: only the seat inbound gets SOCKS credentials.
	withPass := base
	withPass.seatPassword = "correct-horse-battery"
	in = renderInbounds(t, withPass)
	seat := in["__seat-a"]
	users, ok := seat["users"].([]any)
	if !ok || len(users) != 1 {
		t.Fatalf("seat inbound users = %v, want one user", seat["users"])
	}
	u := users[0].(map[string]any)
	if u["username"] != seatSocksUser || u["password"] != "correct-horse-battery" {
		t.Fatalf("seat inbound user = %v", u)
	}
	// The gateway is the cross-node overlay hop and the ext guard is reached
	// through the internal detour; neither may require credentials.
	for _, tag := range []string{gatewayInboundTag, extGuardInboundTag} {
		if _, ok := in[tag]["users"]; ok {
			t.Fatalf("inbound %q must not require credentials", tag)
		}
	}
}

func TestPlanForCarriesSeatPassword(t *testing.T) {
	p, err := planFor(node.DesiredNode{}, Options{LocalSocksPassword: "correct-horse-battery"})
	if err != nil {
		t.Fatalf("planFor: %v", err)
	}
	if p.seatPassword != "correct-horse-battery" {
		t.Fatalf("seatPassword = %q", p.seatPassword)
	}
}
