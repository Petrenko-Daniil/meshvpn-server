package config

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"

	"meshvpn.local/core/compile"
)

// OverlayConfig is the v0 source of the node overlay and entry→exit chains
// (issue #7). The v0 log has no entity for overlay keys, ports or chains
// (docs/CONTROL_PLANE.md proposes them), so every meshd of a network
// carries the same section: nodes compile their DesiredNode.Overlay and
// Outbounds from it, authorities issue the chains as two-hop candidate
// paths in device views. Overlay addresses come from the log (Node.overlay).
type OverlayConfig struct {
	// Interface is the overlay interface name; default compile.DefaultInterface.
	Interface string `json:"interface,omitempty"`
	// MTU is the overlay MTU; default compile.DefaultMTU.
	MTU    uint16              `json:"mtu,omitempty"`
	Nodes  []OverlayNodeConfig `json:"nodes"`
	Chains []ChainConfig       `json:"chains,omitempty"`
}

// OverlayNodeConfig is one node's overlay identity.
type OverlayNodeConfig struct {
	// NodeID is the node_id, 64 hex characters.
	NodeID string `json:"node_id"`
	// PublicKey is the overlay X25519 public key (`overlay_public` of
	// `meshd init-keys`): 64 hex characters or standard base64.
	PublicKey string `json:"public_key"`
	// ListenPort is the overlay UDP port of the node.
	ListenPort uint16 `json:"listen_port"`
	// Endpoint is the node's public ip:port for the overlay; empty means
	// the node initiates the handshake to its peers.
	Endpoint     string `json:"endpoint,omitempty"`
	KeepaliveSec uint16 `json:"keepalive_sec,omitempty"`
}

// ChainConfig sends all egress of Entry's inbounds through Exit.
type ChainConfig struct {
	Entry string `json:"entry"`
	Exit  string `json:"exit"`
}

// Compile converts the section into compile.Overlay. It validates the
// section; the caller passes the result to node and authority compilers.
func (o *OverlayConfig) Compile() (*compile.Overlay, error) {
	if o == nil {
		return nil, nil
	}
	out := &compile.Overlay{Interface: o.Interface, MTU: o.MTU}
	known := map[string]bool{}
	for i, n := range o.Nodes {
		id, err := parseHash32(n.NodeID)
		if err != nil {
			return nil, fmt.Errorf("config: overlay.nodes[%d].node_id: %w", i, err)
		}
		if known[string(id[:])] {
			return nil, fmt.Errorf("config: overlay.nodes[%d]: duplicate node_id", i)
		}
		known[string(id[:])] = true
		pub, err := parseKey32(n.PublicKey)
		if err != nil {
			return nil, fmt.Errorf("config: overlay.nodes[%d].public_key: %w", i, err)
		}
		if n.ListenPort == 0 {
			return nil, fmt.Errorf("config: overlay.nodes[%d].listen_port is required", i)
		}
		on := compile.OverlayNode{ID: id[:], PublicKey: pub, ListenPort: n.ListenPort, KeepaliveSec: n.KeepaliveSec}
		if n.Endpoint != "" {
			ep, err := netip.ParseAddrPort(n.Endpoint)
			if err != nil || ep.Port() == 0 || ep.Addr().Zone() != "" {
				return nil, fmt.Errorf("config: overlay.nodes[%d].endpoint %q must be ip:port", i, n.Endpoint)
			}
			on.Endpoint = ep
		}
		out.Nodes = append(out.Nodes, on)
	}
	entries := map[string]bool{}
	for i, c := range o.Chains {
		en, err := parseHash32(c.Entry)
		if err != nil {
			return nil, fmt.Errorf("config: overlay.chains[%d].entry: %w", i, err)
		}
		ex, err := parseHash32(c.Exit)
		if err != nil {
			return nil, fmt.Errorf("config: overlay.chains[%d].exit: %w", i, err)
		}
		switch {
		case en == ex:
			return nil, fmt.Errorf("config: overlay.chains[%d]: entry and exit are the same node", i)
		case !known[string(en[:])] || !known[string(ex[:])]:
			return nil, fmt.Errorf("config: overlay.chains[%d]: entry and exit must be listed in overlay.nodes", i)
		case entries[string(en[:])]:
			return nil, fmt.Errorf("config: overlay.chains[%d]: an entry has at most one chain", i)
		}
		entries[string(en[:])] = true
		out.Chains = append(out.Chains, compile.Chain{Entry: en[:], Exit: ex[:]})
	}
	return out, nil
}

func parseKey32(s string) ([]byte, error) {
	if b, err := hex.DecodeString(s); err == nil && len(b) == 32 {
		return b, nil
	}
	if b, err := base64.StdEncoding.DecodeString(s); err == nil && len(b) == 32 {
		return b, nil
	}
	return nil, errors.New("must be 32 bytes as hex or standard base64")
}
