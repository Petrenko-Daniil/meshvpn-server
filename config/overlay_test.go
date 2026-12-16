package config

import (
	"strings"
	"testing"
)

func TestOverlayConfigCompile(t *testing.T) {
	e, x := strings.Repeat("e", 64), strings.Repeat("f", 64)
	o := &OverlayConfig{
		Nodes: []OverlayNodeConfig{
			{NodeID: e, PublicKey: strings.Repeat("ab", 32), ListenPort: 51900, KeepaliveSec: 25},
			{NodeID: x, PublicKey: "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHx8=", ListenPort: 51900, Endpoint: "198.51.100.20:51900"},
		},
		Chains: []ChainConfig{{Entry: e, Exit: x}},
	}
	ov, err := o.Compile()
	if err != nil {
		t.Fatal(err)
	}
	if len(ov.Nodes) != 2 || len(ov.Chains) != 1 || !ov.Nodes[1].Endpoint.IsValid() || len(ov.Nodes[1].PublicKey) != 32 {
		t.Fatalf("compiled overlay = %+v", ov)
	}
	if ov, err := (*OverlayConfig)(nil).Compile(); ov != nil || err != nil {
		t.Fatal("nil section must compile to nil")
	}
	bad := map[string]func(c *OverlayConfig){
		"self chain":    func(c *OverlayConfig) { c.Chains = []ChainConfig{{Entry: e, Exit: e}} },
		"unknown exit":  func(c *OverlayConfig) { c.Chains = []ChainConfig{{Entry: e, Exit: strings.Repeat("1", 64)}} },
		"two chains":    func(c *OverlayConfig) { c.Chains = append(c.Chains, ChainConfig{Entry: e, Exit: x}) },
		"bad key":       func(c *OverlayConfig) { c.Nodes[0].PublicKey = "nope" },
		"no port":       func(c *OverlayConfig) { c.Nodes[0].ListenPort = 0 },
		"bad endpoint":  func(c *OverlayConfig) { c.Nodes[1].Endpoint = "example.com:1" },
		"duplicate id":  func(c *OverlayConfig) { c.Nodes[1].NodeID = e },
		"bad node id":   func(c *OverlayConfig) { c.Nodes[0].NodeID = "E" },
		"bad entry hex": func(c *OverlayConfig) { c.Chains[0].Entry = "x" },
	}
	for name, mut := range bad {
		c := *o
		c.Nodes = append([]OverlayNodeConfig(nil), o.Nodes...)
		c.Chains = append([]ChainConfig(nil), o.Chains...)
		mut(&c)
		if _, err := c.Compile(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
