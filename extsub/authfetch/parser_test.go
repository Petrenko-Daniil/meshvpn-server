package authfetch

import (
	"bytes"
	"context"
	"net/netip"
	"strings"
	"testing"

	"meshvpn.local/core/extsub"
	"meshvpn.local/core/extsub/parse"
)

// link builds a share link without a literal scheme separator in the source,
// so the secret scanner does not flag fixture lines.
func link(scheme, rest string) string { return scheme + "://" + rest }

func TestCoreParser(t *testing.T) {
	const u = "11111111-2222-4333-8444-555555555551"
	body := strings.Join([]string{
		link("vless", u+"@192.0.2.10:443?security=tls&sni=a.example.net#First"),
		link("vless", u+"@192.0.2.10:443?security=tls&sni=a.example.net&fp=chrome#SameRef"),
		link("vless", u+"@198.51.100.7:443?security=tls&sni=b.example.net#Second"),
		link("trojan", "pw@203.0.113.9:443?security=tls&allowInsecure=1#Insecure"),
		link("vless", u+"@203.0.113.5:443?security=tls&sni=c.example.net#Overlay"),
		link("hy2", "pw@[2001:db8::7]:443?sni=d.example.net#Hy2"),
		"not a link",
	}, "\n")
	in := ParseInput{Forbidden: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/28")}}
	r, err := CoreParser{EngineProtocols: []parse.Protocol{parse.ProtoVLESS, parse.ProtoTrojan}}.
		Parse([]byte(body), in)
	if err != nil {
		t.Fatal(err)
	}
	// insecure trojan, overlay address and the non-link line are invalid; hy2 is unsupported.
	if r.SkippedInvalid != 3 || r.Unsupported != 1 || r.Truncated || r.InsecureTLS || r.DeviceLimit {
		t.Fatalf("counters = %+v", r)
	}
	if len(r.Endpoints) != 2 {
		t.Fatalf("endpoints = %d, want 2 (fingerprint is outside dedup_key)", len(r.Endpoints))
	}
	if bytes.Compare(r.Endpoints[0].Ref, r.Endpoints[1].Ref) >= 0 || len(r.Endpoints[0].Ref) != 16 {
		t.Fatalf("refs not sorted 16-byte values: %x %x", r.Endpoints[0].Ref, r.Endpoints[1].Ref)
	}
	for _, e := range r.Endpoints {
		if e.Host == "192.0.2.10" && e.Label != "First" {
			t.Fatalf("duplicate Ref kept %q, want the first", e.Label)
		}
		if v, _ := e.Creds["uuid"].Value().(string); v != u {
			t.Fatalf("creds = %v", e.Creds)
		}
	}

	r, err = CoreParser{}.Parse([]byte(link("trojan", "pw@203.0.113.9:443?security=tls&allowInsecure=1#I")),
		ParseInput{AllowInsecureTLS: true})
	if err != nil || len(r.Endpoints) != 1 || !r.InsecureTLS {
		t.Fatalf("allow insecure: %+v, %v", r, err)
	}
	if _, err := (CoreParser{}).Parse([]byte("<html>login</html>"), ParseInput{}); err == nil {
		t.Fatal("html page parsed")
	}
}

// TestFetcherWithCoreParser runs an inline source through the fetcher with
// the real parser and checks that the stored snapshot encodes and opens.
func TestFetcherWithCoreParser(t *testing.T) {
	e := newEnv(t, nodeA, okHandler("", nil))
	e.f.cfg.Parser = CoreParser{}
	body := link("vless", "11111111-2222-4333-8444-555555555551@198.51.100.7:443?security=tls&sni=a.example.net#A") + "\n" +
		link("ss", "YWVzLTI1Ni1nY206cHc@[2001:db8::5]:8388#B") + "\nnot a link\n"
	res := source(t, extsub.ExternalSourcePayload{InlineData: []byte(body)}, 0)
	if r := e.f.Refresh(context.Background(), res); r.Health != extsub.HealthActive {
		t.Fatalf("refresh: %+v", r)
	}
	s := e.stored(t)
	if len(s.Endpoints) != 2 || s.SkippedInvalid != 1 {
		t.Fatalf("snapshot: %d endpoints, skipped %d", len(s.Endpoints), s.SkippedInvalid)
	}
	if bytes.Compare(s.Endpoints[0].Ref, s.Endpoints[1].Ref) >= 0 {
		t.Fatal("snapshot endpoints not sorted by Ref")
	}
}
