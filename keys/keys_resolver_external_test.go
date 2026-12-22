package keys_test

import (
	"testing"

	"meshvpn.local/core/node"
	"meshvpn.local/server/keys"
)

func TestResolvePrivateKeyRefs(t *testing.T) {
	t.Parallel()
	ks := &keys.KeySet{RealityPriv: "reality-priv", AWGPriv: "awg-priv", OverlayPriv: "overlay-priv"}
	cases := []struct {
		ref  node.KeyRef
		want string
	}{
		{"reality/0", "reality-priv"},
		{"reality", "reality-priv"},
		{"awg/0", "awg-priv"},
		{"awg", "awg-priv"},
		{"overlay/0", "overlay-priv"},
		{"overlay", "overlay-priv"},
	}
	for _, tc := range cases {
		got, err := ks.ResolvePrivateKey(tc.ref)
		if err != nil || got != tc.want {
			t.Fatalf("ResolvePrivateKey(%q) = %q, %v; want %q", tc.ref, got, err, tc.want)
		}
	}
	for _, ref := range []node.KeyRef{"", "reality/1", "hy2", "Reality/0"} {
		got, err := ks.ResolvePrivateKey(ref)
		if err == nil {
			t.Fatalf("ResolvePrivateKey(%q) = %q, want error", ref, got)
		}
		if got != "" {
			t.Fatalf("ResolvePrivateKey(%q) returned %q alongside error", ref, got)
		}
	}
}

func TestResolveTLSCertRefs(t *testing.T) {
	t.Parallel()
	ks := &keys.KeySet{Hy2CertPEM: "CERT", Hy2KeyPEM: "KEY"}
	for _, ref := range []node.KeyRef{"hy2/tls", "hy2"} {
		cert, key, err := ks.ResolveTLSCert(ref)
		if err != nil || cert != "CERT" || key != "KEY" {
			t.Fatalf("ResolveTLSCert(%q) = %q, %q, %v", ref, cert, key, err)
		}
	}
	for _, ref := range []node.KeyRef{"", "hy2/0", "reality/0"} {
		cert, key, err := ks.ResolveTLSCert(ref)
		if err == nil {
			t.Fatalf("ResolveTLSCert(%q) succeeded, want error", ref)
		}
		if cert != "" || key != "" {
			t.Fatalf("ResolveTLSCert(%q) leaked material alongside error", ref)
		}
	}
}

func TestResolveSecretAlwaysRejects(t *testing.T) {
	t.Parallel()
	ks := &keys.KeySet{}
	for _, ref := range []node.KeyRef{"", "anything", "reality/0"} {
		got, err := ks.ResolveSecret(ref)
		if err == nil || got != "" {
			t.Fatalf("ResolveSecret(%q) = %q, %v; want empty and error", ref, got, err)
		}
	}
}
