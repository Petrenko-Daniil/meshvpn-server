package node

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"testing"

	"meshvpn.local/core/creds"
	"meshvpn.local/server/config"
)

func TestVerifyAuthorityConnRejectsUnpinned(t *testing.T) {
	t.Parallel()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cs := tls.ConnectionState{
		Version:          tls.VersionTLS13,
		PeerCertificates: []*x509.Certificate{{PublicKey: pub}},
	}
	if err := verifyAuthorityConn(cs, config.AuthorityPeer{URL: "https://127.0.0.1:1"}); err == nil {
		t.Fatal("verifyAuthorityConn accepted an unpinned authority")
	}
	nid, err := creds.NodeID(pub)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyAuthorityConn(cs, config.AuthorityPeer{NodeID: hex.EncodeToString(nid)}); err != nil {
		t.Fatalf("verifyAuthorityConn rejected matching node_id pin: %v", err)
	}
}
