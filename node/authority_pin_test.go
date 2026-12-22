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

func TestVerifyAuthorityConnPinning(t *testing.T) {
	t.Parallel()
	pubA, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubB, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	nidA, err := creds.NodeID(pubA)
	if err != nil {
		t.Fatal(err)
	}
	nidB, err := creds.NodeID(pubB)
	if err != nil {
		t.Fatal(err)
	}
	const peerURL = "https://127.0.0.1:8443"
	hexPubA := hex.EncodeToString(pubA)
	hexPubB := hex.EncodeToString(pubB)
	hexNidA := hex.EncodeToString(nidA)
	hexNidB := hex.EncodeToString(nidB)

	cs := tls.ConnectionState{
		Version:          tls.VersionTLS13,
		PeerCertificates: []*x509.Certificate{{PublicKey: pubA}},
	}

	cases := []struct {
		name    string
		peer    config.AuthorityPeer
		wantErr bool
	}{
		{
			name: "matching node_id only",
			peer: config.AuthorityPeer{NodeID: hexNidA, URL: peerURL},
		},
		{
			name: "matching sign_key only",
			peer: config.AuthorityPeer{SignKey: hexPubA, URL: peerURL},
		},
		{
			name: "matching node_id and sign_key",
			peer: config.AuthorityPeer{NodeID: hexNidA, SignKey: hexPubA, URL: peerURL},
		},
		{
			name:    "neither node_id nor sign_key",
			peer:    config.AuthorityPeer{URL: peerURL},
			wantErr: true,
		},
		{
			name:    "mismatched node_id only",
			peer:    config.AuthorityPeer{NodeID: hexNidB, URL: peerURL},
			wantErr: true,
		},
		{
			name:    "mismatched sign_key only",
			peer:    config.AuthorityPeer{SignKey: hexPubB, URL: peerURL},
			wantErr: true,
		},
		{
			name:    "matching sign_key with mismatched node_id",
			peer:    config.AuthorityPeer{NodeID: hexNidB, SignKey: hexPubA, URL: peerURL},
			wantErr: true,
		},
		{
			name:    "mismatched sign_key with matching node_id",
			peer:    config.AuthorityPeer{NodeID: hexNidA, SignKey: hexPubB, URL: peerURL},
			wantErr: true,
		},
		{
			name:    "mismatched sign_key and mismatched node_id",
			peer:    config.AuthorityPeer{NodeID: hexNidB, SignKey: hexPubB, URL: peerURL},
			wantErr: true,
		},
		{
			name:    "malformed sign_key with matching node_id",
			peer:    config.AuthorityPeer{NodeID: hexNidA, SignKey: "not-hex", URL: peerURL},
			wantErr: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := verifyAuthorityConn(cs, tc.peer)
			if tc.wantErr && err == nil {
				t.Fatalf("verifyAuthorityConn(%+v) = nil, want error", tc.peer)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("verifyAuthorityConn(%+v) unexpected error: %v", tc.peer, err)
			}
		})
	}
}
