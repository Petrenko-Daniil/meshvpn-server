// Package keys manages node identity, issuer, and transport key material for
// meshd (`meshd init-keys`), enforcing 0600 permissions on private key files.
package keys

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"meshvpn.local/core/chain"
	"meshvpn.local/core/creds"
	"meshvpn.local/core/crypto"
	"meshvpn.local/core/node"
	"meshvpn.local/server/internal/privfile"
)

const (
	fileSignKey    = "sign.key"
	fileBoxKey     = "box.key"
	fileIssuerKey  = "issuer.key"
	fileRealityKey = "reality.key"
	fileAWGKey     = "awg.key"
	fileOverlayKey = "overlay.key"
	fileHy2Key     = "hy2.key"
	fileHy2Cert    = "hy2.crt"
	filePublicJSON = "public.json"
)

// Hy2ServerName is kept as a neutral default SNI for callers and tests.
// New self-signed Hysteria2 certificates no longer use this constant; each
// install generates its own neutral DNS name for Common Name and DNS SAN.
const Hy2ServerName = "www.example.com"

const (
	minCertBackdate = 5 * time.Minute
	maxCertBackdate = 14 * 24 * time.Hour

	minEd25519LeafLife = 180 * 24 * time.Hour
	maxEd25519LeafLife = 825 * 24 * time.Hour

	minHy2CertLife = 365 * 24 * time.Hour
	maxHy2CertLife = 3650 * 24 * time.Hour
)

var (
	neutralHostPrefixes = []string{
		"api", "app", "dev", "gw", "host", "lb", "log",
		"mon", "mx", "ns", "ops", "srv", "svc", "vm", "vps", "web",
	}
	neutralDNSSuffixes = []string{
		".internal",
		".local",
		".lan",
		".localdomain",
		".home.arpa",
	}
)

// InitOptions configures key generation in InitKeys.
type InitOptions struct {
	WithAuthority bool
	Force         bool
	Rand          io.Reader
	Now           func() int64
}

// PublicInfo describes the public keys and identifiers produced by InitKeys.
// All binary keys and hashes are encoded as lowercase hexadecimal strings so
// they can be passed directly to `meshctl node add`. It contains no private
// key material.
type PublicInfo struct {
	NodeID        string `json:"node_id"`
	SignKey       string `json:"sign_key"`
	BoxKey        string `json:"box_key"`
	IssuerKeyID   string `json:"issuer_key_id,omitempty"`
	IssuerKey     string `json:"issuer_key,omitempty"`
	RealityPublic string `json:"reality_public"`
	AWGPublic     string `json:"awg_public"`
	OverlayPublic string `json:"overlay_public"`
	Hy2CertSHA256 string `json:"hy2_cert_sha256"`
	Hy2PublicKey  string `json:"hy2_public_key"`
	Hy2SPKISHA256 string `json:"hy2_spki_sha256"`
}

// KeySet holds the loaded private and public key material for a node/authority.
type KeySet struct {
	NodeID        [32]byte
	SignKey       crypto.PrivateKey
	BoxKey        crypto.BoxPrivateKey
	IssuerKey     *crypto.PrivateKey
	RealityPriv   string
	RealityPub    string
	AWGPriv       string
	AWGPub        string
	OverlayPriv   string
	OverlayPub    string
	Hy2CertPEM    string
	Hy2KeyPEM     string
	Hy2CertSHA256 [32]byte
	Hy2SPKISHA256 [32]byte
	// Hy2CertHasSANs is false for a hy2.crt issued without any DNS
	// subjectAltName; see RenewHy2Cert.
	Hy2CertHasSANs bool
	// Hy2CertLegacyName is true when hy2.crt carries a legacy project-specific
	// name in its Common Name or DNS subjectAltName; see RenewHy2Cert.
	Hy2CertLegacyName bool
}

// KeyResolver resolves logical KeyRef names from DesiredNode to local key material.
type KeyResolver interface {
	ResolvePrivateKey(ref node.KeyRef) (string, error)
	ResolveTLSCert(ref node.KeyRef) (certPEM, keyPEM string, err error)
	ResolveSecret(ref node.KeyRef) (string, error)
}

// InitKeys generates node identity and transport keys in dir, writing all
// private key files with mode 0600.
func InitKeys(dir string, opts InitOptions) (*PublicInfo, error) {
	if opts.Rand == nil {
		return nil, errors.New("keys: nil random reader")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("keys: mkdir %s: %w", dir, err)
	}
	if !opts.Force {
		for _, name := range []string{fileSignKey, fileBoxKey, fileRealityKey, fileAWGKey, fileOverlayKey, fileHy2Key} {
			if _, err := os.Stat(filepath.Join(dir, name)); err == nil {
				return nil, fmt.Errorf("keys: %s already exists (use --force to overwrite)", filepath.Join(dir, name))
			}
		}
		if opts.WithAuthority {
			if _, err := os.Stat(filepath.Join(dir, fileIssuerKey)); err == nil {
				return nil, fmt.Errorf("keys: %s already exists (use --force to overwrite)", filepath.Join(dir, fileIssuerKey))
			}
		}
	}

	signKey, err := generateAdmissibleEd25519(opts.Rand)
	if err != nil {
		return nil, fmt.Errorf("keys: sign key: %w", err)
	}
	signPub := signKey.Public()
	nodeIDBytes, err := creds.NodeID(signPub[:])
	if err != nil {
		return nil, fmt.Errorf("keys: derive node_id: %w", err)
	}

	boxSK, boxPK, err := crypto.GenerateBoxKey(opts.Rand)
	if err != nil {
		return nil, fmt.Errorf("keys: box key: %w", err)
	}

	var issuerKey *crypto.PrivateKey
	if opts.WithAuthority {
		ik, err := generateAdmissibleEd25519(opts.Rand)
		if err != nil {
			return nil, fmt.Errorf("keys: issuer key: %w", err)
		}
		issuerKey = &ik
	}

	realityPriv, realityPub, err := generateX25519Strings(opts.Rand, base64.RawURLEncoding)
	if err != nil {
		return nil, fmt.Errorf("keys: reality key: %w", err)
	}
	awgPriv, awgPub, err := generateX25519Strings(opts.Rand, base64.StdEncoding)
	if err != nil {
		return nil, fmt.Errorf("keys: awg key: %w", err)
	}
	overlayPriv, overlayPub, err := generateX25519Strings(opts.Rand, base64.StdEncoding)
	if err != nil {
		return nil, fmt.Errorf("keys: overlay key: %w", err)
	}

	nowFn := opts.Now
	if nowFn == nil {
		nowFn = func() int64 { return time.Now().UnixMilli() }
	}
	hy2CertPEM, hy2KeyPEM, hy2SHA, hy2SPKI, hy2SPKISHA, err := generateHy2Cert(opts.Rand, time.UnixMilli(nowFn()))
	if err != nil {
		return nil, fmt.Errorf("keys: hy2 cert: %w", err)
	}

	signSeed := signKey.Seed()
	defer Zeroize(signSeed)
	if err := writeSecretFile(filepath.Join(dir, fileSignKey), []byte(hex.EncodeToString(signSeed)+"\n")); err != nil {
		return nil, err
	}
	if err := writeSecretFile(filepath.Join(dir, fileBoxKey), []byte(hex.EncodeToString(boxSK[:])+"\n")); err != nil {
		return nil, err
	}
	if issuerKey != nil {
		issuerSeed := issuerKey.Seed()
		defer Zeroize(issuerSeed)
		if err := writeSecretFile(filepath.Join(dir, fileIssuerKey), []byte(hex.EncodeToString(issuerSeed)+"\n")); err != nil {
			return nil, err
		}
	}
	if err := writeSecretFile(filepath.Join(dir, fileRealityKey), []byte(realityPriv+"\n")); err != nil {
		return nil, err
	}
	if err := writeSecretFile(filepath.Join(dir, fileAWGKey), []byte(awgPriv+"\n")); err != nil {
		return nil, err
	}
	if err := writeSecretFile(filepath.Join(dir, fileOverlayKey), []byte(overlayPriv+"\n")); err != nil {
		return nil, err
	}
	if err := writeSecretFile(filepath.Join(dir, fileHy2Key), []byte(hy2KeyPEM)); err != nil {
		return nil, err
	}
	if err := writePublicFile(filepath.Join(dir, fileHy2Cert), []byte(hy2CertPEM)); err != nil {
		return nil, err
	}

	info := &PublicInfo{
		NodeID:        hex.EncodeToString(nodeIDBytes),
		SignKey:       hex.EncodeToString(signPub[:]),
		BoxKey:        hex.EncodeToString(boxPK[:]),
		RealityPublic: realityPub,
		AWGPublic:     awgPub,
		OverlayPublic: overlayPub,
		Hy2CertSHA256: hex.EncodeToString(hy2SHA[:]),
		Hy2PublicKey:  hex.EncodeToString(hy2SPKI),
		Hy2SPKISHA256: hex.EncodeToString(hy2SPKISHA[:]),
	}
	if issuerKey != nil {
		ipub := issuerKey.Public()
		ikid := chain.KeyIDOf(chain.KeyTypeEd25519, ipub[:])
		info.IssuerKey = hex.EncodeToString(ipub[:])
		info.IssuerKeyID = hex.EncodeToString(ikid[:])
	}
	pubJSON, err := json.MarshalIndent(info, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := writePublicFile(filepath.Join(dir, filePublicJSON), append(pubJSON, '\n')); err != nil {
		return nil, err
	}
	return info, nil
}

// LoadKeys loads a KeySet from dir, verifying 0600 permissions on private key files.
func LoadKeys(dir string) (*KeySet, error) {
	signSeed, err := readHexSecret(filepath.Join(dir, fileSignKey), crypto.SeedSize)
	if err != nil {
		return nil, err
	}
	defer Zeroize(signSeed)
	signKey, err := crypto.NewKeyFromSeed(signSeed)
	if err != nil {
		return nil, err
	}
	signPub := signKey.Public()
	nidSlice, err := creds.NodeID(signPub[:])
	if err != nil {
		return nil, err
	}
	var nid [32]byte
	copy(nid[:], nidSlice)

	boxRaw, err := readHexSecret(filepath.Join(dir, fileBoxKey), crypto.BoxKeySize)
	if err != nil {
		return nil, err
	}
	defer Zeroize(boxRaw)
	var boxSK crypto.BoxPrivateKey
	copy(boxSK[:], boxRaw)

	var issuerKey *crypto.PrivateKey
	issuerPath := filepath.Join(dir, fileIssuerKey)
	if _, statErr := os.Stat(issuerPath); statErr == nil {
		isSeed, err := readHexSecret(issuerPath, crypto.SeedSize)
		if err != nil {
			return nil, err
		}
		defer Zeroize(isSeed)
		ik, err := crypto.NewKeyFromSeed(isSeed)
		if err != nil {
			return nil, err
		}
		issuerKey = &ik
	}

	realityPriv, err := readStringSecret(filepath.Join(dir, fileRealityKey))
	if err != nil {
		return nil, err
	}
	realityPub, err := x25519PubFromEncoded(realityPriv, base64.RawURLEncoding)
	if err != nil {
		return nil, fmt.Errorf("keys: reality key: %w", err)
	}

	awgPriv, err := readStringSecret(filepath.Join(dir, fileAWGKey))
	if err != nil {
		return nil, err
	}
	awgPub, err := x25519PubFromEncoded(awgPriv, base64.StdEncoding)
	if err != nil {
		return nil, fmt.Errorf("keys: awg key: %w", err)
	}

	overlayPriv, err := readStringSecret(filepath.Join(dir, fileOverlayKey))
	if err != nil {
		return nil, err
	}
	overlayPub, err := x25519PubFromEncoded(overlayPriv, base64.StdEncoding)
	if err != nil {
		return nil, fmt.Errorf("keys: overlay key: %w", err)
	}

	hy2KeyRaw, err := readSecretFileBytes(filepath.Join(dir, fileHy2Key))
	if err != nil {
		return nil, err
	}
	hy2CertRaw, err := os.ReadFile(filepath.Join(dir, fileHy2Cert)) //nolint:gosec // key directory path
	if err != nil {
		return nil, fmt.Errorf("keys: read %s: %w", fileHy2Cert, err)
	}
	block, _ := pem.Decode(hy2CertRaw)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("keys: invalid hy2.crt PEM")
	}
	hy2Cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("keys: parse hy2.crt: %w", err)
	}

	return &KeySet{
		NodeID:        nid,
		SignKey:       signKey,
		BoxKey:        boxSK,
		IssuerKey:     issuerKey,
		RealityPriv:   realityPriv,
		RealityPub:    realityPub,
		AWGPriv:       awgPriv,
		AWGPub:        awgPub,
		OverlayPriv:   overlayPriv,
		OverlayPub:    overlayPub,
		Hy2CertPEM:    string(hy2CertRaw),
		Hy2KeyPEM:     string(hy2KeyRaw),
		Hy2CertSHA256: sha256.Sum256(block.Bytes),
		Hy2SPKISHA256: sha256.Sum256(hy2Cert.RawSubjectPublicKeyInfo),

		Hy2CertHasSANs:    len(hy2Cert.DNSNames) > 0,
		Hy2CertLegacyName: certHasLegacyName(hy2Cert),
	}, nil
}

// Hy2CertInfo describes the Hysteria2 certificate after RenewHy2Cert. All
// values are lowercase hexadecimal, as in PublicInfo.
type Hy2CertInfo struct {
	Renewed       bool   `json:"renewed"`
	Hy2CertSHA256 string `json:"hy2_cert_sha256"`
	Hy2PublicKey  string `json:"hy2_public_key"`
	Hy2SPKISHA256 string `json:"hy2_spki_sha256"`
}

// RenewHy2Cert re-issues hy2.crt in dir from the existing hy2.key when the
// current certificate lacks a DNS subjectAltName or carries a legacy
// project-specific name (or when force is set); otherwise it leaves the files
// untouched. The private key is kept, so hy2_public_key and hy2_spki_sha256 do
// not change, but a re-issued certificate has a new hy2_cert_sha256: the node
// record must be updated with it, or clients that pin the leaf certificate
// (pinSHA256) reject the node. public.json, when present, is updated as well.
func RenewHy2Cert(dir string, rand io.Reader, now time.Time, force bool) (*Hy2CertInfo, error) {
	if rand == nil {
		return nil, errors.New("keys: nil random reader")
	}
	keyRaw, err := readSecretFileBytes(filepath.Join(dir, fileHy2Key))
	if err != nil {
		return nil, err
	}
	defer Zeroize(keyRaw)
	kblock, _ := pem.Decode(keyRaw)
	if kblock == nil || kblock.Type != "EC PRIVATE KEY" {
		return nil, errors.New("keys: invalid hy2.key PEM")
	}
	key, err := x509.ParseECPrivateKey(kblock.Bytes)
	Zeroize(kblock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("keys: parse hy2.key: %w", err)
	}
	spki, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return nil, err
	}
	spkiSHA := sha256.Sum256(spki)
	info := &Hy2CertInfo{
		Hy2PublicKey:  hex.EncodeToString(spki),
		Hy2SPKISHA256: hex.EncodeToString(spkiSHA[:]),
	}

	certPath := filepath.Join(dir, fileHy2Cert)
	certRaw, err := os.ReadFile(certPath) //nolint:gosec // key directory path
	if err != nil {
		return nil, fmt.Errorf("keys: read %s: %w", fileHy2Cert, err)
	}
	if block, _ := pem.Decode(certRaw); block != nil && block.Type == "CERTIFICATE" {
		if cert, perr := x509.ParseCertificate(block.Bytes); perr == nil && !force &&
			len(cert.DNSNames) > 0 && !certHasLegacyName(cert) && bytes.Equal(cert.RawSubjectPublicKeyInfo, spki) {
			sum := sha256.Sum256(block.Bytes)
			info.Hy2CertSHA256 = hex.EncodeToString(sum[:])
			return info, nil
		}
	}

	der, err := issueHy2Cert(rand, key, now)
	if err != nil {
		return nil, fmt.Errorf("keys: hy2 cert: %w", err)
	}
	if err := writePublicFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})); err != nil {
		return nil, err
	}
	sum := sha256.Sum256(der)
	info.Hy2CertSHA256 = hex.EncodeToString(sum[:])
	info.Renewed = true

	pubPath := filepath.Join(dir, filePublicJSON)
	pubRaw, err := os.ReadFile(pubPath) //nolint:gosec // key directory path
	switch {
	case errors.Is(err, os.ErrNotExist):
		return info, nil
	case err != nil:
		return nil, fmt.Errorf("keys: read %s: %w", filePublicJSON, err)
	}
	var pub PublicInfo
	if err := json.Unmarshal(pubRaw, &pub); err != nil {
		return nil, fmt.Errorf("keys: parse %s: %w", filePublicJSON, err)
	}
	pub.Hy2CertSHA256 = info.Hy2CertSHA256
	pub.Hy2PublicKey = info.Hy2PublicKey
	pub.Hy2SPKISHA256 = info.Hy2SPKISHA256
	pubJSON, err := json.MarshalIndent(&pub, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := writePublicFile(pubPath, append(pubJSON, '\n')); err != nil {
		return nil, err
	}
	return info, nil
}

// ResolvePrivateKey implements KeyResolver.
func (ks *KeySet) ResolvePrivateKey(ref node.KeyRef) (string, error) {
	switch ref {
	case "reality/0", "reality":
		return ks.RealityPriv, nil
	case "awg/0", "awg":
		return ks.AWGPriv, nil
	case "overlay/0", "overlay":
		return ks.OverlayPriv, nil
	default:
		return "", fmt.Errorf("keys: unknown private key ref %q", ref)
	}
}

// ResolveTLSCert implements KeyResolver.
func (ks *KeySet) ResolveTLSCert(ref node.KeyRef) (string, string, error) {
	switch ref {
	case "hy2/tls", "hy2":
		return ks.Hy2CertPEM, ks.Hy2KeyPEM, nil
	default:
		return "", "", fmt.Errorf("keys: unknown tls cert ref %q", ref)
	}
}

// ResolveSecret implements KeyResolver.
func (ks *KeySet) ResolveSecret(ref node.KeyRef) (string, error) {
	return "", fmt.Errorf("keys: unknown secret ref %q", ref)
}

// Close zeroes in-memory private key material where mutable.
func (ks *KeySet) Close() {
	if ks == nil {
		return
	}
	Zeroize(ks.BoxKey[:])
}

// Ed25519LeafCert builds an in-memory self-signed X.509 certificate whose SPKI
// is the Ed25519 public key of priv (spec/proto/authority/README.md §2.2).
func Ed25519LeafCert(priv crypto.PrivateKey, rand io.Reader, now time.Time) (tls.Certificate, error) {
	seed := priv.Seed()
	if len(seed) != ed25519.SeedSize {
		return tls.Certificate{}, errors.New("keys: invalid ed25519 private key")
	}
	stdPriv := ed25519.NewKeyFromSeed(seed)
	Zeroize(seed)
	defer Zeroize(stdPriv)

	serial, err := randomSerial(rand)
	if err != nil {
		return tls.Certificate{}, err
	}
	cn, err := randomNeutralServerName(rand)
	if err != nil {
		return tls.Certificate{}, err
	}
	notBefore, notAfter, err := randomCertValidity(rand, now, minEd25519LeafLife, maxEd25519LeafLife)
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand, tmpl, tmpl, stdPriv.Public(), stdPriv)
	if err != nil {
		return tls.Certificate{}, err
	}
	privCopy := make(ed25519.PrivateKey, len(stdPriv))
	copy(privCopy, stdPriv)
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  privCopy,
	}, nil
}

// Zeroize overwrites b with zero bytes.
func Zeroize(b []byte) {
	clear(b)
}

func generateAdmissibleEd25519(rand io.Reader) (crypto.PrivateKey, error) {
	for range 16 {
		k, err := crypto.GenerateKey(rand)
		if err != nil {
			return crypto.PrivateKey{}, err
		}
		pub := k.Public()
		if err := crypto.ValidatePublicKey(pub[:]); err == nil {
			return k, nil
		}
	}
	return crypto.PrivateKey{}, errors.New("failed to generate admissible ed25519 key")
}

func generateX25519Strings(rand io.Reader, privEnc *base64.Encoding) (priv, pubHex string, err error) {
	var sk [32]byte
	if _, err := io.ReadFull(rand, sk[:]); err != nil {
		return "", "", err
	}
	defer Zeroize(sk[:])
	// Clamp per RFC 7748 so sing-box/wireguard receive canonical scalar bytes.
	sk[0] &= 248
	sk[31] &= 127
	sk[31] |= 64
	k, err := ecdh.X25519().NewPrivateKey(sk[:])
	if err != nil {
		return "", "", err
	}
	return privEnc.EncodeToString(k.Bytes()), hex.EncodeToString(k.PublicKey().Bytes()), nil
}

func x25519PubFromEncoded(privStr string, privEnc *base64.Encoding) (string, error) {
	raw, err := privEnc.DecodeString(strings.TrimSpace(privStr))
	if err != nil {
		return "", err
	}
	defer Zeroize(raw)
	k, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(k.PublicKey().Bytes()), nil
}

func generateHy2Cert(rand io.Reader, now time.Time) (certPEM, keyPEM string, sha [32]byte, spkiDER []byte, spkiSHA [32]byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand)
	if err != nil {
		return "", "", sha, nil, spkiSHA, err
	}
	der, err := issueHy2Cert(rand, key, now)
	if err != nil {
		return "", "", sha, nil, spkiSHA, err
	}
	spki, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return "", "", sha, nil, spkiSHA, err
	}
	kder, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return "", "", sha, nil, spkiSHA, err
	}
	defer Zeroize(kder)
	certBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyBytes := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder})
	return string(certBytes), string(keyBytes), sha256.Sum256(der), spki, sha256.Sum256(spki), nil
}

// issueHy2Cert self-signs the Hysteria2 certificate (DER) for key, with a
// neutral per-install DNS name as Common Name and DNS subjectAltName.
func issueHy2Cert(rand io.Reader, key *ecdsa.PrivateKey, now time.Time) ([]byte, error) {
	serial, err := randomSerial(rand)
	if err != nil {
		return nil, err
	}
	name, err := randomNeutralServerName(rand)
	if err != nil {
		return nil, err
	}
	notBefore, notAfter, err := randomCertValidity(rand, now, minHy2CertLife, maxHy2CertLife)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: name},
		DNSNames:     []string{name},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	return x509.CreateCertificate(rand, tmpl, tmpl, &key.PublicKey, key)
}

func randomCertValidity(rand io.Reader, now time.Time, minLife, maxLife time.Duration) (notBefore, notAfter time.Time, err error) {
	backdateSpan := int64((maxCertBackdate - minCertBackdate) / time.Second)
	backdateOff, err := randIntn(rand, backdateSpan+1)
	if err != nil {
		return time.Time{}, time.Time{}, err
	}
	lifeSpan := int64((maxLife - minLife) / time.Second)
	lifeOff, err := randIntn(rand, lifeSpan+1)
	if err != nil {
		return time.Time{}, time.Time{}, err
	}
	base := now.UTC().Truncate(time.Second)
	notBefore = base.Add(-(minCertBackdate + time.Duration(backdateOff)*time.Second))
	notAfter = base.Add(minLife + time.Duration(lifeOff)*time.Second)
	return notBefore, notAfter, nil
}

func certHasLegacyName(cert *x509.Certificate) bool {
	if isLegacyCertName(cert.Subject.CommonName) {
		return true
	}
	return slices.ContainsFunc(cert.DNSNames, isLegacyCertName)
}

func isLegacyCertName(name string) bool {
	lower := strings.ToLower(name)
	return strings.Contains(lower, "meshvpn") ||
		strings.Contains(lower, "meshbox") ||
		strings.Contains(lower, "meshd")
}

// randomNeutralServerName returns a per-install RFC 952/1123 DNS name chosen
// from several neutral hostname shapes so self-signed certificates do not share
// a fixed recognizable pattern or carry project identifiers.
func randomNeutralServerName(rand io.Reader) (string, error) {
	for range 8 {
		name, err := generateNeutralServerName(rand)
		if err != nil {
			return "", err
		}
		if !isLegacyCertName(name) && !strings.Contains(name, "vpn") && !strings.Contains(name, "hy2") {
			return name, nil
		}
	}
	return generateNeutralHexName(rand)
}

func generateNeutralServerName(rand io.Reader) (string, error) {
	shape, err := randIntn(rand, 5)
	if err != nil {
		return "", err
	}
	switch shape {
	case 0:
		label, err := randomAlnumLabel(rand, 6, 12)
		if err != nil {
			return "", err
		}
		suffix, err := pickString(rand, neutralDNSSuffixes)
		if err != nil {
			return "", err
		}
		return label + suffix, nil
	case 1:
		prefix, err := pickString(rand, neutralHostPrefixes)
		if err != nil {
			return "", err
		}
		hexLen, err := randIntn(rand, 3) // 3..5 bytes -> 6..10 hex chars
		if err != nil {
			return "", err
		}
		id, err := randomHexString(rand, int(3+hexLen))
		if err != nil {
			return "", err
		}
		suffix, err := pickString(rand, neutralDNSSuffixes)
		if err != nil {
			return "", err
		}
		return prefix + "-" + id + suffix, nil
	case 2:
		prefix, err := pickString(rand, neutralHostPrefixes)
		if err != nil {
			return "", err
		}
		digits, err := randomDigits(rand, 6, 8)
		if err != nil {
			return "", err
		}
		suffix, err := pickString(rand, neutralDNSSuffixes)
		if err != nil {
			return "", err
		}
		return prefix + "-" + digits + suffix, nil
	case 3:
		prefix, err := pickString(rand, neutralHostPrefixes)
		if err != nil {
			return "", err
		}
		hexLen, err := randIntn(rand, 2) // 3..4 bytes -> 6..8 hex chars
		if err != nil {
			return "", err
		}
		id, err := randomHexString(rand, int(3+hexLen))
		if err != nil {
			return "", err
		}
		return prefix + id, nil
	default:
		label, err := randomAlnumLabel(rand, 5, 9)
		if err != nil {
			return "", err
		}
		prefix, err := pickString(rand, neutralHostPrefixes)
		if err != nil {
			return "", err
		}
		digits, err := randomDigits(rand, 2, 4)
		if err != nil {
			return "", err
		}
		suffix, err := pickString(rand, neutralDNSSuffixes)
		if err != nil {
			return "", err
		}
		return label + "." + prefix + "-" + digits + suffix, nil
	}
}

func generateNeutralHexName(rand io.Reader) (string, error) {
	id, err := randomHexString(rand, 6)
	if err != nil {
		return "", err
	}
	if id[0] < 'a' {
		id = string('a'+(id[0]-'0')) + id[1:]
	}
	suffix, err := pickString(rand, neutralDNSSuffixes)
	if err != nil {
		return "", err
	}
	return id + suffix, nil
}

func randIntn(rand io.Reader, n int64) (int64, error) {
	if n <= 1 {
		return 0, nil
	}
	var b [8]byte
	if _, err := io.ReadFull(rand, b[:]); err != nil {
		return 0, err
	}
	return int64(binary.BigEndian.Uint64(b[:]) % uint64(n)), nil //nolint:gosec // n is a small positive bound
}

func pickString(rand io.Reader, items []string) (string, error) {
	idx, err := randIntn(rand, int64(len(items)))
	if err != nil {
		return "", err
	}
	return items[idx], nil
}

func randomHexString(rand io.Reader, nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := io.ReadFull(rand, b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func randomAlnumLabel(rand io.Reader, minLen, maxLen int) (string, error) {
	const letters = "abcdefghijklmnopqrstuvwxyz"
	const alnum = "abcdefghijklmnopqrstuvwxyz0123456789"
	span := int64(maxLen - minLen + 1)
	extra, err := randIntn(rand, span)
	if err != nil {
		return "", err
	}
	length := minLen + int(extra)
	buf := make([]byte, length)
	if _, err := io.ReadFull(rand, buf); err != nil {
		return "", err
	}
	buf[0] = letters[int(buf[0])%len(letters)]
	for i := 1; i < length; i++ {
		buf[i] = alnum[int(buf[i])%len(alnum)]
	}
	return string(buf), nil
}

func randomDigits(rand io.Reader, minLen, maxLen int) (string, error) {
	span := int64(maxLen - minLen + 1)
	extra, err := randIntn(rand, span)
	if err != nil {
		return "", err
	}
	length := minLen + int(extra)
	buf := make([]byte, length)
	if _, err := io.ReadFull(rand, buf); err != nil {
		return "", err
	}
	for i := range buf {
		buf[i] = '0' + buf[i]%10
	}
	return string(buf), nil
}

func randomSerial(rand io.Reader) (*big.Int, error) {
	var b [16]byte
	if _, err := io.ReadFull(rand, b[:]); err != nil {
		return nil, err
	}
	b[0] &= 0x7f
	if b[0] == 0 {
		b[0] = 1
	}
	return new(big.Int).SetBytes(b[:]), nil
}

func writeSecretFile(path string, data []byte) error {
	return privfile.WriteAtomic(path, data)
}

func writePublicFile(path string, data []byte) error {
	return writeFileAtomic(path, data, 0o644)
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return fmt.Errorf("keys: create temp in %s: %w", dir, err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	if err := os.Chmod(path, mode); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func readSecretFileBytes(path string) ([]byte, error) {
	raw, err := privfile.Read(path)
	if err != nil {
		return nil, fmt.Errorf("keys: %w", err)
	}
	return raw, nil
}

func readStringSecret(path string) (string, error) {
	raw, err := readSecretFileBytes(path)
	if err != nil {
		return "", err
	}
	defer Zeroize(raw)
	return strings.TrimSpace(string(raw)), nil
}

func readHexSecret(path string, size int) ([]byte, error) {
	s, err := readStringSecret(path)
	if err != nil {
		return nil, err
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("keys: decode %s: %w", path, err)
	}
	if len(b) != size {
		Zeroize(b)
		return nil, fmt.Errorf("keys: %s has %d bytes, want %d", path, len(b), size)
	}
	return b, nil
}
