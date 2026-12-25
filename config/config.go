// Package config parses and validates the meshd daemon configuration.
package config

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"meshvpn.local/core/chain"
	"meshvpn.local/core/creds"
	"meshvpn.local/core/node"
	"meshvpn.local/server/internal/privfile"
)

// Role names supported by meshd.
const (
	RoleNode      = "node"
	RoleAuthority = "authority"
)

// Default timings from spec/proto/authority/README.md §4.4, §6.1, §7.1.
const (
	DefaultSyncInterval   = 10 * time.Second
	DefaultRequestTimeout = 15 * time.Second
	DefaultSyncOpsTimeout = 30 * time.Second
	DefaultBundleTTL      = 24 * time.Hour
	DefaultPollInterval   = 30 * time.Second
	DefaultPollJitter     = 5 * time.Second
)

// Duration wraps time.Duration for JSON marshaling/unmarshaling as a Go duration
// string (e.g. "10s") or integer milliseconds.
type Duration time.Duration

// Duration returns the underlying time.Duration.
func (d Duration) Duration() time.Duration { return time.Duration(d) }

// MarshalJSON implements json.Marshaler.
func (d Duration) MarshalJSON() ([]byte, error) {
	return json.Marshal(time.Duration(d).String())
}

// UnmarshalJSON implements json.Unmarshaler.
func (d *Duration) UnmarshalJSON(b []byte) error {
	if len(b) == 0 {
		return errors.New("empty duration")
	}
	if b[0] == '"' {
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		if s == "" {
			*d = 0
			return nil
		}
		parsed, err := time.ParseDuration(s)
		if err != nil {
			return err
		}
		*d = Duration(parsed)
		return nil
	}
	var ms int64
	if err := json.Unmarshal(b, &ms); err != nil {
		return err
	}
	*d = Duration(time.Duration(ms) * time.Millisecond)
	return nil
}

// Config configures a meshd process.
type Config struct {
	Roles         []string         `json:"roles"`
	NetworkID     string           `json:"network_id,omitempty"`
	NetworkIDFile string           `json:"network_id_file,omitempty"`
	KeyDir        string           `json:"key_dir"`
	DataDir       string           `json:"data_dir,omitempty"`
	LogLevel      string           `json:"log_level,omitempty"`
	Authority     *AuthorityConfig `json:"authority,omitempty"`
	Node          *NodeConfig      `json:"node,omitempty"`
	// Overlay is the node overlay and chain configuration (v0, issue #7).
	Overlay *OverlayConfig `json:"overlay,omitempty"`
}

// String redacts authority secrets, secret base paths, and peer URL paths.
func (c Config) String() string {
	return fmt.Sprintf("Config{roles=%v network_id=%s has_authority=%t has_node=%t}",
		c.Roles, c.NetworkID, c.Authority != nil, c.Node != nil)
}

// GoString redacts like String.
func (c Config) GoString() string { return c.String() }

// LogValue redacts authority secrets, secret base paths, and peer URL paths.
func (c Config) LogValue() slog.Value {
	attrs := []slog.Attr{
		slog.Any("roles", c.Roles),
		slog.String("network_id", c.NetworkID),
		slog.String("log_level", c.LogLevel),
	}
	if c.Authority != nil {
		attrs = append(attrs, slog.Any("authority", *c.Authority))
	}
	if c.Node != nil {
		attrs = append(attrs, slog.Any("node", *c.Node))
	}
	return slog.GroupValue(attrs...)
}

// AuthorityConfig configures the authority role.
type AuthorityConfig struct {
	ListenAddr          string            `json:"listen_addr"`
	PublicSubListenAddr string            `json:"public_sub_listen_addr,omitempty"`
	TLSCertPath         string            `json:"tls_cert_path,omitempty"`
	TLSKeyPath          string            `json:"tls_key_path,omitempty"`
	Peers               []AuthorityPeer   `json:"peers,omitempty"`
	SyncInterval        Duration          `json:"sync_interval,omitempty"`
	RequestTimeout      Duration          `json:"request_timeout,omitempty"`
	SyncOpsTimeout      Duration          `json:"sync_ops_timeout,omitempty"`
	BundleTTL           Duration          `json:"bundle_ttl,omitempty"`
	SecretGen           uint64            `json:"secret_gen,omitempty"`
	Secrets             *AuthoritySecrets `json:"secrets,omitempty"`
	// SecretsFile points to a 0600 JSON secrets file exported by meshctl.
	SecretsFile string `json:"secrets_file,omitempty"`
	// APIPaths lists accepted secret base paths for the authority API (current
	// first, for rotation; ADR-0043, spec/proto/authority/README.md §2.6).
	// The empty string means the root (migration only). Must be set together
	// with SubPaths, or left unset together with it: when both are omitted
	// (nil), meshd keeps serving at the root with a startup warning, for an
	// existing configuration that predates ADR-0043; setting only one of the
	// two is a config error.
	APIPaths []string `json:"api_paths,omitempty"`
	// SubPaths lists accepted secret base paths for GetSubscription (current
	// first, for rotation; ADR-0043, spec/proto/authority/README.md §2.6).
	// The empty string means the root (migration only). Must be set together
	// with APIPaths, or left unset together with it; see APIPaths.
	SubPaths []string `json:"sub_paths,omitempty"`
	// SiteDir is an optional absolute path to a directory of static files
	// served for requests outside API and subscription paths (ADR-0043 §2.3).
	// When empty, site requests receive a plain 404.
	SiteDir string `json:"site_dir,omitempty"`
	// ProbeSink is the network's probe-sink convention issued to clients in
	// ClientView.ProbeSink (spec/bundle §4.2.1): port, optional loopback
	// address and paths; listen_addr only supplies the port. Nil falls back
	// to node.probe_sink of the same meshd.
	ProbeSink *ProbeSinkConfig `json:"probe_sink,omitempty"`
}

// String redacts secret base paths, inline secrets, and peer URL paths.
func (a AuthorityConfig) String() string {
	return fmt.Sprintf("AuthorityConfig{listen=%s peers=%d api_paths=%d sub_paths=%d has_secrets=%t}",
		a.ListenAddr, len(a.Peers), len(a.APIPaths), len(a.SubPaths), a.Secrets != nil)
}

// GoString redacts like String.
func (a AuthorityConfig) GoString() string { return a.String() }

// LogValue redacts secret base paths, inline secrets, and peer URL paths.
func (a AuthorityConfig) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("listen_addr", a.ListenAddr),
		slog.String("public_sub_listen_addr", a.PublicSubListenAddr),
		slog.Any("peers", a.Peers),
		slog.Int("api_paths_count", len(a.APIPaths)),
		slog.Int("sub_paths_count", len(a.SubPaths)),
		slog.Uint64("secret_gen", a.SecretGen),
		slog.Bool("has_secrets", a.Secrets != nil),
	)
}

// AuthoritySecrets holds authority secret keys (hex-encoded 32-byte values)
// or paths to files containing them. Redacted in logs/strings.
type AuthoritySecrets struct {
	CredSecretHex       string `json:"cred_secret_hex,omitempty"`
	PrevCredSecretHex   string `json:"prev_cred_secret_hex,omitempty"`
	PseudoSecretHex     string `json:"pseudo_secret_hex,omitempty"`
	SubSecretHex        string `json:"sub_secret_hex,omitempty"`
	PrevSubSecretHex    string `json:"prev_sub_secret_hex,omitempty"`
	ExtsubSecretHex     string `json:"extsub_secret_hex,omitempty"`
	PrevExtsubSecretHex string `json:"prev_extsub_secret_hex,omitempty"`
	GRotatedAtUnixSec   uint64 `json:"g_rotated_at_unix,omitempty"`
	GGraceSec           uint64 `json:"g_grace_sec,omitempty"`
}

// String redacts all secret material.
func (s AuthoritySecrets) String() string { return "AuthoritySecrets{[redacted]}" }

// GoString redacts all secret material.
func (s AuthoritySecrets) GoString() string { return s.String() }

// LogValue redacts all secret material for slog.
func (s AuthoritySecrets) LogValue() slog.Value {
	return slog.StringValue("[redacted]")
}

// AuthorityPeer identifies a peer or upstream authority endpoint.
type AuthorityPeer struct {
	NodeID  string `json:"node_id,omitempty"`
	URL     string `json:"url"`
	SignKey string `json:"sign_key,omitempty"`
}

// String redacts any secret base path in URL.
func (p AuthorityPeer) String() string {
	return fmt.Sprintf("AuthorityPeer{node_id:%s url:%s sign_key:%s}", p.NodeID, RedactURL(p.URL), p.SignKey)
}

// GoString redacts any secret base path in URL.
func (p AuthorityPeer) GoString() string { return p.String() }

// LogValue redacts any secret base path in URL for slog.
func (p AuthorityPeer) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("node_id", p.NodeID),
		slog.String("url", RedactURL(p.URL)),
		slog.String("sign_key", p.SignKey),
	)
}

// NodeConfig configures the node role.
type NodeConfig struct {
	IsEntry      bool            `json:"is_entry,omitempty"`
	OverlayAddr  string          `json:"overlay_addr,omitempty"`
	Authorities  []AuthorityPeer `json:"authorities"`
	PollInterval Duration        `json:"poll_interval,omitempty"`
	PollJitter   Duration        `json:"poll_jitter,omitempty"`
	LogLevel     string          `json:"log_level,omitempty"`
	ProbeSink    ProbeSinkConfig `json:"probe_sink,omitempty"`
	// AllowPrivateEgress lets clients reach private destinations (RFC 1918,
	// RFC 6598, IPv6 ULA) through this node. Default false (issue #20).
	AllowPrivateEgress bool `json:"allow_private_egress,omitempty"`
	// Hy2Masquerade optionally configures the HTTP/3 response served to
	// unauthenticated probes on Hysteria2 inbounds. When omitted or disabled,
	// probes receive the engine's default 404.
	Hy2Masquerade *Hy2MasqueradeConfig `json:"hy2_masquerade,omitempty"`
	// LocalAddrs are more of the node's own addresses that clients must not
	// reach, e.g. a public address behind 1:1 NAT. meshd adds the host's
	// interface addresses and the node's overlay endpoint by itself.
	LocalAddrs []string `json:"local_addrs,omitempty"`
	// ExtBind4 and ExtBind6 are the fixed local addresses gateway seat
	// outbounds dial from (ADR-0032 §5: one egress address per seat).
	ExtBind4 string `json:"ext_bind4,omitempty"`
	ExtBind6 string `json:"ext_bind6,omitempty"`
	// ExtProbeTarget is the upstream HTTP probe target (ip:port answering
	// /generate_204) that clients' probes of gateway exits are sent to
	// through the provider. Empty: those probes fail and clients never
	// promote the exit.
	ExtProbeTarget string `json:"ext_probe_target,omitempty"`
}

// String redacts authority URL secret base paths.
func (n NodeConfig) String() string {
	return fmt.Sprintf("NodeConfig{is_entry=%t authorities=%d log_level=%s}",
		n.IsEntry, len(n.Authorities), n.LogLevel)
}

// GoString redacts like String.
func (n NodeConfig) GoString() string { return n.String() }

// LogValue redacts authority URL secret base paths.
func (n NodeConfig) LogValue() slog.Value {
	return slog.GroupValue(
		slog.Bool("is_entry", n.IsEntry),
		slog.String("overlay_addr", n.OverlayAddr),
		slog.Any("authorities", n.Authorities),
		slog.String("log_level", n.LogLevel),
	)
}

// Hy2MasqueradeConfig configures the optional HTTP/3 response served to
// unauthenticated probes on Hysteria2 inbounds.
type Hy2MasqueradeConfig struct {
	// Enabled turns masquerading on. It requires Dir: there is no built-in
	// page, because identical content on every node would identify them.
	Enabled bool `json:"enabled"`
	// Dir is an absolute path to a directory of static files with index.html.
	// Dotfiles, symlinks inside it and directory listings are not served.
	Dir string `json:"dir,omitempty"`
}

// ProbeSinkConfig configures the node's probe-sink HTTP endpoint.
type ProbeSinkConfig struct {
	Enabled    bool     `json:"enabled"`
	ListenAddr string   `json:"listen_addr,omitempty"`
	Port       uint16   `json:"port,omitempty"`
	Addrs      []string `json:"addrs,omitempty"`
	Paths      []string `json:"paths,omitempty"`
}

// Load reads, parses, applies defaults, and validates a JSON config file.
func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // operator-supplied config path
	if err != nil {
		return nil, fmt.Errorf("config: read %s: %w", path, err)
	}
	return Parse(raw)
}

// Parse unmarshals JSON config bytes, applies defaults, and validates.
func Parse(raw []byte) (*Config, error) {
	var cfg Config
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("config: parse json: %w", err)
	}
	cfg.ApplyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// ApplyDefaults fills unset optional defaults without overwriting explicit values.
func (c *Config) ApplyDefaults() {
	if c.LogLevel == "" {
		c.LogLevel = "info"
	}
	if c.Authority != nil {
		if c.Authority.SyncInterval == 0 {
			c.Authority.SyncInterval = Duration(DefaultSyncInterval)
		}
		if c.Authority.RequestTimeout == 0 {
			c.Authority.RequestTimeout = Duration(DefaultRequestTimeout)
		}
		if c.Authority.SyncOpsTimeout == 0 {
			c.Authority.SyncOpsTimeout = Duration(DefaultSyncOpsTimeout)
		}
		if c.Authority.BundleTTL == 0 {
			c.Authority.BundleTTL = Duration(DefaultBundleTTL)
		}
	}
	if c.Node != nil {
		if c.Node.PollInterval == 0 {
			c.Node.PollInterval = Duration(DefaultPollInterval)
		}
		if c.Node.PollJitter == 0 {
			c.Node.PollJitter = Duration(DefaultPollJitter)
			if c.Node.PollInterval.Duration() < DefaultPollJitter {
				c.Node.PollJitter = c.Node.PollInterval / 2
			}
		}
		// Default the embedded data-plane engine to "fatal" so per-connection
		// errors (e.g. client source IPs on handshake failures, destination
		// domains on dial failures) are never emitted unless explicitly enabled.
		if c.Node.LogLevel == "" {
			c.Node.LogLevel = "fatal"
		}
	}
}

// HasRole reports whether role is enabled in c.Roles.
func (c *Config) HasRole(role string) bool {
	return slices.Contains(c.Roles, role)
}

// NetworkIDHash decodes c.NetworkID into a 32-byte chain.Hash.
func (c *Config) NetworkIDHash() (chain.Hash, error) {
	return parseHash32(c.NetworkID)
}

// ResolveNetworkID resolves the network ID from c.NetworkID or c.NetworkIDFile.
// If c.NetworkIDFile is configured and does not exist yet (or is empty),
// it returns (zero, false, nil) so meshd can wait in pending bootstrap state.
func ResolveNetworkID(c *Config) (chain.Hash, bool, error) {
	if c.NetworkID != "" {
		h, err := parseHash32(c.NetworkID)
		if err != nil {
			return chain.Hash{}, false, err
		}
		return h, true, nil
	}
	if strings.TrimSpace(c.NetworkIDFile) == "" {
		return chain.Hash{}, false, errors.New("config: network_id or network_id_file is required")
	}
	raw, err := os.ReadFile(c.NetworkIDFile) //nolint:gosec // operator-supplied network_id_file path
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return chain.Hash{}, false, nil
		}
		return chain.Hash{}, false, fmt.Errorf("config: read network_id_file %s: %w", c.NetworkIDFile, err)
	}
	s := strings.TrimSpace(string(raw))
	if s == "" {
		return chain.Hash{}, false, nil
	}
	h, err := parseHash32(s)
	if err != nil {
		return chain.Hash{}, false, fmt.Errorf("config: network_id_file %s: %w", c.NetworkIDFile, err)
	}
	return h, true, nil
}

type secretsFileDoc struct {
	Version             uint8  `json:"version,omitempty"`
	NetworkID           string `json:"network_id,omitempty"`
	SecretGen           uint64 `json:"secret_gen,omitempty"`
	CredSecretHex       string `json:"cred_secret_hex,omitempty"`
	PrevCredSecretHex   string `json:"prev_cred_secret_hex,omitempty"`
	PseudoSecretHex     string `json:"pseudo_secret_hex,omitempty"`
	SubSecretHex        string `json:"sub_secret_hex,omitempty"`
	PrevSubSecretHex    string `json:"prev_sub_secret_hex,omitempty"`
	ExtsubSecretHex     string `json:"extsub_secret_hex,omitempty"`
	PrevExtsubSecretHex string `json:"prev_extsub_secret_hex,omitempty"`
	GRotatedAtUnixSec   uint64 `json:"g_rotated_at_unix,omitempty"`
	GGraceSec           uint64 `json:"g_grace_sec,omitempty"`
}

// LoadAuthoritySecretsFile reads a 0600 JSON secrets file exported by
// `meshctl authority secrets export` and validates its permissions, network_id,
// and hex secret fields.
func LoadAuthoritySecretsFile(path string, expectedNetID chain.Hash) (uint64, *AuthoritySecrets, error) {
	raw, err := privfile.Read(path)
	if err != nil {
		return 0, nil, fmt.Errorf("config: authority.secrets_file %w", err)
	}
	defer clear(raw)

	var doc secretsFileDoc
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		return 0, nil, fmt.Errorf("config: parse authority.secrets_file %s: %w", path, err)
	}
	if doc.Version != 0 && doc.Version != 1 {
		return 0, nil, fmt.Errorf("config: authority.secrets_file %s: unsupported version %d", path, doc.Version)
	}
	if doc.NetworkID != "" {
		nid, err := parseHash32(doc.NetworkID)
		if err != nil {
			return 0, nil, fmt.Errorf("config: authority.secrets_file %s network_id: %w", path, err)
		}
		if nid != expectedNetID {
			return 0, nil, fmt.Errorf("config: authority.secrets_file %s network_id mismatch", path)
		}
	}
	if doc.SecretGen > 1<<63-1 {
		return 0, nil, fmt.Errorf("config: authority.secrets_file %s secret_gen exceeds 2^63-1", path)
	}
	sec := &AuthoritySecrets{
		CredSecretHex:       doc.CredSecretHex,
		PrevCredSecretHex:   doc.PrevCredSecretHex,
		PseudoSecretHex:     doc.PseudoSecretHex,
		SubSecretHex:        doc.SubSecretHex,
		PrevSubSecretHex:    doc.PrevSubSecretHex,
		ExtsubSecretHex:     doc.ExtsubSecretHex,
		PrevExtsubSecretHex: doc.PrevExtsubSecretHex,
		GRotatedAtUnixSec:   doc.GRotatedAtUnixSec,
		GGraceSec:           doc.GGraceSec,
	}
	if err := sec.validate(); err != nil {
		return 0, nil, err
	}
	return doc.SecretGen, sec, nil
}

// Validate checks every structural, role, placement, and cryptographic format
// invariant on c.
func (c *Config) Validate() error {
	if len(c.Roles) == 0 {
		return errors.New("config: roles must include at least one of \"node\" or \"authority\"")
	}
	seenRoles := make(map[string]struct{}, len(c.Roles))
	for _, r := range c.Roles {
		switch r {
		case RoleNode, RoleAuthority:
		default:
			return fmt.Errorf("config: unknown role %q", r)
		}
		if _, dup := seenRoles[r]; dup {
			return fmt.Errorf("config: duplicate role %q", r)
		}
		seenRoles[r] = struct{}{}
	}
	if c.NetworkID != "" && c.NetworkIDFile != "" {
		return errors.New("config: network_id and network_id_file are mutually exclusive")
	}
	if c.NetworkID != "" {
		if _, err := parseHash32(c.NetworkID); err != nil {
			return fmt.Errorf("config: network_id: %w", err)
		}
	} else if strings.TrimSpace(c.NetworkIDFile) == "" {
		return errors.New("config: network_id or network_id_file is required")
	}
	if strings.TrimSpace(c.KeyDir) == "" {
		return errors.New("config: key_dir is required")
	}
	switch strings.ToLower(c.LogLevel) {
	case "debug", "info", "warn", "error":
	default:
		return fmt.Errorf("config: unknown log_level %q", c.LogLevel)
	}

	if c.HasRole(RoleAuthority) {
		if c.Authority == nil {
			return errors.New("config: authority section is required when role \"authority\" is enabled")
		}
		if err := c.Authority.validate(); err != nil {
			return err
		}
	}
	if c.HasRole(RoleNode) {
		if c.Node == nil {
			return errors.New("config: node section is required when role \"node\" is enabled")
		}
		if err := c.Node.validate(); err != nil {
			return err
		}
	}

	if _, err := c.Overlay.Compile(); err != nil {
		return err
	}

	// ADR-0031 §2.5: an authority co-located on a public entry node MUST bind
	// its control-plane listener only to loopback or the node's overlay address,
	// and MUST NOT expose a public subscription listener.
	if c.HasRole(RoleAuthority) && c.HasRole(RoleNode) && c.Node.IsEntry {
		host, _, err := net.SplitHostPort(c.Authority.ListenAddr)
		if err != nil {
			return fmt.Errorf("config: authority.listen_addr: %w", err)
		}
		if !isLoopbackOrOverlay(host, c.Node.OverlayAddr) {
			return fmt.Errorf("config: authority on an entry node must bind listen_addr to loopback or overlay_addr, got %q", host)
		}
		if c.Authority.PublicSubListenAddr != "" {
			return errors.New("config: authority on an entry node must not configure public_sub_listen_addr (ADR-0031 §2.5)")
		}
	}
	return nil
}

func (a *AuthorityConfig) validate() error {
	if _, _, err := validateHostPort(a.ListenAddr); err != nil {
		return fmt.Errorf("config: authority.listen_addr: %w", err)
	}
	if a.PublicSubListenAddr != "" {
		subHost, _, err := validateHostPort(a.PublicSubListenAddr)
		if err != nil {
			return fmt.Errorf("config: authority.public_sub_listen_addr: %w", err)
		}
		if a.PublicSubListenAddr == a.ListenAddr {
			return errors.New("config: authority.public_sub_listen_addr must differ from listen_addr")
		}
		if !isLoopbackHost(subHost) && (a.TLSCertPath == "" || a.TLSKeyPath == "") {
			return fmt.Errorf("config: authority.public_sub_listen_addr %q requires tls_cert_path and tls_key_path on a non-loopback address", a.PublicSubListenAddr)
		}
	}
	if (a.TLSCertPath != "") != (a.TLSKeyPath != "") {
		return errors.New("config: authority.tls_cert_path and tls_key_path must both be set or both empty")
	}
	if a.SyncInterval.Duration() <= 0 {
		return errors.New("config: authority.sync_interval must be > 0")
	}
	if a.RequestTimeout.Duration() <= 0 {
		return errors.New("config: authority.request_timeout must be > 0")
	}
	if a.SyncOpsTimeout.Duration() <= 0 {
		return errors.New("config: authority.sync_ops_timeout must be > 0")
	}
	if a.BundleTTL.Duration() <= 0 {
		return errors.New("config: authority.bundle_ttl must be > 0")
	}
	if a.ProbeSink != nil {
		if err := a.ProbeSink.validate(""); err != nil {
			return fmt.Errorf("config: authority.probe_sink: %w", err)
		}
	}
	if a.SecretGen > 1<<63-1 {
		return errors.New("config: authority.secret_gen exceeds 2^63-1")
	}
	if a.Secrets != nil && a.SecretsFile != "" {
		return errors.New("config: authority.secrets and authority.secrets_file are mutually exclusive")
	}
	if a.SecretsFile != "" && strings.TrimSpace(a.SecretsFile) == "" {
		return errors.New("config: authority.secrets_file cannot be whitespace")
	}
	if a.Secrets != nil {
		if err := a.Secrets.validate(); err != nil {
			return err
		}
	}
	if err := validateBasePathList("api_paths", a.APIPaths); err != nil {
		return err
	}
	if err := validateBasePathList("sub_paths", a.SubPaths); err != nil {
		return err
	}
	if err := validateDisjointBasePaths(a.APIPaths, a.SubPaths); err != nil {
		return err
	}
	if err := validatePairedBasePaths(a.APIPaths, a.SubPaths); err != nil {
		return err
	}
	if a.SiteDir != "" {
		if strings.TrimSpace(a.SiteDir) == "" {
			return errors.New("config: authority.site_dir cannot be whitespace")
		}
		if !filepath.IsAbs(a.SiteDir) {
			return errors.New("config: authority.site_dir must be an absolute path")
		}
	}
	for i, p := range a.Peers {
		if err := p.validate(); err != nil {
			return fmt.Errorf("config: authority.peers[%d]: %w", i, err)
		}
	}
	return nil
}

func (s *AuthoritySecrets) validate() error {
	for name, val := range map[string]string{
		"cred_secret_hex":        s.CredSecretHex,
		"prev_cred_secret_hex":   s.PrevCredSecretHex,
		"pseudo_secret_hex":      s.PseudoSecretHex,
		"sub_secret_hex":         s.SubSecretHex,
		"prev_sub_secret_hex":    s.PrevSubSecretHex,
		"extsub_secret_hex":      s.ExtsubSecretHex,
		"prev_extsub_secret_hex": s.PrevExtsubSecretHex,
	} {
		if val == "" {
			continue
		}
		if _, err := parseHash32(val); err != nil {
			return fmt.Errorf("config: authority.secrets.%s: %w", name, err)
		}
	}
	return nil
}

func (n *NodeConfig) validate() error {
	if n.Hy2Masquerade != nil {
		if err := n.Hy2Masquerade.validate(); err != nil {
			return err
		}
	}
	if n.OverlayAddr != "" {
		addr, err := netip.ParseAddr(n.OverlayAddr)
		if err != nil || addr.Is4In6() || addr.Zone() != "" {
			return fmt.Errorf("config: node.overlay_addr %q is invalid", n.OverlayAddr)
		}
	}
	if len(n.Authorities) == 0 {
		return errors.New("config: node.authorities must list at least one authority")
	}
	for i, a := range n.Authorities {
		if err := a.validate(); err != nil {
			return fmt.Errorf("config: node.authorities[%d]: %w", i, err)
		}
	}
	if n.PollInterval.Duration() <= 0 {
		return errors.New("config: node.poll_interval must be > 0")
	}
	if n.PollJitter.Duration() < 0 || n.PollJitter.Duration() > n.PollInterval.Duration() {
		return errors.New("config: node.poll_jitter must be in [0, poll_interval]")
	}
	switch strings.ToLower(n.LogLevel) {
	case "trace", "debug", "info", "warn", "error", "fatal", "panic":
	default:
		return fmt.Errorf("config: node.log_level %q is invalid", n.LogLevel)
	}
	for _, a := range n.LocalAddrs {
		addr, err := netip.ParseAddr(a)
		if err != nil || addr.Zone() != "" {
			return fmt.Errorf("config: node.local_addrs: invalid IP %q", a)
		}
	}
	for _, c := range []struct {
		name, v string
		v4      bool
	}{{"ext_bind4", n.ExtBind4, true}, {"ext_bind6", n.ExtBind6, false}} {
		if c.v == "" {
			continue
		}
		addr, err := netip.ParseAddr(c.v)
		if err != nil || addr.Zone() != "" || addr.Is4() != c.v4 {
			return fmt.Errorf("config: node.%s %q is invalid", c.name, c.v)
		}
	}
	if n.ExtProbeTarget != "" {
		if _, err := netip.ParseAddrPort(n.ExtProbeTarget); err != nil {
			return fmt.Errorf("config: node.ext_probe_target %q is invalid", n.ExtProbeTarget)
		}
	}
	return n.ProbeSink.validate(n.OverlayAddr)
}

// ExtOptions returns the parsed gateway seat options (validated).
func (n *NodeConfig) ExtOptions() (bind4, bind6 netip.Addr, probe netip.AddrPort) {
	bind4, _ = netip.ParseAddr(n.ExtBind4)
	bind6, _ = netip.ParseAddr(n.ExtBind6)
	probe, _ = netip.ParseAddrPort(n.ExtProbeTarget)
	return bind4, bind6, probe
}

func (m *Hy2MasqueradeConfig) validate() error {
	if !m.Enabled {
		if m.Dir != "" {
			return errors.New("config: node.hy2_masquerade: disabled hy2_masquerade must have no dir")
		}
		return nil
	}
	if m.Dir == "" {
		return errors.New("config: node.hy2_masquerade.dir is required when enabled")
	}
	if strings.TrimSpace(m.Dir) == "" {
		return errors.New("config: node.hy2_masquerade.dir cannot be whitespace")
	}
	if !filepath.IsAbs(m.Dir) {
		return errors.New("config: node.hy2_masquerade.dir must be an absolute path")
	}
	return nil
}

func (p *ProbeSinkConfig) validate(overlayAddr string) error {
	if !p.Enabled {
		if p.ListenAddr != "" || p.Port != 0 || len(p.Addrs) != 0 || len(p.Paths) != 0 {
			return errors.New("config: disabled probe_sink must have no settings")
		}
		return nil
	}
	if p.ListenAddr != "" {
		host, port, err := validateHostPort(p.ListenAddr)
		if err != nil {
			return fmt.Errorf("config: node.probe_sink.listen_addr: %w", err)
		}
		if !isLoopbackOrOverlay(host, overlayAddr) {
			return fmt.Errorf("config: probe_sink.listen_addr %q must be loopback or overlay_addr", host)
		}
		if p.Port != 0 && p.Port != port {
			return fmt.Errorf("config: probe_sink.port (%d) does not match listen_addr port (%d)", p.Port, port)
		}
	} else if p.Port == 0 {
		return errors.New("config: node.probe_sink.port or listen_addr must be set when enabled")
	}
	for _, a := range p.Addrs {
		addr, err := netip.ParseAddr(a)
		if err != nil || addr.Is4In6() || addr.Zone() != "" {
			return fmt.Errorf("config: probe_sink.addrs: invalid IP %q", a)
		}
		if !addr.IsLoopback() && a != overlayAddr {
			return fmt.Errorf("config: probe_sink.addrs: %q must be loopback or overlay_addr", a)
		}
	}
	allowed := node.DefaultProbePaths()
	for _, path := range p.Paths {
		if !slices.Contains(allowed, path) {
			return fmt.Errorf("config: probe_sink.paths: unknown path %q", path)
		}
	}
	return nil
}

func (p *AuthorityPeer) validate() error {
	if p.NodeID == "" && p.SignKey == "" {
		return errors.New("authority peer must pin node_id or sign_key")
	}
	var nodeID chain.Hash
	if p.NodeID != "" {
		var err error
		nodeID, err = parseHash32(p.NodeID)
		if err != nil {
			return fmt.Errorf("node_id: %w", err)
		}
	}
	var signKey chain.Hash
	if p.SignKey != "" {
		var err error
		signKey, err = parseHash32(p.SignKey)
		if err != nil {
			return fmt.Errorf("sign_key: %w", err)
		}
	}
	if p.NodeID != "" && p.SignKey != "" {
		derived, err := creds.NodeID(signKey[:])
		if err != nil {
			return fmt.Errorf("sign_key: %w", err)
		}
		if !bytes.Equal(derived, nodeID[:]) {
			return errors.New("authority peer node_id does not match sign_key")
		}
	}
	u, err := url.Parse(p.URL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return fmt.Errorf("url %q must be a valid https:// URL", RedactURL(p.URL))
	}
	return nil
}

func parseHash32(s string) (chain.Hash, error) {
	var h chain.Hash
	if len(s) != 64 {
		return h, errors.New("must be 64 lowercase hex characters")
	}
	for i := range s {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return h, errors.New("must be lowercase hex")
		}
	}
	if _, err := hex.Decode(h[:], []byte(s)); err != nil {
		return h, err
	}
	return h, nil
}

func validateHostPort(hp string) (string, uint16, error) {
	host, portStr, err := net.SplitHostPort(hp)
	if err != nil {
		return "", 0, err
	}
	p, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || p == 0 {
		return "", 0, fmt.Errorf("invalid port %q", portStr)
	}
	return host, uint16(p), nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.Unmap().IsLoopback()
}

func isLoopbackOrOverlay(host, overlayAddr string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	if addr.IsLoopback() {
		return true
	}
	if overlayAddr != "" {
		ov, err := netip.ParseAddr(overlayAddr)
		if err == nil && addr == ov {
			return true
		}
	}
	return false
}
