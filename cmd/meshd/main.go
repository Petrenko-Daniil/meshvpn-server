// meshd is the MeshVPN server daemon supporting authority and node roles.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	gosync "sync"
	"syscall"
	"time"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/compile"
	"meshvpn.local/core/env"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/sync"
	"meshvpn.local/engine/meshbox"
	"meshvpn.local/server/authority"
	"meshvpn.local/server/config"
	srvengine "meshvpn.local/server/engine"
	"meshvpn.local/server/extsub/authfetch"
	"meshvpn.local/server/extsub/fetch"
	"meshvpn.local/server/keys"
	srvnode "meshvpn.local/server/node"
	"meshvpn.local/server/storage"
)

// Build metadata injected via -ldflags.
var (
	Version = "dev"
	Commit  = "unknown"
)

func main() {
	os.Exit(dispatch(os.Args[1:], os.Stdout, os.Stderr))
}

func usage(w io.Writer) int {
	_, _ = fmt.Fprintf(w, `meshd (%s/%s)

usage:
  meshd init-keys --dir DIR [--authority] [--authority-url URL] [--force] [--json]
  meshd renew-hy2-cert --dir DIR [--force] [--json]
  meshd backup --config FILE ARCHIVE
  meshd restore --config FILE ARCHIVE
  meshd run --config FILE
  meshd version
`, runtime.GOOS, runtime.GOARCH)
	return 2
}

func dispatch(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		return usage(stderr)
	}
	switch args[0] {
	case "--version", "-version", "version":
		_, _ = fmt.Fprintf(stdout, "meshd %s (%s) %s/%s %s\n", Version, Commit, runtime.GOOS, runtime.GOARCH, runtime.Version())
		return 0
	case "-h", "--help", "help":
		usage(stdout)
		return 0
	case "init-keys":
		if err := cmdInitKeys(args[1:], stdout, stderr); err != nil {
			_, _ = fmt.Fprintf(stderr, "meshd init-keys: %v\n", err)
			return 1
		}
		return 0
	case "renew-hy2-cert":
		if err := cmdRenewHy2Cert(args[1:], stdout, stderr); err != nil {
			_, _ = fmt.Fprintf(stderr, "meshd renew-hy2-cert: %v\n", err)
			return 1
		}
		return 0
	case "backup":
		if err := cmdBackup(args[1:], stdout, stderr); err != nil {
			_, _ = fmt.Fprintf(stderr, "meshd backup: %v\n", err)
			return 1
		}
		return 0
	case "restore":
		if err := cmdRestore(args[1:], stdout, stderr); err != nil {
			_, _ = fmt.Fprintf(stderr, "meshd restore: %v\n", err)
			return 1
		}
		return 0
	case "run":
		if err := cmdRun(args[1:], stderr); err != nil {
			_, _ = fmt.Fprintf(stderr, "meshd run: %v\n", err)
			return 1
		}
		return 0
	default:
		return usage(stderr)
	}
}

type initKeysOutput struct {
	*keys.PublicInfo
	APIPath      string `json:"api_path,omitempty"`
	SubPath      string `json:"sub_path,omitempty"`
	AuthorityURL string `json:"authority_url,omitempty"`
	SubURL       string `json:"sub_url,omitempty"`
}

func generateAuthorityPaths(rnd io.Reader) (apiPath, subPath string, err error) {
	apiPath, err = config.GenerateSecretBasePath(rnd)
	if err != nil {
		return "", "", err
	}
	for range 8 {
		subPath, err = config.GenerateSecretBasePath(rnd)
		if err != nil {
			return "", "", err
		}
		if subPath != apiPath {
			return apiPath, subPath, nil
		}
	}
	return "", "", errors.New("failed to generate distinct authority secret base paths")
}

func cmdInitKeys(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("init-keys", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", "", "directory to store generated keys")
	withAuth := fs.Bool("authority", false, "also generate authority issuer key and secret base paths")
	authURL := fs.String("authority-url", "", "optional https://host[:port] base URL to print full authority and subscription URLs")
	force := fs.Bool("force", false, "overwrite existing keys")
	jsonOut := fs.Bool("json", false, "print public key metadata (and generated authority paths) as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*dir) == "" || fs.NArg() != 0 {
		return errors.New("need --dir DIR")
	}
	if *authURL != "" {
		if !*withAuth {
			return errors.New("--authority-url requires --authority")
		}
		u, err := url.Parse(strings.TrimSpace(*authURL))
		if err != nil || u.Scheme != "https" || u.Host == "" {
			return errors.New("invalid --authority-url: expected https://host[:port]")
		}
	}
	info, err := keys.InitKeys(*dir, keys.InitOptions{
		WithAuthority: *withAuth,
		Force:         *force,
		Rand:          rand.Reader,
	})
	if err != nil {
		return err
	}
	out := initKeysOutput{PublicInfo: info}
	if *withAuth {
		apiPath, subPath, err := generateAuthorityPaths(rand.Reader)
		if err != nil {
			return err
		}
		out.APIPath = apiPath
		out.SubPath = subPath
		if *authURL != "" {
			base := strings.TrimRight(strings.TrimSpace(*authURL), "/")
			if fullAPI, err := config.JoinAuthorityURL(base, apiPath); err == nil {
				out.AuthorityURL = fullAPI
			}
			if fullSub, err := config.JoinAuthorityURL(base, subPath+sync.PathGetSubscription); err == nil {
				out.SubURL = fullSub
			}
		}
	}
	if *jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(out)
	}
	_, _ = fmt.Fprintf(stdout, "node_id=%s\nsign_key=%s\nbox_key=%s\n", info.NodeID, info.SignKey, info.BoxKey)
	if info.IssuerKey != "" {
		_, _ = fmt.Fprintf(stdout, "issuer_key_id=%s\nissuer_key=%s\n", info.IssuerKeyID, info.IssuerKey)
	}
	if out.APIPath != "" {
		_, _ = fmt.Fprintf(stdout, "api_path=%s\nsub_path=%s\n", out.APIPath, out.SubPath)
	}
	if out.AuthorityURL != "" {
		_, _ = fmt.Fprintf(stdout, "authority_url=%s\nsub_url=%s\n", out.AuthorityURL, out.SubURL)
	}
	_, _ = fmt.Fprintf(stdout, "reality_public=%s\nawg_public=%s\noverlay_public=%s\nhy2_cert_sha256=%s\nhy2_public_key=%s\nhy2_spki_sha256=%s\n",
		info.RealityPublic, info.AWGPublic, info.OverlayPublic, info.Hy2CertSHA256, info.Hy2PublicKey, info.Hy2SPKISHA256)
	return nil
}

// cmdRenewHy2Cert re-issues hy2.crt with a neutral per-install DNS
// subjectAltName for key directories created before SANs were added (issue #21)
// or carrying a legacy project-specific name (issue #28). The key and SPKI pin
// are kept; the printed hy2_cert_sha256 must be put into the node record.
func cmdRenewHy2Cert(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("renew-hy2-cert", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", "", "key directory")
	force := fs.Bool("force", false, "re-issue even if the certificate already has SANs")
	jsonOut := fs.Bool("json", false, "print the result as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*dir) == "" || fs.NArg() != 0 {
		return errors.New("need --dir DIR")
	}
	info, err := keys.RenewHy2Cert(*dir, rand.Reader, time.Now(), *force)
	if err != nil {
		return err
	}
	if *jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(info)
	}
	_, _ = fmt.Fprintf(stdout, "renewed=%t\nhy2_cert_sha256=%s\nhy2_public_key=%s\nhy2_spki_sha256=%s\n",
		info.Renewed, info.Hy2CertSHA256, info.Hy2PublicKey, info.Hy2SPKISHA256)
	return nil
}

func cmdRun(args []string, stderr io.Writer) error {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "path to meshd JSON config file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*cfgPath) == "" || fs.NArg() != 0 {
		return errors.New("need --config FILE")
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	log := newLogger(stderr, cfg.LogLevel)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	hupCtx, hupCancel := context.WithCancel(ctx)
	hupCh := make(chan os.Signal, 1)
	signal.Notify(hupCh, syscall.SIGHUP)
	var hupWG gosync.WaitGroup
	hupWG.Add(1)
	go func() {
		defer hupWG.Done()
		handleReloadSignal(hupCtx, hupCh, log)
	}()
	defer func() {
		signal.Stop(hupCh)
		hupCancel()
		stop()
		hupWG.Wait()
	}()
	return runDaemonWithOptions(ctx, cfg, stderr, daemonOptions{
		netIDPoll: time.Second,
		log:       log,
	})
}

// handleReloadSignal catches SIGHUP so the default OS disposition does not
// terminate meshd; TLS certificates already hot-reload when files change.
func handleReloadSignal(ctx context.Context, hup <-chan os.Signal, log *slog.Logger) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-hup:
			if log != nil {
				log.Info("SIGHUP received; ignoring (config reload requires restart; TLS certs auto-reload)")
			}
		}
	}
}

const defaultExtsubTick = 30 * time.Second

type daemonOptions struct {
	netIDPoll   time.Duration
	extsubTick  time.Duration
	extsubFetch fetch.Options
	onAuthority func(*authority.Server)
	log         *slog.Logger
}

func runDaemon(ctx context.Context, cfg *config.Config, stderr io.Writer) error {
	return runDaemonWithOptions(ctx, cfg, stderr, daemonOptions{netIDPoll: time.Second})
}

func runDaemonWithPoll(ctx context.Context, cfg *config.Config, stderr io.Writer, netIDPoll time.Duration) error {
	return runDaemonWithOptions(ctx, cfg, stderr, daemonOptions{netIDPoll: netIDPoll})
}

func runDaemonWithOptions(ctx context.Context, cfg *config.Config, stderr io.Writer, opts daemonOptions) error {
	log := opts.log
	if log == nil {
		log = newLogger(stderr, cfg.LogLevel)
	}
	ks, err := keys.LoadKeys(cfg.KeyDir)
	if err != nil {
		return err
	}
	defer ks.Close()
	if !ks.Hy2CertHasSANs {
		log.Warn("hy2.crt has no subjectAltName; Hysteria2 clients that verify the server name reject it; run meshd renew-hy2-cert and update the node's hy2 cert SHA-256")
	} else if ks.Hy2CertLegacyName {
		log.Warn("hy2.crt carries a legacy project-specific name; run meshd renew-hy2-cert and update the node's hy2 cert SHA-256")
	}

	if cfg.HasRole(config.RoleAuthority) && ks.IssuerKey == nil {
		return errors.New("authority role requires issuer.key (run meshd init-keys --authority)")
	}

	netID, ready, err := waitForNetworkID(ctx, cfg, opts.netIDPoll, log)
	if err != nil {
		return err
	}
	if !ready {
		return nil
	}
	clk := realClock{}
	rnd := realRand{}

	overlay, err := cfg.Overlay.Compile()
	if err != nil {
		return err
	}

	var authSrv *authority.Server
	if cfg.HasRole(config.RoleAuthority) {
		var store sync.Store
		var authDir string
		if cfg.DataDir != "" {
			authDir = filepath.Join(cfg.DataDir, "authority")
			dbPath := filepath.Join(authDir, "state.db")
			st, err := storage.Open(dbPath)
			if err != nil {
				return err
			}
			defer func() { _ = st.Close() }()
			if err := importLegacyDirStorage(authDir, st); err != nil {
				return err
			}
			ms, err := sync.OpenStorageStore(st)
			if err != nil {
				return fmt.Errorf("authority: load state from %s (%w); refusing to overwrite — preserve the file and restore from a verified backup", dbPath, err)
			}
			if err := st.Err(); err != nil {
				return fmt.Errorf("authority: read state from %s (%w); refusing to overwrite — preserve the file and restore from a verified backup", dbPath, err)
			}
			store = ms
		} else {
			store = sync.NewMemStore()
		}
		secGen := cfg.Authority.SecretGen
		secCfg := cfg.Authority.Secrets
		if cfg.Authority.SecretsFile != "" {
			fileGen, fileSec, err := config.LoadAuthoritySecretsFile(cfg.Authority.SecretsFile, netID)
			if err != nil {
				return err
			}
			if secGen != 0 && fileGen != 0 && secGen != fileGen {
				return fmt.Errorf("authority secret_gen (%d) conflicts with secrets_file secret_gen (%d)", secGen, fileGen)
			}
			if secGen == 0 {
				secGen = fileGen
			}
			secCfg = fileSec
		}
		sec, err := secretsFromConfig(secGen, secCfg)
		if err != nil {
			return err
		}
		compiler := &authority.DefaultCompiler{
			Rand:      rnd,
			Overlay:   overlay,
			ProbeSink: issuedProbeSink(cfg),
		}
		var (
			snapStore    authfetch.Store
			fetchNotify  chan struct{}
			onOpAccepted func()
		)
		if sec.HasExtsubSecret {
			if cfg.DataDir != "" {
				fs, err := authfetch.OpenFileStore(filepath.Join(cfg.DataDir, "extsub"), wallTimeClock{})
				if err != nil {
					return err
				}
				snapStore = fs
			} else {
				snapStore = authfetch.NewMemStore(wallTimeClock{})
			}
			fetchNotify = make(chan struct{}, 1)
			onOpAccepted = func() {
				select {
				case fetchNotify <- struct{}{}:
				default:
				}
			}
		}
		authSrv, err = authority.NewServer(authority.ServerConfig{
			Compiler:            compiler,
			NetworkID:           netID,
			AuthorityID:         ks.NodeID,
			SignKey:             ks.SignKey,
			IssuerKey:           *ks.IssuerKey,
			ListenAddr:          cfg.Authority.ListenAddr,
			PublicSubListenAddr: cfg.Authority.PublicSubListenAddr,
			PublicTLSCertPath:   cfg.Authority.TLSCertPath,
			PublicTLSKeyPath:    cfg.Authority.TLSKeyPath,
			APIPaths:            cfg.Authority.APIPaths,
			SubPaths:            cfg.Authority.SubPaths,
			SiteDir:             cfg.Authority.SiteDir,
			Peers:               cfg.Authority.Peers,
			SyncInterval:        cfg.Authority.SyncInterval.Duration(),
			RequestTimeout:      cfg.Authority.RequestTimeout.Duration(),
			SyncOpsTimeout:      cfg.Authority.SyncOpsTimeout.Duration(),
			BundleTTL:           cfg.Authority.BundleTTL.Duration(),
			Store:               store,
			Clock:               clk,
			Rand:                rnd,
			Secrets:             sec,
			DataDir:             authDir,
			Logger:              log.With("role", "authority"),
			OnOpAccepted:        onOpAccepted,
		})
		if err != nil {
			return err
		}
		var fetcher *authfetch.Fetcher
		if sec.HasExtsubSecret {
			extSecrets := authfetch.SecretsFunc(authSrv.ExtsubSecret)
			compiler.Snapshots = authority.StoreSnapshots{
				Store:     snapStore,
				Secrets:   extSecrets,
				NetworkID: netID[:],
			}
			fetcher, err = authfetch.New(authfetch.Config{
				Self:         ks.NodeID[:],
				NetworkID:    netID[:],
				Clock:        wallTimeClock{},
				Rand:         rand.Reader,
				Store:        snapStore,
				Secrets:      extSecrets,
				Parser:       authfetch.CoreParser{},
				FetchOptions: opts.extsubFetch,
				Logger:       log.With("role", "extsub"),
			})
			if err != nil {
				return err
			}
		}
		if err := authSrv.Start(ctx); err != nil {
			return err
		}
		log.Info("authority started", "listen", authSrv.Addr())
		defer func() { _ = authSrv.Close() }()
		if fetcher != nil {
			fetchCtx, fetchCancel := context.WithCancel(ctx)
			var fetchWG gosync.WaitGroup
			fetchWG.Add(1)
			go func() {
				defer fetchWG.Done()
				runExtsubFetchLoop(fetchCtx, fetcher, authSrv, store, clk, ks.NodeID[:], fetchNotify, opts.extsubTick)
			}()
			defer func() {
				fetchCancel()
				fetchWG.Wait()
			}()
		}
		if opts.onAuthority != nil {
			opts.onAuthority(authSrv)
		}
	}

	var nodeDaemon *srvnode.Daemon
	if cfg.HasRole(config.RoleNode) {
		mbSrv, err := meshbox.NewServer(meshbox.ServerConfig{LogLevel: cfg.Node.LogLevel})
		if err != nil {
			return err
		}
		extBind4, extBind6, extProbe := cfg.Node.ExtOptions()
		var hy2MasqEnabled bool
		var hy2MasqDir string
		if cfg.Node.Hy2Masquerade != nil {
			hy2MasqEnabled = cfg.Node.Hy2Masquerade.Enabled
			hy2MasqDir = cfg.Node.Hy2Masquerade.Dir
		}
		eng, err := srvengine.NewAdapterWithOptions(mbSrv, ks, srvengine.Options{
			ExtBind4:             extBind4,
			ExtBind6:             extBind6,
			ExtProbeTarget:       extProbe,
			LogLevel:             cfg.Node.LogLevel,
			ProbeSinkTarget:      probeSinkTarget(cfg.Node.ProbeSink),
			AllowPrivateEgress:   cfg.Node.AllowPrivateEgress,
			Hy2MasqueradeEnabled: hy2MasqEnabled,
			Hy2MasqueradeDir:     hy2MasqDir,
			Logger:               log.With("role", "node"),
			LocalAddrs:           nodeLocalAddrs(cfg.Node, overlay, ks.NodeID[:], hostAddrs()),
		})
		if err != nil {
			_ = mbSrv.Close()
			return err
		}
		var ovPtr *netip.Addr
		if cfg.Node.OverlayAddr != "" {
			a, err := netip.ParseAddr(cfg.Node.OverlayAddr)
			if err != nil {
				_ = eng.Close()
				return err
			}
			ovPtr = &a
		}
		var stateDir string
		if cfg.DataDir != "" {
			stateDir = filepath.Join(cfg.DataDir, "node")
		}
		nodeDaemon, err = srvnode.NewDaemon(srvnode.Config{
			NetworkID:    netID,
			NodeID:       ks.NodeID,
			SignKey:      ks.SignKey,
			BoxKey:       ks.BoxKey,
			Authorities:  cfg.Node.Authorities,
			PollInterval: cfg.Node.PollInterval.Duration(),
			PollJitter:   cfg.Node.PollJitter.Duration(),
			OverlayAddr:  ovPtr,
			ProbeSink:    cfg.Node.ProbeSink,
			StateDir:     stateDir,
			Engine:       eng,
			Compiler:     &srvnode.DefaultCompiler{Overlay: overlay, ProbeSink: probeSinkFromConfig(cfg.Node.ProbeSink)},
			Clock:        clk,
			Rand:         rnd,
			Logger:       log.With("role", "node"),
		})
		if err != nil {
			_ = eng.Close()
			return err
		}
		defer func() { _ = nodeDaemon.Close() }()

		errCh := make(chan error, 1)
		go func() {
			errCh <- nodeDaemon.Run(ctx)
		}()
		select {
		case <-ctx.Done():
			if err := <-errCh; err != nil && !errors.Is(err, context.Canceled) {
				return err
			}
			return nil
		case err := <-errCh:
			return err
		}
	}

	<-ctx.Done()
	return nil
}

func waitForNetworkID(ctx context.Context, cfg *config.Config, pollInterval time.Duration, log *slog.Logger) (chain.Hash, bool, error) {
	netID, ready, err := config.ResolveNetworkID(cfg)
	if err != nil || ready {
		return netID, ready, err
	}
	log.Info("waiting for network_id", "path", cfg.NetworkIDFile)
	if pollInterval <= 0 {
		pollInterval = time.Second
	}
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return chain.Hash{}, false, nil
		case <-ticker.C:
			netID, ready, err = config.ResolveNetworkID(cfg)
			if err != nil || ready {
				return netID, ready, err
			}
		}
	}
}

// probeSinkTarget is the local probe-sink listener the engine redirects
// probe-sink connections to: listen_addr when it is a loopback ip:port.
func probeSinkTarget(cfg config.ProbeSinkConfig) netip.AddrPort {
	if !cfg.Enabled {
		return netip.AddrPort{}
	}
	ap, err := netip.ParseAddrPort(cfg.ListenAddr)
	if err != nil || !ap.Addr().IsLoopback() || ap.Port() == 0 {
		return netip.AddrPort{}
	}
	return ap
}

// hostAddrs returns the addresses of the host's interfaces, read once at
// startup.
func hostAddrs() []netip.Addr {
	ifAddrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	var out []netip.Addr
	for _, a := range ifAddrs {
		if ipn, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(ipn.IP); ok {
				out = append(out, ip.Unmap())
			}
		}
	}
	return out
}

// nodeLocalAddrs returns the node's own addresses that clients must not
// reach through it (issue #20): the host's interface addresses, the
// configured node.local_addrs and the node's overlay endpoint, which is
// usually its public address.
func nodeLocalAddrs(cfg *config.NodeConfig, ov *compile.Overlay, nodeID []byte, host []netip.Addr) []netip.Addr {
	out := make([]netip.Addr, 0, len(host))
	for _, a := range host {
		out = append(out, a.Unmap())
	}
	if cfg != nil {
		for _, s := range cfg.LocalAddrs {
			if a, err := netip.ParseAddr(s); err == nil {
				out = append(out, a.Unmap())
			}
		}
	}
	if ov != nil {
		for _, n := range ov.Nodes {
			if bytes.Equal(n.ID, nodeID) && n.Endpoint.IsValid() {
				out = append(out, n.Endpoint.Addr().Unmap())
			}
		}
	}
	slices.SortFunc(out, func(a, b netip.Addr) int { return a.Compare(b) })
	return slices.Compact(out)
}

// issuedProbeSink is the probe-sink convention the authority issues to
// clients: authority.probe_sink, else node.probe_sink of this meshd (issue
// #22: without it clients have no probe target).
func issuedProbeSink(cfg *config.Config) *bundle.ProbeSink {
	if cfg.Authority != nil && cfg.Authority.ProbeSink != nil {
		return probeSinkFromConfig(*cfg.Authority.ProbeSink)
	}
	if cfg.Node != nil {
		return probeSinkFromConfig(cfg.Node.ProbeSink)
	}
	return nil
}

func probeSinkFromConfig(cfg config.ProbeSinkConfig) *bundle.ProbeSink {
	if !cfg.Enabled {
		return nil
	}
	port := cfg.Port
	if port == 0 {
		if ap, err := netip.ParseAddrPort(cfg.ListenAddr); err == nil {
			port = ap.Port()
		}
	}
	if port == 0 {
		return nil
	}
	ps := &bundle.ProbeSink{
		Port:  port,
		Paths: cfg.Paths,
	}
	if len(cfg.Addrs) > 0 {
		if a, err := netip.ParseAddr(cfg.Addrs[0]); err == nil && a.IsLoopback() {
			ps.Address = a.AsSlice()
		}
	}
	return ps
}

func secretsFromConfig(gen uint64, cfg *config.AuthoritySecrets) (authority.SecretsSnapshot, error) {
	var out authority.SecretsSnapshot
	out.SecretGen = gen
	if cfg == nil {
		return out, nil
	}
	out.GRotatedAtUnix = cfg.GRotatedAtUnixSec
	out.GGraceSec = cfg.GGraceSec
	if cfg.CredSecretHex != "" {
		b, err := hex.DecodeString(cfg.CredSecretHex)
		if err != nil || len(b) != 32 {
			return out, errors.New("invalid cred_secret_hex")
		}
		copy(out.CredSecret[:], b)
		out.HasCredSecret = true
		keys.Zeroize(b)
	}
	if cfg.PrevCredSecretHex != "" {
		b, err := hex.DecodeString(cfg.PrevCredSecretHex)
		if err != nil || len(b) != 32 {
			return out, errors.New("invalid prev_cred_secret_hex")
		}
		var prev [32]byte
		copy(prev[:], b)
		out.PrevCredSecret = &prev
		keys.Zeroize(b)
	}
	if cfg.PseudoSecretHex != "" {
		b, err := hex.DecodeString(cfg.PseudoSecretHex)
		if err != nil || len(b) != 32 {
			return out, errors.New("invalid pseudo_secret_hex")
		}
		copy(out.PseudoSecret[:], b)
		out.HasPseudoSecret = true
		keys.Zeroize(b)
	}
	if cfg.SubSecretHex != "" {
		b, err := hex.DecodeString(cfg.SubSecretHex)
		if err != nil || len(b) != 32 {
			return out, errors.New("invalid sub_secret_hex")
		}
		copy(out.SubSecret[:], b)
		out.HasSubSecret = true
		keys.Zeroize(b)
	}
	if cfg.PrevSubSecretHex != "" {
		b, err := hex.DecodeString(cfg.PrevSubSecretHex)
		if err != nil || len(b) != 32 {
			return out, errors.New("invalid prev_sub_secret_hex")
		}
		var prev [32]byte
		copy(prev[:], b)
		out.PrevSubSecret = &prev
		keys.Zeroize(b)
	}
	if cfg.ExtsubSecretHex != "" {
		b, err := hex.DecodeString(cfg.ExtsubSecretHex)
		if err != nil || len(b) != 32 {
			return out, errors.New("invalid extsub_secret_hex")
		}
		copy(out.ExtsubSecret[:], b)
		out.HasExtsubSecret = true
		keys.Zeroize(b)
	}
	if cfg.PrevExtsubSecretHex != "" {
		b, err := hex.DecodeString(cfg.PrevExtsubSecretHex)
		if err != nil || len(b) != 32 {
			return out, errors.New("invalid prev_extsub_secret_hex")
		}
		var prev [32]byte
		copy(prev[:], b)
		out.PrevExtsubSecret = &prev
		keys.Zeroize(b)
	}
	return out, nil
}

type wallTimeClock struct{}

func (wallTimeClock) Now() time.Time { return time.Now() }

var extsubNotifyDebounce = 200 * time.Millisecond

func runExtsubFetchLoop(
	ctx context.Context,
	fetcher *authfetch.Fetcher,
	authSrv *authority.Server,
	store sync.Store,
	clk env.Clock,
	selfID []byte,
	notify <-chan struct{},
	tickInterval time.Duration,
) {
	if tickInterval <= 0 {
		tickInterval = defaultExtsubTick
	}
	// Single-authority scope until State Gossip exists (ADR-0032 §13).
	live := [][]byte{bytes.Clone(selfID)}
	lastHealth := make(map[string]uint8)

	tick := func() {
		ost, err := store.OplogStateSnapshot(hlc.New(clk.Now(), 0))
		if err != nil || ost == nil {
			return
		}
		fetcher.SetOverlay(authfetch.OverlayPrefixesFromState(ost))
		resources := authfetch.ResourcesFromState(ost)
		if len(resources) == 0 {
			if len(lastHealth) > 0 {
				clear(lastHealth)
			}
			return
		}
		activeIDs := make(map[string]struct{}, len(resources))
		for _, res := range resources {
			activeIDs[string(res.ID)] = struct{}{}
		}
		for k := range lastHealth {
			if _, ok := activeIDs[k]; !ok {
				delete(lastHealth, k)
			}
		}
		results := fetcher.Tick(ctx, resources, live)
		invalidate := false
		for _, r := range results {
			if r.Snapshot == nil {
				continue
			}
			key := string(r.Snapshot.ResourceID)
			prev, seen := lastHealth[key]
			if !seen || prev != r.Health || r.Changed {
				invalidate = true
			}
			lastHealth[key] = r.Health
		}
		if invalidate && authSrv != nil {
			authSrv.InvalidateBundles()
		}
	}

	tick()
	if ctx.Err() != nil {
		return
	}
	ticker := time.NewTicker(tickInterval)
	defer ticker.Stop()

	var (
		debounceTimer *time.Timer
		debounceCh    <-chan time.Time
	)
	stopDebounce := func() {
		if debounceTimer != nil {
			if !debounceTimer.Stop() {
				select {
				case <-debounceTimer.C:
				default:
				}
			}
			debounceTimer = nil
			debounceCh = nil
		}
	}
	defer stopDebounce()

	for {
		select {
		case <-ctx.Done():
			return
		case <-notify:
			if debounceTimer == nil {
				d := extsubNotifyDebounce
				if d <= 0 {
					tick()
					continue
				}
				debounceTimer = time.NewTimer(d)
				debounceCh = debounceTimer.C
			}
		case <-debounceCh:
			debounceTimer = nil
			debounceCh = nil
			tick()
		case <-ticker.C:
			stopDebounce()
			tick()
		}
	}
}

func newLogger(w io.Writer, level string) *slog.Logger {
	var lvl slog.Level
	switch strings.ToLower(level) {
	case "debug":
		lvl = slog.LevelDebug
	case "warn":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		lvl = slog.LevelInfo
	}
	return slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: lvl}))
}

type realClock struct{}

func (realClock) Now() int64 { return time.Now().UnixMilli() }
func (realClock) AfterFunc(delay int64, f func()) env.Timer {
	return time.AfterFunc(time.Duration(delay)*time.Millisecond, f)
}

type realRand struct{}

func (realRand) Uint64() uint64 {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return uint64(b[0]) | uint64(b[1])<<8 | uint64(b[2])<<16 | uint64(b[3])<<24 |
		uint64(b[4])<<32 | uint64(b[5])<<40 | uint64(b[6])<<48 | uint64(b[7])<<56
}
func (r realRand) IntN(n int) int {
	if n <= 0 {
		panic("IntN: non-positive n")
	}
	return int(r.Uint64() % uint64(n)) //nolint:gosec // n > 0 checked above
}
func (realRand) Read(p []byte) (int, error) { return rand.Read(p) }
