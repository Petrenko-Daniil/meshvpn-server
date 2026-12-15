// Package fetch implements a hardened HTTP/HTTPS subscription fetcher for
// third-party VPN feeds (MeshVPN issue #8).
//
// The package is intentionally independent of control-plane entity storage so
// it can be used by authorities, CLI tools, and tests while the external
// subscription ADRs are finalized.
//
// Security properties:
//   - HTTPS by default; plain http:// is permitted only when [Options.AllowHTTP]
//     is enabled and is always flagged on the resulting [Snapshot] as
//     [Snapshot.InsecureTransport] (with warning [WarningInsecureTransport]).
//     Redirects from https:// to http:// are unconditionally refused.
//   - Arbitrary TCP ports (1..65535) are supported.
//   - SSRF protection is enforced both on URL literals (including every
//     redirect target) and at dial time via a custom DialContext with IP
//     pinning and a [net.Dialer.Control] socket-level check. Loopback, RFC 1918
//     private, IPv6 ULA, link-local, CGNAT, multicast, unspecified, reserved,
//     and caller-configured [Options.ForbiddenPrefixes] addresses are blocked
//     unless [Options.AllowPrivate] is set for tests or lab environments.
//   - Hard caps on raw wire response size (default 2 MiB), decompressed body
//     size (default 4 MiB), redirects (default 3), connect timeout (default
//     5s), and total request timeout (default 15s).
//   - Provider metadata headers (subscription-userinfo,
//     profile-update-interval, profile-title, content-disposition, support-url,
//     profile-web-page-url) are parsed leniently without failing endpoint
//     import on malformed metadata.
//   - Subscription URLs are redacted to scheme + host before appearing in
//     returned errors or structured logs; endpoint credentials are never logged.
package fetch
