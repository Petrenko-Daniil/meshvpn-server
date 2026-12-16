// Package authfetch is the authority-side refresher of external
// subscriptions (ADR-0032 §12, §13; spec/extsub/README.md §3-5).
//
// One Fetcher runs on every authority. For each Resource of kind ext_sub
// exactly one authority contacts the provider (Responsible): the resource's
// fetcher_node, or the live authority with the lowest node_id; another
// authority takes over only when no fresh res/<id>/snap exists for
// max(2 × refresh, 30 min). The provider therefore sees one source IP and one
// stable synthetic device.
//
// A refresh opens Resource.source_sealed with extsub_secret[secret_gen],
// fetches the URL through the SSRF-safe server/extsub/fetch.Raw (private,
// loopback, link-local and metadata addresses blocked after resolution and on
// every redirect; body, redirect and time limits), honours ETag /
// If-None-Match, subscription-userinfo and profile-update-interval (clamped
// to 15 min..24 h, ±20 % jitter from the injected Rand), parses the body with
// an injected Parser, derives the snapshot health (active, degraded,
// quota_exhausted, expired, banned_suspected, dead_suspected) and stores the
// encrypted ExternalSubSnapshot under res/<id>/snap.
//
// The synthetic identity (x-hwid, x-device-* headers and User-Agent) is a
// pure function of (resource, source_gen) and of the operator's source
// payload: it never changes in response to errors, limits or bans.
//
// Time comes only from the injected Clock and randomness only from the
// injected Rand, so schedules are reproducible in tests.
package authfetch
