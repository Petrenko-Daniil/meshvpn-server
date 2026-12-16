package authfetch

import (
	"meshvpn.local/core/extsub/parse"
)

// CoreParser adapts the pure parser core/extsub/parse to [Parser]. The
// result endpoints are mapped to extsub.ExternalEndpoint with
// Ref = dedup_key[0:16], sorted by Ref, one endpoint per Ref
// (spec/extsub/README.md §4.3).
type CoreParser struct {
	// EngineProtocols lists the protocols the engine runs; others are counted
	// in ParseResult.Unsupported. Nil means all.
	EngineProtocols []parse.Protocol
	// Limits overrides the parser limits. A zero MaxBodyBytes uses
	// parse.DefaultMaxDecodedBytes: an HTTP body reaches the parser already
	// capped on the wire by fetch.Raw and may have been gunzipped.
	Limits parse.Limits
}

// Parse implements [Parser]. Document-level failures (unknown format,
// limits) are returned as *parse.Error.
func (c CoreParser) Parse(body []byte, in ParseInput) (ParseResult, error) {
	lim := c.Limits
	if lim.MaxBodyBytes <= 0 {
		lim.MaxBodyBytes = parse.DefaultMaxDecodedBytes
	}
	r, err := parse.Parse(body, parse.Options{
		AllowInsecureTLS:  in.AllowInsecureTLS,
		ForbiddenPrefixes: in.Forbidden,
		EngineProtocols:   c.EngineProtocols,
		Limits:            lim,
	})
	if err != nil {
		return ParseResult{}, err
	}
	return ParseResult{
		Endpoints:      parse.ExternalEndpoints(r),
		SkippedInvalid: uint32(len(r.Errors)),      //nolint:gosec // G115: bounded by MaxEntries
		Unsupported:    uint32(len(r.Unsupported)), //nolint:gosec // G115: bounded by MaxEntries
		Truncated:      r.Truncated > 0,
		InsecureTLS:    r.Warnings&parse.WarnInsecureTLS != 0,
		// DeviceLimit and ObservedCapacity: spec/extsub defines no body-level
		// device-limit signal yet, so the parser never reports one.
	}, nil
}
