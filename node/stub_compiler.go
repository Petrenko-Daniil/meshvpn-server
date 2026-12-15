package node

import (
	"context"
	"encoding/hex"
	"fmt"
	"net/netip"

	"meshvpn.local/core/bundle"
	"meshvpn.local/core/creds"
	corenode "meshvpn.local/core/node"
)

// InboundTemplate configures one local inbound produced by StubCompiler until
// core/compile is integrated.
type InboundTemplate struct {
	Tag        string
	Transport  corenode.TransportKind
	ListenAddr netip.Addr
	ListenPort uint16
	Params     corenode.TransportParams
}

// StubCompiler implements Compiler for tests and pre-core/compile runs by
// deriving real per-slot credentials via core/creds from NodeSlots and K_N[g].
type StubCompiler struct {
	Inbounds  []InboundTemplate
	ProbeSink corenode.ProbeSink
}

// CompileNode builds a DesiredNode from verified.Bundle.NodeSlots and nodeKeys.
func (c *StubCompiler) CompileNode(_ context.Context, verified *bundle.Verified, nodeKeys map[uint64][bundle.NodeKeySize]byte, nowUnixSec int64) (CompileResult, error) {
	nodeIDHex := hex.EncodeToString(verified.Bundle.Audience.ID)
	d := corenode.DesiredNode{
		NodeID:       nodeIDHex,
		Generation:   verified.Bundle.Seq,
		BundleDigest: verified.BundleHash,
		ProbeSink:    c.ProbeSink,
	}

	var nextChange int64
	ns := verified.Bundle.NodeSlots

	for _, tmpl := range c.Inbounds {
		in := corenode.Inbound{
			Tag:        tmpl.Tag,
			Transport:  tmpl.Transport,
			ListenAddr: tmpl.ListenAddr,
			ListenPort: tmpl.ListenPort,
			Params:     tmpl.Params,
		}
		if ns != nil {
			proto, err := transportToCredProto(tmpl.Transport)
			if err != nil {
				return CompileResult{}, err
			}
			for _, sl := range ns.Slots {
				var uid [16]byte
				copy(uid[:], sl.UID)
				userKey := corenode.FormatUserKey(uid, sl.Slot)

				ws := creds.WindowState{
					Now:         nowUnixSec,
					Interval:    int64(sl.Interval),   //nolint:gosec // bounded <= 2^63-1
					SoftExpiry:  int64(sl.SoftExpiry), //nolint:gosec // bounded <= 2^63-1
					G:           ns.SecretGen,
					GRotatedAt:  int64(ns.GRotatedAt), //nolint:gosec // bounded <= 2^63-1
					GGrace:      int64(ns.GGrace),     //nolint:gosec // bounded <= 2^63-1
					C:           sl.CredGen,
					CChangedAt:  int64(sl.CChangedAt), //nolint:gosec // bounded <= 2^63-1
					CGrace:      int64(sl.CGrace),     //nolint:gosec // bounded <= 2^63-1
					CD:          sl.SlotGen,
					CDChangedAt: int64(sl.CdChangedAt), //nolint:gosec // bounded <= 2^63-1
					CDGrace:     int64(sl.CdGrace),     //nolint:gosec // bounded <= 2^63-1
				}
				wset, err := creds.InstalledSet(ws, proto)
				if err != nil {
					return CompileResult{}, err
				}
				if wset.HasNext && (nextChange == 0 || wset.NextChangeAt < nextChange) {
					nextChange = wset.NextChangeAt
				}

				var slotCreds []corenode.Credential
				for _, tup := range wset.Tuples {
					kn, ok := nodeKeys[tup.G]
					if !ok {
						continue
					}
					rawCred, err := creds.Cred(kn[:], uid[:], sl.Slot, tup.C, tup.CD, tup.S)
					if err != nil {
						return CompileResult{}, err
					}
					dc, err := creds.Derive(rawCred, proto, "")
					if err != nil {
						return CompileResult{}, err
					}
					switch tmpl.Transport {
					case corenode.RealityVision, corenode.XHTTP:
						slotCreds = append(slotCreds, corenode.Credential{UUID: dc.UUID})
					case corenode.Hysteria2:
						slotCreds = append(slotCreds, corenode.Credential{Password: dc.Password})
					case corenode.AmneziaWG:
						psk, err := creds.AWGPresharedKey(rawCred)
						if err != nil {
							return CompileResult{}, err
						}
						addrs := awgAddrsForGen(sl.AWG, tup.CD)
						if len(addrs) == 0 {
							continue
						}
						slotCreds = append(slotCreds, corenode.Credential{
							AWGPublicKey:    dc.PublicKey,
							AWGPresharedKey: psk,
							AllowedAddrs:    addrs,
						})
					}
				}
				if len(slotCreds) > 0 {
					in.Users = append(in.Users, corenode.User{Key: userKey, Creds: slotCreds})
				}
			}
		}
		d.Inbounds = append(d.Inbounds, in)
	}

	d.Canonicalize()
	return CompileResult{Desired: d, NextChangeUnix: nextChange}, nil
}

func transportToCredProto(t corenode.TransportKind) (creds.Protocol, error) {
	switch t {
	case corenode.RealityVision, corenode.XHTTP:
		return creds.VLESS, nil
	case corenode.Hysteria2:
		return creds.Hysteria2, nil
	case corenode.AmneziaWG:
		return creds.AWG, nil
	default:
		return "", fmt.Errorf("node: unsupported transport %q", t)
	}
}

func awgAddrsForGen(peers []bundle.NodeAwgPeer, cd uint64) []netip.Prefix {
	for _, p := range peers {
		if p.SlotGen != cd {
			continue
		}
		var out []netip.Prefix
		if len(p.IPv4) == 4 {
			var b [4]byte
			copy(b[:], p.IPv4)
			out = append(out, netip.PrefixFrom(netip.AddrFrom4(b), 32))
		}
		if len(p.IPv6) == 16 {
			var b [16]byte
			copy(b[:], p.IPv6)
			out = append(out, netip.PrefixFrom(netip.AddrFrom16(b), 128))
		}
		return out
	}
	return nil
}
