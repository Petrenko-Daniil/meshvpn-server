package engine

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"strings"
	"sync"
)

// extDNSServer is a minimal in-process UDP DNS server backed by
// Options.ExtResolver, used in tests to exercise dial-time hostname resolution
// and SSRF filtering without external network access.
type extDNSServer struct {
	pc       net.PacketConn
	addr     netip.AddrPort
	resolver func(ctx context.Context, host string) ([]netip.Addr, error)
	ctx      context.Context
	cancel   context.CancelFunc
	wg       sync.WaitGroup
}

func startExtDNSServer(resolver func(ctx context.Context, host string) ([]netip.Addr, error)) (*extDNSServer, error) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	ap := pc.LocalAddr().(*net.UDPAddr).AddrPort()
	ctx, cancel := context.WithCancel(context.Background())
	s := &extDNSServer{
		pc:       pc,
		addr:     ap,
		resolver: resolver,
		ctx:      ctx,
		cancel:   cancel,
	}
	s.wg.Add(1)
	go s.serve()
	return s, nil
}

func (s *extDNSServer) close() error {
	s.cancel()
	err := s.pc.Close()
	s.wg.Wait()
	return err
}

func (s *extDNSServer) serve() {
	defer s.wg.Done()
	buf := make([]byte, 1500)
	for {
		n, remote, err := s.pc.ReadFrom(buf)
		if err != nil {
			return
		}
		pkt := append([]byte(nil), buf[:n]...)
		go s.handle(pkt, remote)
	}
}

func (s *extDNSServer) handle(pkt []byte, remote net.Addr) {
	resp := s.buildResponse(pkt)
	if len(resp) > 0 {
		_, _ = s.pc.WriteTo(resp, remote)
	}
}

func (s *extDNSServer) buildResponse(pkt []byte) []byte {
	if len(pkt) < 12 {
		return nil
	}
	qdCount := binary.BigEndian.Uint16(pkt[4:6])
	if qdCount != 1 {
		return nil
	}
	name, qEnd, ok := parseDNSName(pkt, 12)
	if !ok || qEnd+4 > len(pkt) {
		return nil
	}
	qtype := binary.BigEndian.Uint16(pkt[qEnd : qEnd+2])
	qclass := binary.BigEndian.Uint16(pkt[qEnd+2 : qEnd+4])
	question := pkt[12 : qEnd+4]

	rd := pkt[2] & 0x01
	out := make([]byte, 12, 12+len(question)+64)
	copy(out[0:2], pkt[0:2])
	out[2] = 0x81 | rd // QR=1, AA=0, RD=rd
	out[3] = 0x80      // RA=1, RCODE=0
	binary.BigEndian.PutUint16(out[4:6], 1)
	out = append(out, question...)

	if qclass != 1 || (qtype != 1 && qtype != 28) {
		return out
	}

	addrs, err := s.resolver(s.ctx, name)
	if err != nil {
		out[3] = (out[3] & 0xf0) | 2 // SERVFAIL
		return out
	}

	var anCount uint16
	for _, a := range addrs {
		if !a.IsValid() {
			continue
		}
		a = a.Unmap()
		switch {
		case qtype == 1 && a.Is4():
			b := a.As4()
			out = appendDNSAnswer(out, 1, b[:])
			anCount++
		case qtype == 28 && a.Is6():
			b := a.As16()
			out = appendDNSAnswer(out, 28, b[:])
			anCount++
		}
	}
	binary.BigEndian.PutUint16(out[6:8], anCount)
	return out
}

func appendDNSAnswer(dst []byte, qtype uint16, rdata []byte) []byte {
	dst = append(dst, 0xC0, 0x0C) // pointer to question QNAME at offset 12
	dst = binary.BigEndian.AppendUint16(dst, qtype)
	dst = binary.BigEndian.AppendUint16(dst, 1) // IN
	dst = binary.BigEndian.AppendUint32(dst, 0) // TTL=0 (no caching)
	rdLen := min(len(rdata), 0xffff)
	dst = binary.BigEndian.AppendUint16(dst, uint16(rdLen)) //nolint:gosec // G115: bounded by 0xffff
	return append(dst, rdata[:rdLen]...)
}

func parseDNSName(pkt []byte, off int) (string, int, bool) {
	var labels []string
	for {
		if off >= len(pkt) {
			return "", 0, false
		}
		l := int(pkt[off])
		off++
		if l == 0 {
			return strings.Join(labels, "."), off, true
		}
		if l > 63 || off+l > len(pkt) {
			return "", 0, false
		}
		labels = append(labels, string(pkt[off:off+l]))
		off += l
	}
}
