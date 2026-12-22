package authfetch

import (
	"bytes"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"
)

type contractFixedClock struct{ t time.Time }

func (c contractFixedClock) Now() time.Time { return c.t }

func TestContractMemStoreIsolatesValues(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
	s := NewMemStore(contractFixedClock{t: at})

	if _, _, ok := s.Get(""); ok {
		t.Fatal("empty key must never be found")
	}
	if err := s.Put("", []byte("x")); err == nil {
		t.Fatal("Put with empty key accepted")
	}

	in := []byte("payload")
	if err := s.Put("res", in); err != nil {
		t.Fatal(err)
	}
	in[0] = 'X' // caller mutation after Put must not leak into the store
	got, version, ok := s.Get("res")
	if !ok || string(got) != "payload" {
		t.Fatalf("Get = %q, %v", got, ok)
	}
	if !version.Equal(at) {
		t.Fatalf("version = %v, want clock time %v", version, at)
	}
	got[0] = 'Y' // mutation of the returned slice must not leak back either
	again, _, _ := s.Get("res")
	if string(again) != "payload" {
		t.Fatalf("store aliased its value: %q", again)
	}
}

func TestContractMemStoreNilClockDefaultsToWallTime(t *testing.T) {
	t.Parallel()
	s := NewMemStore(nil)
	before := time.Now().Add(-time.Second)
	if err := s.Put("k", []byte("v")); err != nil {
		t.Fatal(err)
	}
	_, version, ok := s.Get("k")
	if !ok || version.Before(before) || version.Location() != time.UTC {
		t.Fatalf("nil clock: version=%v ok=%v", version, ok)
	}
}

func TestContractSecretsFuncAdapter(t *testing.T) {
	t.Parallel()
	var sawGen uint64
	f := SecretsFunc(func(g uint64) ([]byte, error) {
		sawGen = g
		return []byte("secret"), nil
	})
	got, err := f.ExtsubSecret(7)
	if err != nil || string(got) != "secret" || sawGen != 7 {
		t.Fatalf("adapter: got %q, %v, gen %d", got, err, sawGen)
	}
}

func TestContractNewRejectsIncompleteConfig(t *testing.T) {
	t.Parallel()
	if _, err := New(Config{}); err == nil {
		t.Fatal("empty config accepted")
	}
	full := Config{
		Self:      []byte("node"),
		NetworkID: make([]byte, 32),
		Clock:     contractFixedClock{t: time.Unix(0, 0)},
		Rand:      strings.NewReader(""),
		Store:     NewMemStore(nil),
		Secrets:   SecretsFunc(func(uint64) ([]byte, error) { return nil, errors.New("unused") }),
		Parser:    ParserFunc(func([]byte, ParseInput) (ParseResult, error) { return ParseResult{}, nil }),
	}
	if _, err := New(full); err != nil {
		t.Fatalf("complete config rejected: %v", err)
	}
	noStore := full
	noStore.Store = nil
	if _, err := New(noStore); err == nil {
		t.Fatal("config without store accepted")
	}
}

func TestContractSetOverlayReplacesAndCopies(t *testing.T) {
	t.Parallel()
	base := Config{
		Self:      []byte("node"),
		NetworkID: make([]byte, 32),
		Clock:     contractFixedClock{t: time.Unix(0, 0)},
		Rand:      strings.NewReader(""),
		Store:     NewMemStore(nil),
		Secrets:   SecretsFunc(func(uint64) ([]byte, error) { return nil, nil }),
		Parser:    ParserFunc(func([]byte, ParseInput) (ParseResult, error) { return ParseResult{}, nil }),
		Overlay:   []netip.Prefix{netip.MustParsePrefix("10.250.0.0/24")},
	}
	f, err := New(base)
	if err != nil {
		t.Fatal(err)
	}
	if got := f.overlay(); len(got) != 1 || got[0].String() != "10.250.0.0/24" {
		t.Fatalf("initial overlay = %v", got)
	}

	next := []netip.Prefix{netip.MustParsePrefix("2001:db8::/32")}
	f.SetOverlay(next)
	next[0] = netip.MustParsePrefix("192.0.2.0/24") // caller reuse must not alter the fetcher
	got := f.overlay()
	if len(got) != 1 || got[0].String() != "2001:db8::/32" {
		t.Fatalf("SetOverlay did not replace or copy: %v", got)
	}
}

func TestContractNextDueUnknownResource(t *testing.T) {
	t.Parallel()
	f, err := New(Config{
		Self:      []byte("node"),
		NetworkID: make([]byte, 32),
		Clock:     contractFixedClock{t: time.Unix(0, 0)},
		Rand:      bytes.NewReader(nil),
		Store:     NewMemStore(nil),
		Secrets:   SecretsFunc(func(uint64) ([]byte, error) { return nil, nil }),
		Parser:    ParserFunc(func([]byte, ParseInput) (ParseResult, error) { return ParseResult{}, nil }),
	})
	if err != nil {
		t.Fatal(err)
	}
	if due := f.NextDue([]byte("never-seen")); !due.IsZero() {
		t.Fatalf("NextDue for unknown resource = %v, want zero", due)
	}
}
