package fetch

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"testing"
	"time"
)

// timeoutNetErr is a net.Error that reports a timeout, as dial and read
// deadlines do in the standard library.
type timeoutNetErr struct{}

func (timeoutNetErr) Error() string   { return "i/o timeout" }
func (timeoutNetErr) Timeout() bool   { return true }
func (timeoutNetErr) Temporary() bool { return true }

var _ net.Error = timeoutNetErr{}

func TestContractSameOriginComparesSchemeAndHostPort(t *testing.T) {
	t.Parallel()
	mustURL := func(s string) *url.URL {
		u, err := url.Parse(s)
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	if sameOrigin(nil, mustURL("https://example.org/")) || sameOrigin(mustURL("https://example.org/"), nil) {
		t.Fatal("nil URL must never be same-origin")
	}
	cases := []struct {
		a, b string
		want bool
	}{
		{"https://example.org/a", "https://example.org/b?x=1", true},
		{"HTTPS://Example.ORG/", "https://example.org/", true},
		{"https://example.org/", "http://example.org/", false},
		{"https://example.org/", "https://example.org:8443/", false},
		{"https://example.org/", "https://other.example.org/", false},
	}
	for _, c := range cases {
		if got := sameOrigin(mustURL(c.a), mustURL(c.b)); got != c.want {
			t.Errorf("sameOrigin(%q, %q) = %v, want %v", c.a, c.b, got, c.want)
		}
	}
}

func TestContractClassifyTransportError(t *testing.T) {
	t.Parallel()
	if classifyTransportError(context.Background(), nil) != nil {
		t.Fatal("nil error must stay nil")
	}

	// Sentinel errors pass through unchanged so callers can match them.
	for _, sentinel := range []error{ErrSSRFBlocked, ErrTooManyRedirects, ErrSchemeNotAllowed, ErrResponseTooLarge} {
		wrapped := fmt.Errorf("ctx: %w", sentinel)
		if got := classifyTransportError(context.Background(), wrapped); !errors.Is(got, wrapped) {
			t.Errorf("sentinel %v was rewritten to %v", sentinel, got)
		}
	}

	// A deadline on the request context means the fetch timed out.
	expired, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	if err := classifyTransportError(expired, errors.New("read tcp: broken")); !errors.Is(err, ErrFetchTimeout) {
		t.Errorf("expired request context: got %v, want ErrFetchTimeout", err)
	}
	if err := classifyTransportError(context.Background(), context.DeadlineExceeded); !errors.Is(err, ErrFetchTimeout) {
		t.Errorf("DeadlineExceeded: got %v, want ErrFetchTimeout", err)
	}
	if err := classifyTransportError(context.Background(), timeoutNetErr{}); !errors.Is(err, ErrFetchTimeout) {
		t.Errorf("net timeout: got %v, want ErrFetchTimeout", err)
	}

	// Any other transport failure is returned as is, not labelled a timeout.
	plain := errors.New("connection refused")
	if err := classifyTransportError(context.Background(), plain); !errors.Is(err, plain) || errors.Is(err, ErrFetchTimeout) {
		t.Errorf("plain error: got %v", err)
	}
}

func TestContractWriteBoolEncoding(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	writeBool(&buf, true)
	writeBool(&buf, false)
	if !bytes.Equal(buf.Bytes(), []byte{1, 0}) {
		t.Fatalf("writeBool encoding = %x, want 0100", buf.Bytes())
	}
}

func TestContractValidatePortString(t *testing.T) {
	t.Parallel()
	for _, ok := range []string{"1", "443", "65535"} {
		if err := validatePortString(ok); err != nil {
			t.Errorf("validatePortString(%q): %v", ok, err)
		}
	}
	for _, bad := range []string{"", "0", "65536", "99999", "-1", "44a", "+80", " 80"} {
		if err := validatePortString(bad); err == nil {
			t.Errorf("validatePortString(%q) accepted", bad)
		}
	}
}

func TestContractRefresherIntervalAndBackoffReset(t *testing.T) {
	t.Parallel()
	r := NewRefresher(RefresherConfig{})
	if r.interval != DefaultRefreshInterval {
		t.Fatalf("zero DefaultInterval normalized to %v, want %v", r.interval, DefaultRefreshInterval)
	}
	if got := r.pickInterval(Metadata{UpdateInterval: 7 * time.Minute}); got != 7*time.Minute {
		t.Errorf("server interval ignored: got %v", got)
	}
	if got := r.pickInterval(Metadata{}); got != r.interval {
		t.Errorf("no server interval: got %v, want default %v", got, r.interval)
	}

	r.mu.Lock()
	r.state.ConsecutiveFailures = 4
	r.state.LastError = "upstream 503"
	r.state.NextAttemptAt = time.Now().Add(time.Hour)
	r.mu.Unlock()
	r.ResetBackoff()
	st := r.State()
	if st.ConsecutiveFailures != 0 || st.LastError != "" || !st.NextAttemptAt.IsZero() {
		t.Fatalf("ResetBackoff left state %+v", st)
	}
}
