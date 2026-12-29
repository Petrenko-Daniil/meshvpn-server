package authority

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"meshvpn.local/core/crypto"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
	"meshvpn.local/core/sync"
)

func TestIfNoneMatchMatches(t *testing.T) {
	t.Parallel()
	const etag = `"0123456789abcdef"`
	cases := []struct {
		name   string
		header string
		want   bool
	}{
		{"empty", "", false},
		{"exact", etag, true},
		{"weak", "W/" + etag, true},
		{"wildcard", "*", true},
		{"list_first", etag + `, "other"`, true},
		{"list_second_weak", `"other", W/` + etag, true},
		{"list_wildcard", `"other", *`, true},
		{"mismatch", `"deadbeef"`, false},
		{"unquoted_mismatch", "0123456789abcdef", false},
		{"quoted_comma_no_match", `"a,b", "c"`, false},
		{"malformed_open_quote", `"0123456789abcdef`, false},
		{"invalid_weak_space", "W/ " + etag, false},
		{"wildcard_prefix_not_star", "*abc", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ifNoneMatchMatches(tc.header, etag); got != tc.want {
				t.Fatalf("ifNoneMatchMatches(%q, %q) = %v, want %v", tc.header, etag, got, tc.want)
			}
		})
	}
}

func doSubGet(t *testing.T, client *http.Client, url string, headers map[string]string) (*http.Response, []byte) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("read body %s: %v", url, err)
	}
	return resp, body
}

func newSubTestServer(t *testing.T, updateIntervalHours int) (*testNet, *fixedClock, *sync.MemStore, *Server, *http.Client, string) {
	t.Helper()
	tn := newTestNet(t)
	clk := newFixedClock(time.Now().UnixMilli())
	st := loadStore(t, tn, true)
	limits := sync.DefaultRateLimits()
	limits.GetSubscription = sync.RateLimitRule{RatePerMin: 60_000, Burst: 1000}
	srv, err := NewServer(ServerConfig{
		NetworkID:                       tn.netID,
		AuthorityID:                     tn.auth1ID,
		SignKey:                         tn.auth1Sign,
		IssuerKey:                       tn.issuer1,
		ListenAddr:                      "127.0.0.1:0",
		Store:                           st,
		Clock:                           clk,
		Rand:                            realRand{},
		Secrets:                         tn.secrets,
		LeaseInterval:                   -1,
		SubscriptionUpdateIntervalHours: updateIntervalHours,
		RateLimiter:                     sync.NewRateLimiter(clk, limits),
		PreAuthRateLimits:               &limits,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	if err := srv.Start(ctx); err != nil {
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cancel()
		_ = srv.Close()
	})
	authPub := tn.auth1Sign.Public()
	client := mTLSClient(t, crypto.PrivateKey{}, authPub[:])
	return tn, clk, st, srv, client, "https://" + srv.Addr()
}

func TestSubscriptionHeadersAndETag(t *testing.T) {
	t.Parallel()
	tn, clk, _, _, client, baseURL := newSubTestServer(t, 0)
	_, tok, err := sync.SubToken(tn.secrets.SubSecret[:], tn.userID, tn.deviceID)
	if err != nil {
		t.Fatal(err)
	}
	subURL := baseURL + sync.PathGetSubscription + "/" + tok + "?format=singbox"

	// First fetch returns 200 with stable strong ETag and default 12h interval.
	resp1, body1 := doSubGet(t, client, subURL, nil)
	if resp1.StatusCode != http.StatusOK {
		t.Fatalf("initial status = %d, want 200 (body=%q)", resp1.StatusCode, body1)
	}
	etag1 := resp1.Header.Get("ETag")
	if !strings.HasPrefix(etag1, `"`) || !strings.HasSuffix(etag1, `"`) || len(etag1) < 3 {
		t.Fatalf("ETag = %q, want quoted strong tag", etag1)
	}
	if got := resp1.Header.Get("profile-update-interval"); got != "12" {
		t.Fatalf("profile-update-interval = %q, want 12", got)
	}
	if got := resp1.Header.Get("Cache-Control"); got != "private, no-store" {
		t.Fatalf("Cache-Control = %q, want private, no-store", got)
	}
	if got := resp1.Header.Get("Vary"); got != "Authorization" {
		t.Fatalf("Vary = %q, want Authorization", got)
	}
	if len(body1) == 0 {
		t.Fatal("expected non-empty subscription body")
	}

	// Advancing clock without state changes yields identical ETag.
	clk.Advance(5 * time.Second)
	resp2, body2 := doSubGet(t, client, subURL, nil)
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("second status = %d, want 200", resp2.StatusCode)
	}
	if got := resp2.Header.Get("ETag"); got != etag1 {
		t.Fatalf("ETag changed without state change: %q != %q", got, etag1)
	}
	if !bytes.Equal(body1, body2) {
		t.Fatal("body changed without state change")
	}

	// Matching If-None-Match (exact, weak, comma-list, wildcard) yields 304 with empty body.
	for _, inm := range []string{etag1, "W/" + etag1, `"other", ` + etag1, "*"} {
		resp304, body304 := doSubGet(t, client, subURL, map[string]string{"If-None-Match": inm})
		if resp304.StatusCode != http.StatusNotModified {
			t.Fatalf("If-None-Match=%q status = %d, want 304", inm, resp304.StatusCode)
		}
		if len(body304) != 0 {
			t.Fatalf("If-None-Match=%q returned non-empty body (%d bytes)", inm, len(body304))
		}
		if got := resp304.Header.Get("ETag"); got != etag1 {
			t.Fatalf("304 ETag = %q, want %q", got, etag1)
		}
		if got := resp304.Header.Get("profile-update-interval"); got != "12" {
			t.Fatalf("304 profile-update-interval = %q, want 12", got)
		}
		if got := resp304.Header.Get("Cache-Control"); got != "private, no-store" {
			t.Fatalf("304 Cache-Control = %q, want private, no-store", got)
		}
		if got := resp304.Header.Get("Vary"); got != "Authorization" {
			t.Fatalf("304 Vary = %q, want Authorization", got)
		}
	}

	// Non-matching If-None-Match yields 200 with full body.
	respStale, bodyStale := doSubGet(t, client, subURL, map[string]string{"If-None-Match": `"stale"`})
	if respStale.StatusCode != http.StatusOK || !bytes.Equal(bodyStale, body1) {
		t.Fatalf("stale If-None-Match = (%d, %d bytes), want (200, %d bytes)", respStale.StatusCode, len(bodyStale), len(body1))
	}

	// Different format produces a different ETag and does not 304 on the singbox tag.
	linksURL := baseURL + sync.PathGetSubscription + "/" + tok + "?format=links"
	respLinks, _ := doSubGet(t, client, linksURL, map[string]string{"If-None-Match": etag1})
	if respLinks.StatusCode != http.StatusOK {
		t.Fatalf("links with singbox ETag status = %d, want 200", respLinks.StatusCode)
	}
	if got := respLinks.Header.Get("ETag"); got == etag1 || got == "" {
		t.Fatalf("links ETag = %q, want distinct non-empty tag from %q", got, etag1)
	}

	// Missing and unknown tokens are rejected before any 304 evaluation.
	respNoTok, _ := doSubGet(t, client, baseURL+sync.PathGetSubscription, map[string]string{"If-None-Match": "*"})
	if respNoTok.StatusCode != http.StatusUnauthorized {
		t.Fatalf("missing token with If-None-Match:* status = %d, want 401", respNoTok.StatusCode)
	}
	respBadTok, _ := doSubGet(t, client, baseURL+sync.PathGetSubscription+"/"+strings.Repeat("A", subTokenEncodedLen), map[string]string{"If-None-Match": "*"})
	if respBadTok.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown token with If-None-Match:* status = %d, want 404", respBadTok.StatusCode)
	}

	// Custom update interval is reflected in the header.
	tnCustom, _, _, _, clientCustom, customURL := newSubTestServer(t, 6)
	_, tokCustom, err := sync.SubToken(tnCustom.secrets.SubSecret[:], tnCustom.userID, tnCustom.deviceID)
	if err != nil {
		t.Fatal(err)
	}
	respCustom, _ := doSubGet(t, clientCustom, customURL+sync.PathGetSubscription+"/"+tokCustom+"?format=links", nil)
	if respCustom.StatusCode != http.StatusOK {
		t.Fatalf("custom interval status = %d, want 200", respCustom.StatusCode)
	}
	if got := respCustom.Header.Get("profile-update-interval"); got != "6" {
		t.Fatalf("custom profile-update-interval = %q, want 6", got)
	}
}

func TestSubscriptionTokenLifecycle(t *testing.T) {
	t.Parallel()
	tn, clk, st, srv, client, baseURL := newSubTestServer(t, 0)
	b := newOpBuilder(tn, 5, lastOpHash(t, tn))

	// Add a second device for the same user so revoking device 1 leaves user-scoped sub active.
	dev2ID := []byte("dev-lifecycle-2")
	var dev2BoxSK crypto.BoxPrivateKey
	copy(dev2BoxSK[:], bytes.Repeat([]byte{0x42}, 32))
	dev2BoxPK := dev2BoxSK.Public()
	b.ingest(t, st, oplog.EntityDevice, dev2ID, oplog.ActionPut, clk.Now(), map[uint64]any{
		oplog.DeviceUser:    tn.userID,
		oplog.DeviceBoxKey:  dev2BoxPK[:],
		oplog.DeviceKind:    uint64(3),
		oplog.DeviceSlot:    uint64(1),
		oplog.DeviceSlotGen: uint64(0),
	})

	_, oldUserTok, err := sync.SubToken(tn.secrets.SubSecret[:], tn.userID, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, oldDev1Tok, err := sync.SubToken(tn.secrets.SubSecret[:], tn.userID, tn.deviceID)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Initial fetch succeeds for both user-scoped and device-scoped tokens.
	resp, _ := doSubGet(t, client, baseURL+sync.PathGetSubscription+"/"+oldDev1Tok+"?format=links", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("initial dev1 fetch = %d, want 200", resp.StatusCode)
	}
	oldDev1ETag := resp.Header.Get("ETag")
	if got := resp.Header.Get("profile-update-interval"); got != "12" {
		t.Fatalf("profile-update-interval = %q, want 12", got)
	}

	// 2. Rotate sub_secret with a 300s grace period: old and new tokens both work during grace.
	var newSubSec [32]byte
	if _, err := rand.Read(newSubSec[:]); err != nil {
		t.Fatal(err)
	}
	prevSub := tn.secrets.SubSecret
	var rotatedAt uint64
	if now := clk.Now(); now > 0 {
		rotatedAt = uint64(now / 1000)
	}
	rotated := tn.secrets
	rotated.SecretGen++
	rotated.SubSecret = newSubSec
	rotated.PrevSubSecret = &prevSub
	rotated.GRotatedAtUnix = rotatedAt
	rotated.GGraceSec = 300
	srv.UpdateSecrets(rotated)

	_, newUserTok, err := sync.SubToken(newSubSec[:], tn.userID, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, newDev1Tok, err := sync.SubToken(newSubSec[:], tn.userID, tn.deviceID)
	if err != nil {
		t.Fatal(err)
	}
	_, newDev2Tok, err := sync.SubToken(newSubSec[:], tn.userID, dev2ID)
	if err != nil {
		t.Fatal(err)
	}

	// Old token (path and Bearer header) still works during grace and honors If-None-Match.
	resp, _ = doSubGet(t, client, baseURL+sync.PathGetSubscription+"/"+oldDev1Tok+"?format=links", map[string]string{"If-None-Match": oldDev1ETag})
	if resp.StatusCode != http.StatusNotModified {
		t.Fatalf("old dev1 during grace with ETag = %d, want 304", resp.StatusCode)
	}
	resp, _ = doSubGet(t, client, baseURL+sync.PathGetSubscription+"?format=links", map[string]string{"Authorization": "Bearer " + oldUserTok})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("old user bearer during grace = %d, want 200", resp.StatusCode)
	}
	// New token works immediately.
	resp, _ = doSubGet(t, client, baseURL+sync.PathGetSubscription+"/"+newDev1Tok+"?format=links", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("new dev1 during grace = %d, want 200", resp.StatusCode)
	}
	newDev1ETag := resp.Header.Get("ETag")

	// 3. Advance past grace expiry: old tokens are rejected (never 304); new tokens keep working.
	clk.Advance(301 * time.Second)
	for _, tc := range []struct {
		name string
		tok  string
		inm  string
	}{
		{"old_dev1_etag", oldDev1Tok, oldDev1ETag},
		{"old_dev1_star", oldDev1Tok, "*"},
		{"old_user_star", oldUserTok, "*"},
	} {
		resp, _ = doSubGet(t, client, baseURL+sync.PathGetSubscription+"/"+tc.tok+"?format=links", map[string]string{"If-None-Match": tc.inm})
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("%s after grace expiry = %d, want 404", tc.name, resp.StatusCode)
		}
	}
	resp, _ = doSubGet(t, client, baseURL+sync.PathGetSubscription+"/"+newDev1Tok+"?format=links", map[string]string{"If-None-Match": newDev1ETag})
	if resp.StatusCode != http.StatusNotModified {
		t.Fatalf("new dev1 after grace expiry with ETag = %d, want 304", resp.StatusCode)
	}

	// 4. Revoke device 1: dev1 token returns 404 even with matching ETag or "*".
	// Device 2 and user-scoped tokens continue to work.
	b.ingest(t, st, oplog.EntityDevice, tn.deviceID, oplog.ActionRevoke, clk.Now()+1000, nil)
	clk.Advance(2 * time.Second)
	for _, inm := range []string{newDev1ETag, "*"} {
		resp, _ = doSubGet(t, client, baseURL+sync.PathGetSubscription+"/"+newDev1Tok+"?format=links", map[string]string{"If-None-Match": inm})
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("revoked dev1 with If-None-Match=%q = %d, want 404", inm, resp.StatusCode)
		}
	}
	resp, _ = doSubGet(t, client, baseURL+sync.PathGetSubscription+"/"+newDev2Tok+"?format=links", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("active dev2 after dev1 revoke = %d, want 200", resp.StatusCode)
	}
	newDev2ETag := resp.Header.Get("ETag")
	resp, _ = doSubGet(t, client, baseURL+sync.PathGetSubscription+"/"+newUserTok+"?format=links", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("user token after dev1 revoke = %d, want 200", resp.StatusCode)
	}
	newUserETag := resp.Header.Get("ETag")

	// 5. Suspend user (UserStatus=2): both user-scoped and remaining device tokens return 404 (never 304).
	b.ingest(t, st, oplog.EntityUser, tn.userID, oplog.ActionPut, clk.Now()+1000, map[uint64]any{
		oplog.UserStatus: uint64(2),
	})
	clk.Advance(2 * time.Second)
	for _, tc := range []struct {
		name string
		tok  string
		inm  string
	}{
		{"suspended_user_etag", newUserTok, newUserETag},
		{"suspended_user_star", newUserTok, "*"},
		{"suspended_user_dev2_etag", newDev2Tok, newDev2ETag},
		{"suspended_user_dev2_star", newDev2Tok, "*"},
	} {
		resp, _ = doSubGet(t, client, baseURL+sync.PathGetSubscription+"/"+tc.tok+"?format=links", map[string]string{"If-None-Match": tc.inm})
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("%s = %d, want 404", tc.name, resp.StatusCode)
		}
	}

	// 6. Re-activate then tombstone user (EntityUser has ActionTombstone, not ActionRevoke).
	b.ingest(t, st, oplog.EntityUser, tn.userID, oplog.ActionPut, clk.Now()+1000, map[uint64]any{
		oplog.UserStatus: uint64(1),
	})
	clk.Advance(2 * time.Second)
	resp, _ = doSubGet(t, client, baseURL+sync.PathGetSubscription+"/"+newUserTok+"?format=links", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("reactivated user = %d, want 200", resp.StatusCode)
	}
	b.ingest(t, st, oplog.EntityUser, tn.userID, oplog.ActionTombstone, clk.Now()+1000, nil)
	clk.Advance(2 * time.Second)
	for _, tc := range []struct {
		name string
		tok  string
		inm  string
	}{
		{"tombstoned_user_etag", newUserTok, newUserETag},
		{"tombstoned_user_star", newUserTok, "*"},
		{"tombstoned_user_dev2_etag", newDev2Tok, newDev2ETag},
		{"tombstoned_user_dev2_star", newDev2Tok, "*"},
	} {
		resp, _ = doSubGet(t, client, baseURL+sync.PathGetSubscription+"/"+tc.tok+"?format=links", map[string]string{"If-None-Match": tc.inm})
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("%s = %d, want 404", tc.name, resp.StatusCode)
		}
	}
}

func TestSubscriptionXrayAndClash(t *testing.T) {
	t.Parallel()
	tn, clk, st, _, client, baseURL := newSubTestServer(t, 0)
	b := newOpBuilder(tn, 5, lastOpHash(t, tn))

	profileID := []byte("p-vless")
	b.ingest(t, st, oplog.EntityTransportProfile, profileID, oplog.ActionPut, clk.Now(), map[uint64]any{
		oplog.ProfileProtocol: "vless",
		oplog.ProfileParams: map[string]any{
			"security": "reality",
			"network":  "tcp",
			"sni":      "example.com",
			"fp":       "chrome",
			"flow":     "xtls-rprx-vision",
		},
	})
	b.ingest(t, st, oplog.EntityNode, tn.nodeID[:], oplog.ActionPut, clk.Now()+1000, map[uint64]any{
		oplog.NodeOverlay: netip.MustParseAddr("100.64.0.1").AsSlice(),
		oplog.NodeRegion:  "eu",
		oplog.NodeReality: map[uint64]any{
			1: bytes.Repeat([]byte{0x21}, 32),
			2: [][]byte{{0x01, 0x02, 0x03, 0x04}},
		},
		oplog.NodeEndpoints: []any{map[uint64]any{
			1: []byte("ep-vless"),
			2: netip.MustParseAddr("192.0.2.10").AsSlice(),
			3: uint64(443),
			4: profileID,
			5: []byte("default"),
		}},
	})
	clk.Advance(2 * time.Second)

	_, tok, err := sync.SubToken(tn.secrets.SubSecret[:], tn.userID, tn.deviceID)
	if err != nil {
		t.Fatal(err)
	}

	// Xray JSON format.
	xrayURL := baseURL + sync.PathGetSubscription + "/" + tok + "?format=xray"
	xrayResp, xrayBody := doSubGet(t, client, xrayURL, nil)
	if xrayResp.StatusCode != http.StatusOK {
		t.Fatalf("xray status = %d, want 200 (body=%q)", xrayResp.StatusCode, xrayBody)
	}
	if got := xrayResp.Header.Get("Content-Type"); got != "application/json; charset=utf-8" {
		t.Fatalf("xray Content-Type = %q, want application/json; charset=utf-8", got)
	}
	xrayETag := xrayResp.Header.Get("ETag")
	if !strings.HasPrefix(xrayETag, `"`) || !strings.HasSuffix(xrayETag, `"`) || len(xrayETag) < 3 {
		t.Fatalf("xray ETag = %q, want quoted strong tag", xrayETag)
	}
	if got := xrayResp.Header.Get("Cache-Control"); got != "private, no-store" {
		t.Fatalf("xray Cache-Control = %q, want private, no-store", got)
	}
	if got := xrayResp.Header.Get("Vary"); got != "Authorization" {
		t.Fatalf("xray Vary = %q, want Authorization", got)
	}
	if got := xrayResp.Header.Get("Profile-Update-Interval"); got != "12" {
		t.Fatalf("xray Profile-Update-Interval = %q, want 12", got)
	}
	var xrayDoc struct {
		Outbounds []map[string]any `json:"outbounds"`
	}
	if err := json.Unmarshal(xrayBody, &xrayDoc); err != nil {
		t.Fatalf("xray body is not valid JSON: %v\n%s", err, xrayBody)
	}
	var foundVLESS bool
	for _, ob := range xrayDoc.Outbounds {
		if ob["protocol"] == "vless" {
			foundVLESS = true
			stream, _ := ob["streamSettings"].(map[string]any)
			if stream["security"] != "reality" || stream["network"] != "tcp" {
				t.Fatalf("unexpected xray streamSettings: %#v", stream)
			}
		}
	}
	if !foundVLESS {
		t.Fatalf("xray outbounds missing vless entry:\n%s", xrayBody)
	}
	if lower := strings.ToLower(string(xrayBody)); strings.Contains(lower, "allowinsecure") || strings.Contains(lower, `"insecure"`) {
		t.Fatalf("xray body emitted forbidden insecure directive:\n%s", xrayBody)
	}

	// Conditional GET for xray.
	for _, inm := range []string{xrayETag, "W/" + xrayETag} {
		resp304, body304 := doSubGet(t, client, xrayURL, map[string]string{"If-None-Match": inm})
		if resp304.StatusCode != http.StatusNotModified || len(body304) != 0 {
			t.Fatalf("xray If-None-Match=%q = (%d, %d bytes), want (304, 0)", inm, resp304.StatusCode, len(body304))
		}
		if got := resp304.Header.Get("ETag"); got != xrayETag {
			t.Fatalf("xray 304 ETag = %q, want %q", got, xrayETag)
		}
	}

	// Clash YAML format.
	clashURL := baseURL + sync.PathGetSubscription + "/" + tok + "?format=clash"
	clashResp, clashBody := doSubGet(t, client, clashURL, map[string]string{"If-None-Match": xrayETag})
	if clashResp.StatusCode != http.StatusOK {
		t.Fatalf("clash status = %d, want 200 (body=%q)", clashResp.StatusCode, clashBody)
	}
	if got := clashResp.Header.Get("Content-Type"); got != "text/yaml; charset=utf-8" {
		t.Fatalf("clash Content-Type = %q, want text/yaml; charset=utf-8", got)
	}
	clashETag := clashResp.Header.Get("ETag")
	if clashETag == "" || clashETag == xrayETag {
		t.Fatalf("clash ETag = %q, want distinct non-empty tag from %q", clashETag, xrayETag)
	}
	clashText := string(clashBody)
	for _, want := range []string{"proxies:", "type: vless", "reality-opts:", "servername: \"example.com\""} {
		if !strings.Contains(clashText, want) {
			t.Fatalf("clash body missing %q:\n%s", want, clashText)
		}
	}
	if lower := strings.ToLower(clashText); strings.Contains(lower, "skip-cert-verify") || strings.Contains(lower, "allowinsecure") {
		t.Fatalf("clash body emitted forbidden insecure directive:\n%s", clashText)
	}

	// Conditional GET for clash.
	clash304, clash304Body := doSubGet(t, client, clashURL, map[string]string{"If-None-Match": clashETag})
	if clash304.StatusCode != http.StatusNotModified || len(clash304Body) != 0 {
		t.Fatalf("clash If-None-Match = (%d, %d bytes), want (304, 0)", clash304.StatusCode, len(clash304Body))
	}
	if got := clash304.Header.Get("ETag"); got != clashETag {
		t.Fatalf("clash 304 ETag = %q, want %q", got, clashETag)
	}
}

func TestSubscriptionUnsupportedCombinationDoesNotLeak(t *testing.T) {
	t.Parallel()
	tn, clk, st, _, client, baseURL := newSubTestServer(t, 0)
	b := newOpBuilder(tn, 5, lastOpHash(t, tn))

	profileID := []byte("p-hy2-obfs")
	b.ingest(t, st, oplog.EntityTransportProfile, profileID, oplog.ActionPut, clk.Now(), map[uint64]any{
		oplog.ProfileProtocol: "hysteria2",
		oplog.ProfileParams: map[string]any{
			"obfs": "salamander",
			"sni":  "example.com",
		},
	})
	b.ingest(t, st, oplog.EntityNode, tn.nodeID[:], oplog.ActionPut, clk.Now()+1000, map[uint64]any{
		oplog.NodeOverlay: netip.MustParseAddr("100.64.0.2").AsSlice(),
		oplog.NodeRegion:  "eu",
		oplog.NodeHysteria2: map[uint64]any{
			1: bytes.Repeat([]byte{0x22}, 32),
		},
		oplog.NodeEndpoints: []any{map[uint64]any{
			1: []byte("ep-hy2-obfs"),
			2: netip.MustParseAddr("192.0.2.11").AsSlice(),
			3: uint64(443),
			4: profileID,
			5: []byte("default"),
		}},
	})
	clk.Advance(2 * time.Second)

	ost, err := st.OplogState(hlc.New(clk.Now(), 0))
	if err != nil {
		t.Fatal(err)
	}
	compiler := &DefaultCompiler{Rand: realRand{}}
	_, tok, err := sync.SubToken(tn.secrets.SubSecret[:], tn.userID, tn.deviceID)
	if err != nil {
		t.Fatal(err)
	}

	for _, format := range []string{"xray", "clash"} {
		t.Run(format, func(t *testing.T) {
			// Verify the compiler surfaces the underlying core/compile error.
			_, _, cerr := compiler.CompileSubscription(context.Background(), SubscriptionRequest{
				NetworkID:  tn.netID,
				UserID:     tn.userID,
				DeviceID:   tn.deviceID,
				Format:     format,
				NowHLC:     nowHLCFromMs(clk.Now()),
				OplogState: ost,
				Secrets:    tn.secrets,
			})
			if cerr == nil || !strings.Contains(cerr.Error(), "hysteria2 obfs password is not available to clients") {
				t.Fatalf("CompileSubscription(%s) error = %v, want error containing \"hysteria2 obfs password is not available to clients\"", format, cerr)
			}

			// HTTP response must stay generic and never leak internals or return 304.
			url := baseURL + sync.PathGetSubscription + "/" + tok + "?format=" + format
			for _, hdrs := range []map[string]string{nil, {"If-None-Match": "*"}} {
				resp, body := doSubGet(t, client, url, hdrs)
				if resp.StatusCode != http.StatusServiceUnavailable {
					t.Fatalf("status = %d, want 503 (body=%q)", resp.StatusCode, body)
				}
				if got := string(body); got != "subscription unavailable\n" {
					t.Fatalf("body = %q, want generic \"subscription unavailable\\n\"", got)
				}
				for _, leak := range []string{"salamander", "obfs", "hysteria2", "compile:", "authority:", "ep-hy2-obfs"} {
					if strings.Contains(strings.ToLower(string(body)), leak) {
						t.Fatalf("response leaked internal detail %q: %q", leak, body)
					}
				}
			}
		})
	}
}
