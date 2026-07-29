package relintio

// The ingest calls are signed on the wire, not just in the helper.
//
// SigningHeaders had a passing conformance test long before anything called it,
// so this asserts against a real outbound request instead: an httptest server
// receives the bytes the agent actually transmitted and re-derives the
// signature exactly as VerifyAgentSignature does. Anything that re-encodes the
// body between signing and sending shows up here as a mismatch.

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

// capture is one request as the server saw it.
type capture struct {
	body    []byte
	headers http.Header
}

// assertSigned mirrors the server's own check, down to the order it applies it
// in, so a divergence fails here rather than in production as a 401 nobody can
// reproduce locally.
func assertSigned(t *testing.T, got capture, licenseKey string) {
	t.Helper()

	signature := got.headers.Get("X-Relintio-Signature")
	if !strings.HasPrefix(signature, "v1=") {
		t.Fatalf("signature header missing or wrong version: %q", signature)
	}
	provided := strings.TrimPrefix(signature, "v1=")
	if len(provided) != 64 {
		t.Fatalf("signature is not 64 hex chars: %q", provided)
	}

	timestamp := got.headers.Get("X-Relintio-Timestamp")
	seconds, err := strconv.ParseInt(timestamp, 10, 64)
	if err != nil {
		t.Fatalf("timestamp %q is not an integer: %v", timestamp, err)
	}
	// The server allows 300s of drift either way; anything near that bound in a
	// test means the header is being built from something other than now.
	if drift := time.Now().Unix() - seconds; drift < -5 || drift > 5 {
		t.Errorf("timestamp drifts %ds from the wall clock", drift)
	}

	nonce := got.headers.Get("X-Relintio-Nonce")
	if len(nonce) < 16 || len(nonce) > 128 {
		t.Errorf("nonce length %d outside the 16..128 the server accepts", len(nonce))
	}
	for _, r := range nonce {
		// The server matches [A-Za-z0-9_-]+, so a raw or standard-base64 nonce
		// is rejected before the signature is ever checked.
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-') {
			t.Errorf("nonce contains %q, which the server's charset rejects", r)

			break
		}
	}

	// Hash the body the server received, not the one the agent thinks it sent.
	digest := sha256.Sum256(got.body)
	mac := hmac.New(sha256.New, []byte(licenseKey))
	mac.Write([]byte("v1:" + timestamp + ":" + nonce + ":" + hex.EncodeToString(digest[:])))

	if expected := hex.EncodeToString(mac.Sum(nil)); expected != provided {
		t.Errorf("signature does not cover the transmitted bytes:\n  sent %s\n  want %s\n  body %s",
			provided, expected, got.body)
	}
}

// signingServer accepts every ingest path and records what arrived.
func signingServer(t *testing.T, seen chan<- capture) *httptest.Server {
	t.Helper()

	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read request body: %v", err)
		}

		seen <- capture{body: body, headers: r.Header.Clone()}

		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"rules":[]}`))
	}))
}

func TestSyncRulesIsSigned(t *testing.T) {
	const licenseKey = "sk_live_test_key"

	seen := make(chan capture, 1)
	server := signingServer(t, seen)
	defer server.Close()

	agent := NewAgent(Config{LicenseKey: licenseKey, ApiUrl: server.URL, Domain: "example.com"})
	defer agent.StopSync()

	if !agent.syncRules() {
		t.Fatal("syncRules reported failure against a server that returned 200")
	}

	got := <-seen
	if ct := got.headers.Get("Content-Type"); ct != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}
	assertSigned(t, got, licenseKey)
}

func TestTelemetryIsSigned(t *testing.T) {
	const licenseKey = "sk_live_test_key"

	seen := make(chan capture, 1)
	server := signingServer(t, seen)
	defer server.Close()

	agent := NewAgent(Config{LicenseKey: licenseKey, ApiUrl: server.URL, Domain: "example.com"})
	defer agent.StopSync()

	// Called directly rather than through SendTelemetry: the queue drains on a
	// background goroutine, and a test that races it would flake.
	agent.sendTelemetry(telemetryEvent{
		ip:        "203.0.113.7",
		userAgent: "curl/8.4.0",
		path:      "/login",
		result:    ThreatResult{Score: 90, Action: "block"},
	})

	assertSigned(t, <-seen, licenseKey)
}

// A signature is only single-use: the server burns the nonce, so two calls that
// reused one would leave the second rejected as a replay.
func TestEachCallCarriesItsOwnNonce(t *testing.T) {
	const licenseKey = "sk_live_test_key"

	seen := make(chan capture, 2)
	server := signingServer(t, seen)
	defer server.Close()

	agent := NewAgent(Config{LicenseKey: licenseKey, ApiUrl: server.URL, Domain: "example.com"})
	defer agent.StopSync()

	agent.syncRules()
	agent.syncRules()

	first, second := <-seen, <-seen
	if first.headers.Get("X-Relintio-Nonce") == second.headers.Get("X-Relintio-Nonce") {
		t.Error("two ingest calls shared a nonce")
	}
	assertSigned(t, first, licenseKey)
	assertSigned(t, second, licenseKey)
}
