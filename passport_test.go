package relintio

// Conformance against the platform's passport conformance vectors.
//
// The vectors are shared by all twelve SDKs. A failure here means this agent
// disagrees with the challenge server, which in production means visitors who
// passed the challenge get blocked.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type vectorFile struct {
	LicenseKey     string `json:"license_key"`
	UserAgent      string `json:"user_agent"`
	AcceptLanguage string `json:"accept_language"`
	Now            int64  `json:"now"`
	Binding        []struct {
		UserAgent      string `json:"user_agent"`
		AcceptLanguage string `json:"accept_language"`
		Expect         string `json:"expect"`
	} `json:"binding"`
	Mint []struct {
		TTL    int    `json:"ttl"`
		Expect string `json:"expect"`
	} `json:"mint"`
	Verify []struct {
		Name        string `json:"name"`
		Token       string `json:"token"`
		ExpectValid bool   `json:"expect_valid"`
		ExpectTTL   *int   `json:"expect_ttl"`
	} `json:"verify"`
	Signing struct {
		Body      string `json:"body"`
		Timestamp int64  `json:"timestamp"`
		Nonce     string `json:"nonce"`
		Expect    string `json:"expect"`
	} `json:"signing"`
}

func vectors(t *testing.T) vectorFile {
	t.Helper()

	raw, err := os.ReadFile(filepath.Join("..", "..", "contracts", "passport-v2-vectors.json"))
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}

	var v vectorFile
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("parse vectors: %v", err)
	}

	return v
}

func TestPassportBinding(t *testing.T) {
	v := vectors(t)
	for i, c := range v.Binding {
		if got := PassportBinding(v.LicenseKey, c.UserAgent, c.AcceptLanguage); got != c.Expect {
			t.Errorf("binding[%d] = %q, want %q", i, got, c.Expect)
		}
	}
}

func TestMintPassport(t *testing.T) {
	v := vectors(t)
	for i, c := range v.Mint {
		got := MintPassport(c.TTL, v.LicenseKey, v.UserAgent, v.AcceptLanguage, v.Now)
		if got != c.Expect {
			t.Errorf("mint[%d] = %q, want %q", i, got, c.Expect)
		}
	}
}

func TestVerifyPassport(t *testing.T) {
	v := vectors(t)
	for _, c := range v.Verify {
		payload := VerifyPassport(c.Token, v.LicenseKey, v.UserAgent, v.AcceptLanguage, v.Now)
		if (payload != nil) != c.ExpectValid {
			t.Errorf("verify[%s]: valid=%v, want %v", c.Name, payload != nil, c.ExpectValid)

			continue
		}
		if c.ExpectTTL != nil && payload.TTL != *c.ExpectTTL {
			t.Errorf("verify[%s]: ttl=%d, want %d", c.Name, payload.TTL, *c.ExpectTTL)
		}
	}
}

func TestSignRequest(t *testing.T) {
	v := vectors(t)
	got := SignRequest([]byte(v.Signing.Body), v.LicenseKey, v.Signing.Timestamp, v.Signing.Nonce)
	if got != v.Signing.Expect {
		t.Errorf("signature = %q, want %q", got, v.Signing.Expect)
	}
}

func TestRoundTrip(t *testing.T) {
	v := vectors(t)

	minted := MintPassport(3600, v.LicenseKey, v.UserAgent, v.AcceptLanguage, 0)
	if VerifyPassport(minted, v.LicenseKey, v.UserAgent, v.AcceptLanguage, 0) == nil {
		t.Fatal("freshly minted passport did not verify")
	}
	// A different client must not be able to use it.
	if VerifyPassport(minted, v.LicenseKey, "curl/8.4.0", v.AcceptLanguage, 0) != nil {
		t.Fatal("passport verified for a client it was not bound to")
	}
}

func TestClampTTL(t *testing.T) {
	for _, c := range []struct{ in, want int }{{10, 300}, {99999999, 604800}, {86400, 86400}, {0, 86400}} {
		if got := ClampTTL(c.in); got != c.want {
			t.Errorf("ClampTTL(%d) = %d, want %d", c.in, got, c.want)
		}
	}
}

func TestSigningHeaders(t *testing.T) {
	v := vectors(t)

	headers := SigningHeaders([]byte(`{"a":1}`), v.LicenseKey)
	if !strings.HasPrefix(headers["X-Relintio-Signature"], "v1=") || len(headers["X-Relintio-Signature"]) != 67 {
		t.Errorf("malformed signature header: %q", headers["X-Relintio-Signature"])
	}
	if n := len(headers["X-Relintio-Nonce"]); n < 16 || n > 128 {
		t.Errorf("nonce length %d outside 16..128", n)
	}
	// Fresh per request, or the server rejects the second call as a replay.
	if SigningHeaders([]byte(`{"a":1}`), v.LicenseKey)["X-Relintio-Nonce"] == headers["X-Relintio-Nonce"] {
		t.Error("nonce was reused between calls")
	}
}
