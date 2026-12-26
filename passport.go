package relintio

// Relintio agent protocol v2 — passport and request signing.
//
// Implements the platform's agent protocol contract and is verified against
// the platform's passport conformance vectors by the shared conformance suite.
//
// Nothing here touches the network: the edge must keep deciding when the
// control plane is unreachable, so a passport is verifiable with the licence
// key alone.

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// PassportCookie is the cookie an agent sets once a visitor has passed.
const PassportCookie = "relintio_passport"

// ClockSkewSeconds absorbs drift between the challenge server and this agent.
const ClockSkewSeconds = 60

const (
	minPassportTTL = 300
	maxPassportTTL = 604800
)

// PassportPayload is the decoded body of a v2 token.
//
// Unknown fields are ignored rather than rejected — that is the extension point
// for a future revision, and a strict decoder here would break every agent the
// day the server adds a field.
type PassportPayload struct {
	V   int    `json:"v"`
	Exp int64  `json:"exp"`
	B   string `json:"b"`
	TTL int    `json:"ttl,omitempty"`
	JTI string `json:"jti,omitempty"`
}

// PassportBinding is the client identity a passport is tied to.
//
// userAgent and acceptLanguage must be the raw header values as received.
// Trimming or lowercasing them here makes this agent disagree with the
// challenge server, which locks every visitor out.
func PassportBinding(licenseKey, userAgent, acceptLanguage string) string {
	sum := sha256.Sum256([]byte(strings.Join([]string{licenseKey, userAgent, acceptLanguage}, "|")))

	return hex.EncodeToString(sum[:])[:16]
}

// VerifyPassport checks a v2 pass token or passport cookie.
//
// Returns nil when the value is malformed, forged, expired, or bound to a
// different client. Pass now = 0 to use the wall clock.
func VerifyPassport(value, licenseKey, userAgent, acceptLanguage string, now int64) *PassportPayload {
	if !strings.HasPrefix(value, "v2.") {
		return nil
	}

	parts := strings.Split(value, ".")
	if len(parts) != 3 {
		return nil
	}

	raw, err := b64urlDecode(parts[1])
	if err != nil || len(raw) == 0 {
		return nil
	}
	signature, err := b64urlDecode(parts[2])
	if err != nil || len(signature) == 0 {
		return nil
	}

	mac := hmac.New(sha256.New, []byte(licenseKey))
	mac.Write(raw)
	if !hmac.Equal(mac.Sum(nil), signature) {
		return nil
	}

	var payload PassportPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		return nil
	}

	if now == 0 {
		now = time.Now().Unix()
	}
	if payload.Exp+ClockSkewSeconds < now {
		return nil
	}

	expected := PassportBinding(licenseKey, userAgent, acceptLanguage)
	if subtle.ConstantTimeCompare([]byte(payload.B), []byte(expected)) != 1 {
		return nil
	}

	return &payload
}

// MintPassport builds the cookie value this agent sets after a successful
// exchange. Pass now = 0 to use the wall clock.
func MintPassport(ttl int, licenseKey, userAgent, acceptLanguage string, now int64) string {
	if now == 0 {
		now = time.Now().Unix()
	}

	// Hand-built so the field order and separators are fixed: the signature
	// covers these exact bytes, and Go's map marshalling would not guarantee
	// either.
	raw := fmt.Sprintf(
		`{"v":2,"exp":%d,"b":"%s"}`,
		now+int64(ttl),
		PassportBinding(licenseKey, userAgent, acceptLanguage),
	)

	mac := hmac.New(sha256.New, []byte(licenseKey))
	mac.Write([]byte(raw))

	return "v2." + b64urlEncode([]byte(raw)) + "." + b64urlEncode(mac.Sum(nil))
}

// ClampTTL keeps a signed-but-implausible ttl inside sane bounds.
func ClampTTL(ttl int) int {
	if ttl <= 0 {
		ttl = 86400
	}
	if ttl < minPassportTTL {
		return minPassportTTL
	}
	if ttl > maxPassportTTL {
		return maxPassportTTL
	}

	return ttl
}

// SignRequest produces the signature for one ingest call.
//
// body must be the exact bytes that will be transmitted; hashing a struct and
// letting an HTTP client re-encode it yields a signature the server cannot
// reproduce.
func SignRequest(body []byte, licenseKey string, timestamp int64, nonce string) string {
	digest := sha256.Sum256(body)
	base := fmt.Sprintf("v1:%d:%s:%s", timestamp, nonce, hex.EncodeToString(digest[:]))

	mac := hmac.New(sha256.New, []byte(licenseKey))
	mac.Write([]byte(base))

	return hex.EncodeToString(mac.Sum(nil))
}

// SigningHeaders returns ready-made headers for an ingest call, with a fresh
// nonce per request.
func SigningHeaders(body []byte, licenseKey string) map[string]string {
	timestamp := time.Now().Unix()

	buf := make([]byte, 18)
	if _, err := rand.Read(buf); err != nil {
		// A predictable nonce is still single-use server-side; failing the
		// request outright would be worse than a slightly weaker one.
		binaryTime := fmt.Sprintf("%d", time.Now().UnixNano())
		copy(buf, binaryTime)
	}
	nonce := b64urlEncode(buf)

	return map[string]string{
		"X-Relintio-Timestamp": fmt.Sprintf("%d", timestamp),
		"X-Relintio-Nonce":     nonce,
		"X-Relintio-Signature": "v1=" + SignRequest(body, licenseKey, timestamp, nonce),
	}
}

func b64urlEncode(raw []byte) string {
	return base64.RawURLEncoding.EncodeToString(raw)
}

func b64urlDecode(value string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(value, "="))
}
