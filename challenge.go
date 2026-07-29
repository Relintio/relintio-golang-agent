package relintio

// The challenge tier: getting a suspicious visitor to the hosted check, and
// letting the one who passed it back in.
//
// Both halves used to be missing. The redirect pointed at
// `/_relintio/challenge`, which this SDK neither serves nor registers, so the
// visitor landed in the application's own 404. And VerifyPassport had a passing
// conformance suite and no caller, so even a visitor who somehow solved the
// challenge was re-scored on the next request and challenged again.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// challengeInitTimeout bounds how long a visitor waits on the control plane.
// The agent's general client allows ten seconds, which is a reasonable ceiling
// for a background sync and an unreasonable one to hold a page request on.
const challengeInitTimeout = 2 * time.Second

// ChallengeKind is which of the three answers /agent/challenge/init gave.
type ChallengeKind int

const (
	// ChallengeRedirect: send the visitor to RedirectURL.
	ChallengeRedirect ChallengeKind = iota
	// ChallengeDisabled: the licence has the challenge switched off, or the
	// plan does not include it. Block carries the customer's chosen fallback,
	// so this is not the same as "no challenge available" and must not be
	// collapsed into it — that collapse is what made the whole challenge band
	// silently allow in another SDK.
	ChallengeDisabled
	// ChallengeUnavailable: the control plane could not be reached, or answered
	// with something unusable.
	ChallengeUnavailable
)

// ChallengeOutcome is the result of asking the control plane for a challenge.
//
// Three cases, not two: a nullable URL cannot tell "the customer turned the
// challenge off and wants these blocked" apart from "the call failed".
type ChallengeOutcome struct {
	Kind ChallengeKind
	// RedirectURL is set when Kind is ChallengeRedirect.
	RedirectURL string
	// Block is the licence's challenge_fallback, read when Kind is
	// ChallengeDisabled. The platform's default is to block.
	Block bool
}

// StartChallenge asks the control plane for an opaque challenge token and works
// out where to send the visitor.
//
// returnURL is where the hosted page sends them back to once they pass.
func (a *Agent) StartChallenge(returnURL string) ChallengeOutcome {
	endpoint := fmt.Sprintf("%s/agent/challenge/init", strings.TrimRight(a.config.ApiUrl, "/"))

	ctx, cancel := context.WithTimeout(context.Background(), challengeInitTimeout)
	defer cancel()

	resp, err := a.postSignedContext(ctx, endpoint, map[string]interface{}{
		"license_key": a.config.LicenseKey,
		"return_url":  returnURL,
	})
	if err != nil {
		return ChallengeOutcome{Kind: ChallengeUnavailable}
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return ChallengeOutcome{Kind: ChallengeUnavailable}
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return ChallengeOutcome{Kind: ChallengeUnavailable}
	}

	var answer struct {
		Status       string `json:"status"`
		Fallback     string `json:"fallback"`
		Token        string `json:"token"`
		ChallengeURL string `json:"challenge_url"`
	}
	if err := json.Unmarshal(body, &answer); err != nil {
		return ChallengeOutcome{Kind: ChallengeUnavailable}
	}

	// A policy answer, not an outage — which is why it arrives as a 200. It
	// carries what to do instead, and the agent has to honour that rather than
	// fall through to its own failure path.
	if answer.Status == "challenge_disabled" {
		return ChallengeOutcome{Kind: ChallengeDisabled, Block: answer.Fallback != "allow"}
	}

	// An absolute URL from the control plane wins, and is read before the
	// token: a response may legitimately carry one without the other.
	if strings.HasPrefix(answer.ChallengeURL, "https://") || strings.HasPrefix(answer.ChallengeURL, "http://") {
		return ChallengeOutcome{Kind: ChallengeRedirect, RedirectURL: answer.ChallengeURL}
	}

	if answer.Token == "" {
		return ChallengeOutcome{Kind: ChallengeUnavailable}
	}

	return ChallengeOutcome{Kind: ChallengeRedirect, RedirectURL: a.securityCheckURL(answer.Token)}
}

// securityCheckURL is where the hosted challenge lives, derived from the API
// base. The two are the same deployment with different hostnames, so `api.` is
// stripped and scheme and port are kept as configured — a self-hosted control
// plane on a non-standard port has to keep working.
func (a *Agent) securityCheckURL(token string) string {
	base := strings.TrimRight(a.config.ApiUrl, "/")

	parsed, err := url.Parse(base)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return base + "/security-check?token=" + url.QueryEscape(token)
	}

	host := parsed.Hostname()
	if trimmed := strings.TrimPrefix(strings.ToLower(host), "api."); trimmed != strings.ToLower(host) {
		host = trimmed
	}
	if port := parsed.Port(); port != "" {
		host = net.JoinHostPort(host, port)
	}

	return (&url.URL{
		Scheme:   strings.ToLower(parsed.Scheme),
		Host:     host,
		Path:     "/security-check",
		RawQuery: "token=" + url.QueryEscape(token),
	}).String()
}

// VerifyPassportCookie reports the payload of a valid passport on this request,
// or nil. A visitor holding one has already passed the challenge, so scoring
// them again is what turns a challenge into a loop with no exit.
func (a *Agent) VerifyPassportCookie(r *http.Request) *PassportPayload {
	cookie, err := r.Cookie(PassportCookie)
	if err != nil || cookie.Value == "" {
		return nil
	}

	return a.verifyPassportValue(cookie.Value, r)
}

// verifyPassportValue checks a passport or pass token against this client.
//
// The header values go in raw. Trimming or lowercasing them here makes the
// binding disagree with the challenge server, which locks every visitor out.
func (a *Agent) verifyPassportValue(value string, r *http.Request) *PassportPayload {
	return VerifyPassport(
		value,
		a.config.LicenseKey,
		r.Header.Get("User-Agent"),
		r.Header.Get("Accept-Language"),
		0,
	)
}

// ExchangePassportToken turns an `?up_token=` handed back by the hosted page
// into the cookie that short-circuits scoring on every later request.
//
// Returns nil when the request carries no token. The bool is false when it
// carries one that does not verify: the only way to hold a pass token is to
// have just passed the challenge, so an invalid one is a block and not a
// visitor to wave through.
func (a *Agent) ExchangePassportToken(r *http.Request) (*http.Cookie, bool) {
	token := r.URL.Query().Get("up_token")
	if token == "" {
		return nil, true
	}

	payload := a.verifyPassportValue(token, r)
	if payload == nil {
		return nil, false
	}

	ttl := ClampTTL(payload.TTL)

	return &http.Cookie{
		Name:     PassportCookie,
		Value:    MintPassport(ttl, a.config.LicenseKey, r.Header.Get("User-Agent"), r.Header.Get("Accept-Language"), 0),
		Path:     "/",
		MaxAge:   ttl,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   requestIsSecure(r),
	}, true
}

// requestURL rebuilds the address the visitor asked for, without the query.
// The control plane validates return_url as an absolute http(s) URL and hands
// it back to the hosted page as the place to return to.
func requestURL(r *http.Request) string {
	scheme := "http"
	if requestIsSecure(r) {
		scheme = "https"
	}

	host := r.Host
	if host == "" {
		host = r.URL.Host
	}

	return scheme + "://" + host + r.URL.Path
}

func requestIsSecure(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}

	// First hop wins, same as the forwarded client address.
	forwarded := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0])

	return strings.EqualFold(forwarded, "https")
}

// VerdictKind is what an adapter should do with a request.
type VerdictKind int

const (
	// VerdictAllow: hand the request to the application.
	VerdictAllow VerdictKind = iota
	// VerdictPassport: a pass token was redeemed. Set Cookie and redirect to
	// Location, which is the same path with `?up_token=` stripped off.
	VerdictPassport
	// VerdictChallenge: redirect to Location, the hosted challenge page.
	VerdictChallenge
	// VerdictBlock: answer with the block page.
	VerdictBlock
)

// Verdict is one request's outcome, decided once and rendered by whichever
// adapter is in use. Both shipped adapters go through here so they cannot
// disagree about the challenge tier the way they disagreed about nothing else.
type Verdict struct {
	Kind     VerdictKind
	Location string
	Cookie   *http.Cookie
}

// Inspect runs the full request path: passport, token exchange, scoring, and —
// when the score warrants it — the round trip that starts a challenge.
func (a *Agent) Inspect(r *http.Request) Verdict {
	// A visitor who already holds a passport is not scored again.
	if a.VerifyPassportCookie(r) != nil {
		return Verdict{Kind: VerdictAllow}
	}

	cookie, ok := a.ExchangePassportToken(r)
	if !ok {
		return Verdict{Kind: VerdictBlock}
	}
	if cookie != nil {
		// Redirect to strip `?up_token=` off the URL: leaving it on costs a
		// wasted round trip and puts a pass token in every referrer header.
		return Verdict{Kind: VerdictPassport, Location: r.URL.Path, Cookie: cookie}
	}

	res := a.CheckRequest(r)
	a.SendTelemetry(r, res)

	switch res.Action {
	case "block":
		return Verdict{Kind: VerdictBlock}
	case "challenge":
		switch outcome := a.StartChallenge(requestURL(r)); outcome.Kind {
		case ChallengeRedirect:
			return Verdict{Kind: VerdictChallenge, Location: outcome.RedirectURL}
		case ChallengeDisabled:
			if outcome.Block {
				return Verdict{Kind: VerdictBlock}
			}

			return Verdict{Kind: VerdictAllow}
		default:
			// No challenge was issued, so nothing was passed. Failing open here
			// would make an unreachable challenge service the way through.
			return Verdict{Kind: VerdictBlock}
		}
	}

	return Verdict{Kind: VerdictAllow}
}

const blockHTML = `<!DOCTYPE html><html><head><title>Access Denied</title><style>body{background:#000;color:#fff;font-family:sans-serif;padding:50px;text-align:center;}</style></head><body><h1>403 Forbidden</h1><p>Request blocked by Relintio WAF protection.</p></body></html>`
