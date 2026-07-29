package relintio

// The two ends of the challenge tier, asserted through the shipped middleware.
//
// Both were dead. The passport verifier had a passing conformance suite and no
// caller, so a visitor who solved a challenge was re-scored on the next request
// and challenged again — a loop with no exit. And the redirect pointed at
// `/_relintio/challenge`, a path this SDK neither serves nor registers, so the
// visitor landed in the application's own 404.

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

const testLicenseKey = "UP_LIVE_middleware0123456789abcdef"

// blockingAgent scores every request straight into the tier under test.
func blockingAgent(t *testing.T, apiURL, action string) *Agent {
	t.Helper()

	agent := NewAgent(Config{LicenseKey: testLicenseKey, ApiUrl: apiURL, Domain: "example.com"})
	t.Cleanup(agent.StopSync)
	// Score 0: the verdict comes from the rule's own action, so a challenge
	// stays a challenge instead of being escalated by the additive thresholds.
	agent.rules = []Rule{{Type: "path", Pattern: "/", Condition: "contains", Action: action, Score: 0}}

	return agent
}

// challengeServer answers /agent/challenge/init with a canned body and swallows
// telemetry, which the middleware fires at the same host.
func challengeServer(t *testing.T, status int, body string) *httptest.Server {
	t.Helper()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/agent/challenge/init") {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"rules":[]}`))

			return
		}

		// challenge/init sits behind the same signature middleware as every
		// other ingest endpoint, so an unsigned call here would 401 and the
		// visitor would never reach the challenge.
		got, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read challenge/init body: %v", err)
		}
		assertSigned(t, capture{body: got, headers: r.Header.Clone()}, testLicenseKey)

		var sent map[string]any
		if err := json.Unmarshal(got, &sent); err != nil {
			t.Errorf("challenge/init body is not JSON: %v", err)
		}
		if returnURL, _ := sent["return_url"].(string); !strings.HasSuffix(returnURL, "/dashboard") {
			t.Errorf("return_url = %q, want the request's own URL", returnURL)
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(server.Close)

	return server
}

func protected(agent *Agent) http.Handler {
	return Middleware(agent)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("origin"))
	}))
}

func serve(handler http.Handler, req *http.Request) *httptest.ResponseRecorder {
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, req)

	return recorder
}

func TestChallengeRedirectsToTheHostedPage(t *testing.T) {
	server := challengeServer(t, http.StatusOK, `{"status":"success","token":"OPAQUE-TOKEN","challenge_url":"https://relintio.com/security-check?token=OPAQUE-TOKEN"}`)
	agent := blockingAgent(t, server.URL, "challenge")

	res := serve(protected(agent), httptest.NewRequest("GET", "http://shop.example.com/dashboard", nil))

	location := res.Header().Get("Location")
	if !strings.Contains(location, "/security-check") {
		t.Errorf("Location = %q, want the hosted challenge page", location)
	}
	if strings.Contains(location, "_relintio/challenge") || strings.Contains(res.Body.String(), "_relintio/challenge") {
		t.Errorf("still pointing the visitor at a path this SDK does not serve: %q", location)
	}
	if header := res.Header().Get("X-Relintio-Challenge-URL"); header != location {
		t.Errorf("X-Relintio-Challenge-URL = %q, want %q", header, location)
	}
	// The licence key must never reach the visitor.
	if strings.Contains(location, testLicenseKey) || strings.Contains(res.Body.String(), testLicenseKey) {
		t.Error("the challenge response leaks the licence key")
	}
}

// Derived rather than taken from the response: the control plane may answer
// with a token and no absolute URL, and the agent still has to know where the
// hosted page lives.
func TestChallengeDerivesTheHostedPageFromTheApiUrl(t *testing.T) {
	agent := NewAgent(Config{LicenseKey: testLicenseKey, ApiUrl: "https://api.relintio.com/v1"})
	t.Cleanup(agent.StopSync)

	if got := agent.securityCheckURL("a token/with symbols"); got != "https://relintio.com/security-check?token="+url.QueryEscape("a token/with symbols") {
		t.Errorf("securityCheckURL = %q", got)
	}
}

func TestChallengeDisabledHonoursTheFallback(t *testing.T) {
	for _, tc := range []struct {
		fallback string
		status   int
		body     string
	}{
		{fallback: "allow", status: http.StatusOK, body: `{"status":"challenge_disabled","fallback":"allow"}`},
		{fallback: "block", status: http.StatusOK, body: `{"status":"challenge_disabled","fallback":"block"}`},
		// Absent means the default, which is block.
		{fallback: "block", status: http.StatusOK, body: `{"status":"challenge_disabled"}`},
	} {
		server := challengeServer(t, tc.status, tc.body)
		agent := blockingAgent(t, server.URL, "challenge")

		res := serve(protected(agent), httptest.NewRequest("GET", "http://shop.example.com/dashboard", nil))

		if tc.fallback == "allow" {
			if res.Code != http.StatusOK || res.Body.String() != "origin" {
				t.Errorf("%s: status %d body %q, want the request through to the application", tc.body, res.Code, res.Body)
			}

			continue
		}
		if res.Code != http.StatusForbidden {
			t.Errorf("%s: status %d, want 403", tc.body, res.Code)
		}
		if res.Header().Get("Location") != "" {
			t.Errorf("%s: redirected a visitor the licence wants blocked", tc.body)
		}
	}
}

// A challenge the control plane cannot issue is not a challenge that passed.
func TestChallengeFailsClosedWhenTheControlPlaneIsUnreachable(t *testing.T) {
	// Port 9 is the discard service: unroutable on purpose.
	agent := blockingAgent(t, "http://127.0.0.1:9", "challenge")

	res := serve(protected(agent), httptest.NewRequest("GET", "http://shop.example.com/dashboard", nil))

	if res.Code != http.StatusForbidden {
		t.Errorf("status = %d, want 403", res.Code)
	}
	if res.Body.String() == "origin" {
		t.Error("an unreachable challenge service let a suspicious visitor through")
	}
}

func TestValidPassportShortCircuitsScoring(t *testing.T) {
	server := challengeServer(t, http.StatusOK, `{"status":"success","token":"OPAQUE-TOKEN"}`)
	agent := blockingAgent(t, server.URL, "block")

	req := httptest.NewRequest("GET", "http://shop.example.com/dashboard", nil)
	req.Header.Set("User-Agent", "Mozilla/5.0")
	req.Header.Set("Accept-Language", "de-DE,de;q=0.9")

	// Without one, this request is blocked outright.
	if res := serve(protected(agent), req); res.Code != http.StatusForbidden {
		t.Fatalf("without a passport: status = %d, want 403", res.Code)
	}

	req.AddCookie(&http.Cookie{
		Name:  PassportCookie,
		Value: MintPassport(3600, testLicenseKey, "Mozilla/5.0", "de-DE,de;q=0.9", 0),
	})

	res := serve(protected(agent), req)
	if res.Code != http.StatusOK || res.Body.String() != "origin" {
		t.Errorf("with a passport: status %d body %q, want the request through", res.Code, res.Body)
	}
}

// The binding is what stops a passport being lifted from one client and
// replayed by another.
func TestPassportBoundToAnotherClientDoesNotShortCircuit(t *testing.T) {
	server := challengeServer(t, http.StatusOK, `{"status":"success","token":"OPAQUE-TOKEN"}`)
	agent := blockingAgent(t, server.URL, "block")

	for _, value := range []string{
		MintPassport(3600, testLicenseKey, "curl/8.4.0", "de-DE,de;q=0.9", 0),
		MintPassport(3600, "a-different-licence-key", "Mozilla/5.0", "de-DE,de;q=0.9", 0),
		// Long expired, well past the 60s of skew.
		MintPassport(-7200, testLicenseKey, "Mozilla/5.0", "de-DE,de;q=0.9", 0),
		"not-a-passport",
	} {
		req := httptest.NewRequest("GET", "http://shop.example.com/dashboard", nil)
		req.Header.Set("User-Agent", "Mozilla/5.0")
		req.Header.Set("Accept-Language", "de-DE,de;q=0.9")
		req.AddCookie(&http.Cookie{Name: PassportCookie, Value: value})

		if res := serve(protected(agent), req); res.Code != http.StatusForbidden {
			t.Errorf("%.24s...: status = %d, want 403", value, res.Code)
		}
	}
}

// The other half of the loop: the hosted page sends the visitor back with a
// pass token, and the agent turns it into the cookie the check above reads.
func TestUpTokenIsExchangedForAPassportCookie(t *testing.T) {
	server := challengeServer(t, http.StatusOK, `{"status":"success","token":"OPAQUE-TOKEN"}`)
	agent := blockingAgent(t, server.URL, "block")

	token := MintPassport(3600, testLicenseKey, "Mozilla/5.0", "de-DE,de;q=0.9", 0)
	req := httptest.NewRequest("GET", "http://shop.example.com/dashboard?up_token="+url.QueryEscape(token)+"&ref=1", nil)
	req.Header.Set("User-Agent", "Mozilla/5.0")
	req.Header.Set("Accept-Language", "de-DE,de;q=0.9")

	res := serve(protected(agent), req)

	if res.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302", res.Code)
	}
	// The redirect exists to strip ?up_token= off the URL; leaving it on means
	// a wasted round trip and a pass token in every referrer header.
	if location := res.Header().Get("Location"); location != "/dashboard" {
		t.Errorf("Location = %q, want the path with the query stripped", location)
	}

	cookies := (&http.Response{Header: res.Header()}).Cookies()
	if len(cookies) != 1 || cookies[0].Name != PassportCookie {
		t.Fatalf("cookies = %v, want one %s", cookies, PassportCookie)
	}
	if !cookies[0].HttpOnly || cookies[0].Path != "/" || cookies[0].SameSite != http.SameSiteLaxMode {
		t.Errorf("cookie attributes = %+v", cookies[0])
	}
	if VerifyPassport(cookies[0].Value, testLicenseKey, "Mozilla/5.0", "de-DE,de;q=0.9", 0) == nil {
		t.Error("the minted cookie does not verify against the client it was issued to")
	}
}

// The only way to hold a pass token is to have just solved the challenge, so an
// invalid one is not a visitor to wave through.
func TestInvalidUpTokenIsRejected(t *testing.T) {
	server := challengeServer(t, http.StatusOK, `{"status":"success","token":"OPAQUE-TOKEN"}`)
	agent := blockingAgent(t, server.URL, "block")

	req := httptest.NewRequest("GET", "http://shop.example.com/dashboard?up_token=v2.forged.forged", nil)
	req.Header.Set("User-Agent", "Mozilla/5.0")

	res := serve(protected(agent), req)
	if res.Code != http.StatusForbidden {
		t.Errorf("status = %d, want 403", res.Code)
	}
	if len((&http.Response{Header: res.Header()}).Cookies()) != 0 {
		t.Error("a forged pass token was exchanged for a passport")
	}
}
