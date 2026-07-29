package relintio

// The two halves of the metering contract, in this runtime.
//
// One: an allowed request is sampled, at the one rate the whole fleet uses.
// The platform multiplies a reported ALLOW back up by
// UsageMeterService::ALLOW_SAMPLE_RATE, so an agent reporting all of them
// inflates the customer's meter a hundredfold, and an agent reporting none of
// them leaves their dashboard showing no clean traffic at all.
//
// Two: nothing a control plane can answer with may leave this agent holding an
// empty ruleset. `quota_exceeded` used to do exactly that — a billing state
// switched off a customer's protection — and the shape of that defect was never
// the status string. It was that any 200 body without a `rules` array replaced
// the policy with nothing.

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestAllowSampleRateIsOnePercent(t *testing.T) {
	// The literal is the point: it has to match
	// UsageMeterService::ALLOW_SAMPLE_RATE on the platform, and the platform
	// cannot read this file to find out.
	if AllowSampleRate != 0.01 {
		t.Fatalf("AllowSampleRate = %v, want 0.01 to match UsageMeterService::ALLOW_SAMPLE_RATE", AllowSampleRate)
	}
}

func TestOnlyAllowIsSampled(t *testing.T) {
	// Blocks, challenges, decoys and slows are the security record. The
	// platform counts them at face value, so every one of them is reported.
	for _, action := range []string{"block", "challenge", "decoy", "slow", "BLOCK"} {
		for i := 0; i < 50; i++ {
			if !reportsAction(action) {
				t.Fatalf("a %q was sampled out; only allows may be", action)
			}
		}
	}

	// And an allow is not reported every time. At 1% over 2000 draws the odds
	// of this failing on a correct implementation are nil.
	reported := 0
	for i := 0; i < 2000; i++ {
		if reportsAction("allow") {
			reported++
		}
	}
	if reported == 2000 {
		t.Fatal("every allow was reported; clean traffic is not being sampled")
	}
	if reported > 400 {
		t.Fatalf("%d of 2000 allows reported; the rate is far above 1%%", reported)
	}
}

// verifyServer answers every request with one fixed body.
func verifyServer(t *testing.T, body string) *httptest.Server {
	t.Helper()

	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}))
}

func TestAnUnrecognisedVerifyResponseKeepsTheCachedPolicy(t *testing.T) {
	good := verifyServer(t, `{"status":"success","rules":[{"id":"r1","type":"ip","pattern":"203.0.113.7","condition":"equals","action":"block","score":100}]}`)
	defer good.Close()

	agent := NewAgent(Config{LicenseKey: "sk_live_test_key", ApiUrl: good.URL, Domain: "example.com"})
	defer agent.StopSync()

	if !agent.syncRules() {
		t.Fatal("a well-formed ruleset was not accepted")
	}
	if len(agent.rules) != 1 {
		t.Fatalf("cached %d rules, want 1", len(agent.rules))
	}

	// Every shape the control plane can answer 200 with that is not a policy.
	// The removed `quota_exceeded` is one of them, and is deliberately still
	// exercised: an old deployment may still emit it, and it must now be as
	// inert as any other word this agent does not know.
	for _, body := range []string{
		`{"status":"quota_exceeded"}`,
		`{"status":"something_new"}`,
		`{}`,
		`{"error":"internal"}`,
		`{"rules":null}`,
	} {
		bad := verifyServer(t, body)
		agent.config.ApiUrl = bad.URL

		if agent.syncRules() {
			bad.Close()
			t.Fatalf("%s was accepted as a policy", body)
		}
		if len(agent.rules) != 1 {
			bad.Close()
			t.Fatalf("%s left %d cached rules, want the 1 that was already in force", body, len(agent.rules))
		}
		bad.Close()
	}

	// An explicit empty array is a real, empty policy, and is applied. Without
	// this the guard above could be satisfied by an agent that never accepts a
	// change at all.
	empty := verifyServer(t, `{"status":"success","rules":[]}`)
	defer empty.Close()
	agent.config.ApiUrl = empty.URL

	if !agent.syncRules() {
		t.Fatal("an explicit empty ruleset was rejected")
	}
	if len(agent.rules) != 0 {
		t.Fatalf("cached %d rules after an explicit empty policy, want 0", len(agent.rules))
	}
}
