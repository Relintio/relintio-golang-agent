package relintio

// Conformance against the platform's shared rule-condition contract.
//
// The vectors are shared by every SDK that evaluates synced rules. A failure
// here means a rule an operator authored in the dashboard means something
// different in this runtime than it does in the next one — which is how a
// `regex` rule ends up matched as a substring, and how a `header` rule ends up
// scoring nothing at all, with no error anywhere.

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"
)

// This SDK evaluates `regex` conditions with the standard library engine, so no
// vector is skipped. The contract permits an SDK to skip the vectors marked
// `skip_if_unsupported` — never to approximate them with a substring match —
// and a skip taken here is named in the test output rather than passing quietly.
const regexConditionSupported = true

type ruleVectorFile struct {
	Vectors []struct {
		Name string `json:"name"`
		Rule struct {
			Type      string `json:"type"`
			Pattern   string `json:"pattern"`
			Condition string `json:"condition"`
		} `json:"rule"`
		Request struct {
			IP        string            `json:"ip"`
			Path      string            `json:"path"`
			UserAgent string            `json:"user_agent"`
			Headers   map[string]string `json:"headers"`
		} `json:"request"`
		Matches           bool `json:"matches"`
		SkipIfUnsupported bool `json:"skip_if_unsupported"`
	} `json:"vectors"`
}

func ruleVectors(t *testing.T) ruleVectorFile {
	t.Helper()

	raw, err := os.ReadFile(filepath.Join("..", "..", "contracts", "rule-conditions-v1.json"))
	if err != nil {
		t.Fatalf("read rule vectors: %v", err)
	}

	var v ruleVectorFile
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("parse rule vectors: %v", err)
	}
	if len(v.Vectors) == 0 {
		t.Fatal("rule vectors are empty")
	}

	return v
}

func TestRuleConditionVectors(t *testing.T) {
	for _, c := range ruleVectors(t).Vectors {
		if c.SkipIfUnsupported && !regexConditionSupported {
			t.Logf("SKIP %q: this SDK does not implement the %s condition", c.Name, c.Rule.Condition)
			continue
		}

		headers := http.Header{}
		for name, value := range c.Request.Headers {
			headers.Set(name, value)
		}

		facts := RequestFacts{
			IP:        c.Request.IP,
			Path:      c.Request.Path,
			UserAgent: c.Request.UserAgent,
			Headers:   headers,
		}
		rule := Rule{Type: c.Rule.Type, Pattern: c.Rule.Pattern, Condition: c.Rule.Condition}

		if got := matchRule(rule, facts); got != c.Matches {
			t.Errorf("%s: matchRule = %v, want %v", c.Name, got, c.Matches)
		}
	}
}

// The vectors carry no unknown-condition case for the `header` type, and that
// is the one shape where failing closed is not free: presence does not consult
// the pattern as a value, so without a guard a `starts_with` header rule would
// match on the strength of the header existing.
func TestUnknownConditionNeverMatchesAHeaderRule(t *testing.T) {
	headers := http.Header{}
	headers.Set("X-Scanner", "nuclei")
	facts := RequestFacts{Headers: headers}

	if matchRule(Rule{Type: "header", Pattern: "X-Scanner", Condition: "starts_with"}, facts) {
		t.Error("a header presence rule matched on a condition this SDK does not implement")
	}
	if !matchRule(Rule{Type: "header", Pattern: "X-Scanner", Condition: "contains"}, facts) {
		t.Error("the same rule on a known condition stopped matching")
	}
}

// A rule that matches contributes its score and its action; the vectors only
// cover the matching, so this covers the wiring from a real request through to
// the verdict — including the `header` type, which had no branch at all.
func TestCheckRequestEvaluatesHeaderRules(t *testing.T) {
	agent := &Agent{rules: []Rule{
		{Type: "header", Pattern: "X-Scanner", Condition: "contains", Action: "block", Score: 100},
	}}

	req, err := http.NewRequest("GET", "http://example.com/", nil)
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	if res := agent.CheckRequest(req); res.Action != "allow" {
		t.Errorf("without the header: action = %q, want allow", res.Action)
	}

	req.Header.Set("X-Scanner", "nuclei")
	if res := agent.CheckRequest(req); res.Action != "block" {
		t.Errorf("with the header: action = %q, want block", res.Action)
	}
}

// The rungs a running total escalates on come from the policy, so an agent
// holding none escalates nothing. Two challenge rules that would add up to a
// block under a synced policy stay a challenge without one, and a rule that
// asks for a block outright still blocks: the rungs escalate a total, they are
// not what makes a single rule bite.
func TestCheckRequestEscalatesOnlyOnSyncedThresholds(t *testing.T) {
	rules := []Rule{
		{Type: "ip", Pattern: "203.0.113.10", Condition: "equals", Action: "challenge", Score: 60},
		{Type: "user_agent", Pattern: "curl", Condition: "contains", Action: "challenge", Score: 60},
	}

	req, err := http.NewRequest("GET", "http://example.com/", nil)
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	req.RemoteAddr = "203.0.113.10:5555"
	req.Header.Set("User-Agent", "curl/8.4.0")

	withoutPolicy := &Agent{rules: rules}
	if res := withoutPolicy.CheckRequest(req); res.Action != "challenge" {
		t.Errorf("with no rungs: action = %q, want challenge", res.Action)
	}

	block, challenge := 100, 50
	withPolicy := &Agent{rules: rules, enforcement: &Enforcement{
		RuleThresholds: &RuleThresholds{Block: &block, Challenge: &challenge},
	}}
	if res := withPolicy.CheckRequest(req); res.Action != "block" {
		t.Errorf("with rungs: action = %q, want block", res.Action)
	}

	single := &Agent{rules: []Rule{{Type: "ip", Pattern: "203.0.113.10", Condition: "equals", Action: "block", Score: 100}}}
	if res := single.CheckRequest(req); res.Action != "block" {
		t.Errorf("a block rule with no rungs: action = %q, want block", res.Action)
	}
}

// The licence's other release valve, and the one this agent ignored until
// 2026-08-13. Every entry an operator typed into Traffic Access → bypass paths
// did nothing here: the field arrived on the wire, nothing read it, and the
// route the operator had excluded was enforced with no error and no log line.
//
// The bypass is read ahead of the shared blocklist as well as the customer's
// own rules, because a webhook receiver excluded from one and not the other is
// excluded from nothing that matters.
func TestCheckRequestHonoursBypassPaths(t *testing.T) {
	req, err := http.NewRequest("POST", "http://example.com/webhooks/stripe", nil)
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	req.RemoteAddr = "203.0.113.10:5555"

	rules := []Rule{{Type: "path", Pattern: "/", Condition: "contains", Action: "block", Score: 100}}

	enforced := &Agent{rules: rules}
	if res := enforced.CheckRequest(req); res.Action != "block" {
		t.Fatalf("without a bypass: action = %q, want block", res.Action)
	}

	bypassed := &Agent{rules: rules, bypassPaths: []string{"/webhooks/"}}
	res := bypassed.CheckRequest(req)
	if res.Action != "allow" {
		t.Errorf("with a bypass: action = %q, want allow", res.Action)
	}
	if res.Reason != "bypass_path" {
		t.Errorf("reason = %q, want bypass_path", res.Reason)
	}

	// Ahead of the shared blocklist too.
	onList := &Agent{
		rules:       rules,
		bypassPaths: []string{"/webhooks/"},
		blocklist:   &blocklistIndex{addresses: map[string]struct{}{"203.0.113.10": {}}},
	}
	if res := onList.CheckRequest(req); res.Action != "allow" {
		t.Errorf("blocklisted address on a bypassed path: action = %q, want allow", res.Action)
	}

	// A blank entry is not a prefix every path starts with. One stray empty
	// line in the dashboard textarea would otherwise switch the site off.
	blank := &Agent{rules: rules, bypassPaths: []string{"", "   "}}
	if res := blank.CheckRequest(req); res.Action != "block" {
		t.Errorf("with a blank bypass entry: action = %q, want block", res.Action)
	}
}

// The field has to survive a sync, not only be readable when it is set by hand.
func TestSyncKeepsBypassPaths(t *testing.T) {
	var res RuleResponse
	if err := json.Unmarshal([]byte(`{"rules":[],"bypass_paths":["/healthz","/webhooks/"]}`), &res); err != nil {
		t.Fatalf("decode: %v", err)
	}

	if len(res.BypassPaths) != 2 || res.BypassPaths[0] != "/healthz" {
		t.Errorf("bypass paths = %v, want the two the policy carried", res.BypassPaths)
	}
}
