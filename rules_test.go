package relintio

// Conformance against contracts/rule-conditions-v1.json.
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
