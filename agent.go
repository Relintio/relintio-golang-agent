package relintio

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
)

type Config struct {
	LicenseKey   string
	ApiUrl       string
	Domain       string
	SyncInterval time.Duration
}

type Rule struct {
	ID        string `json:"id"`
	Type      string `json:"type"`      // "ip", "user_agent", "path", "header"
	Pattern   string `json:"pattern"`   // Value to match
	Action    string `json:"action"`    // "block", "challenge", "allow"
	Condition string `json:"condition"` // "equals", "contains", "regex"
	Score     int    `json:"score"`
}

// RuleResponse is what /agent/verify answers with.
//
// Rules is a pointer so that "the field was absent" is distinguishable from
// "the field was an empty list". A control plane that answers with something
// this agent does not recognise — an unknown status, an error envelope, an
// empty object — leaves it nil, and a nil ruleset must never overwrite the one
// already in force. An explicit `"rules": []` is a real, empty policy and is
// applied.
type RuleResponse struct {
	Rules  *[]Rule `json:"rules"`
	Status string  `json:"status"`
}

// AllowSampleRate is the fraction of allowed requests reported to the platform.
//
// It must match UsageMeterService::ALLOW_SAMPLE_RATE on the platform, and
// AgentPayloadService::LOG_ALLOW_SAMPLE_RATE in the compiled engine. All three
// feed one meter: the platform multiplies a reported ALLOW back up by this rate
// to estimate real traffic, and that correction is only valid if every agent
// samples at the same rate. This agent used to report every allowed request,
// which inflated the customer's meter a hundredfold against an install of the
// compiled engine on the same plan.
//
// Blocks, challenges, decoys and slows are never sampled: they are the security
// record, and the platform counts them at face value.
const AllowSampleRate = 0.01

type Agent struct {
	config      Config
	rules       []Rule
	mu          sync.RWMutex
	client      *http.Client
	stopCh      chan struct{}
	telemetryCh chan telemetryEvent
	startOnce   sync.Once
	stopOnce    sync.Once
}

const agentVersion = "0.1.1"

type telemetryEvent struct {
	ip        string
	userAgent string
	path      string
	result    ThreatResult
}

func NewAgent(cfg Config) *Agent {
	if cfg.ApiUrl == "" {
		cfg.ApiUrl = "https://api.relintio.com/v1"
	}
	if cfg.SyncInterval == 0 {
		cfg.SyncInterval = 10 * time.Second
	}

	agent := &Agent{
		config:      cfg,
		client:      &http.Client{Timeout: 10 * time.Second},
		stopCh:      make(chan struct{}),
		telemetryCh: make(chan telemetryEvent, 1024),
	}
	go agent.telemetryLoop()

	return agent
}

func (a *Agent) StartSync() {
	a.startOnce.Do(func() {
		go func() {
			// Run initial sync
			failures := 0

			for {
				success := a.syncRules()
				if success {
					failures = 0
				} else if failures < 5 {
					failures++
				}
				delay := a.nextSyncDelay(failures)
				timer := time.NewTimer(delay)
				select {
				case <-timer.C:
				case <-a.stopCh:
					timer.Stop()
					return
				}
			}
		}()
	})
}

func (a *Agent) StopSync() {
	a.stopOnce.Do(func() { close(a.stopCh) })
}

func (a *Agent) nextSyncDelay(failures int) time.Duration {
	base := a.config.SyncInterval
	if failures > 0 {
		base *= time.Duration(1 << failures)
		if base > 5*time.Minute {
			base = 5 * time.Minute
		}
	}
	return time.Duration(float64(base) * (0.8 + rand.Float64()*0.4))
}

func (a *Agent) syncRules() bool {
	url := fmt.Sprintf("%s/agent/verify", strings.TrimRight(a.config.ApiUrl, "/"))
	payload := map[string]interface{}{
		"license_key":      a.config.LicenseKey,
		"domain":           a.config.Domain,
		"protocol_version": 1,
		"agent_kind":       "go",
		"agent_version":    agentVersion,
		"capabilities":     []string{"custom_rules", "telemetry"},
	}
	resp, err := a.postSigned(url, payload)
	if err != nil {
		return false
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return false
	}

	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, 1024*1024+1))
	if err != nil {
		return false
	}
	if len(bodyBytes) > 1024*1024 {
		return false
	}

	var res RuleResponse
	if err := json.Unmarshal(bodyBytes, &res); err != nil {
		return false
	}

	// No `rules` field means this is not a policy — an unknown status, an error
	// envelope, an empty body that still parsed. Keep enforcing the last policy
	// and treat the sync as failed so it is retried with backoff. Emptying the
	// cache here is how `quota_exceeded` used to switch a customer's protection
	// off over a billing state, and any unrecognised answer would have done the
	// same thing.
	if res.Rules == nil {
		return false
	}

	a.mu.Lock()
	a.rules = *res.Rules
	a.mu.Unlock()
	return true
}

type ThreatResult struct {
	Score  int
	Action string
}

func (a *Agent) CheckRequest(r *http.Request) ThreatResult {
	a.mu.RLock()
	defer a.mu.RUnlock()

	facts := RequestFacts{
		IP:        requestIP(r),
		Path:      r.URL.Path,
		UserAgent: r.UserAgent(),
		Headers:   r.Header,
	}

	score := 0
	action := "allow"

	for _, rule := range a.rules {
		if matched := matchRule(rule, facts); matched {
			score += rule.Score
			if rule.Action == "block" {
				action = "block"
			} else if rule.Action == "challenge" && action != "block" {
				action = "challenge"
			}
		}
	}

	if score >= 100 {
		action = "block"
	} else if score >= 50 && action != "block" {
		action = "challenge"
	}

	return ThreatResult{
		Score:  score,
		Action: action,
	}
}

// RequestFacts is the request as the rule matcher sees it.
type RequestFacts struct {
	IP        string
	Path      string
	UserAgent string
	Headers   http.Header
}

// matchRule evaluates one synced rule against one request.
//
// The semantics are contracts/rule-conditions-v1.json, which every SDK's own
// suite asserts against. Two of them are load-bearing and were both wrong here:
// an unrecognised type or condition must never match — a rule that quietly
// means something other than what its author wrote is worse than one that does
// nothing — and `header` is a type the platform emits (`header_match`) that had
// no branch at all, so such a rule scored zero and reported nothing.
func matchRule(rule Rule, facts RequestFacts) bool {
	// Fail closed before the type is looked at: otherwise the presence form of
	// a header rule would match on a condition this agent cannot evaluate.
	switch rule.Condition {
	case "equals", "contains", "regex":
	default:
		return false
	}

	switch rule.Type {
	case "ip":
		return matchValue(facts.IP, rule.Pattern, rule.Condition)
	case "user_agent":
		return matchValue(facts.UserAgent, rule.Pattern, rule.Condition)
	case "path":
		return matchValue(facts.Path, rule.Pattern, rule.Condition)
	case "header":
		return matchHeader(facts.Headers, rule.Pattern, rule.Condition)
	default:
		return false
	}
}

// matchHeader applies the two shapes a header pattern can take: a bare name
// tests presence with a non-empty value, and `Name: value` tests the named
// header against the value. Whitespace around the colon is not significant.
func matchHeader(headers http.Header, pattern, condition string) bool {
	name, value, hasValue := strings.Cut(pattern, ":")
	name = strings.TrimSpace(name)
	if name == "" {
		return false
	}

	// http.Header canonicalises on the way in and on lookup, so the name is
	// matched case-insensitively without any work here.
	present := headers.Get(name)
	value = strings.TrimSpace(value)
	if !hasValue || value == "" {
		// An empty header is not a signal.
		return present != ""
	}

	return matchValue(present, value, condition)
}

// matchValue is `equals` and `contains` case-insensitive — an IPv6 address
// carries hex letters that runtimes render in different cases, and the same
// dashboard rule has to mean the same thing in all of them — and `regex` a real
// regular expression rather than the substring match it used to collapse to.
func matchValue(val, pattern, condition string) bool {
	switch condition {
	case "equals":
		return strings.EqualFold(val, pattern)
	case "contains":
		return strings.Contains(strings.ToLower(val), strings.ToLower(pattern))
	case "regex":
		expression := ruleRegex(pattern)

		return expression != nil && expression.MatchString(val)
	default:
		return false
	}
}

// ruleRegex compiles a rule pattern once and keeps it.
//
// The key space is the set of patterns the control plane has sent, which is
// bounded by the customer's rule list, so this does not grow without limit. A
// pattern that does not compile is cached as a miss: it never matches and never
// panics, and it is not recompiled on every request to find that out again.
var ruleRegexCache sync.Map

func ruleRegex(pattern string) *regexp.Regexp {
	if cached, ok := ruleRegexCache.Load(pattern); ok {
		expression, _ := cached.(*regexp.Regexp)

		return expression
	}

	expression, err := regexp.Compile(pattern)
	if err != nil {
		expression = nil
	}
	ruleRegexCache.Store(pattern, expression)

	return expression
}

// reportsAction decides whether one decision is one of the ones reported.
//
// Sampled at AllowSampleRate; see that constant for why the rate is fixed.
// Everything that is not an allow is reported in full.
func reportsAction(action string) bool {
	if !strings.EqualFold(action, "allow") {
		return true
	}

	return rand.Float64() <= AllowSampleRate
}

func (a *Agent) SendTelemetry(r *http.Request, result ThreatResult) {
	if !reportsAction(result.Action) {
		return
	}

	event := telemetryEvent{
		ip:        requestIP(r),
		userAgent: r.UserAgent(),
		path:      r.URL.Path,
		result:    result,
	}
	select {
	case a.telemetryCh <- event:
	default:
	}
}

func (a *Agent) telemetryLoop() {
	for {
		select {
		case event := <-a.telemetryCh:
			a.sendTelemetry(event)
		case <-a.stopCh:
			return
		}
	}
}

func (a *Agent) sendTelemetry(event telemetryEvent) {
	url := fmt.Sprintf("%s/agent/log", strings.TrimRight(a.config.ApiUrl, "/"))

	payload := map[string]interface{}{
		"license_key":      a.config.LicenseKey,
		"ip":               event.ip,
		"user_agent":       event.userAgent,
		"path":             event.path,
		"risk_score":       min(max(event.result.Score, 0), 100),
		"action":           strings.ToUpper(event.result.Action),
		"reason_code":      "sdk_rule",
		"protocol_version": 1,
		"agent_kind":       "go",
		"agent_version":    agentVersion,
	}

	resp, err := a.postSigned(url, payload)
	if err != nil {
		return
	}
	resp.Body.Close()
}

// postSigned is the only way this agent talks to the ingest API.
//
// The server rejects unsigned calls outright once agent_signature_mode is
// `required`, which is its default, so a call that skips this is not degraded —
// it is a 401 and a silently blind edge.
//
// The payload is marshalled here, once, and the resulting slice is both what
// gets signed and what gets sent. Signing a struct and handing the struct to
// the HTTP client to encode separately is the failure this shape exists to
// prevent: Go's map marshalling is only ordered by luck of the key names, and a
// signature over bytes that never went on the wire is one the server cannot
// reproduce.
func (a *Agent) postSigned(url string, payload map[string]interface{}) (*http.Response, error) {
	return a.postSignedContext(context.Background(), url, payload)
}

// postSignedContext is postSigned with a deadline of the caller's choosing: the
// challenge round trip happens while a visitor waits, so it cannot have the
// same ceiling as a background sync.
func (a *Agent) postSignedContext(ctx context.Context, url string, payload map[string]interface{}) (*http.Response, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, "POST", url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}

	req.Header.Set("Content-Type", "application/json")
	for name, value := range SigningHeaders(body, a.config.LicenseKey) {
		req.Header.Set(name, value)
	}

	return a.client.Do(req)
}

func requestIP(r *http.Request) string {
	ip := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-For"), ",")[0])
	if ip == "" {
		ip = r.RemoteAddr
	}
	if host, _, err := net.SplitHostPort(ip); err == nil {
		return host
	}
	return strings.Trim(ip, "[]")
}
