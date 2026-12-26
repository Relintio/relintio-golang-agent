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
	Rules       *[]Rule      `json:"rules"`
	Status      string       `json:"status"`
	Enforcement *Enforcement `json:"enforcement"`

	// WhitelistIPs is the licence's own allowlist: the release valve an
	// operator reaches for when the shared list below catches their office.
	WhitelistIPs []string `json:"whitelist_ips"`

	// BypassPaths is the other release valve, and the one this agent ignored.
	//
	// The control plane has sent it on this wire since the typed settings were
	// added, the dashboard offers it as the way to keep a webhook receiver, a
	// payment callback or a health check out of enforcement, and every entry an
	// operator typed into it did nothing here. There was no error and no log
	// line: the policy synced, the rules fired, and the path the operator had
	// excluded was enforced anyway.
	BypassPaths []string `json:"bypass_paths"`

	// The shared threat-intelligence blocklist, under the names the whole
	// fleet uses for it.
	//
	// GlobalBlockedIPs is a pointer because the control plane sends it only
	// when it has changed: null means "you already have this version", and
	// overwriting the index with an empty list on that answer would switch the
	// layer off between one sync and the next. BlockedIPsVersion is what makes
	// that distinguishable and what the index is keyed on.
	GlobalBlockedIPs  *[]string `json:"global_blocked_ips"`
	BlockedIPsVersion *int64    `json:"blocked_ips_version"`
	BlockedCIDRs      []string  `json:"blocked_cidrs"`

	// The geo fence, the VPN shield, SEO Safety and Obsidian. A pointer because
	// the control plane sends the block only to an agent that asked for it by
	// echoing `layers_version`, so nil is "this deployment does not carry the
	// layers" rather than "the layers are all switched off".
	Layers *Layers `json:"layers"`

	// The published crawler and provider ranges. A pointer for the same reason
	// GlobalBlockedIPs is one: the control plane answers null when this agent
	// already holds the current sets, and rebuilding an empty index on that
	// answer would switch two layers off between one sync and the next.
	Ranges        *rangeSetPolicy `json:"ranges"`
	RangesVersion *int64          `json:"ranges_version"`
}

// Enforcement carries the numbers this package does not hold.
//
// RuleThresholds is what a running total of rule scores escalates to on its
// own, which is how two rules that each only ask for a challenge add up to a
// block. Those rungs are per-licence values on the control plane's side of the
// line, and this repository is public, so they arrive in the policy rather than
// being written here.
//
// Both pointers are nil when the field is absent, which is what an agent
// talking to a control plane that predates it sees. CheckRequest escalates
// nothing in that case and honours each matched rule's own action, which is the
// same posture the agent takes before its first sync.
type Enforcement struct {
	RuleThresholds *RuleThresholds `json:"rule_thresholds"`
	ActionScores   map[string]int  `json:"action_scores"`
}

// RuleThresholds is the pair of rungs a running total escalates on.
type RuleThresholds struct {
	Block     *int `json:"block"`
	Challenge *int `json:"challenge"`
}

// AllowSampleRate is the fraction of allowed requests reported to the platform.
//
// It must match the platform's allow-sample rate and the rate the compiled
// engine uses. All three feed one meter: the platform multiplies a reported
// ALLOW back up by this rate to estimate real traffic, and that correction is
// only valid if every agent samples at the same rate. It is a constant rather
// than a setting for that reason.
//
// Blocks, challenges, decoys and slows are never sampled: they are the security
// record, and the platform counts them at face value.
const AllowSampleRate = 0.01

// staticAssetExtensions is what counts as a static asset when deciding whether
// a decision is reported.
//
// Every runtime carries this same list and the SDK metering contract test holds
// them to it, because the answer to "what does one page view cost" must not
// depend on which install path the customer picked. It did: the runtimes
// disagreed about clean subresources, so the same site on the same plan burned
// its allowance at wildly different rates for no reason a customer could see.
//
// Unexported because a package-level slice is writable by anything that can
// name it, and a caller trimming an entry off it would quietly change what that
// install bills, which is the defect this list exists to close.
var staticAssetExtensions = []string{
	"css", "js", "mjs", "cjs", "map",
	"png", "jpg", "jpeg", "gif", "svg", "ico", "bmp", "webp", "avif",
	"woff", "woff2", "ttf", "otf", "eot",
	"mp4", "webm", "ogg", "mp3", "wav",
	"pdf",
}

// isStaticAssetPath reports whether a request path is a static asset.
//
// A case-insensitive suffix match against the path with the query string
// stripped, so /app.css?v=3 is an asset. Only the end of the path counts, which
// is what keeps /logo.png/../admin out: it does not end in an extension, and a
// path that reaches the application behind this agent is a decision worth
// reporting however it is dressed up.
func isStaticAssetPath(path string) bool {
	if index := strings.IndexByte(path, '?'); index >= 0 {
		path = path[:index]
	}

	lowered := strings.ToLower(path)
	for _, extension := range staticAssetExtensions {
		if strings.HasSuffix(lowered, "."+extension) {
			return true
		}
	}

	return false
}

type Agent struct {
	config      Config
	rules       []Rule
	enforcement *Enforcement
	whitelist   []string
	bypassPaths []string
	blocklist   *blocklistIndex

	// The geo fence, the VPN shield, SEO Safety and Obsidian, as last synced.
	// Nil before a policy carrying them has arrived, and nil means all four
	// stand aside, which is what this agent did before it could read them.
	layers *Layers

	// The published ranges, as last synced. Nil before a policy carrying them
	// has arrived, and a nil set answers nothing, which stands both layers
	// aside exactly as an unanswered lookup does.
	ranges *RangeSets

	// The content version of the sets held, echoed on every sync so the control
	// plane can answer with a delta. Zero before the first policy carrying one.
	rangesVersion int64

	mu          sync.RWMutex
	client      *http.Client
	stopCh      chan struct{}
	telemetryCh chan telemetryEvent
	startOnce   sync.Once
	stopOnce    sync.Once

	// Country and reverse DNS, resolved off the request path. See resolve.go
	// for why none of this is ever consulted synchronously.
	geoCache     *factCache
	rdnsCache    *factCache
	crawlerCache *factCache
	resolveCh    chan resolveJob
}

const agentVersion = "0.5.1"

// syncBodyLimit bounds a policy body.
//
// Raised from a megabyte when the shared blocklist joined the payload: the first
// sync after a deployment legitimately carries the whole feed, and the old
// ceiling turned that into a rejected policy and an agent enforcing nothing. It
// is still a ceiling rather than no limit, because an unbounded read from the
// network is a way to be shut down by something upstream of us.
const syncBodyLimit = 16 * 1024 * 1024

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
		config:       cfg,
		client:       &http.Client{Timeout: 10 * time.Second},
		stopCh:       make(chan struct{}),
		telemetryCh:  make(chan telemetryEvent, 1024),
		geoCache:     newFactCache(),
		rdnsCache:    newFactCache(),
		crawlerCache: newFactCache(),
		resolveCh:    make(chan resolveJob, 1024),
	}
	go agent.telemetryLoop()
	go agent.resolveLoop()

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
	// Sending blocked_ips_version is how this agent asks for the shared
	// blocklist at all. The control plane holds the lists back from an agent
	// that does not, because the full feed is far larger than a policy body an
	// older release would accept, and echoing the version it already holds is
	// what turns every later sync into a delta rather than the whole feed
	// again.
	payload := map[string]interface{}{
		"license_key":         a.config.LicenseKey,
		"domain":              a.config.Domain,
		"protocol_version":    1,
		"agent_kind":          "go",
		"agent_version":       agentVersion,
		"capabilities":        []string{"custom_rules", "telemetry", "blocklist", "geo", "vpn_shield", "seo_safety", "obsidian:body", "published_ranges"},
		"blocked_ips_version": a.blocklistVersion(),
		// And this is how it asks for the four layers. An agent that does not
		// send it is answered without them, so a deployment that predates this
		// release receives a byte-identical payload.
		"layers_version": LayersVersion,
		// And this is how it asks for the published ranges. The number is the
		// content version it already holds rather than a contract number, so
		// every sync after the first is answered with null and costs nothing.
		"ranges_version": a.rangeSetsVersion(),
	}
	resp, err := a.postSigned(url, payload)
	if err != nil {
		return false
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return false
	}

	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, syncBodyLimit+1))
	if err != nil {
		return false
	}
	if len(bodyBytes) > syncBodyLimit {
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
	// Replaced with whatever this policy carried, including nothing. A control
	// plane that stops sending the block is one whose rungs no longer apply,
	// and keeping the previous pair would be enforcing a policy that has been
	// withdrawn.
	a.enforcement = res.Enforcement
	a.whitelist = res.WhitelistIPs
	a.bypassPaths = res.BypassPaths
	// Replaced with whatever this policy carried, including nothing. A control
	// plane that stops sending the block is one whose layers no longer apply,
	// and keeping the previous one would be enforcing a withdrawn policy.
	a.layers = res.Layers
	a.applyBlocklist(&res)
	a.applyRanges(&res)
	a.mu.Unlock()
	return true
}

// LayersVersion is the layer contract this agent implements, echoed on every
// sync. See contracts/policy-layers-v1.json.
const LayersVersion = 1

// ApplyPolicy applies a /agent/verify body without making the call.
//
// The same path a sync takes, exposed so an install can seed a policy from a
// file it holds and so the cross-runtime layer suite can drive this agent
// without a control plane in front of it. Returns false for a body that is not
// a policy, and a body that is not a policy never replaces one that is.
func (a *Agent) ApplyPolicy(body []byte) bool {
	var res RuleResponse

	if err := json.Unmarshal(body, &res); err != nil {
		return false
	}

	if res.Rules == nil {
		return false
	}

	a.mu.Lock()
	defer a.mu.Unlock()

	a.rules = *res.Rules
	a.enforcement = res.Enforcement
	a.whitelist = res.WhitelistIPs
	a.bypassPaths = res.BypassPaths
	a.layers = res.Layers
	a.applyBlocklist(&res)
	a.applyRanges(&res)

	return true
}

// applyRanges prepares the published sets this policy carried.
//
// A block that is present replaces what is held, including when it carries
// empty lists or a timestamp of zero: that is the control plane saying the
// platform has these sets configured and has never fetched one, which is a
// state both layers have to be able to see. A block that is absent or null
// leaves what is held alone, because that is what a delta answer means.
//
// The caller holds the write lock.
func (a *Agent) applyRanges(res *RuleResponse) {
	if res.RangesVersion != nil {
		a.rangesVersion = *res.RangesVersion
	}

	if res.Ranges == nil {
		return
	}

	a.ranges = newRangeSets(res.Ranges, a.ranges)
}

// rangeSetsVersion is the content version of the published sets this agent
// holds, or 0 before it has been sent any.
func (a *Agent) rangeSetsVersion() int64 {
	a.mu.RLock()
	defer a.mu.RUnlock()

	return a.rangesVersion
}

// Layers is the layer policy in force, or nil when none has been synced.
func (a *Agent) Layers() *Layers {
	a.mu.RLock()
	defer a.mu.RUnlock()

	return a.layers
}

// blocklistVersion is the version of the address list this agent holds, or 0
// before its first sync. Sent with every policy request so the control plane can
// answer with a delta.
func (a *Agent) blocklistVersion() int64 {
	a.mu.RLock()
	defer a.mu.RUnlock()

	if a.blocklist == nil {
		return 0
	}

	return a.blocklist.version
}

// applyBlocklist prepares the shared lists this policy carried.
//
// Built once per sync rather than once per request, and only when something
// actually changed: the address set is keyed on the version the control plane
// sends, the range index on the list itself. A policy carrying neither leaves
// whatever is in force alone, which is what a delta answer means.
//
// The caller holds the write lock.
func (a *Agent) applyBlocklist(res *RuleResponse) {
	if res.BlockedIPsVersion == nil && res.GlobalBlockedIPs == nil && res.BlockedCIDRs == nil {
		// A control plane that does not carry the lists at all. Nothing to
		// apply and nothing to withdraw.
		return
	}

	next := &blocklistIndex{}
	if a.blocklist != nil {
		*next = *a.blocklist
	}

	if res.BlockedIPsVersion != nil {
		version := *res.BlockedIPsVersion

		// A null list on a version we already hold is "unchanged", not "empty".
		if res.GlobalBlockedIPs != nil || next.addresses == nil || next.version != version {
			if res.GlobalBlockedIPs != nil {
				addresses := make(map[string]struct{}, len(*res.GlobalBlockedIPs))
				for _, entry := range *res.GlobalBlockedIPs {
					if entry != "" {
						addresses[entry] = struct{}{}
					}
				}
				next.addresses = addresses
			}

			next.version = version
		}
	}

	if key := joinRanges(res.BlockedCIDRs); next.ranges == nil || key != next.rangesKey {
		next.ranges = buildCidrIndex(res.BlockedCIDRs)
		next.rangesKey = key
	}

	a.blocklist = next
}

type ThreatResult struct {
	Score  int
	Action string

	// Reason is the code this decision is recorded under, and it is the same
	// code every other runtime records for the same layer. Empty means the
	// customer's own rules decided, which reports as `sdk_rule` the way it
	// always has.
	Reason string
}

func (a *Agent) CheckRequest(r *http.Request) ThreatResult {
	return a.CheckFacts(a.FactsFor(r), r.Header)
}

// CheckFacts is CheckRequest with the resolved facts supplied by the caller.
//
// The door for an install that already knows what this agent would otherwise
// have to look up: a deployment behind a CDN that hands it a country, or one
// that keeps its own reverse DNS cache, can pass them straight in. It is also
// how the cross-runtime layer suite drives the pipeline without a resolver.
func (a *Agent) CheckFacts(layerFacts LayerFacts, headers http.Header) ThreatResult {
	a.mu.RLock()
	defer a.mu.RUnlock()

	// The first layer that stood aside, and why.
	//
	// A stand-aside is not a verdict, so the pipeline carries on past it. It is
	// still the most interesting thing that happened to a request nothing else
	// decided about, so it is carried to the end and reported there. Reporting
	// nothing is what let a geo fence that could not resolve a single country
	// look exactly like a geo fence that matched nobody.
	standAside := ""
	note := func(reason string) {
		if standAside == "" {
			standAside = reason
		}
	}

	facts := RequestFacts{
		IP:        layerFacts.IP,
		Path:      layerFacts.Path,
		UserAgent: layerFacts.UserAgent,
		Headers:   headers,
	}

	// The licence's bypass paths, ahead of every layer including the shared
	// blocklist, which is where the runtimes that already honour them put them.
	// It has to be first: the operator is saying this route is not a place
	// enforcement belongs, and a route excluded from the customer's own rules
	// but not from intelligence gathered elsewhere is excluded from nothing
	// that matters. A payment callback arriving from an address some other site
	// reported is still the payment callback.
	if isBypassed(facts.Path, a.bypassPaths) {
		return ThreatResult{Action: "allow", Reason: "bypass_path"}
	}

	// The trap paths, immediately after. A client that followed an invisible
	// link nothing renders is not a visitor, and the watch list is wider than
	// the one path this licence plants because a crawler that queued a link
	// under an earlier release still has it in flight.
	if verdict := HoneypotVerdict(a.layers, facts.Path); verdict.Action != "" {
		return ThreatResult{Action: verdict.Action, Reason: verdict.Reason}
	}

	// The shared blocklist, ahead of the customer's own rules and in the same
	// place in the pipeline as every other agent on the fleet puts it, so a
	// request refused here is refused for the same reason everywhere.
	//
	// The licence's allowlist is read first and wins. It has to: the shared
	// list is compiled from what other sites saw, and the address it caught may
	// be the customer's own.
	if !isWhitelisted(facts.IP, a.whitelist) {
		// SEO Safety, ahead of the shared list, which is where the thin-wire
		// agents put it: a crawler the customer wants is admitted before
		// anything compiled from what other sites saw can refuse it.
		switch verdict := SEOVerdict(a.layers, a.ranges, layerFacts); verdict.Action {
		case "block", "allow":
			return ThreatResult{Action: verdict.Action, Reason: verdict.Reason}
		case "aside":
			note(verdict.Reason)
		}

		// No score. The shared list is not evidence to be weighed, and the
		// thin-wire agents record these two without one, so a customer reading
		// their event log sees the same entry whichever runtime produced it.
		if a.blocklist.has(facts.IP) {
			return ThreatResult{Action: "block", Reason: "global_blocklist"}
		}

		// The geo fence sits between the address list and the range list,
		// because that is where the thin wire puts it. A visitor in a blocked
		// range and a fenced country is refused for the country.
		switch verdict := GeoVerdict(a.layers, layerFacts); verdict.Action {
		case "block":
			return ThreatResult{Action: "block", Reason: verdict.Reason}
		case "aside":
			// Recorded rather than silent, and the pipeline carries on: an
			// unresolved country is not a verdict.
			note(verdict.Reason)
		}

		if a.blocklist.inRange(facts.IP) {
			return ThreatResult{Action: "block", Reason: "blocked_cidr"}
		}

		// The VPN and proxy shield, after the shared lists and ahead of the
		// customer's own rules.
		switch verdict := VPNVerdict(a.layers, a.ranges, layerFacts); verdict.Action {
		case "block":
			return ThreatResult{Action: "block", Reason: verdict.Reason}
		case "aside":
			note(verdict.Reason)
		}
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

	// The rungs a total escalates on are the policy's. Without them there is
	// nothing to compare a total against, so each matched rule's own action
	// stands, which is what this agent does before its first sync.
	if rungs := a.ruleThresholds(); rungs != nil {
		if rungs.Block != nil && score >= *rungs.Block {
			action = "block"
		} else if rungs.Challenge != nil && score >= *rungs.Challenge && action != "block" {
			action = "challenge"
		}
	}

	return ThreatResult{
		Score:  score,
		Action: action,
		// Only when nothing else has anything to say. A rule that decided
		// reports as `sdk_rule`, which is what it has always done.
		Reason: standAsideReason(action, standAside),
	}
}

// standAsideReason carries a stand-aside into the reported decision, and only
// when the request was allowed and no rule decided.
func standAsideReason(action, standAside string) string {
	if strings.EqualFold(action, "allow") {
		return standAside
	}

	return ""
}

// ruleThresholds returns the synced rungs, or nil when the policy carries none.
//
// The caller already holds the read lock.
func (a *Agent) ruleThresholds() *RuleThresholds {
	if a.enforcement == nil {
		return nil
	}

	return a.enforcement.RuleThresholds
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
// The semantics are the platform's shared rule-condition contract, which every SDK's own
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
		return matchIP(facts.IP, rule.Pattern, rule.Condition)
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

// matchIP applies the two shapes an `ip` pattern can take.
//
// A bare address is compared as a value. One carrying a `/` is a CIDR range,
// and under `equals` the question it asks is containment rather than equality:
// an operator who writes 203.0.113.0/24 means the range, and a string
// comparison against it can only ever answer no.
//
// Containment is defined for `equals` alone. `contains` and `regex` are
// questions about the text of an address, and the platform emits neither for
// this type.
func matchIP(value, pattern, condition string) bool {
	slash := strings.Index(pattern, "/")
	if condition != "equals" || slash < 0 {
		return matchValue(value, pattern, condition)
	}

	// Read through the parser the blocklist index reads a range through, and
	// both sides as they were written. A range nobody can have meant holds
	// nothing: never an error on the decision path, where the only thing there
	// to catch one is the visitor.
	//
	// `net.ParseCIDR` and `net.IP.Contains` both fold a v4-mapped literal down
	// to four bytes, which let a range written for one family hold an address
	// written in the other. Each path here used to fold on a different side of
	// the comparison, so one v4-mapped visitor was inside a customer's rule and
	// outside the shared feed, in one agent, on one request.
	network, bits, ok := parseRange(pattern)
	if !ok {
		return false
	}

	address := addressBytes(value)
	if address == nil {
		return false
	}

	return rangeContains(network, bits, address)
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
	// An asset that came back clean is not a security event, and it is the
	// largest single item on the bill if it is counted as one. A page view is
	// one document and thirty to sixty subresources, so reporting the clean
	// ones makes the same site cost around forty times as much, and not one of
	// those forty is a decision a customer would pay to have made. An asset
	// that was blocked, challenged, decoyed or slowed still reports in full:
	// that one is a decision, and it is the evidence a rule fired.
	if strings.EqualFold(result.Action, "allow") && isStaticAssetPath(r.URL.Path) {
		return
	}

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

	reasonCode := event.result.Reason
	if reasonCode == "" {
		reasonCode = "sdk_rule"
	}

	payload := map[string]interface{}{
		"license_key":      a.config.LicenseKey,
		"ip":               event.ip,
		"user_agent":       event.userAgent,
		"path":             event.path,
		"risk_score":       min(max(event.result.Score, 0), 100),
		"action":           strings.ToUpper(event.result.Action),
		"reason_code":      reasonCode,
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
