package relintio

// Geo fencing, the VPN and proxy shield, SEO Safety and the Obsidian output
// layer.
//
// None of the four reached this agent. A customer could author a geo fence in
// the dashboard, save it, watch it sync and see nothing happen here, with no
// event saying the layer had been skipped. The policy that carries them is
// opted into by echoing `layers_version`, so an install that predates this file
// receives the payload it always received.
//
// THE WHOLE FAMILY IS FAIL-OPEN, and that is a property of this file rather
// than of any one caller. No layer here makes a network call: country and
// reverse DNS arrive already resolved, and a value that could not be resolved
// stands its layer aside with a reason code rather than deciding anything. The
// resolution happens in resolve.go, off the request path, so a lookup that
// fails or times out costs a stand-aside and never a blocked visitor.
//
// contracts/policy-layers-v1.json is the definition all of this is written to,
// and tests/Feature/SdkLayerParityTest.php drives its vectors through this file
// and through every other runtime.

import "strings"

// Layers is the layer policy as the control plane sends it.
//
// Every field is read by name and every one of them may be absent, which is
// what an agent talking to a control plane that predates the block sees. A nil
// *Layers means no layer policy has been synced, and all four stand aside.
type Layers struct {
	Version int `json:"version"`

	// GeoMode is "whitelist" to permit only GeoCountries, and a blocklist
	// otherwise. An unrecognised value reads as a blocklist, which is the
	// permissive of the two.
	GeoMode      string   `json:"geo_mode"`
	GeoCountries []string `json:"geo_countries"`

	VPNEnabled   bool     `json:"vpn_enabled"`
	ProxyDomains []string `json:"proxy_domains"`

	SEOEnabled bool `json:"seo_enabled"`

	ObsidianActive  bool   `json:"obsidian_active"`
	ObsidianMode    string `json:"obsidian_mode"`
	ObsidianCSS     bool   `json:"obsidian_css"`
	ObsidianText    bool   `json:"obsidian_text"`
	ObsidianHeaders bool   `json:"obsidian_headers"`
	GuardRightClick bool   `json:"guard_rightclick"`
	GuardDevtools   bool   `json:"guard_devtools"`
	GuardCopy       bool   `json:"guard_copy"`

	// CamouflageTokens and the two honeypot fields are this licence's own and
	// arrive in the policy. They are deliberately not literals in this package:
	// a trap path that is the same everywhere is worth one line in a crawler's
	// exclusion list for every site it will ever visit, and camouflage class
	// names only make a scraper's selectors unreliable for as long as the
	// scraper cannot recognise them. This repository is public.
	CamouflageTokens   []string `json:"camouflage_tokens"`
	HoneypotPlantPath  string   `json:"honeypot_plant_path"`
	HoneypotWatchPaths []string `json:"honeypot_watch_paths"`

	BotPolicyExplicit          bool     `json:"bot_policy_explicit"`
	BotActionSearchCrawlers    string   `json:"bot_action_search_crawlers"`
	BotActionSEOScanners       string   `json:"bot_action_seo_scanners"`
	BotActionPlatformBots      string   `json:"bot_action_platform_bots"`
	BotActionAIBots            string   `json:"bot_action_ai_bots"`
	BotActionMaliciousScanners string   `json:"bot_action_malicious_scanners"`
	BotActionBadBots           string   `json:"bot_action_bad_bots"`
	SigGoogleSearch            []string `json:"sig_google_search"`
	SigSearchCrawlers          []string `json:"sig_search_crawlers"`
	SigSEOScanners             []string `json:"sig_seo_scanners"`
	SigPlatformBots            []string `json:"sig_platform_bots"`
	SigAIBots                  []string `json:"sig_ai_bots"`
	SigMaliciousScanners       []string `json:"sig_malicious_scanners"`
	SigBadBots                 []string `json:"sig_bad_bots"`
}

// LayerFacts is one request as the layers see it, with everything that needs
// resolving already resolved.
//
// The three optional fields are the point of the type. Country is "" when no
// country was resolved, RDNS is "" when no reverse DNS name was resolved, and
// CrawlerVerified is nil when forward-confirmed reverse DNS has not been
// completed for this client. Each of those is a different outcome from a
// resolved negative, and collapsing them is how a layer ends up refusing a
// visitor because a lookup failed.
type LayerFacts struct {
	IP        string
	UserAgent string
	Path      string

	// Country is an upper-case two-letter code, or "" when unresolved. "XX" is
	// what the platform answers when it has no record, and reads as unresolved.
	Country string

	// RDNS is the visitor's reverse DNS name, or "" when unresolved.
	RDNS string

	// CrawlerVerified is the outcome of forward-confirmed reverse DNS against
	// the crawler hosts, or nil when it has not been completed.
	CrawlerVerified *bool
}

// LayerVerdict is one layer's answer.
//
// Four values, and the difference between the middle two is the whole design.
// "" means the layer did not apply and there is nothing to record. "aside"
// means the layer was configured, could not be applied, and said so: the
// pipeline continues and the reason is carried to the decision that is finally
// reported. "allow" is an admission that ends the pipeline, and "block" is a
// refusal. Collapsing "aside" into "" is how a fence that resolved no countries
// at all came to look exactly like a fence that matched nobody.
type LayerVerdict struct {
	Action string
	Reason string
}

// The reason codes, in the spelling every runtime on the fleet records.
const (
	ReasonHoneypot           = "honeypot"
	ReasonSEOSafety          = "seo_safety"
	ReasonSEODisabledCrawler = "seo_disabled_crawler"
	ReasonFakeCrawler        = "fake_crawler"
	ReasonSEOUnverified      = "seo_unverified"
	ReasonGeoSoft            = "geo_soft"
	ReasonGeoUndetermined    = "geo_undetermined"
	ReasonVPNProxy           = "vpn_proxy"
	ReasonVPNUnresolved      = "vpn_unresolved"
)

// crawlerTokens are the user-agent names a client can claim.
//
// Not a disclosure and not the scored keyword list: these name the crawlers a
// site wants, every one is published by its own operator, and a client that
// borrows one of these names fails the forward-confirmed reverse DNS check and
// is refused harder than an anonymous one would be. duckduckbot marks the list
// as this one rather than the scored one.
var crawlerTokens = []string{
	"googlebot", "bingbot", "yandex", "baiduspider", "duckduckbot", "slurp",
	"applebot", "facebookexternalhit", "twitterbot", "linkedinbot", "pinterestbot",
}

// socialPreviewTokens fetch page metadata for link unfurling and run on cloud
// infrastructure without consistent reverse DNS, so they are admitted by name
// while SEO safety is on and never counted as a fake crawler. duckduckbot is
// not among them, which is why they sit in their own list.
var socialPreviewTokens = []string{
	"slackbot", "slack-imgproxy", "discordbot", "telegrambot", "whatsapp",
}

// SEOHosts are the reverse DNS suffixes a verified crawler resolves under.
var SEOHosts = []string{
	"googlebot.com", "google.com", "search.msn.com",
	"yandex.ru", "yandex.net", "yandex.com",
	"crawl.yahoo.net", "yahoo.com",
	"baidu.com", "baidu.jp",
	"naver.com", "seznam.cz", "sogou.com",
	"duckduckgo.com", "bing.com",
	"facebookexternalhit.com", "facebook.com",
	"twitterbot.com", "twitter.com",
	"linkedinbot.com", "linkedin.com",
	"applebot.apple.com", "apple.com",
	"pinterestbot.com", "pinterest.com",
}

// HoneypotVerdict answers whether this path is one of the traps.
//
// Compared whole rather than by prefix: a path that merely starts like the trap
// is a different path, and a prefix match here would refuse a legitimate route
// that happened to share the first characters.
func HoneypotVerdict(layers *Layers, path string) LayerVerdict {
	if layers == nil {
		return LayerVerdict{}
	}

	for _, watched := range layers.HoneypotWatchPaths {
		if watched != "" && pathOnly(path) == watched {
			return LayerVerdict{Action: "block", Reason: ReasonHoneypot}
		}
	}

	return LayerVerdict{}
}

// SEOVerdict is SEO Safety, in the pipeline position the thin-wire agents give
// it: after the licence's own allowlist and ahead of the shared blocklist, so a
// crawler a customer wants is admitted before anything compiled from what other
// sites saw can refuse it.
//
// Never evaluated for a static asset. Deciding whether a client is really
// Googlebot costs a forward-confirmed reverse DNS lookup, and a crawler that was
// admitted to fetch the page does not need to be re-identified to fetch the
// stylesheet.
func botActionVerdict(prefix, action string) LayerVerdict {
	switch strings.ToLower(strings.TrimSpace(action)) {
	case "block":
		return LayerVerdict{Action: "block", Reason: prefix + "_block"}
	case "challenge":
		return LayerVerdict{Action: "block", Reason: prefix + "_challenge"}
	case "log":
		return LayerVerdict{Action: "allow", Reason: prefix + "_log"}
	default:
		return LayerVerdict{Action: "allow", Reason: prefix + "_allow"}
	}
}

func botPolicyVerdict(layers *Layers, ranges *RangeSets, facts LayerFacts, lowered string) LayerVerdict {
	if lowered == "" {
		return LayerVerdict{}
	}

	if containsAny(lowered, layers.SigMaliciousScanners) {
		return botActionVerdict("malicious_scanner", layers.BotActionMaliciousScanners)
	}

	claimsSearch := containsAny(lowered, layers.SigGoogleSearch) || containsAny(lowered, layers.SigSearchCrawlers)
	if claimsSearch {
		verified := facts.CrawlerVerified
		if verified == nil && ranges.PublishedCrawler(facts.IP) {
			published := true
			verified = &published
		}
		if verified == nil && ranges.ConfirmedSpoofer(facts.IP) {
			refuted := false
			verified = &refuted
		}
		if verified == nil {
			return LayerVerdict{Action: "aside", Reason: ReasonSEOUnverified}
		}
		if *verified {
			return botActionVerdict("search_crawler", layers.BotActionSearchCrawlers)
		}
		return botActionVerdict("bad_bot", layers.BotActionBadBots)
	}

	if containsAny(lowered, layers.SigAIBots) {
		return botActionVerdict("ai_bot", layers.BotActionAIBots)
	}
	if containsAny(lowered, layers.SigSEOScanners) {
		return botActionVerdict("seo_scanner", layers.BotActionSEOScanners)
	}
	if containsAny(lowered, layers.SigPlatformBots) {
		return botActionVerdict("platform_bot", layers.BotActionPlatformBots)
	}
	if containsAny(lowered, layers.SigBadBots) {
		return botActionVerdict("bad_bot", layers.BotActionBadBots)
	}

	return LayerVerdict{}
}

func SEOVerdict(layers *Layers, ranges *RangeSets, facts LayerFacts) LayerVerdict {
	if layers == nil || isStaticAssetPath(facts.Path) {
		return LayerVerdict{}
	}

	lowered := strings.ToLower(facts.UserAgent)
	if layers.BotPolicyExplicit {
		return botPolicyVerdict(layers, ranges, facts, lowered)
	}

	// The one answer, from whichever evidence has it.
	//
	// A completed reverse DNS answer wins where there is one, because
	// forward-confirmed reverse DNS is live, per-address and cannot be produced
	// without control of the operator's own DNS, while a published range list
	// is a snapshot that can be a day old. The published set answers where the
	// resolver has not, which on the runtimes with no resolver at all is every
	// request and here is every first request from an address.
	//
	// It is consulted only for a client wearing a crawler's name. A published
	// range is evidence about a claim, not a general allowlist, and reading it
	// as one would turn an operator's shared range into a way past the fence
	// for anything else inside it.
	verified := facts.CrawlerVerified

	if verified == nil && containsAny(lowered, crawlerTokens) && ranges.PublishedCrawler(facts.IP) {
		published := true
		verified = &published
	}

	// The operator's own published range is read first, so an address in both is
	// the operator's. A confirmed spoofer is not a new kind of evidence: it is
	// the same forward-confirmed reverse DNS answer, taken by the half of the
	// arrangement that owns a resolver and published for the half that does not.
	if verified == nil && containsAny(lowered, crawlerTokens) && ranges.ConfirmedSpoofer(facts.IP) {
		refuted := false
		verified = &refuted
	}

	if layers.SEOEnabled {
		if verified != nil && *verified {
			return LayerVerdict{Action: "allow", Reason: ReasonSEOSafety}
		}

		if containsAny(lowered, socialPreviewTokens) {
			return LayerVerdict{Action: "allow", Reason: ReasonSEOSafety}
		}

		return LayerVerdict{}
	}

	// SEO safety off: a client claiming to be a crawler is refused. A verified
	// one softly, because it is the crawler it says it is and the customer has
	// simply switched search access off; an unverified one hard, because it is
	// wearing a name that is not its own.
	if !containsAny(lowered, crawlerTokens) {
		return LayerVerdict{}
	}

	if verified == nil {
		// Nothing answered. Verification has not completed and no published
		// range covers this address, and neither of those is a negative:
		// refusing here would be refusing because a lookup has not answered or
		// a set was missing, which this family does not do.
		return LayerVerdict{Action: "aside", Reason: ReasonSEOUnverified}
	}

	if *verified {
		return LayerVerdict{Action: "block", Reason: ReasonSEODisabledCrawler}
	}

	// Only a resolver reaches this, whether this agent's own or the platform's
	// published answer. A miss against a published set left `verified` nil
	// above, because the copy in hand can be a day behind its publisher and a
	// range added last week would otherwise turn a real crawler into a hard
	// block with a ban attached.
	return LayerVerdict{Action: "block", Reason: ReasonFakeCrawler}
}

// GeoVerdict is the geo fence, in the pipeline position the thin-wire agents
// give it: after the shared address list and ahead of the shared range list.
//
// A refusal here is soft. Being in the wrong country is a policy outcome rather
// than evidence of anything, and geo_soft is not on the platform's auto-ban
// list, so a fenced visitor is never added to the shared blocklist.
func GeoVerdict(layers *Layers, facts LayerFacts) LayerVerdict {
	if layers == nil || len(layers.GeoCountries) == 0 || isStaticAssetPath(facts.Path) {
		return LayerVerdict{}
	}

	country := strings.ToUpper(strings.TrimSpace(facts.Country))

	if country == "" || country == "XX" {
		// The two modes ask opposite questions, and the thin wire answers this
		// one in opposite directions: an allowlist refuses a visitor it cannot
		// place. This agent does not, on either mode, because a country that
		// did not resolve is a lookup that did not answer and refusing on it
		// would make a CDN that strips a header into an outage. The condition
		// is recorded under the same code the thin wire records it under.
		return LayerVerdict{Action: "aside", Reason: ReasonGeoUndetermined}
	}

	listed := false
	for _, entry := range layers.GeoCountries {
		if strings.EqualFold(strings.TrimSpace(entry), country) {
			listed = true
			break
		}
	}

	refused := listed
	if strings.EqualFold(layers.GeoMode, "whitelist") {
		refused = !listed
	}

	if refused {
		return LayerVerdict{Action: "block", Reason: ReasonGeoSoft}
	}

	return LayerVerdict{}
}

// VPNVerdict is the VPN and proxy shield, after the shared range list and ahead
// of the customer's own rules.
//
// A match blocks. The Node agent challenges instead, which predates this file
// and is documented as a divergence; a challenge is a control-plane round trip
// on the request path, and this family may not put one there.
func VPNVerdict(layers *Layers, ranges *RangeSets, facts LayerFacts) LayerVerdict {
	if layers == nil || !layers.VPNEnabled || isStaticAssetPath(facts.Path) {
		return LayerVerdict{}
	}

	usableRanges := ranges.usable()

	if len(layers.ProxyDomains) == 0 && !usableRanges {
		// Nothing configured and nothing published. The shield has no evidence
		// of any kind, which is not the same as evidence that came back empty.
		return LayerVerdict{}
	}

	rdns := strings.ToLower(facts.RDNS)

	for _, domain := range layers.ProxyDomains {
		domain = strings.ToLower(strings.TrimSpace(domain))

		if rdns != "" && domain != "" && strings.Contains(rdns, domain) {
			return LayerVerdict{Action: "block", Reason: ReasonVPNProxy}
		}
	}

	// The published prefixes, which are the shield's other evidence and the
	// only one a runtime with no resolver can read. Refused under the same
	// reason code as a proxy name, because a customer reading their event log
	// is being told their shield refused a visitor and not which piece of
	// evidence got there first.
	if ranges.PublishedProvider(facts.IP) {
		return LayerVerdict{Action: "block", Reason: ReasonVPNProxy}
	}

	if rdns == "" {
		// No reverse DNS name and no published range covering the address. A
		// miss against a published set is silence rather than a clean bill, so
		// the shield records that it could not answer.
		return LayerVerdict{Action: "aside", Reason: ReasonVPNUnresolved}
	}

	return LayerVerdict{}
}

// IsVerifiedCrawlerName reports whether a reverse DNS name resolves under one
// of the published crawler hosts. The forward confirmation happens in the
// resolver; this is the suffix half of it.
func IsVerifiedCrawlerName(rdns string) bool {
	rdns = strings.ToLower(strings.TrimSpace(rdns))

	for _, host := range SEOHosts {
		if rdns == host || strings.HasSuffix(rdns, "."+host) {
			return true
		}
	}

	return false
}

// ClaimsCrawlerName reports whether a user agent wears one of the crawler
// names, which is what makes verification worth paying for at all.
func ClaimsCrawlerName(userAgent string) bool {
	return containsAny(strings.ToLower(userAgent), crawlerTokens)
}

func containsAny(haystack string, needles []string) bool {
	for _, needle := range needles {
		if strings.Contains(haystack, needle) {
			return true
		}
	}

	return false
}

// pathOnly strips a query string, so /a?b=c is compared as /a.
func pathOnly(path string) string {
	if index := strings.IndexByte(path, '?'); index >= 0 {
		return path[:index]
	}

	return path
}
