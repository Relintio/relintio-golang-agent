package relintio

// Resolving the two facts the layers need, without ever putting a lookup on the
// request path.
//
// The country and the visitor's reverse DNS name are both answers this agent
// cannot compute locally. A geo lookup is an HTTP round trip to the control
// plane; forward-confirmed reverse DNS is two blocking DNS round trips. Doing
// either while a visitor waits is how a security agent turns a slow resolver
// into a slow site, and how an unreachable control plane turns a fail-open
// agent into one that stops traffic.
//
// So nothing here is called synchronously from the decision path. Every lookup
// answers from cache or does not answer at all, and a miss is queued for a
// worker to fill so the next request from that address has an answer. The
// request in flight proceeds with the fact unresolved, and the layer that
// needed it stands aside and records that it did.
//
// A CDN country header is read first and costs nothing, which is why nearly all
// traffic never reaches any of this.

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// How long an answer is kept.
//
// A resolved answer is stable for a day: an address does not move country or
// change its reverse DNS name on the timescale of a page view. An unresolved
// one is kept for minutes rather than hours so that a control plane outage does
// not pin the whole fleet to "unknown" until tomorrow.
const (
	resolvedTTL   = 24 * time.Hour
	unresolvedTTL = 5 * time.Minute
)

// resolveTimeout bounds a background lookup. It is off the request path, so
// this exists to stop a worker being held rather than to protect a visitor.
const resolveTimeout = 3 * time.Second

// countryHeaders are the headers a fronting CDN sets, first non-empty wins.
//
// Read as sent. Unlike client-address resolution, there is no check that the
// request came from the CDN, so an origin reachable directly lets a client pick
// its own country. Firewall the origin to the CDN's ranges before relying on
// geo fencing for anything that matters; the agent README says so too.
var countryHeaders = []string{
	"CF-IPCountry",
	"X-Country-Code",
	"X-Vercel-IP-Country",
	"X-Azure-Geo-Country-PC",
	"X-Appengine-Country",
	"GeoIP-Country-Code",
	"X-Geo-Country",
	"CI-GeoIP-Country-Code",
}

type resolvedFact struct {
	value string
	ok    bool
	until time.Time
}

// factCache is a small expiring map, keyed by address.
type factCache struct {
	mu      sync.RWMutex
	entries map[string]resolvedFact
}

func newFactCache() *factCache {
	return &factCache{entries: map[string]resolvedFact{}}
}

// get answers with the cached value and whether the entry is present and live.
func (c *factCache) get(key string) (resolvedFact, bool) {
	c.mu.RLock()
	entry, found := c.entries[key]
	c.mu.RUnlock()

	if !found || time.Now().After(entry.until) {
		return resolvedFact{}, false
	}

	return entry, true
}

func (c *factCache) put(key, value string, ok bool) {
	ttl := unresolvedTTL
	if ok {
		ttl = resolvedTTL
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	// Bounded, and evicted wholesale rather than by age. The key space is the
	// set of addresses that have visited, which is unbounded over a long-lived
	// process; a cache that grows without limit is a slow leak, and one that
	// keeps a per-entry ordering costs more than re-resolving does.
	if len(c.entries) >= 50_000 {
		c.entries = map[string]resolvedFact{}
	}

	c.entries[key] = resolvedFact{value: value, ok: ok, until: time.Now().Add(ttl)}
}

// resolveJob is one address a worker should look up.
type resolveJob struct {
	ip   string
	kind string
}

const (
	resolveCountry = "country"
	resolveRDNS    = "rdns"
	resolveCrawler = "crawler"
)

// CountryFromHeaders reads the country a fronting CDN reported, or "".
func CountryFromHeaders(header http.Header) string {
	for _, name := range countryHeaders {
		value := strings.TrimSpace(header.Get(name))

		if value == "" {
			continue
		}

		if len(value) > 2 {
			value = value[:2]
		}

		code := strings.ToUpper(value)

		// XX is what the platform answers when it has no record, so it is not a
		// country and must not be compared against a fence as though it were.
		if code != "XX" {
			return code
		}
	}

	return ""
}

// FactsFor builds the layer facts for one request, from headers and cache only.
//
// Never blocks on a lookup. Anything not already known is left unresolved and
// queued, so this costs a map read and nothing else.
func (a *Agent) FactsFor(r *http.Request) LayerFacts {
	facts := LayerFacts{
		IP:        requestIP(r),
		UserAgent: r.UserAgent(),
		Path:      r.URL.Path,
		Country:   CountryFromHeaders(r.Header),
	}

	a.mu.RLock()
	layers := a.layers
	ranges := a.ranges
	a.mu.RUnlock()

	if layers == nil {
		return facts
	}

	// An asset resolves nothing. The page that referenced it already answered
	// every question a subresource would ask, and a page with forty images
	// would otherwise queue forty identical lookups.
	if isStaticAssetPath(facts.Path) {
		return facts
	}

	if facts.Country == "" && len(layers.GeoCountries) > 0 {
		if entry, found := a.geoCache.get(facts.IP); found {
			facts.Country = entry.value
		} else {
			a.queueResolve(resolveJob{ip: facts.IP, kind: resolveCountry})
		}
	}

	// The name is only worth resolving when a proxy domain could match it and
	// the published prefixes have not already answered. A visitor the provider
	// set covers is refused whatever the name turns out to be, so paying for
	// the lookup would buy nothing.
	if layers.VPNEnabled && len(layers.ProxyDomains) > 0 && !ranges.PublishedProvider(facts.IP) {
		if entry, found := a.rdnsCache.get(facts.IP); found {
			facts.RDNS = entry.value
		} else {
			a.queueResolve(resolveJob{ip: facts.IP, kind: resolveRDNS})
		}
	}

	// Verification is only worth paying for when the client is claiming a name
	// worth checking, and not even then when the published ranges have already
	// answered. Taking the lookup off that path is the other half of what these
	// sets are for: two blocking DNS round trips become one probe against
	// memory, and this agent stops depending on a resolver it may not have.
	if ClaimsCrawlerName(facts.UserAgent) && !ranges.PublishedCrawler(facts.IP) {
		if entry, found := a.crawlerCache.get(facts.IP); found {
			verified := entry.value == "1"
			facts.CrawlerVerified = &verified
		} else {
			a.queueResolve(resolveJob{ip: facts.IP, kind: resolveCrawler})
		}
	}

	return facts
}

// queueResolve hands a lookup to the workers, or drops it.
//
// Dropping is the correct behaviour under load: the queue being full means the
// resolvers are already saturated, and the cost of a dropped job is one more
// request served with the fact unresolved.
func (a *Agent) queueResolve(job resolveJob) {
	if a.resolveCh == nil || job.ip == "" {
		return
	}

	// Marked as in flight before it is queued, so a burst from one address
	// queues one job rather than one per request. The marker is an unresolved
	// entry, which is also what the layer reads as "stand aside".
	switch job.kind {
	case resolveCountry:
		a.geoCache.put(job.ip, "", false)
	case resolveRDNS:
		a.rdnsCache.put(job.ip, "", false)
	case resolveCrawler:
		a.crawlerCache.put(job.ip, "", false)
	}

	select {
	case a.resolveCh <- job:
	default:
	}
}

func (a *Agent) resolveLoop() {
	for {
		select {
		case job := <-a.resolveCh:
			a.resolve(job)
		case <-a.stopCh:
			return
		}
	}
}

func (a *Agent) resolve(job resolveJob) {
	switch job.kind {
	case resolveCountry:
		country := a.lookupCountry(job.ip)
		a.geoCache.put(job.ip, country, country != "")

	case resolveRDNS:
		name := reverseName(job.ip)
		a.rdnsCache.put(job.ip, name, name != "")

	case resolveCrawler:
		verified, ok := verifyCrawler(job.ip)

		if !ok {
			// The lookup itself failed. Left unresolved rather than recorded as
			// "not a crawler", because those are different answers and only one
			// of them is safe to refuse on.
			a.crawlerCache.put(job.ip, "", false)

			return
		}

		if verified {
			a.crawlerCache.put(job.ip, "1", true)
		} else {
			a.crawlerCache.put(job.ip, "0", true)
		}
	}
}

// lookupCountry asks the control plane. Returns "" for anything it cannot read,
// which is the answer that stands the fence aside.
func (a *Agent) lookupCountry(ip string) string {
	ctx, cancel := context.WithTimeout(context.Background(), resolveTimeout)
	defer cancel()

	endpoint := strings.TrimRight(a.config.ApiUrl, "/") + "/agent/geo-lookup"

	resp, err := a.postSignedContext(ctx, endpoint, map[string]interface{}{
		"license_key": a.config.LicenseKey,
		"ip":          ip,
	})
	if err != nil {
		return ""
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return ""
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 8*1024))
	if err != nil {
		return ""
	}

	var answer struct {
		Country string `json:"country"`
	}
	if err := json.Unmarshal(body, &answer); err != nil {
		return ""
	}

	code := strings.ToUpper(strings.TrimSpace(answer.Country))

	if len(code) != 2 || code == "XX" {
		return ""
	}

	return code
}

// reverseName is the visitor's reverse DNS name, or "" when there is none.
func reverseName(ip string) string {
	ctx, cancel := context.WithTimeout(context.Background(), resolveTimeout)
	defer cancel()

	names, err := net.DefaultResolver.LookupAddr(ctx, ip)
	if err != nil || len(names) == 0 {
		return ""
	}

	return strings.ToLower(strings.TrimSuffix(names[0], "."))
}

// verifyCrawler is forward-confirmed reverse DNS.
//
// The second return is whether the question could be answered at all. A
// resolver that failed is not the same as a client that failed verification,
// and only the second is something to refuse on.
func verifyCrawler(ip string) (bool, bool) {
	name := reverseName(ip)

	if name == "" {
		return false, false
	}

	if !IsVerifiedCrawlerName(name) {
		// The name resolved and is nobody's crawler. That is an answer.
		return false, true
	}

	ctx, cancel := context.WithTimeout(context.Background(), resolveTimeout)
	defer cancel()

	forward, err := net.DefaultResolver.LookupHost(ctx, name)
	if err != nil {
		return false, false
	}

	for _, candidate := range forward {
		if strings.EqualFold(candidate, ip) {
			return true, true
		}
	}

	return false, true
}
