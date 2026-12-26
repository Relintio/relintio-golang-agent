package relintio

// The published address ranges, which are how this agent answers two questions
// that used to need a resolver.
//
// Is this visitor really the crawler it claims to be, and is it arriving from a
// VPN, a proxy or a datacentre. Both were answered with reverse DNS, which cost
// two blocking lookups and which three runtimes on this fleet cannot perform at
// all. Neither question needs DNS: verified crawlers publish the addresses they
// crawl from and infrastructure providers publish the prefixes they announce,
// and both are range membership, which this package already answers in constant
// time for the shared blocklist.
//
// A HIT IS EVIDENCE AND A MISS IS SILENCE. An address inside a published
// crawler range is that crawler. An address in none of them is not thereby
// proved to be nobody, because the copy in hand can be a day behind the
// publisher, so a miss never refuses anything on its own and never turns a
// client claiming a crawler's name into a fake one. That is the direction this
// errs in, deliberately: refusing a real Googlebot costs the customer their
// search ranking and is invisible to them, and admitting a client wearing the
// name costs one request that still meets every other layer on its way in.
//
// THE TWO DECAY AT DIFFERENT RATES, SO THEY HAVE DIFFERENT HORIZONS. A hit
// stays true for as long as the operator keeps announcing the prefix, and
// operators withdraw prefixes a handful of times a year, so MaxAge is long. A
// miss stops meaning anything within a day or two, because a prefix added
// yesterday is exactly what a fresh set has and a stale one lacks, so
// MissMaxAge is short. Nothing is refused on a miss; the short horizon governs
// only whether an absence is worth reporting to a platform that can check it.
//
// Crawler is the answer coming back: addresses whose crawler claim the
// platform's own forward-confirmed reverse DNS refuted.
//
// contracts/policy-ranges-v1.json is the published definition.

import "time"

// RangesContract is the range contract this agent implements.
//
// A block carrying any other number is ignored whole, which stands both layers
// aside. That is what makes it safe to change what a key means later.
const RangesContract = 1

// rangeSetPolicy is the block as the control plane sends it.
//
// Every field may be absent, which is what an agent talking to a control plane
// that predates the block sees, and an absent field leaves the set unusable
// rather than permissive.
type rangeSetPolicy struct {
	Contract   int      `json:"ranges_contract"`
	FetchedAt  int64    `json:"ranges_fetched_at"`
	MaxAge     int64    `json:"ranges_max_age"`
	MissMaxAge int64    `json:"ranges_miss_max_age"`
	Crawler    []string `json:"crawler_ranges"`
	Provider   []string `json:"provider_ranges"`
	Spoofer    []string `json:"crawler_spoofers"`
}

// RangeSets is the prepared form of one policy's two published lists.
//
// Prepared once when a policy is applied, into the same index the shared range
// list is prepared into, so a probe is one hash lookup per distinct prefix
// length rather than a walk over the feed.
type RangeSets struct {
	contract   int
	fetchedAt  int64
	maxAge     int64
	missMaxAge int64

	crawler  *cidrIndex
	provider *cidrIndex
	spoofer  *cidrIndex

	// The lists each index was built from, so a sync that carries an unchanged
	// set reuses the index rather than rebuilding it.
	crawlerKey  string
	providerKey string
	spooferKey  string
}

// newRangeSets prepares a policy's block, reusing whatever the previous one
// built where the list did not change.
func newRangeSets(policy *rangeSetPolicy, previous *RangeSets) *RangeSets {
	next := &RangeSets{
		contract:  policy.Contract,
		fetchedAt: policy.FetchedAt,
		maxAge:    policy.MaxAge,
		// Absent leaves a miss worth nothing rather than everything. A control
		// plane that predates this key is one whose misses were never evidence.
		missMaxAge: policy.MissMaxAge,
	}

	crawlerKey := joinRanges(policy.Crawler)
	providerKey := joinRanges(policy.Provider)
	spooferKey := joinRanges(policy.Spoofer)

	if previous != nil && previous.crawler != nil && previous.crawlerKey == crawlerKey {
		next.crawler = previous.crawler
	} else {
		next.crawler = buildCidrIndex(policy.Crawler)
	}

	if previous != nil && previous.provider != nil && previous.providerKey == providerKey {
		next.provider = previous.provider
	} else {
		next.provider = buildCidrIndex(policy.Provider)
	}

	if previous != nil && previous.spoofer != nil && previous.spooferKey == spooferKey {
		next.spoofer = previous.spoofer
	} else {
		next.spoofer = buildCidrIndex(policy.Spoofer)
	}

	next.crawlerKey = crawlerKey
	next.providerKey = providerKey
	next.spooferKey = spooferKey

	return next
}

// age reports how old this block is, and whether there is anything to age.
//
// A timestamp in the future is age zero rather than suspect: an agent whose
// clock is behind ours is not holding a stale set, and refusing to trust one on
// that basis would switch two layers off for a reason that has nothing to do
// with the data.
func (r *RangeSets) age() (int64, bool) {
	if r == nil || r.contract != RangesContract || r.fetchedAt <= 0 {
		return 0, false
	}

	age := time.Now().Unix() - r.fetchedAt
	if age < 0 {
		age = 0
	}

	return age, true
}

// usable reports whether a HIT against this block is still worth trusting.
func (r *RangeSets) usable() bool {
	age, ok := r.age()

	return ok && r.maxAge > 0 && age <= r.maxAge
}

// MissIsEvidence reports whether an ABSENCE from this block still says anything
// about an address.
//
// Nothing is refused on a miss. This governs one thing: whether an absence is
// worth handing to the platform as a claim to check with a resolver.
func (r *RangeSets) MissIsEvidence() bool {
	age, ok := r.age()

	return ok && r.missMaxAge > 0 && age <= r.missMaxAge
}

// PublishedCrawler reports whether an address is inside a published crawler
// range this agent may still trust.
func (r *RangeSets) PublishedCrawler(ip string) bool {
	if !r.usable() {
		return false
	}

	return r.crawler.contains(ip)
}

// PublishedProvider reports whether an address is inside a published hosting,
// datacentre, proxy or VPN range this agent may still trust.
func (r *RangeSets) PublishedProvider(ip string) bool {
	if !r.usable() {
		return false
	}

	return r.provider.contains(ip)
}

// ConfirmedSpoofer reports whether the platform's own resolver refuted this
// address's crawler claim.
//
// A hit here is forward-confirmed reverse DNS evidence, taken by the half of the
// arrangement that has a resolver with no request waiting on it, so it is read
// under the hit horizon like any other published fact. A miss is silence: an
// address nobody has refuted is not thereby proved honest.
func (r *RangeSets) ConfirmedSpoofer(ip string) bool {
	if !r.usable() {
		return false
	}

	return r.spoofer.contains(ip)
}
