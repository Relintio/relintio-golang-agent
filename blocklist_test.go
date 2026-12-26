package relintio

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"testing"
	"time"
)

// applied builds an agent holding one policy, the way a sync would leave it.
func applied(t *testing.T, body string) *Agent {
	t.Helper()

	var res RuleResponse
	if err := json.Unmarshal([]byte(body), &res); err != nil {
		t.Fatalf("policy did not parse: %v", err)
	}

	agent := &Agent{}
	if res.Rules != nil {
		agent.rules = *res.Rules
	}
	agent.whitelist = res.WhitelistIPs
	agent.applyBlocklist(&res)

	return agent
}

// verdict runs one address through the whole decision, so what is asserted is
// what a visitor would meet rather than the index in isolation.
func verdict(agent *Agent, ip string) ThreatResult {
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	// httptest's own placeholder remote address sits inside 192.0.2.0/24, which
	// several of these cases block. Pin it somewhere no case names.
	request.RemoteAddr = "198.18.0.1:40000"
	request.Header.Set("X-Forwarded-For", ip)

	return agent.CheckRequest(request)
}

func TestBlocklistDecides(t *testing.T) {
	policy := `{
		"rules": [],
		"whitelist_ips": ["198.51.100.9", "198.51.100.64/26"],
		"blocked_ips_version": 7,
		"global_blocked_ips": ["203.0.113.10", "2001:db8::cafe", "198.51.100.9", "", "not-an-address"],
		"blocked_cidrs": [
			"192.0.2.0/24",
			"10.1.2.3/32",
			"172.16.0.0/12",
			"2001:db8:beef::/48",
			"203.0.113.0/33",
			"nonsense",
			"198.51.100.0/24"
		]
	}`

	agent := applied(t, policy)

	cases := []struct {
		name   string
		ip     string
		action string
		reason string
	}{
		{"an address on the list", "203.0.113.10", "block", "global_blocklist"},
		{"an address not on the list", "203.0.113.11", "allow", ""},
		{"an ipv6 address on the list", "2001:db8::cafe", "block", "global_blocklist"},

		{"an address inside a range", "192.0.2.77", "block", "blocked_cidr"},
		{"the address just below a range", "192.0.1.255", "allow", ""},
		{"the address just above a range", "192.0.3.0", "allow", ""},
		{"the network address of a range", "192.0.2.0", "block", "blocked_cidr"},
		{"the broadcast address of a range", "192.0.2.255", "block", "blocked_cidr"},

		{"a /32 holds its own address", "10.1.2.3", "block", "blocked_cidr"},
		{"a /32 holds nothing beside it", "10.1.2.4", "allow", ""},

		{"a range on an unaligned boundary", "172.31.255.254", "block", "blocked_cidr"},
		{"an address just outside that range", "172.32.0.1", "allow", ""},

		{"an ipv6 range", "2001:db8:beef::1", "block", "blocked_cidr"},
		{"an ipv6 address outside it", "2001:db8:beee::1", "allow", ""},
		// The whitelist entry is the release valve, and it has to beat both
		// halves of the shared list: 198.51.100.9 is on the address list, and
		// 198.51.100.64/26 sits inside a blocked range.
		{"a whitelisted address that is also on the blocklist", "198.51.100.9", "allow", ""},
		{"a whitelisted range inside a blocked range", "198.51.100.70", "allow", ""},
		{"an address in that blocked range and not whitelisted", "198.51.100.200", "block", "blocked_cidr"},

		{"an out-of-range prefix holds nothing", "203.0.113.5", "allow", ""},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			result := verdict(agent, testCase.ip)

			if result.Action != testCase.action || result.Reason != testCase.reason {
				t.Fatalf("got %s/%q, want %s/%q", result.Action, result.Reason, testCase.action, testCase.reason)
			}
		})
	}
}

// A zero prefix holds every address of its family and none of the other's, and
// it is kept out of the table above because it would swallow every other case.
func TestBlocklistZeroPrefix(t *testing.T) {
	v6 := applied(t, `{"rules": [], "blocked_cidrs": ["::/0"]}`)

	if got := verdict(v6, "2001:dead::1"); got.Reason != "blocked_cidr" {
		t.Fatalf("::/0 did not hold an ipv6 address: %q", got.Reason)
	}
	if got := verdict(v6, "8.8.8.8"); got.Action != "allow" {
		t.Fatalf("::/0 held an ipv4 address")
	}

	v4 := applied(t, `{"rules": [], "blocked_cidrs": ["0.0.0.0/0"]}`)

	if got := verdict(v4, "8.8.8.8"); got.Reason != "blocked_cidr" {
		t.Fatalf("0.0.0.0/0 did not hold an ipv4 address: %q", got.Reason)
	}
	if got := verdict(v4, "2001:dead::1"); got.Action != "allow" {
		t.Fatalf("0.0.0.0/0 held an ipv6 address")
	}
}

// An address the agent could not resolve is never on a list.
func TestBlocklistUnresolvedAddress(t *testing.T) {
	agent := applied(t, `{"rules": [], "blocked_ips_version": 1, "global_blocked_ips": ["203.0.113.10"], "blocked_cidrs": ["0.0.0.0/0"]}`)

	if agent.blocklist.has("") || agent.blocklist.inRange("") {
		t.Fatal("an empty address matched a list")
	}
}

func TestBlocklistAbsentOrEmpty(t *testing.T) {
	// A control plane that predates the lists. Nothing may be enforced and
	// nothing may panic.
	older := applied(t, `{"rules": []}`)
	if got := verdict(older, "203.0.113.10"); got.Action != "allow" {
		t.Fatalf("a policy carrying no lists blocked %s", got.Action)
	}

	empty := applied(t, `{"rules": [], "blocked_ips_version": 2, "global_blocked_ips": [], "blocked_cidrs": []}`)
	if got := verdict(empty, "203.0.113.10"); got.Action != "allow" {
		t.Fatalf("an empty list blocked %s", got.Action)
	}
}

func TestBlocklistDeltaKeepsTheList(t *testing.T) {
	agent := applied(t, `{"rules": [], "blocked_ips_version": 3, "global_blocked_ips": ["203.0.113.10"], "blocked_cidrs": []}`)

	// The delta answer: same version, no list. The set must survive it, or the
	// layer switches itself off between one sync and the next.
	var delta RuleResponse
	if err := json.Unmarshal([]byte(`{"rules": [], "blocked_ips_version": 3, "blocked_cidrs": []}`), &delta); err != nil {
		t.Fatalf("delta did not parse: %v", err)
	}
	agent.applyBlocklist(&delta)

	if got := verdict(agent, "203.0.113.10"); got.Reason != "global_blocklist" {
		t.Fatalf("a delta sync lost the list: got %q", got.Reason)
	}

	// A new version carrying a new list replaces it outright.
	var replaced RuleResponse
	if err := json.Unmarshal([]byte(`{"rules": [], "blocked_ips_version": 4, "global_blocked_ips": ["198.51.100.1"], "blocked_cidrs": []}`), &replaced); err != nil {
		t.Fatalf("replacement did not parse: %v", err)
	}
	agent.applyBlocklist(&replaced)

	if got := verdict(agent, "203.0.113.10"); got.Action != "allow" {
		t.Fatalf("a withdrawn address is still blocked")
	}
	if got := verdict(agent, "198.51.100.1"); got.Reason != "global_blocklist" {
		t.Fatalf("the replacement list is not enforced")
	}
}

func TestBlocklistLeavesOtherVerdictsAlone(t *testing.T) {
	// The customer's own rules still decide everything the shared list does not
	// name, with the reason code they have always carried.
	agent := applied(t, `{
		"rules": [{"type": "path", "pattern": "/wp-admin", "condition": "contains", "action": "block", "score": 100}],
		"blocked_ips_version": 1,
		"global_blocked_ips": ["203.0.113.10"],
		"blocked_cidrs": ["192.0.2.0/24"]
	}`)

	request := httptest.NewRequest(http.MethodGet, "/wp-admin/index.php", nil)
	request.Header.Set("X-Forwarded-For", "198.51.100.5")

	result := agent.CheckRequest(request)
	if result.Action != "block" || result.Reason != "" {
		t.Fatalf("a rule match reported as %s/%q", result.Action, result.Reason)
	}

	clean := httptest.NewRequest(http.MethodGet, "/", nil)
	clean.Header.Set("X-Forwarded-For", "198.51.100.5")

	if got := agent.CheckRequest(clean); got.Action != "allow" {
		t.Fatalf("a clean request now %s", got.Action)
	}
}

// benchmarkPolicy builds a list of the given size, measured against an address
// that is on neither list — the worst case, and the common one.
func benchmarkPolicy(addresses, ranges int) *RuleResponse {
	list := make([]string, 0, addresses)
	for i := 0; i < addresses; i++ {
		list = append(list, fmt.Sprintf("10.%d.%d.%d", (i>>16)&0xff, (i>>8)&0xff, i&0xff))
	}

	cidrs := make([]string, 0, ranges)
	for i := 0; i < ranges; i++ {
		cidrs = append(cidrs, fmt.Sprintf("172.%d.%d.0/%d", 16+(i>>8)%16, i&0xff, 24-(i%5)))
	}

	version := int64(1)

	return &RuleResponse{
		Rules:             &[]Rule{},
		GlobalBlockedIPs:  &list,
		BlockedIPsVersion: &version,
		BlockedCIDRs:      cidrs,
	}
}

// percentiles reports p50 and p99 over per-request samples taken from the
// runtime's own monotonic clock.
//
// Go's own ns/op is a mean, and a mean is the one statistic that cannot show
// the tail this change was made for. The clock read costs tens of nanoseconds
// and is inside both numbers, so the absolute figures are a ceiling on the real
// cost rather than the cost itself; what matters is that they do not move with
// the size of the list.
func percentiles(b *testing.B, samples []time.Duration) {
	sort.Slice(samples, func(i, j int) bool { return samples[i] < samples[j] })

	at := func(fraction float64) float64 {
		index := int(float64(len(samples)-1) * fraction)

		return float64(samples[index].Nanoseconds())
	}

	b.ReportMetric(at(0.50), "p50-ns")
	b.ReportMetric(at(0.99), "p99-ns")
}

func benchmarkLookup(b *testing.B, addresses, ranges int) {
	agent := &Agent{}
	policy := benchmarkPolicy(addresses, ranges)
	agent.applyBlocklist(policy)

	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.RemoteAddr = "198.18.0.1:40000"
	request.Header.Set("X-Forwarded-For", "203.0.113.199")

	samples := make([]time.Duration, 0, b.N)

	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		start := time.Now()
		result := agent.CheckRequest(request)
		samples = append(samples, time.Since(start))

		if result.Action != "allow" {
			b.Fatal("the benchmark address is supposed to be clean")
		}
	}

	b.StopTimer()
	percentiles(b, samples)
}

func BenchmarkBlocklistSmall(b *testing.B)  { benchmarkLookup(b, 1_000, 200) }
func BenchmarkBlocklistMedium(b *testing.B) { benchmarkLookup(b, 41_208, 2_500) }
func BenchmarkBlocklistLarge(b *testing.B)  { benchmarkLookup(b, 150_000, 5_000) }

// The scan this replaced, kept as the comparison the change was made for. It is
// never on the request path.
func benchmarkLinear(b *testing.B, addresses, ranges int) {
	policy := benchmarkPolicy(addresses, ranges)
	list := *policy.GlobalBlockedIPs
	const subject = "203.0.113.199"

	samples := make([]time.Duration, 0, b.N)

	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		start := time.Now()

		found := false
		for _, entry := range list {
			if entry == subject {
				found = true

				break
			}
		}
		if !found {
			for _, entry := range policy.BlockedCIDRs {
				// The per-request parse the index removed.
				if buildCidrIndex([]string{entry}).contains(subject) {
					found = true

					break
				}
			}
		}

		samples = append(samples, time.Since(start))

		if found {
			b.Fatal("the benchmark address is supposed to be clean")
		}
	}

	b.StopTimer()
	percentiles(b, samples)
}

func BenchmarkLinearSmall(b *testing.B)  { benchmarkLinear(b, 1_000, 200) }
func BenchmarkLinearMedium(b *testing.B) { benchmarkLinear(b, 41_208, 2_500) }
func BenchmarkLinearLarge(b *testing.B)  { benchmarkLinear(b, 150_000, 5_000) }
