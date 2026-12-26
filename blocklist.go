package relintio

// The shared threat-intelligence blocklist.
//
// Two lists arrive with the policy: addresses seen attacking other sites, and
// ranges an analyst has taken out wholesale. Every agent on the fleet enforces
// them, and until this file existed the typed runtimes did not, so the product's
// central promise stopped at the language boundary.
//
// Both are prepared once, when a policy is applied, into shapes that answer a
// lookup without walking anything. A linear scan per request is what this
// replaces: at the scale this feed runs at it cost more than every other layer
// of the agent put together, and it grew with the feed rather than with the
// traffic.
//
// Equality is answered by a hash probe. Containment cannot be, but every range
// sharing a prefix length covers the same number of addresses, so masking the
// subject to that length and probing for the result answers all of them at once.
// What is left is one probe per distinct prefix length, which is bounded by the
// width of an address and does not grow with the number of ranges.
//
// Addresses are matched as text, not as parsed values, because that is what the
// rest of the fleet does and a customer must not be able to tell from their
// event log which runtime produced an entry. Ranges are matched as values, which
// is where a difference in how an address was written stops mattering.

import (
	"net"
	"strings"
)

// blocklistIndex is the prepared form of one policy's two lists.
type blocklistIndex struct {
	// version is the policy's blocked_ips_version, and the reason a repeated
	// sync of an unchanged list does not rebuild the set.
	version   int64
	addresses map[string]struct{}
	ranges    *cidrIndex
	// rangesKey is the range list the index was built from, so a repeated sync
	// of an unchanged list reuses the index rather than rebuilding it.
	rangesKey string
}

// has reports whether an address is on the list of individual addresses.
func (b *blocklistIndex) has(ip string) bool {
	if b == nil || len(b.addresses) == 0 || ip == "" {
		return false
	}

	_, found := b.addresses[ip]

	return found
}

// inRange reports whether an address falls inside any blocked range.
func (b *blocklistIndex) inRange(ip string) bool {
	if b == nil {
		return false
	}

	return b.ranges.contains(ip)
}

// cidrIndex holds blocked ranges grouped by the prefix length they were written
// with. The two families are kept apart because an address of one is never
// inside a range of the other, so probing the wrong one can only waste work.
type cidrIndex struct {
	v4     map[int]map[uint32]struct{}
	v6     map[int]map[[16]byte]struct{}
	v4Bits []int
	v6Bits []int
}

// carriesWhitespace reports whether a range entry holds a space, a tab or any
// other byte below '!'. One that does is not a range, on either path that reads
// one.
//
// The alternative was to trim and accept, and both published contracts settle it
// the other way: global_blocked_ips is compared as written, so a padded address
// entry already matches nothing, and one feed cannot mean two things depending
// on which of its own lists carried the entry. Refusing can only ever leave a
// range nobody can have meant holding nothing, which is what every other
// malformed shape here already does, where trimming would make this agent start
// blocking traffic no entry ever named. The licence's own allowlist still trims,
// because a dropped allowlist entry locks an operator out of their own site.
func carriesWhitespace(entry string) bool {
	for index := 0; index < len(entry); index++ {
		if entry[index] <= ' ' {
			return true
		}
	}

	return false
}

// addressBytes reads an address literal exactly as it was written, or nil.
//
// The family comes from the text rather than from what the parser folded it
// into. A net.IP holds every address in sixteen bytes and hands back four for a
// v4-mapped literal, so ::ffff:203.0.113.5 reached a comparison as an IPv4
// address and fell inside a range written for the other family, which is the
// reading both published contracts refuse. That fold is what made this agent's
// blocklist index and its own rule path answer differently about one visitor:
// the index folded and the rule path did not.
//
// Nothing is trimmed here either. A repaired address is not the address an
// entry named, and whatever a stray space in a forwarded header needs belongs
// where the address is resolved rather than where a range is compared. A zone
// index is refused by the parser already and stays refused: it names an
// interface on one host, so an entry carrying one cannot mean in a policy list
// compiled centrally and enforced everywhere what its author expected, and
// dropping the zone would widen fe80::1%eth0 from one address on one link to
// that address on every link this agent can see.
func addressBytes(text string) []byte {
	address := net.ParseIP(text)
	if address == nil {
		return nil
	}

	if strings.Contains(text, ":") {
		return address.To16()
	}

	return address.To4()
}

// prefixLength reads a decimal prefix length within [0, width].
//
// Zeros in front of the digits are padding rather than another base. A prefix
// length is a count of bits bounded by the width of its family, so /024 has one
// reading and it is the one its author had in mind: refusing it drops a block
// plainly written, and honouring it widens nothing. Padding inside an octet is
// refused instead, by the address parser above, because 010 is 8 to one parser
// and 10 to the next and that ambiguity is real. The fleet used to split on a
// three-character cap, which honoured /024 and refused /0024 for no reason
// anybody could state.
func prefixLength(text string, width int) (int, bool) {
	if text == "" {
		return 0, false
	}

	for index := 0; index < len(text); index++ {
		if text[index] < '0' || text[index] > '9' {
			return 0, false
		}
	}

	digits := strings.TrimLeft(text, "0")
	if len(digits) > 3 {
		return 0, false
	}

	bits := 0
	for index := 0; index < len(digits); index++ {
		bits = bits*10 + int(digits[index]-'0')
	}

	if bits > width {
		return 0, false
	}

	return bits, true
}

// parseRange reads a range entry into a network and a prefix length.
//
// The one parser both paths read a range through. A customer's own rule and an
// entry off the shared feed reach this agent as the same characters, so they
// have to be read by the same code or one string means two things inside one
// install.
func parseRange(entry string) ([]byte, int, bool) {
	if entry == "" || carriesWhitespace(entry) {
		return nil, 0, false
	}

	slash := strings.Index(entry, "/")
	if slash < 0 || strings.Contains(entry[slash+1:], "/") {
		return nil, 0, false
	}

	network := addressBytes(entry[:slash])
	if network == nil {
		return nil, 0, false
	}

	bits, ok := prefixLength(entry[slash+1:], len(network)*8)
	if !ok {
		return nil, 0, false
	}

	return network, bits, true
}

// rangeContains reports whether an address falls inside one range.
func rangeContains(network []byte, bits int, address []byte) bool {
	if len(network) != len(address) {
		return false
	}

	whole := bits / 8
	for index := 0; index < whole; index++ {
		if address[index] != network[index] {
			return false
		}
	}

	spare := bits % 8
	if spare == 0 {
		return true
	}

	mask := byte(0xff) << (8 - spare)

	return address[whole]&mask == network[whole]&mask
}

// buildCidrIndex prepares a range list for lookup.
//
// Anything that is not a range this runtime can reason about is dropped here,
// where it costs nothing, rather than being rediscovered on every request. That
// includes a prefix length out of bounds for its family: the shape that used to
// raise an uncaught error mid-request and take the response with it, which is a
// far worse outcome than a range nobody can have meant holding nothing.
//
// This used to trim an entry before parsing it and matchIP never did, so a
// padded range blocked a request when it arrived on the shared feed and did
// nothing when a customer typed the same characters into their own rule. Both
// paths now read a padded entry as no range at all.
func buildCidrIndex(ranges []string) *cidrIndex {
	index := &cidrIndex{
		v4: make(map[int]map[uint32]struct{}),
		v6: make(map[int]map[[16]byte]struct{}),
	}

	for _, entry := range ranges {
		network, bits, ok := parseRange(entry)
		if !ok {
			continue
		}

		if len(network) == 4 {
			var mask uint32
			if bits > 0 {
				mask = ^uint32(0) << (32 - bits)
			}

			bucket, present := index.v4[bits]
			if !present {
				bucket = make(map[uint32]struct{})
				index.v4[bits] = bucket
				index.v4Bits = append(index.v4Bits, bits)
			}

			base := uint32(network[0])<<24 | uint32(network[1])<<16 | uint32(network[2])<<8 | uint32(network[3])
			bucket[base&mask] = struct{}{}

			continue
		}

		// Masked here rather than trusted: an entry may name an address inside
		// the range it writes, and a probe is only ever made with the subject
		// masked to the same length.
		var key [16]byte
		whole := bits / 8
		copy(key[:whole], network[:whole])

		if spare := bits % 8; spare > 0 {
			key[whole] = network[whole] & (byte(0xff) << (8 - spare))
		}

		bucket, present := index.v6[bits]
		if !present {
			bucket = make(map[[16]byte]struct{})
			index.v6[bits] = bucket
			index.v6Bits = append(index.v6Bits, bits)
		}
		bucket[key] = struct{}{}
	}

	return index
}

// contains reports whether an address falls inside any range in the index.
//
// One probe per distinct prefix length present in the list. That count is
// bounded by the width of an address, so this is flat in the size of the feed.
func (c *cidrIndex) contains(ip string) bool {
	if c == nil {
		return false
	}

	address := addressBytes(ip)
	if address == nil {
		return false
	}

	if len(address) == 4 {
		v4 := address
		value := uint32(v4[0])<<24 | uint32(v4[1])<<16 | uint32(v4[2])<<8 | uint32(v4[3])

		for _, bits := range c.v4Bits {
			var mask uint32
			if bits > 0 {
				mask = ^uint32(0) << (32 - bits)
			}

			if _, found := c.v4[bits][value&mask]; found {
				return true
			}
		}

		return false
	}

	v6 := address

	for _, bits := range c.v6Bits {
		var key [16]byte
		whole := bits / 8
		copy(key[:whole], v6[:whole])

		if spare := bits % 8; spare > 0 {
			key[whole] = v6[whole] & (byte(0xff) << (8 - spare))
		}

		if _, found := c.v6[bits][key]; found {
			return true
		}
	}

	return false
}

// isBypassed reports whether the licence excluded this path from enforcement.
//
// Prefix match against the path with the query string already gone, which is
// how the dashboard describes the field and how the runtimes that already read
// it behave. Prefix rather than equality because an operator writing
// `/webhooks/` means the subtree. An empty entry is skipped rather than treated
// as a prefix every path starts with: one stray blank line in the textarea
// would otherwise switch enforcement off for the whole site.
func isBypassed(path string, bypassPaths []string) bool {
	for _, raw := range bypassPaths {
		entry := strings.TrimSpace(raw)
		if entry != "" && strings.HasPrefix(path, entry) {
			return true
		}
	}

	return false
}

// isWhitelisted reports whether the licence's own allowlist covers this address.
//
// The operator's release valve, and it is read before the shared list is: the
// list is compiled from what other sites saw, so an address on it can still be
// the customer's own office, and an allowlist that loses to it is an operator
// locked out of their own site with no way back in.
//
// An entry is an address or a range, which is what the dashboard accepts and
// what the platform resolves on its own decision path.
func isWhitelisted(ip string, whitelist []string) bool {
	if ip == "" {
		return false
	}

	var address net.IP

	for _, raw := range whitelist {
		entry := strings.TrimSpace(raw)
		if entry == "" {
			continue
		}

		if !strings.Contains(entry, "/") {
			if entry == ip {
				return true
			}

			continue
		}

		_, network, err := net.ParseCIDR(entry)
		if err != nil || network == nil {
			continue
		}

		if address == nil {
			address = net.ParseIP(ip)
			if address == nil {
				return false
			}
		}

		if network.Contains(address) {
			return true
		}
	}

	return false
}

// joinRanges is the key an index is remembered under.
//
// Exact rather than hashed. A hash collision here would leave a stale index in
// force, which is a range silently no longer enforced, and the list is a few
// thousand short strings — cheap to hold and only touched on a sync.
func joinRanges(ranges []string) string {
	var builder strings.Builder

	for _, entry := range ranges {
		builder.WriteString(entry)
		builder.WriteByte('\n')
	}

	return builder.String()
}
