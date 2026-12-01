// Package ipgen produces the deterministic fraud list and the event IPs, so the
// seeder and the generator agree on ground truth without sharing state.
//
// Address plan (all ranges are reserved/documentation space):
//
//	100.64.0.0/10         exact fraud IPv4 (index i -> scattered address)
//	2001:db8:f00d::/64    exact fraud IPv6
//	198.51.100.0/24       fraud CIDR (IPv4)
//	203.0.113.0/25        fraud CIDR (IPv4)
//	2001:db8:bad::/48     fraud CIDR (IPv6)
//	198.18.0.0/15         reserved for the k6 add/remove churn test; never in events
//	everything else       clean traffic
package ipgen

import (
	"encoding/binary"
	"math/rand/v2"
	"net/netip"
)

var (
	cgnat     = netip.MustParsePrefix("100.64.0.0/10")
	churn     = netip.MustParsePrefix("198.18.0.0/15")
	CIDRs     = []string{"198.51.100.0/24", "203.0.113.0/25", "2001:db8:bad::/48"}
	cidrPfx   = []netip.Prefix{netip.MustParsePrefix(CIDRs[0]), netip.MustParsePrefix(CIDRs[1]), netip.MustParsePrefix(CIDRs[2])}
	v6FraudHi = binary.BigEndian.Uint64(netip.MustParseAddr("2001:db8:f00d::").AsSlice()[:8])
	v6CleanHi = binary.BigEndian.Uint64(netip.MustParseAddr("2001:db8:c1ea::").AsSlice()[:8])
)

// MaxV4 is the largest supported exact IPv4 fraud list (size of 100.64.0.0/10).
const MaxV4 = 1 << 22

// FraudV4 returns the i-th exact fraud IPv4. Multiplying by an odd constant
// modulo 2^22 is a bijection, so addresses are unique and spread out.
func FraudV4(i int) netip.Addr {
	off := uint32(uint64(i)*2654435761) & (MaxV4 - 1)
	base := binary.BigEndian.Uint32(cgnat.Addr().AsSlice())
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], base+off)
	return netip.AddrFrom4(b)
}

// FraudV6 returns the i-th exact fraud IPv6.
func FraudV6(i int) netip.Addr {
	var b [16]byte
	binary.BigEndian.PutUint64(b[:8], v6FraudHi)
	binary.BigEndian.PutUint64(b[8:], uint64(i)+1)
	return netip.AddrFrom16(b)
}

// V6Count is how many exact IPv6 entries go with nV4 IPv4 entries (10%).
func V6Count(nV4 int) int { return nV4/10 + 1 }

// Gen draws event IPs with a known answer.
type Gen struct {
	r        *rand.Rand
	nV4, nV6 int
	hitRatio float64
}

// New returns a generator over a fraud list of nV4 IPv4 entries (plus V6Count(nV4)
// IPv6 entries and the CIDRs). hitRatio is the share of events that are fraud.
func New(seed uint64, nV4 int, hitRatio float64) *Gen {
	return &Gen{r: rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15)), nV4: nV4, nV6: V6Count(nV4), hitRatio: hitRatio}
}

// Next returns an IP and whether it is on the fraud list. About 10% of events are IPv6.
func (g *Gen) Next() (netip.Addr, bool) {
	v6 := g.r.IntN(10) == 0
	if g.r.Float64() < g.hitRatio {
		switch {
		case g.r.IntN(5) == 0: // 20% of hits fall inside a CIDR range
			return g.inPrefix(cidrPfx[g.r.IntN(len(cidrPfx))]), true
		case v6:
			return FraudV6(g.r.IntN(g.nV6)), true
		default:
			return FraudV4(g.r.IntN(g.nV4)), true
		}
	}
	if v6 {
		var b [16]byte
		binary.BigEndian.PutUint64(b[:8], v6CleanHi)
		binary.BigEndian.PutUint64(b[8:], g.r.Uint64())
		return netip.AddrFrom16(b), false
	}
	for {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], g.r.Uint32())
		a := netip.AddrFrom4(b)
		if !cgnat.Contains(a) && !churn.Contains(a) && !cidrPfx[0].Contains(a) && !cidrPfx[1].Contains(a) {
			return a, false
		}
	}
}

// Float returns a uniform float in [0,1).
func (g *Gen) Float() float64 { return g.r.Float64() }

func (g *Gen) inPrefix(p netip.Prefix) netip.Addr {
	b := p.Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		if g.r.IntN(2) == 1 {
			b[i/8] |= 1 << (7 - uint(i%8))
		}
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}
