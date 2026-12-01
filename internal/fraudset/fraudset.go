// Package fraudset is the detector's in-memory copy of the fraud list.
//
//   - exact IPv4 addresses live in a Roaring bitmap (about 2 bytes per entry at scale)
//   - exact IPv6 addresses live in a hash set keyed by the two 64-bit halves
//   - CIDR ranges (IPv4 and IPv6) live in a binary trie, checked by longest-prefix match
//
// One goroutine applies changes from the change stream; many goroutines read.
// Reads take a shared RWMutex lock: uncontended it costs tens of nanoseconds.
// The production design swaps this for a lock-free structure (flat 512 MB bitmap
// with atomic bit ops, or per-shard copy-on-write); see the README.
package fraudset

import (
	"encoding/binary"
	"net/netip"
	"sync"

	"github.com/RoaringBitmap/roaring/v2"
)

type v6key [2]uint64

// Set holds the replicated fraud list.
type Set struct {
	mu      sync.RWMutex
	v4      *roaring.Bitmap
	v6      map[v6key]struct{}
	trie    *trie
	cidrs   int
	version map[netip.Prefix]int64 // last applied version per key, for idempotent replay
}

// New returns an empty set.
func New() *Set {
	return &Set{
		v4:      roaring.New(),
		v6:      make(map[v6key]struct{}),
		trie:    newTrie(),
		version: make(map[netip.Prefix]int64),
	}
}

func v6of(a netip.Addr) v6key {
	b := a.As16()
	return v6key{binary.BigEndian.Uint64(b[:8]), binary.BigEndian.Uint64(b[8:])}
}

func v4of(a netip.Addr) uint32 {
	b := a.As4()
	return binary.BigEndian.Uint32(b[:])
}

func isHost(p netip.Prefix) bool { return p.Bits() == p.Addr().BitLen() }

// Upsert adds a prefix (a /32 or /128 is an exact IP). It is ignored when
// version is not newer than the version already applied for that key, which
// makes replaying the change topic idempotent. Returns true if applied.
func (s *Set) Upsert(p netip.Prefix, version int64) bool {
	p = p.Masked()
	s.mu.Lock()
	defer s.mu.Unlock()
	if v, ok := s.version[p]; ok && version > 0 && version <= v {
		return false
	}
	s.version[p] = version
	switch {
	case isHost(p) && p.Addr().Is4():
		s.v4.Add(v4of(p.Addr()))
	case isHost(p):
		s.v6[v6of(p.Addr())] = struct{}{}
	default:
		if s.trie.insert(p) {
			s.cidrs++
		}
	}
	return true
}

// Remove deletes a prefix. Tombstones carry no version, so removes always apply;
// ordering is guaranteed because all changes for one key share a partition.
func (s *Set) Remove(p netip.Prefix) bool {
	p = p.Masked()
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.version[p]; !ok {
		return false
	}
	delete(s.version, p)
	switch {
	case isHost(p) && p.Addr().Is4():
		s.v4.Remove(v4of(p.Addr()))
	case isHost(p):
		delete(s.v6, v6of(p.Addr()))
	default:
		if s.trie.remove(p) {
			s.cidrs--
		}
	}
	return true
}

// Contains reports whether ip is listed, exactly or inside a listed range.
func (s *Set) Contains(ip netip.Addr) bool {
	ip = ip.Unmap() // ::ffff:1.2.3.4 -> 1.2.3.4
	s.mu.RLock()
	defer s.mu.RUnlock()
	if ip.Is4() {
		if s.v4.Contains(v4of(ip)) {
			return true
		}
	} else if _, ok := s.v6[v6of(ip)]; ok {
		return true
	}
	return s.cidrs > 0 && s.trie.contains(ip)
}

// Stats is a point-in-time size summary.
type Stats struct {
	V4, V6, CIDR int
	V4Bytes      uint64
}

// Stats returns entry counts and the Roaring bitmap's serialized size.
func (s *Set) Stats() Stats {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return Stats{V4: int(s.v4.GetCardinality()), V6: len(s.v6), CIDR: s.cidrs, V4Bytes: s.v4.GetSizeInBytes()}
}

// ---- binary trie for CIDR longest-prefix match ----

type node struct {
	child [2]*node
	term  bool
}

type trie struct{ v4, v6 *node }

func newTrie() *trie { return &trie{v4: &node{}, v6: &node{}} }

func bit(b []byte, i int) int { return int(b[i/8]>>(7-uint(i%8))) & 1 }

func addrBytes(a netip.Addr) []byte {
	if a.Is4() {
		b := a.As4()
		return b[:]
	}
	b := a.As16()
	return b[:]
}

func (t *trie) root(a netip.Addr) *node {
	if a.Is4() {
		return t.v4
	}
	return t.v6
}

func (t *trie) insert(p netip.Prefix) bool {
	n, b := t.root(p.Addr()), addrBytes(p.Addr())
	for i := 0; i < p.Bits(); i++ {
		c := bit(b, i)
		if n.child[c] == nil {
			n.child[c] = &node{}
		}
		n = n.child[c]
	}
	was := n.term
	n.term = true
	return !was
}

func (t *trie) remove(p netip.Prefix) bool {
	n, b := t.root(p.Addr()), addrBytes(p.Addr())
	for i := 0; i < p.Bits() && n != nil; i++ {
		n = n.child[bit(b, i)]
	}
	if n == nil || !n.term {
		return false
	}
	n.term = false // empty nodes are left in place; fine for a prototype
	return true
}

func (t *trie) contains(a netip.Addr) bool {
	n, b := t.root(a), addrBytes(a)
	for i := 0; n != nil; i++ {
		if n.term {
			return true
		}
		if i == a.BitLen() {
			return false
		}
		n = n.child[bit(b, i)]
	}
	return false
}
