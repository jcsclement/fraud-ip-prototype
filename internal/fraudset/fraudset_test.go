package fraudset

import (
	"math/rand/v2"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"sync/atomic"
	"testing"

	"github.com/RoaringBitmap/roaring/v2"
)

func mp(s string) netip.Prefix {
	if p, err := netip.ParsePrefix(s); err == nil {
		return p
	}
	a := netip.MustParseAddr(s)
	return netip.PrefixFrom(a, a.BitLen())
}

func TestSet(t *testing.T) {
	s := New()
	s.Upsert(mp("1.2.3.4"), 1)
	s.Upsert(mp("2001:db8::1"), 2)
	s.Upsert(mp("10.0.0.0/8"), 3)
	s.Upsert(mp("2001:db8:bad::/48"), 4)

	for ip, want := range map[string]bool{
		"1.2.3.4": true, "1.2.3.5": false, "::ffff:1.2.3.4": true,
		"2001:db8::1": true, "2001:db8::2": false,
		"10.200.1.1": true, "11.0.0.1": false,
		"2001:db8:bad:1::9": true, "2001:db8:bae::1": false,
	} {
		if got := s.Contains(netip.MustParseAddr(ip)); got != want {
			t.Errorf("Contains(%s)=%v want %v", ip, got, want)
		}
	}

	// Replaying an older version is ignored (idempotent replay).
	if s.Upsert(mp("1.2.3.4"), 1) {
		t.Error("stale upsert applied")
	}
	s.Remove(mp("1.2.3.4"))
	s.Remove(mp("10.0.0.0/8"))
	if s.Contains(netip.MustParseAddr("1.2.3.4")) || s.Contains(netip.MustParseAddr("10.1.1.1")) {
		t.Error("remove failed")
	}
	if st := s.Stats(); st.V4 != 0 || st.V6 != 1 || st.CIDR != 1 {
		t.Errorf("stats %+v", st)
	}
}

// ---- data structure benchmarks: go test -bench . ./internal/fraudset ----
// BENCH_N sets the number of fraud IPs (default 1M). Try 10000000 or 50000000.

func benchN() int {
	if v, err := strconv.Atoi(os.Getenv("BENCH_N")); err == nil && v > 0 {
		return v
	}
	return 1_000_000
}

func randIPs(n int) []uint32 {
	r := rand.New(rand.NewPCG(1, 2))
	out := make([]uint32, n)
	for i := range out {
		out[i] = r.Uint32()
	}
	return out
}

func probes() []uint32 { return randIPs(1 << 16) }

func heapMB() float64 {
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return float64(m.HeapAlloc) / 1e6
}

func BenchmarkRoaring(b *testing.B) {
	ips := randIPs(benchN())
	bm := roaring.New()
	for _, ip := range ips {
		bm.Add(ip)
	}
	bm.RunOptimize()
	mb := float64(bm.GetSizeInBytes()) / 1e6
	p := probes()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		bm.Contains(p[i&(len(p)-1)])
	}
	b.ReportMetric(mb, "MB")
}

func BenchmarkHashSet(b *testing.B) {
	ips := randIPs(benchN())
	h0 := heapMB()
	m := make(map[uint32]struct{}, len(ips))
	for _, ip := range ips {
		m[ip] = struct{}{}
	}
	mb := heapMB() - h0
	p := probes()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = m[p[i&(len(p)-1)]]
	}
	b.ReportMetric(mb, "MB")
}

// Flat bitmap over all 2^32 IPv4 addresses: 512 MB whatever the count,
// lock-free reads with atomic loads. Skipped unless BENCH_FLAT=1 (allocates 512 MB).
func BenchmarkFlatBitmap(b *testing.B) {
	if os.Getenv("BENCH_FLAT") != "1" {
		b.Skip("set BENCH_FLAT=1 to allocate the 512 MB flat bitmap")
	}
	bits := make([]atomic.Uint64, 1<<26)
	for _, ip := range randIPs(benchN()) {
		bits[ip>>6].Or(1 << (ip & 63))
	}
	mb := 512.0
	p := probes()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ip := p[i&(len(p)-1)]
		_ = bits[ip>>6].Load()&(1<<(ip&63)) != 0
	}
	b.ReportMetric(mb, "MB")
}

// Full Set.Contains, including the RWMutex, Unmap and CIDR trie walk.
func BenchmarkSetContainsParallel(b *testing.B) {
	s := New()
	for i, ip := range randIPs(benchN()) {
		var a [4]byte
		a[0], a[1], a[2], a[3] = byte(ip>>24), byte(ip>>16), byte(ip>>8), byte(ip)
		s.Upsert(netip.PrefixFrom(netip.AddrFrom4(a), 32), int64(i+1))
	}
	s.Upsert(mp("198.51.100.0/24"), -1)
	p := probes()
	addrs := make([]netip.Addr, len(p))
	for i, ip := range p {
		addrs[i] = netip.AddrFrom4([4]byte{byte(ip >> 24), byte(ip >> 16), byte(ip >> 8), byte(ip)})
	}
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		i := 0
		for pb.Next() {
			s.Contains(addrs[i&(len(addrs)-1)])
			i++
		}
	})
}
