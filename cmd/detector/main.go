// detector consumes ip-events, checks each IP against the fraud list and
// produces hits to ip-verdicts. LOOKUP_MODE picks the design option:
//
//	local   Option A (recommended): full fraud set in memory (Roaring + IPv6 set +
//	        CIDR trie), fed by the compacted CDC topic pg.public.fraud_ip.
//	valkey  Option B: exact IPs looked up in Valkey per event, with an optional local
//	        Bloom filter in front (BLOOM=true). CIDRs stay in a small local trie,
//	        because a key-value store cannot do longest-prefix match.
//	rpc     Option B0 (the anti-pattern): a synchronous call to the fraud-IP
//	        service for every event (via Toxiproxy, so latency can be injected).
//
// local and valkey bootstrap from the change topic and only start consuming
// events once they have caught up to the topic's end offsets (readiness gate).
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/bits-and-blooms/bloom/v3"
	"github.com/example/fraud-ip-prototype/internal/apidocs"
	"github.com/example/fraud-ip-prototype/internal/fraudset"
	"github.com/example/fraud-ip-prototype/internal/telemetry"
	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/valkey-io/valkey-go"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

type event struct {
	ID     uint64 `json:"id"`
	IP     string `json:"ip"`
	TS     int64  `json:"ts"`
	Expect bool   `json:"expect"`
}

// change is a Debezium row after the ExtractNewRecordState transform.
type change struct {
	IP       string `json:"ip_or_cidr"`
	Version  int64  `json:"version"`
	SourceTS int64  `json:"__source_ts_ms"` // commit time in Postgres
}

type verdict int

const (
	clean verdict = iota
	fraud
	unknown // lookup failed; this prototype fails open and counts it
)

func (v verdict) String() string { return [...]string{"clean", "fraud", "unknown"}[v] }

func env(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

func envInt(k string, d int) int {
	if v, err := strconv.Atoi(os.Getenv(k)); err == nil {
		return v
	}
	return d
}

func parsePrefix(s string) (netip.Prefix, error) {
	if p, err := netip.ParsePrefix(s); err == nil {
		return netip.PrefixFrom(p.Addr().Unmap(), p.Bits()).Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), nil
}

func isHost(p netip.Prefix) bool { return p.Bits() == p.Addr().BitLen() }

type detector struct {
	mode    string
	brokers []string
	set     *fraudset.Set // local mode: everything; valkey mode: CIDRs only
	vk      valkey.Client
	bloomMu sync.RWMutex
	bloom   *bloom.BloomFilter
	http    *http.Client
	svcURL  string
	ready   atomic.Bool

	attrs                       metric.MeasurementOption
	lookupDur, e2e, staleness   metric.Float64Histogram
	events, mismatches, changes metric.Int64Counter
	remote                      metric.Int64Counter
	processed                   atomic.Int64
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	d := &detector{
		mode:    env("LOOKUP_MODE", "local"),
		brokers: strings.Split(env("BROKERS", "redpanda:9092"), ","),
		set:     fraudset.New(),
	}
	meter, shutdown := telemetry.Start(ctx, "detector")
	defer shutdown()
	d.initMetrics(meter)

	switch d.mode {
	case "local":
	case "valkey":
		var err error
		d.vk, err = valkey.NewClient(valkey.ClientOption{InitAddress: []string{env("VALKEY_ADDR", "valkey:6379")}, Password: os.Getenv("VALKEY_PASSWORD"), DisableCache: true})
		if err != nil {
			log.Fatal(err)
		}
		if env("BLOOM", "true") == "true" {
			d.bloom = bloom.NewWithEstimates(uint(envInt("BLOOM_CAPACITY", 2_000_000)), 0.01)
		}
	case "rpc":
		d.svcURL = strings.TrimRight(env("FRAUD_SVC_URL", "http://toxiproxy:8666"), "/")
		d.http = &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{
			MaxIdleConnsPerHost: 512, DialContext: (&net.Dialer{Timeout: time.Second}).DialContext}}
	default:
		log.Fatalf("LOOKUP_MODE must be local, valkey or rpc, got %q", d.mode)
	}

	go d.serveHealth()
	go d.logProgress(ctx)

	if d.mode == "rpc" {
		d.ready.Store(true) // nothing to bootstrap: the service is the lookup
	} else {
		go d.consumeChanges(ctx)
		for !d.ready.Load() {
			select {
			case <-ctx.Done():
				return
			case <-time.After(100 * time.Millisecond):
			}
		}
	}
	d.consumeEvents(ctx)
}

func (d *detector) initMetrics(m metric.Meter) {
	d.attrs = metric.WithAttributes(attribute.String("mode", d.mode))
	d.lookupDur, _ = m.Float64Histogram("detector.lookup.duration", metric.WithUnit("us"),
		metric.WithDescription("Time to decide one IP"), metric.WithExplicitBucketBoundaries(telemetry.MicroBuckets...))
	d.e2e, _ = m.Float64Histogram("detector.e2e.latency", metric.WithUnit("ms"),
		metric.WithDescription("Event produced to verdict decided"), metric.WithExplicitBucketBoundaries(telemetry.MilliBuckets...))
	d.staleness, _ = m.Float64Histogram("detector.change.staleness", metric.WithUnit("ms"),
		metric.WithDescription("Postgres commit to change applied on this detector"), metric.WithExplicitBucketBoundaries(telemetry.MilliBuckets...))
	d.events, _ = m.Int64Counter("detector.events", metric.WithDescription("Events processed by verdict"))
	d.mismatches, _ = m.Int64Counter("detector.mismatches", metric.WithDescription("Verdicts that disagree with ground truth"))
	d.changes, _ = m.Int64Counter("detector.changes", metric.WithDescription("Change-stream records by result"))
	d.remote, _ = m.Int64Counter("detector.remote.lookups", metric.WithDescription("Valkey mode: remote calls vs Bloom-filter skips"))

	_, _ = m.Int64ObservableGauge("detector.fraudset.entries", metric.WithDescription("Entries held in memory"),
		metric.WithInt64Callback(func(_ context.Context, o metric.Int64Observer) error {
			st := d.set.Stats()
			o.Observe(int64(st.V4), metric.WithAttributes(attribute.String("mode", d.mode), attribute.String("kind", "ipv4")))
			o.Observe(int64(st.V6), metric.WithAttributes(attribute.String("mode", d.mode), attribute.String("kind", "ipv6")))
			o.Observe(int64(st.CIDR), metric.WithAttributes(attribute.String("mode", d.mode), attribute.String("kind", "cidr")))
			return nil
		}))
	_, _ = m.Int64ObservableGauge("detector.ready", metric.WithDescription("1 once bootstrap has caught up"),
		metric.WithInt64Callback(func(_ context.Context, o metric.Int64Observer) error {
			v := int64(0)
			if d.ready.Load() {
				v = 1
			}
			o.Observe(v, d.attrs)
			return nil
		}))
}

// ---------------- change stream (bootstrap + live updates) ----------------

func (d *detector) consumeChanges(ctx context.Context) {
	topic := env("CHANGE_TOPIC", "pg.public.fraud_ip")
	cl, err := kgo.NewClient(kgo.SeedBrokers(d.brokers...),
		kgo.ConsumeTopics(topic), // no consumer group: every detector reads every partition (broadcast)
		kgo.ConsumeResetOffset(kgo.NewOffset().AtStart()),
		kgo.FetchMaxWait(100*time.Millisecond))
	if err != nil {
		log.Fatal(err)
	}
	defer cl.Close()

	// Readiness gate: note the end offset of each partition now, and report ready
	// once everything up to it has been applied.
	end := map[int32]int64{}
	adm := kadm.NewClient(cl)
	for {
		offs, err := adm.ListEndOffsets(ctx, topic)
		if err == nil && offs.Error() == nil && len(offs[topic]) > 0 {
			offs.Each(func(o kadm.ListedOffset) {
				if o.Offset > 0 {
					end[o.Partition] = o.Offset
				}
			})
			break
		}
		if ctx.Err() != nil {
			return
		}
		log.Printf("waiting for change topic %s: %v", topic, err)
		time.Sleep(2 * time.Second)
	}
	start := time.Now()
	log.Printf("bootstrapping fraud set from %s (end offsets %v)", topic, end)
	checkReady := func() {
		if len(end) == 0 && !d.ready.Load() {
			d.ready.Store(true)
			st := d.set.Stats()
			log.Printf("READY in %s: %d IPv4, %d IPv6, %d CIDR (Roaring %.1f MB)",
				time.Since(start).Round(time.Millisecond), st.V4, st.V6, st.CIDR, float64(st.V4Bytes)/1e6)
		}
	}
	checkReady()

	for ctx.Err() == nil {
		fs := cl.PollFetches(ctx)
		fs.EachError(func(t string, p int32, err error) {
			if !errors.Is(err, context.Canceled) {
				log.Printf("change fetch %s/%d: %v", t, p, err)
			}
		})
		var vkCmds valkey.Commands
		fs.EachRecord(func(r *kgo.Record) {
			vkCmds = append(vkCmds, d.applyChange(ctx, r)...)
			if e, ok := end[r.Partition]; ok && r.Offset >= e-1 {
				delete(end, r.Partition)
			}
		})
		if len(vkCmds) > 0 {
			for _, res := range d.vk.DoMulti(ctx, vkCmds...) {
				if err := res.Error(); err != nil {
					log.Printf("valkey apply: %v", err)
				}
			}
		}
		checkReady()
	}
}

// applyChange updates local state and returns any Valkey commands to run.
func (d *detector) applyChange(ctx context.Context, r *kgo.Record) valkey.Commands {
	var key change
	if err := json.Unmarshal(r.Key, &key); err != nil || key.IP == "" {
		d.changes.Add(ctx, 1, metric.WithAttributes(attribute.String("mode", d.mode), attribute.String("result", "bad_key")))
		return nil
	}
	p, err := parsePrefix(key.IP)
	if err != nil {
		return nil
	}
	result := "upsert"
	var cmds valkey.Commands
	if len(r.Value) == 0 || string(r.Value) == "null" { // tombstone = removed
		result = "remove"
		if d.mode == "valkey" && isHost(p) {
			cmds = append(cmds, d.vk.B().Srem().Key("fraud:ips").Member(p.Addr().String()).Build())
		} else {
			d.set.Remove(p)
		}
	} else {
		var c change
		if err := json.Unmarshal(r.Value, &c); err != nil {
			return nil
		}
		if d.mode == "valkey" && isHost(p) {
			cmds = append(cmds, d.vk.B().Sadd().Key("fraud:ips").Member(p.Addr().String()).Build())
			if d.bloom != nil {
				d.bloomMu.Lock()
				d.bloom.Add(p.Addr().AsSlice())
				d.bloomMu.Unlock()
			}
		} else if !d.set.Upsert(p, c.Version) {
			result = "stale_ignored" // replayed or out-of-date version
		}
		if d.ready.Load() && c.SourceTS > 0 {
			d.staleness.Record(ctx, float64(time.Now().UnixMilli()-c.SourceTS), d.attrs)
		}
	}
	d.changes.Add(ctx, 1, metric.WithAttributes(attribute.String("mode", d.mode), attribute.String("result", result)))
	return cmds
}

// ---------------- event stream (hot path) ----------------

func (d *detector) consumeEvents(ctx context.Context) {
	group := env("GROUP", "detector-"+d.mode)
	cl, err := kgo.NewClient(kgo.SeedBrokers(d.brokers...),
		kgo.ConsumerGroup(group),
		kgo.AutoCommitInterval(time.Second),
		kgo.ConsumeTopics(env("EVENTS_TOPIC", "ip-events")),
		kgo.ConsumeResetOffset(kgo.NewOffset().AtEnd()), // a new group starts at "now"
		kgo.FetchMaxWait(50*time.Millisecond),
		kgo.ProducerLinger(5*time.Millisecond),
		kgo.DefaultProduceTopic(env("VERDICTS_TOPIC", "ip-verdicts")),
		kgo.RequiredAcks(kgo.LeaderAck()), kgo.DisableIdempotentWrite())
	if err != nil {
		log.Fatal(err)
	}
	defer cl.Close()
	go d.reportLag(ctx, cl, group)

	workers := envInt("WORKERS", 4)
	jobs := make(chan *kgo.Record, 4096)
	var wg sync.WaitGroup
	for range workers {
		go func() {
			for r := range jobs {
				d.handle(ctx, cl, r)
				wg.Done()
			}
		}()
	}
	log.Printf("consuming events as group %s with %d workers", group, workers)
	for ctx.Err() == nil {
		fs := cl.PollFetches(ctx) // autocommit commits what earlier polls returned, all processed by now
		fs.EachError(func(t string, p int32, err error) {
			if !errors.Is(err, context.Canceled) {
				log.Printf("event fetch %s/%d: %v", t, p, err)
			}
		})
		fs.EachRecord(func(r *kgo.Record) { wg.Add(1); jobs <- r })
		wg.Wait()
	}
	close(jobs)
}

func (d *detector) handle(ctx context.Context, cl *kgo.Client, r *kgo.Record) {
	var ev event
	if err := json.Unmarshal(r.Value, &ev); err != nil {
		return
	}
	ip, err := netip.ParseAddr(ev.IP)
	if err != nil {
		return
	}
	t := time.Now()
	v := d.lookup(ctx, ip)
	d.lookupDur.Record(ctx, float64(time.Since(t).Nanoseconds())/1000, d.attrs)
	now := time.Now()
	d.e2e.Record(ctx, float64(now.UnixNano()-ev.TS)/1e6, d.attrs)
	d.events.Add(ctx, 1, metric.WithAttributes(attribute.String("mode", d.mode), attribute.String("verdict", v.String())))
	if v != unknown && (v == fraud) != ev.Expect {
		d.mismatches.Add(ctx, 1, d.attrs)
	}
	if v == fraud {
		out, _ := json.Marshal(map[string]any{"id": ev.ID, "ip": ev.IP, "mode": d.mode, "event_ts": ev.TS, "decided_ts": now.UnixNano()})
		cl.Produce(ctx, &kgo.Record{Key: []byte(ev.IP), Value: out}, nil)
	}
	d.processed.Add(1)
}

func (d *detector) lookup(ctx context.Context, ip netip.Addr) verdict {
	ip = ip.Unmap()
	switch d.mode {
	case "local":
		if d.set.Contains(ip) {
			return fraud
		}
		return clean
	case "valkey":
		if d.set.Contains(ip) { // CIDR trie (local)
			return fraud
		}
		if d.bloom != nil {
			d.bloomMu.RLock()
			maybe := d.bloom.Test(ip.AsSlice())
			d.bloomMu.RUnlock()
			if !maybe { // definitely not listed: no network call
				d.remote.Add(ctx, 1, metric.WithAttributes(attribute.String("result", "bloom_skip")))
				return clean
			}
		}
		d.remote.Add(ctx, 1, metric.WithAttributes(attribute.String("result", "remote")))
		ok, err := d.vk.Do(ctx, d.vk.B().Sismember().Key("fraud:ips").Member(ip.String()).Build()).AsBool()
		if err != nil {
			return unknown
		}
		if ok {
			return fraud
		}
		return clean
	default: // rpc
		resp, err := d.http.Get(d.svcURL + "/check?ip=" + ip.String())
		if err != nil {
			return unknown
		}
		defer resp.Body.Close()
		var out struct{ Fraud bool }
		if resp.StatusCode != 200 || json.NewDecoder(resp.Body).Decode(&out) != nil {
			return unknown
		}
		if out.Fraud {
			return fraud
		}
		return clean
	}
}

// reportLag publishes consumer-group lag (events waiting) every 5 s.
func (d *detector) reportLag(ctx context.Context, cl *kgo.Client, group string) {
	adm := kadm.NewClient(cl)
	var lag atomic.Int64
	m := telemetry.Meter()
	_, _ = m.Int64ObservableGauge("detector.consumer.lag", metric.WithDescription("Events in ip-events not yet processed by this group"),
		metric.WithInt64Callback(func(_ context.Context, o metric.Int64Observer) error {
			o.Observe(lag.Load(), metric.WithAttributes(attribute.String("mode", d.mode), attribute.String("group", group)))
			return nil
		}))
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			lags, err := adm.Lag(ctx, group)
			if err != nil {
				continue
			}
			if gl, ok := lags[group]; ok && gl.Error() == nil {
				lag.Store(gl.Lag.Total())
			}
		}
	}
}

func (d *detector) serveHealth() {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) })
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) {
		if d.ready.Load() {
			fmt.Fprintln(w, "ready")
			return
		}
		http.Error(w, "bootstrapping", 503)
	})
	mux.HandleFunc("/check", func(w http.ResponseWriter, r *http.Request) { // debug: ask this detector directly
		ip, err := netip.ParseAddr(r.URL.Query().Get("ip"))
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"ip": ip.String(), "verdict": d.lookup(r.Context(), ip).String(), "mode": d.mode})
	})
	mux.HandleFunc("/stats", func(w http.ResponseWriter, _ *http.Request) {
		st := d.set.Stats()
		_ = json.NewEncoder(w).Encode(map[string]any{"mode": d.mode, "ready": d.ready.Load(), "processed": d.processed.Load(),
			"ipv4": st.V4, "ipv6": st.V6, "cidr": st.CIDR, "roaring_bytes": st.V4Bytes})
	})
	apidocs.Register(mux, "detector") // GET /swagger, GET /openapi.yaml
	log.Fatal(http.ListenAndServe(":8081", mux))
}

func (d *detector) logProgress(ctx context.Context) {
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	var last int64
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			n := d.processed.Load()
			st := d.set.Stats()
			log.Printf("[%s] ready=%v processed=%d (%.0f/s) set: %d v4, %d v6, %d cidr", d.mode, d.ready.Load(), n, float64(n-last)/10, st.V4, st.V6, st.CIDR)
			last = n
		}
	}
}
