// generator has two jobs:
//
//	generator seed   load the deterministic fraud list through the fraud-IP service API
//	generator run    produce events to ip-events at RATE events/s, with ground truth
//
// Env: BROKERS, FRAUD_SVC_URL, FRAUD_V4 (exact IPv4 entries, default 100000),
// RATE (events/s, default 500), HIT_RATIO (default 0.01), HOT_IP_RATIO (share of
// events from one hot IP, default 0), SEED.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/example/fraud-ip-prototype/internal/ipgen"
	"github.com/example/fraud-ip-prototype/internal/telemetry"
	"github.com/twmb/franz-go/pkg/kgo"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

// Event is one IP event. Expect is ground truth, so the detector can count mismatches.
type Event struct {
	ID     uint64 `json:"id"`
	IP     string `json:"ip"`
	TS     int64  `json:"ts"` // unix nanos at produce time
	Expect bool   `json:"expect"`
}

func envInt(k string, d int) int {
	if v, err := strconv.Atoi(os.Getenv(k)); err == nil {
		return v
	}
	return d
}

func envFloat(k string, d float64) float64 {
	if v, err := strconv.ParseFloat(os.Getenv(k), 64); err == nil {
		return v
	}
	return d
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	mode := "run"
	if len(os.Args) > 1 {
		mode = os.Args[1]
	}
	nV4 := min(envInt("FRAUD_V4", 100_000), ipgen.MaxV4)
	switch mode {
	case "seed":
		seed(ctx, nV4)
	case "run":
		run(ctx, nV4)
	default:
		log.Fatalf("unknown mode %q (seed|run)", mode)
	}
}

func seed(ctx context.Context, nV4 int) {
	base := strings.TrimRight(os.Getenv("FRAUD_SVC_URL"), "/")
	for i := 0; ; i++ {
		if r, err := http.Get(base + "/healthz"); err == nil && r.StatusCode == 200 {
			r.Body.Close()
			break
		}
		if i > 120 {
			log.Fatal("fraud service not reachable")
		}
		time.Sleep(time.Second)
	}
	type entry struct {
		IP     string `json:"ip"`
		Reason string `json:"reason"`
		Source string `json:"source"`
	}
	var batch []entry
	sent := 0
	flush := func() {
		if len(batch) == 0 {
			return
		}
		body, _ := json.Marshal(batch)
		r, err := http.Post(base+"/fraud-ips/bulk", "application/json", bytes.NewReader(body))
		if err != nil || r.StatusCode != 201 {
			log.Fatalf("bulk add failed: %v %v", err, r)
		}
		r.Body.Close()
		sent += len(batch)
		batch = batch[:0]
	}
	add := func(ip, reason string) {
		batch = append(batch, entry{ip, reason, "seed"})
		if len(batch) == 5000 {
			flush()
		}
	}
	start := time.Now()
	for _, c := range ipgen.CIDRs {
		add(c, "botnet range")
	}
	for i := range ipgen.V6Count(nV4) {
		add(ipgen.FraudV6(i).String(), "ipv6 abuse")
	}
	for i := range nV4 {
		if ctx.Err() != nil {
			return
		}
		add(ipgen.FraudV4(i).String(), "credential stuffing")
	}
	flush()
	log.Printf("seeded %d fraud entries in %s", sent, time.Since(start).Round(time.Millisecond))
}

func run(ctx context.Context, nV4 int) {
	meter, shutdown := telemetry.Start(ctx, "generator")
	defer shutdown()
	sentC, _ := meter.Int64Counter("generator.events.sent", metric.WithDescription("Events produced to ip-events"))
	errC, _ := meter.Int64Counter("generator.events.errors", metric.WithDescription("Produce failures"))

	rate := envInt("RATE", 500)
	hit := envFloat("HIT_RATIO", 0.01)
	hot := envFloat("HOT_IP_RATIO", 0)
	topic := envOr("EVENTS_TOPIC", "ip-events")

	cl, err := kgo.NewClient(
		kgo.SeedBrokers(strings.Split(envOr("BROKERS", "redpanda:9092"), ",")...),
		kgo.DefaultProduceTopic(topic),
		kgo.ProducerLinger(5*time.Millisecond),
		kgo.ProducerBatchCompression(kgo.Lz4Compression()),
		kgo.RecordPartitioner(kgo.UniformBytesPartitioner(64<<10, true, true, nil)), // no key: spread evenly
		kgo.RequiredAcks(kgo.LeaderAck()), kgo.DisableIdempotentWrite(),
	)
	if err != nil {
		log.Fatal(err)
	}
	defer cl.Close()

	g := ipgen.New(uint64(envInt("SEED", int(time.Now().UnixNano()))), nV4, hit)
	hotIP := ipgen.FraudV4(0).String() // the hot IP is on the list, the worst case for a remote lookup
	var id uint64
	var sent, failed atomic.Int64
	okAttr := metric.WithAttributes(attribute.Int("target_rate", rate))

	go func() { // console progress
		t := time.NewTicker(10 * time.Second)
		defer t.Stop()
		var last int64
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				n := sent.Load()
				log.Printf("sent %d events (%.0f/s), %d failed", n, float64(n-last)/10, failed.Load())
				last = n
			}
		}
	}()

	log.Printf("producing %d events/s to %s (hit ratio %.3f, hot IP ratio %.2f, fraud list %d IPv4)", rate, topic, hit, hot, nV4)
	const tick = 10 * time.Millisecond
	perTick := float64(rate) * tick.Seconds()
	acc := 0.0
	t := time.NewTicker(tick)
	defer t.Stop()
	cb := func(_ *kgo.Record, err error) {
		if err != nil {
			failed.Add(1)
			errC.Add(context.Background(), 1)
			return
		}
		sent.Add(1)
		sentC.Add(context.Background(), 1, okAttr)
	}
	for {
		select {
		case <-ctx.Done():
			_ = cl.Flush(context.Background())
			return
		case <-t.C:
		}
		acc += perTick
		n := int(acc)
		acc -= float64(n)
		for range n {
			id++
			ev := Event{ID: id, TS: time.Now().UnixNano()}
			if hot > 0 && g.Float() < hot {
				ev.IP, ev.Expect = hotIP, true
			} else {
				a, f := g.Next()
				ev.IP, ev.Expect = a.String(), f
			}
			b, _ := json.Marshal(ev)
			cl.Produce(ctx, &kgo.Record{Value: b}, cb)
		}
	}
}

func envOr(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}
