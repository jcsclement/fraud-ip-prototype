// fraudsvc is the fraud-IP microservice: the write path and source of truth.
// It writes only to Postgres. It never publishes to Kafka; Debezium turns each
// commit into a change event, which removes the dual-write problem.
//
//	POST   /fraud-ips              {"ip":"1.2.3.4"|"10.0.0.0/8","reason":"","source":"","ttl_seconds":0}
//	POST   /fraud-ips/bulk         [ {...}, ... ]
//	GET    /fraud-ips/{ip...}      the row, 404 if absent
//	DELETE /fraud-ips/{ip...}      remove (CIDRs work: /fraud-ips/10.0.0.0/8)
//	GET    /check?ip=1.2.3.4       {"fraud":bool}  synchronous lookup (Option B0, the anti-pattern)
//	GET    /stats                  {"entries":n}
//	GET    /swagger                Swagger UI for internal/apidocs/fraudsvc.yaml (also /openapi.yaml)
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/example/fraud-ip-prototype/internal/apidocs"
	"github.com/example/fraud-ip-prototype/internal/telemetry"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

type entry struct {
	IP         string `json:"ip"`
	Reason     string `json:"reason,omitempty"`
	Source     string `json:"source,omitempty"`
	TTLSeconds int    `json:"ttl_seconds,omitempty"`
}

type server struct {
	db   *pgxpool.Pool
	dur  metric.Float64Histogram
	muts metric.Int64Counter
}

// normalize parses an IP or CIDR into its canonical masked prefix and applies a
// guardrail: a fat-fingered 0.0.0.0/0 would block the whole internet.
func normalize(s string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		a, err2 := netip.ParseAddr(s)
		if err2 != nil {
			return netip.Prefix{}, fmt.Errorf("not an IP or CIDR: %q", s)
		}
		a = a.Unmap()
		p = netip.PrefixFrom(a, a.BitLen())
	}
	p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()).Masked()
	if (p.Addr().Is4() && p.Bits() < 8) || (p.Addr().Is6() && p.Bits() < 32) {
		return netip.Prefix{}, fmt.Errorf("prefix %s is broader than the allowed /8 (IPv4) or /32 (IPv6)", p)
	}
	return p, nil
}

const upsertSQL = `
INSERT INTO fraud_ip (ip_or_cidr, reason, source, expires_at)
SELECT ip, reason, source, CASE WHEN ttl > 0 THEN now() + make_interval(secs => ttl) END
FROM unnest($1::cidr[], $2::text[], $3::text[], $4::int[]) AS t(ip, reason, source, ttl)
ON CONFLICT (ip_or_cidr) DO UPDATE
SET reason = EXCLUDED.reason, source = EXCLUDED.source, expires_at = EXCLUDED.expires_at,
    updated_at = now(), version = nextval('fraud_ip_version_seq')
WHERE (fraud_ip.reason, fraud_ip.source, fraud_ip.expires_at)
      IS DISTINCT FROM (EXCLUDED.reason, EXCLUDED.source, EXCLUDED.expires_at)` // a no-op re-add writes no WAL, so no CDC event

func (s *server) upsert(ctx context.Context, es []entry) error {
	ips := make([]string, 0, len(es))
	reasons, sources, ttls := make([]string, 0, len(es)), make([]string, 0, len(es)), make([]int32, 0, len(es))
	seen := make(map[netip.Prefix]bool, len(es))
	for _, e := range es {
		p, err := normalize(e.IP)
		if err != nil {
			return err
		}
		if seen[p] { // ON CONFLICT cannot touch the same row twice in one statement
			continue
		}
		seen[p] = true
		ips, reasons, sources, ttls = append(ips, p.String()), append(reasons, e.Reason), append(sources, e.Source), append(ttls, int32(e.TTLSeconds))
	}
	_, err := s.db.Exec(ctx, upsertSQL, ips, reasons, sources, ttls)
	return err
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func httpErr(w http.ResponseWriter, code int, err error) {
	writeJSON(w, code, map[string]string{"error": err.Error()})
}

// timed records request latency per route.
func (s *server) timed(route string, h http.HandlerFunc) http.HandlerFunc {
	attrs := metric.WithAttributes(attribute.String("route", route))
	return func(w http.ResponseWriter, r *http.Request) {
		t := time.Now()
		h(w, r)
		s.dur.Record(r.Context(), float64(time.Since(t).Microseconds())/1000, attrs)
	}
}

func (s *server) add(w http.ResponseWriter, r *http.Request) {
	var e entry
	if err := json.NewDecoder(r.Body).Decode(&e); err != nil {
		httpErr(w, 400, err)
		return
	}
	if err := s.upsert(r.Context(), []entry{e}); err != nil {
		httpErr(w, 400, err)
		return
	}
	s.muts.Add(r.Context(), 1, metric.WithAttributes(attribute.String("op", "add")))
	writeJSON(w, 201, map[string]string{"status": "added"})
}

func (s *server) bulk(w http.ResponseWriter, r *http.Request) {
	var es []entry
	if err := json.NewDecoder(r.Body).Decode(&es); err != nil {
		httpErr(w, 400, err)
		return
	}
	if err := s.upsert(r.Context(), es); err != nil {
		httpErr(w, 400, err)
		return
	}
	s.muts.Add(r.Context(), int64(len(es)), metric.WithAttributes(attribute.String("op", "add")))
	writeJSON(w, 201, map[string]int{"added": len(es)})
}

func (s *server) get(w http.ResponseWriter, r *http.Request) {
	p, err := normalize(r.PathValue("ip"))
	if err != nil {
		httpErr(w, 400, err)
		return
	}
	var reason, source string
	var version int64
	var updated time.Time
	var expires *time.Time
	err = s.db.QueryRow(r.Context(),
		`SELECT reason, source, version, updated_at, expires_at FROM fraud_ip WHERE ip_or_cidr = $1`, p.String()).
		Scan(&reason, &source, &version, &updated, &expires)
	if errors.Is(err, pgx.ErrNoRows) {
		httpErr(w, 404, fmt.Errorf("%s not listed", p))
		return
	} else if err != nil {
		httpErr(w, 500, err)
		return
	}
	writeJSON(w, 200, map[string]any{"ip": p.String(), "reason": reason, "source": source, "version": version, "updated_at": updated, "expires_at": expires})
}

func (s *server) remove(w http.ResponseWriter, r *http.Request) {
	p, err := normalize(r.PathValue("ip"))
	if err != nil {
		httpErr(w, 400, err)
		return
	}
	tag, err := s.db.Exec(r.Context(), `DELETE FROM fraud_ip WHERE ip_or_cidr = $1`, p.String())
	if err != nil {
		httpErr(w, 500, err)
		return
	}
	if tag.RowsAffected() == 0 {
		httpErr(w, 404, fmt.Errorf("%s not listed", p))
		return
	}
	s.muts.Add(r.Context(), 1, metric.WithAttributes(attribute.String("op", "remove")))
	writeJSON(w, 200, map[string]string{"status": "removed"})
}

// check is the synchronous per-event lookup (one DB round trip per event).
func (s *server) check(w http.ResponseWriter, r *http.Request) {
	a, err := netip.ParseAddr(r.URL.Query().Get("ip"))
	if err != nil {
		httpErr(w, 400, err)
		return
	}
	var fraud bool
	err = s.db.QueryRow(r.Context(), `SELECT EXISTS (SELECT 1 FROM fraud_ip WHERE ip_or_cidr >>= $1::inet)`, a.Unmap().String()).Scan(&fraud)
	if err != nil {
		httpErr(w, 503, err)
		return
	}
	writeJSON(w, 200, map[string]bool{"fraud": fraud})
}

func (s *server) stats(w http.ResponseWriter, r *http.Request) {
	var n int64
	if err := s.db.QueryRow(r.Context(), `SELECT count(*) FROM fraud_ip`).Scan(&n); err != nil {
		httpErr(w, 500, err)
		return
	}
	writeJSON(w, 200, map[string]int64{"entries": n})
}

// reap deletes expired rows; each delete flows through CDC as a tombstone.
func (s *server) reap(ctx context.Context) {
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			tag, err := s.db.Exec(ctx, `DELETE FROM fraud_ip WHERE expires_at < now()`)
			if err == nil && tag.RowsAffected() > 0 {
				s.muts.Add(ctx, tag.RowsAffected(), metric.WithAttributes(attribute.String("op", "expire")))
			}
		}
	}
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	meter, shutdown := telemetry.Start(ctx, "fraudsvc")
	defer shutdown()

	cfg, err := pgxpool.ParseConfig(os.Getenv("DATABASE_URL"))
	if err != nil {
		log.Fatal(err)
	}
	cfg.MaxConns = 32
	var db *pgxpool.Pool
	for i := 0; ; i++ { // wait for Postgres
		if db, err = pgxpool.NewWithConfig(ctx, cfg); err == nil {
			if err = db.Ping(ctx); err == nil {
				break
			}
			db.Close()
		}
		if i > 60 {
			log.Fatal(err)
		}
		time.Sleep(time.Second)
	}

	s := &server{db: db}
	s.dur, _ = meter.Float64Histogram("fraudsvc.request.duration", metric.WithUnit("ms"),
		metric.WithDescription("HTTP request latency"), metric.WithExplicitBucketBoundaries(telemetry.MilliBuckets...))
	s.muts, _ = meter.Int64Counter("fraudsvc.mutations", metric.WithDescription("Fraud list changes by op"))
	go s.reap(ctx)

	mux := http.NewServeMux()
	mux.HandleFunc("POST /fraud-ips", s.timed("add", s.add))
	mux.HandleFunc("POST /fraud-ips/bulk", s.timed("bulk", s.bulk))
	mux.HandleFunc("GET /fraud-ips/{ip...}", s.timed("get", s.get))
	mux.HandleFunc("DELETE /fraud-ips/{ip...}", s.timed("remove", s.remove))
	mux.HandleFunc("GET /check", s.timed("check", s.check))
	mux.HandleFunc("GET /stats", s.stats)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) })
	apidocs.Register(mux, "fraudsvc") // GET /swagger, GET /openapi.yaml

	srv := &http.Server{Addr: ":8080", Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() { <-ctx.Done(); _ = srv.Shutdown(context.Background()) }()
	log.Printf("fraudsvc listening on :8080")
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}
