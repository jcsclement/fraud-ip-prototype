// Package telemetry wires OpenTelemetry metrics to the OTLP endpoint
// (grafana/otel-lgtm in compose). Configure with the standard env vars:
// OTEL_EXPORTER_OTLP_ENDPOINT, OTEL_SERVICE_NAME.
package telemetry

import (
	"context"
	"log"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetricgrpc"
	"go.opentelemetry.io/otel/metric"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/resource"
)

// Start installs a global MeterProvider exporting every 5 s and returns the
// meter plus a shutdown func. If the exporter cannot be created, metrics are
// dropped and the service keeps running.
func Start(ctx context.Context, name string) (metric.Meter, func()) {
	exp, err := otlpmetricgrpc.New(ctx, otlpmetricgrpc.WithInsecure())
	if err != nil {
		log.Printf("telemetry disabled: %v", err)
		return otel.Meter(name), func() {}
	}
	res, _ := resource.Merge(resource.Default(), resource.Environment())
	mp := sdkmetric.NewMeterProvider(
		sdkmetric.WithResource(res),
		sdkmetric.WithReader(sdkmetric.NewPeriodicReader(exp, sdkmetric.WithInterval(5*time.Second))),
	)
	otel.SetMeterProvider(mp)
	return mp.Meter(name), func() {
		c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = mp.Shutdown(c)
	}
}

// Bucket boundaries.
var (
	// MicroBuckets for in-process lookups, in microseconds.
	MicroBuckets = []float64{0.1, 0.25, 0.5, 1, 2.5, 5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000, 25000, 50000}
	// MilliBuckets for end-to-end and staleness, in milliseconds.
	MilliBuckets = []float64{1, 2, 5, 10, 20, 50, 100, 200, 500, 1000, 2000, 5000, 10000, 30000, 60000}
)

// Meter returns a meter from the global provider (after Start).
func Meter() metric.Meter { return otel.Meter("fraud-ip-prototype") }
