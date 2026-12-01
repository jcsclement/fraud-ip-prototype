#!/bin/sh
# Topic layout from the design (partition counts scaled down for a laptop).
set -e
B="-X brokers=redpanda:9092"
rpk topic create pg.public.fraud_ip $B -p 8 -c cleanup.policy=compact -c delete.retention.ms=86400000 -c min.cleanable.dirty.ratio=0.1 || true
rpk topic create ip-events   $B -p 32 -c retention.ms=3600000 || true
rpk topic create ip-verdicts $B -p 8  -c retention.ms=3600000 || true
rpk topic list $B
