#!/bin/sh
# Waits until the compacted change topic holds at least the seeded number of rows,
# so the detector's bootstrap starts from a complete fraud set.
set -e
want=${EXPECTED_ROWS:?}
while :; do
  have=$(rpk topic describe pg.public.fraud_ip -p -X brokers=redpanda:9092 2>/dev/null | awk 'NR>1 {s+=$NF} END {print s+0}')
  echo "change topic has $have of $want rows"
  [ "$have" -ge "$want" ] && exit 0
  sleep 2
done
