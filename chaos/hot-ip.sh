#!/usr/bin/env bash
# 30% of events from one IP. For an in-memory lookup it changes nothing; watch the
# dashboard's lookup latency stay flat. (With per-IP partitioning it would skew one partition.)
set -euo pipefail; cd "$(dirname "$0")/.."
HOT_IP_RATIO=${1:-0.3} docker compose up -d --no-deps generator
echo "hot IP ratio ${1:-0.3}; reset with: docker compose up -d --no-deps generator"
