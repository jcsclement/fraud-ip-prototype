#!/bin/sh
# Registers the Debezium connector (idempotent) and waits until its task is RUNNING.
# busybox wget only, so it runs inside the Kafka image.
set -e
URL=${CONNECT_URL:-http://connect:8083}
until wget -qO- "$URL/connectors" >/dev/null 2>&1; do echo "waiting for Kafka Connect"; sleep 2; done
if wget -qO- "$URL/connectors/fraud-ip-cdc" >/dev/null 2>&1; then
  echo "connector already registered"
else
  wget -qO- --header='Content-Type: application/json' --post-file=/connect/fraud-ip-cdc.json "$URL/connectors"; echo
fi
for i in $(seq 1 60); do
  if wget -qO- "$URL/connectors/fraud-ip-cdc/status" 2>/dev/null | grep -q '"tasks":\[{"id":0,"state":"RUNNING"'; then
    echo "fraud-ip-cdc RUNNING"; exit 0
  fi
  sleep 2
done
wget -qO- "$URL/connectors/fraud-ip-cdc/status"; echo; exit 1
