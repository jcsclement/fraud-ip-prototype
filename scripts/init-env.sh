#!/bin/sh
# Creates .env from .env.example with random passwords (does nothing if .env exists).
cd "$(dirname "$0")/.."
[ -f .env ] && { echo ".env already exists"; exit 0; }
gen() { LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c 24; }
sed -e "s/^POSTGRES_PASSWORD=.*/POSTGRES_PASSWORD=$(gen)/" \
    -e "s/^FRAUDSVC_DB_PASSWORD=.*/FRAUDSVC_DB_PASSWORD=$(gen)/" \
    -e "s/^DEBEZIUM_PASSWORD=.*/DEBEZIUM_PASSWORD=$(gen)/" \
    -e "s/^VALKEY_PASSWORD=.*/VALKEY_PASSWORD=$(gen)/" \
    -e "s/^GRAFANA_ADMIN_PASSWORD=.*/GRAFANA_ADMIN_PASSWORD=$(gen)/" .env.example > .env
echo "wrote .env with random passwords"
