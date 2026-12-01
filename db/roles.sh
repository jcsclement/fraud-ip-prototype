#!/bin/sh
# Least-privilege roles. Runs once at first start (docker-entrypoint-initdb.d).
#   fraudsvc  - the API: read/write fraud_ip only
#   debezium  - CDC: REPLICATION + SELECT on fraud_ip (initial snapshot) + heartbeat table.
#               The publication already exists (created by the owner in init.sql),
#               so Debezium needs neither superuser nor table ownership.
set -eu
psql -v ON_ERROR_STOP=1 -U postgres -d fraud \
  -v fraudsvc_pw="$FRAUDSVC_DB_PASSWORD" -v debezium_pw="$DEBEZIUM_PASSWORD" <<'SQL'
CREATE ROLE fraudsvc LOGIN PASSWORD :'fraudsvc_pw';
GRANT CONNECT ON DATABASE fraud TO fraudsvc;
GRANT USAGE ON SCHEMA public TO fraudsvc;
GRANT SELECT, INSERT, UPDATE, DELETE ON fraud_ip TO fraudsvc;
GRANT USAGE ON SEQUENCE fraud_ip_version_seq TO fraudsvc;

CREATE ROLE debezium LOGIN REPLICATION PASSWORD :'debezium_pw';
GRANT CONNECT ON DATABASE fraud TO debezium;
GRANT USAGE ON SCHEMA public TO debezium;
GRANT SELECT ON fraud_ip TO debezium;
GRANT SELECT, UPDATE ON debezium_heartbeat TO debezium;

REVOKE CREATE ON SCHEMA public FROM PUBLIC;
SQL
