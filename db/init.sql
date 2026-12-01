-- Source of truth for the fraud list, owned by the fraud-IP service.
-- Postgres runs with wal_level=logical (see docker-compose.yml) so Debezium can
-- stream every commit into the compacted topic pg.public.fraud_ip.

CREATE SEQUENCE fraud_ip_version_seq;

CREATE TABLE fraud_ip (
    ip_or_cidr  cidr        PRIMARY KEY,          -- 1.2.3.4/32, 10.0.0.0/8, 2001:db8::/48
    reason      text        NOT NULL DEFAULT '',
    source      text        NOT NULL DEFAULT '',
    expires_at  timestamptz,
    updated_at  timestamptz NOT NULL DEFAULT now(),
    version     bigint      NOT NULL DEFAULT nextval('fraud_ip_version_seq')  -- bumped on every upsert
);

-- Containment lookups (ip_or_cidr >>= $ip) for the synchronous "Option B0" check.
CREATE INDEX fraud_ip_gist ON fraud_ip USING gist (ip_or_cidr inet_ops);
CREATE INDEX fraud_ip_expires ON fraud_ip (expires_at) WHERE expires_at IS NOT NULL;

-- Deletes carry the full old row in the WAL.
ALTER TABLE fraud_ip REPLICA IDENTITY FULL;

-- Debezium (pgoutput) publishes only this table.
CREATE PUBLICATION fraud_pub FOR TABLE fraud_ip;

-- Heartbeat table: Debezium updates it so the replication slot advances even when
-- fraud_ip is quiet (otherwise Postgres retains WAL for other databases' writes).
CREATE TABLE debezium_heartbeat (id int PRIMARY KEY, ts timestamptz);
INSERT INTO debezium_heartbeat VALUES (1, now());
