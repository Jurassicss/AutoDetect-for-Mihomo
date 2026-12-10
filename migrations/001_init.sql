CREATE TABLE IF NOT EXISTS domains (
 id BIGSERIAL PRIMARY KEY, domain TEXT NOT NULL UNIQUE,
 status TEXT NOT NULL DEFAULT 'pending', confidence DOUBLE PRECISION NOT NULL DEFAULT 0,
 first_seen TIMESTAMPTZ NOT NULL DEFAULT now(), last_seen TIMESTAMPTZ NOT NULL DEFAULT now(),
 last_checked TIMESTAMPTZ, next_check TIMESTAMPTZ, requests_count BIGINT NOT NULL DEFAULT 1,
 manual_override TEXT
);
CREATE INDEX IF NOT EXISTS domains_status_idx ON domains(status);
CREATE INDEX IF NOT EXISTS domains_next_check_idx ON domains(next_check);
CREATE TABLE IF NOT EXISTS domain_ips (
 domain_id BIGINT NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
 ip INET NOT NULL, country CHAR(2), first_seen TIMESTAMPTZ NOT NULL DEFAULT now(), last_seen TIMESTAMPTZ NOT NULL DEFAULT now(),
 PRIMARY KEY(domain_id, ip)
);
CREATE INDEX IF NOT EXISTS domain_ips_ip_idx ON domain_ips(ip);
CREATE TABLE IF NOT EXISTS probes (
 id TEXT PRIMARY KEY, name TEXT NOT NULL, country CHAR(2), network TEXT,
 last_seen TIMESTAMPTZ, enabled BOOLEAN NOT NULL DEFAULT true
);
CREATE TABLE IF NOT EXISTS checks (
 id BIGSERIAL PRIMARY KEY, domain_id BIGINT NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
 probe_id TEXT REFERENCES probes(id) ON DELETE SET NULL, dns_result TEXT, tcp_result TEXT,
 tls_result TEXT, http_status INTEGER, response_time_ms BIGINT, error TEXT, checked_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS checks_domain_time_idx ON checks(domain_id, checked_at DESC);
CREATE TABLE IF NOT EXISTS rule_versions (
 version TEXT PRIMARY KEY, checksum TEXT NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 domains_count BIGINT NOT NULL DEFAULT 0, ips_count BIGINT NOT NULL DEFAULT 0
);
