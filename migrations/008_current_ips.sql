-- Keep the latest DNS snapshot separate from the historical IP observations.
CREATE TABLE IF NOT EXISTS domain_ip_current (
 domain_id BIGINT NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
 ip INET NOT NULL,
 checked_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 PRIMARY KEY(domain_id, ip)
);
