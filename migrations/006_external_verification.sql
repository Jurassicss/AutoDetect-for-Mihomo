CREATE TABLE IF NOT EXISTS external_verifications (
    domain_id bigint PRIMARY KEY REFERENCES domains(id) ON DELETE CASCADE,
    verdict text NOT NULL DEFAULT '',
    confirmed_verdict text NOT NULL DEFAULT '',
    streak integer NOT NULL DEFAULT 0,
    last_checked timestamptz,
    next_check timestamptz NOT NULL DEFAULT now(),
    last_error text NOT NULL DEFAULT '',
    CONSTRAINT external_verdict_check CHECK (verdict IN ('', 'blocked', 'reachable') AND confirmed_verdict IN ('', 'blocked', 'reachable', 'legacy'))
);
CREATE INDEX IF NOT EXISTS external_verifications_due_idx ON external_verifications(next_check);
-- Preserve already published automatic rules while the new provider is being
-- brought online. A confirmed reachable measurement will retire them later.
INSERT INTO external_verifications(domain_id,confirmed_verdict)
SELECT id,'legacy' FROM domains WHERE status='blocked' AND manual_override IS NULL
ON CONFLICT(domain_id) DO NOTHING;
CREATE TABLE IF NOT EXISTS external_measurements (
    id bigserial PRIMARY KEY,
    domain_id bigint NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
    checked_at timestamptz NOT NULL DEFAULT now(),
    outcome text NOT NULL,
    evidence jsonb NOT NULL DEFAULT '[]'::jsonb
);
CREATE INDEX IF NOT EXISTS external_measurements_domain_time_idx ON external_measurements(domain_id,checked_at DESC);
CREATE INDEX IF NOT EXISTS external_measurements_checked_at_idx ON external_measurements(checked_at);
