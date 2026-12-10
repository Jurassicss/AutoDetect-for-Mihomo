-- Latest per-domain evidence is used by paginated domain lists and diagnostics.
CREATE INDEX CONCURRENTLY IF NOT EXISTS external_measurements_domain_latest_idx
    ON external_measurements(domain_id, id DESC);
