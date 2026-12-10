-- Supports bounded global cleanup of historical checks by age.
CREATE INDEX IF NOT EXISTS checks_checked_at_idx ON checks(checked_at);
