BEGIN;
ALTER TABLE external_verifications DROP CONSTRAINT external_verdict_check;
ALTER TABLE external_verifications ADD CONSTRAINT external_verdict_check
    CHECK (verdict IN ('', 'blocked', 'geo_restricted', 'reachable')
       AND confirmed_verdict IN ('', 'blocked', 'geo_restricted', 'reachable', 'legacy'));
COMMIT;
