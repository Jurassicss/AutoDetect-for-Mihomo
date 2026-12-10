ALTER TABLE checks ADD COLUMN IF NOT EXISTS job_id TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS checks_job_id_unique_idx ON checks(job_id) WHERE job_id IS NOT NULL;
