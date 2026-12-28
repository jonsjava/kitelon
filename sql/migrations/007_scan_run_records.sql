-- Per-run scan records (loot/workspace/<alias>/runs/<scan_id>/): run status,
-- the queue job that ran it, what each tool covered, and how many findings
-- the run emitted. Groundwork for the findings lifecycle and scan diffs.

ALTER TABLE scan_runs ADD COLUMN IF NOT EXISTS status TEXT;
ALTER TABLE scan_runs ADD COLUMN IF NOT EXISTS job_id INTEGER;
ALTER TABLE scan_runs ADD COLUMN IF NOT EXISTS coverage_json JSONB NOT NULL DEFAULT '[]';
ALTER TABLE scan_runs ADD COLUMN IF NOT EXISTS findings_count INTEGER;

CREATE INDEX IF NOT EXISTS idx_scan_runs_ws_started ON scan_runs(workspace_id, started_at);
