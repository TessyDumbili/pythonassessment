PRAGMA foreign_keys = ON;

BEGIN IMMEDIATE;

DROP INDEX IF EXISTS idx_active_case_assignment;

-- Allow multiple staff on a case while preventing duplicate assignments.

CREATE UNIQUE INDEX IF NOT EXISTS idx_active_staff_per_case
ON case_assignments(case_id, staff_id)
WHERE ended_at IS NULL;

COMMIT;