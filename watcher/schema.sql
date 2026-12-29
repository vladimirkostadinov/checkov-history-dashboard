-- Checkov history dashboard - SQLite schema
PRAGMA journal_mode = DELETE;

CREATE TABLE IF NOT EXISTS runs (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    source_file   TEXT,
    content_hash  TEXT UNIQUE NOT NULL,
    repo          TEXT NOT NULL DEFAULT 'unknown',
    branch        TEXT NOT NULL DEFAULT 'unknown',
    commit_sha    TEXT,
    environment   TEXT,
    scanned_at    TEXT NOT NULL,             -- RFC3339 UTC, the "official" run time
    ingested_at   TEXT NOT NULL,             -- RFC3339 UTC, when the watcher stored it
    total_passed  INTEGER NOT NULL DEFAULT 0,
    total_failed  INTEGER NOT NULL DEFAULT 0,
    total_skipped INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS results (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id      INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    framework   TEXT,
    check_id    TEXT NOT NULL,
    check_name  TEXT,
    resource    TEXT,
    status      TEXT NOT NULL CHECK (status IN ('passed', 'failed', 'skipped')),
    severity    TEXT,                          -- CRITICAL/HIGH/MEDIUM/LOW/INFO, from scan output or severity_map.json
    guideline   TEXT,
    file_path   TEXT,
    line_start  INTEGER,
    line_end    INTEGER
);

CREATE TABLE IF NOT EXISTS sources (
    content_hash TEXT PRIMARY KEY,
    source_file  TEXT,
    ingested_at  TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_runs_repo_time ON runs (repo, scanned_at);
CREATE INDEX IF NOT EXISTS idx_runs_time     ON runs (scanned_at);
CREATE INDEX IF NOT EXISTS idx_results_check ON results (check_id, status);
CREATE INDEX IF NOT EXISTS idx_results_run   ON results (run_id);
