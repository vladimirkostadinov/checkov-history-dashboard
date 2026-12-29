#!/usr/bin/env python3
"""
Checkov History Dashboard - folder watcher ingestion.

Polls a directory for Checkov JSON scan output (``checkov -o json``),
normalizes every run into SQLite and moves processed files out of the way.
Stdlib only - no pip dependencies.

Usage:
    python ingest.py                       # watch ./scans forever
    python ingest.py --once                # single pass, then exit
    python ingest.py --scans /scans --db /data/checkov.db

Environment variables (override CLI defaults):
    SCANS_DIR      folder to watch              (default: ./scans)
    DB_PATH        SQLite database file        (default: ./data/checkov.db)
    POLL_INTERVAL  seconds between polls       (default: 10)
    RETENTION_DAYS delete runs older than N days; 0 disables (default: 180)
    RETENTION_INTERVAL_DAYS how often to purge expired scans, in days
                  (default: 1 = once a day; always runs once at startup)

Metadata sidecars:
    A file ``myrepo.json`` may have a sibling ``myrepo.meta.json`` with
    optional fields: repo, branch, commit, environment, timestamp
    (timestamp = RFC3339, when the scan really ran, e.g. CI time).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import logging
import os
import shutil
import sqlite3
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

STATUSES = ("passed", "failed", "skipped")
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
SCHEMA = Path(__file__).resolve().parent / "schema.sql"
SEVERITY_MAP_FILE = Path(os.environ.get("SEVERITY_MAP", Path(__file__).resolve().parent / "severity_map.json"))

log = logging.getLogger("checkov-ingest")


def utcnow() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def iso_or_raw(value: str) -> str:
    """Best effort normalization of a user provided timestamp."""
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(
            timezone.utc
        ).strftime("%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return value


def load_severity_map() -> dict:
    """Optional lookup table: Checkov check ID -> CRITICAL/HIGH/MEDIUM/LOW/INFO.

    Checkov OSS does not assign severities to built-in checks (that is a
    Prisma Cloud feature), so a bundled mapping derived from Prisma Cloud's
    public policy documentation is used as a fallback. Override the path with
    the SEVERITY_MAP environment variable, or put "severity" directly in the
    scan JSON (custom policies already do this) - output wins over the map.
    """
    try:
        data = json.loads(SEVERITY_MAP_FILE.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            return data
    except (OSError, json.JSONDecodeError) as exc:
        log.warning("severity map %s unavailable: %s", SEVERITY_MAP_FILE, exc)
    return {}


def severity_for(chk: dict, severity_map: dict) -> str | None:
    """Severity for one check: scan output first, then the lookup map."""
    raw = chk.get("severity")
    if isinstance(raw, str) and raw.strip().upper() in SEVERITIES:
        return raw.strip().upper()
    cid = chk.get("check_id")
    if isinstance(cid, str):
        mapped = severity_map.get(cid) or severity_map.get(cid.upper())
        if isinstance(mapped, str) and mapped.strip().upper() in SEVERITIES:
            return mapped.strip().upper()
    return None


def parse_checkov(doc: dict) -> list[tuple[str, dict, str]]:
    """Return (framework, check, status) tuples from a Checkov JSON document.

    Supports the standard layout:
        {"result": {"terraform": {"passed_checks": [...], ...}}, "summary": {}}
    and the flat variant where frameworks sit at the top level.
    """
    body = doc.get("result", doc)
    out: list[tuple[str, dict, str]] = []
    if not isinstance(body, dict):
        return out
    for framework, fw in body.items():
        if not isinstance(fw, dict):
            continue
        for status in STATUSES:
            for chk in fw.get(f"{status}_checks", []) or []:
                if isinstance(chk, dict):
                    out.append((framework, chk, status))
    return out


def load_meta(scan: Path) -> dict:
    sidecar = scan.with_name(scan.stem + ".meta.json")
    if sidecar.is_file():
        try:
            data = json.loads(sidecar.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
        except (OSError, json.JSONDecodeError):
            log.warning("unreadable sidecar %s - ignoring", sidecar.name)
    return {}


def connect(db_path: Path) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path, timeout=30)
    conn.executescript(SCHEMA.read_text(encoding="utf-8"))
    # migrations for databases created before file details existed
    for column, decl in (
        ("file_path", "TEXT"),
        ("line_start", "INTEGER"),
        ("line_end", "INTEGER"),
        ("severity", "TEXT"),
    ):
        try:
            conn.execute(f"ALTER TABLE results ADD COLUMN {column} {decl}")
        except sqlite3.OperationalError:
            pass  # column already exists
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_results_severity ON results (severity)"
    )
    conn.commit()
    return conn


def ingest_file(conn: sqlite3.Connection, scan: Path, severity_map: dict) -> str:
    """Ingest one scan file plus its .meta.json sidecar.

    Returns 'ingested', 'duplicate' or 'error'.
    """
    raw = scan.read_bytes()
    meta = load_meta(scan)
    if not meta.get("timestamp"):
        mtime = datetime.fromtimestamp(scan.stat().st_mtime, timezone.utc)
        meta["timestamp"] = mtime.strftime("%Y-%m-%dT%H:%M:%SZ")
    return store_run(conn, scan.name, raw, meta, severity_map)


def store_run(
    conn: sqlite3.Connection, source_name: str, raw: bytes, meta: dict, severity_map: dict
) -> str:
    """Ingest one scan document. Returns 'ingested', 'duplicate' or 'error'.

    ``meta`` carries repo/branch/commit/environment/timestamp. Missing keys
    fall back to the same defaults the folder watcher uses. ``raw`` is the
    Checkov JSON document; identical content is only stored once (content-hash
    dedup), whichever way it arrives (folder watcher or CLI).
    """
    content_hash = hashlib.sha256(raw).hexdigest()

    if conn.execute(
        "SELECT 1 FROM sources WHERE content_hash = ?", (content_hash,)
    ).fetchone():
        return "duplicate"

    try:
        doc = json.loads(raw)
        checks = parse_checkov(doc)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        log.error("malformed JSON in %s: %s", source_name, exc)
        return "error"

    scanned_at = (
        iso_or_raw(str(meta["timestamp"]))
        if meta.get("timestamp")
        else utcnow()
    )

    counts = {s: 0 for s in STATUSES}
    frameworks = sorted({fw for fw, _, _ in checks})

    cur = conn.execute(
        """INSERT INTO runs
           (source_file, content_hash, repo, branch, commit_sha, environment,
            scanned_at, ingested_at, total_passed, total_failed, total_skipped)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, 0, 0)""",
        (
            source_name,
            content_hash,
            str(meta.get("repo", "unknown")),
            str(meta.get("branch", "unknown")),
            meta.get("commit"),
            meta.get("environment"),
            scanned_at,
            utcnow(),
        ),
    )
    run_id = cur.lastrowid

    rows = []
    for framework, chk, status in checks:
        counts[status] += 1
        line_range = chk.get("file_line_range") or []
        rows.append(
            (
                run_id,
                framework,
                chk.get("check_id", "unknown"),
                chk.get("check_name"),
                chk.get("resource"),
                status,
                severity_for(chk, severity_map),
                chk.get("guideline"),
                chk.get("file_path"),
                int(line_range[0]) if len(line_range) > 0 else None,
                int(line_range[1]) if len(line_range) > 1 else None,
            )
        )
    conn.executemany(
        """INSERT INTO results
           (run_id, framework, check_id, check_name, resource, status, severity,
            guideline, file_path, line_start, line_end)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        rows,
    )
    conn.execute(
        "UPDATE runs SET total_passed=?, total_failed=?, total_skipped=? WHERE id=?",
        (counts["passed"], counts["failed"], counts["skipped"], run_id),
    )
    conn.execute(
        "INSERT INTO sources (content_hash, source_file, ingested_at) VALUES (?, ?, ?)",
        (content_hash, source_name, utcnow()),
    )
    conn.commit()
    sev_counts: dict[str, int] = {}
    for row in rows:
        if row[6]:
            sev_counts[row[6]] = sev_counts.get(row[6], 0) + 1
    log.info(
        "ingested %s: repo=%s %s passed/failed/skipped=%d/%d/%d (%s checks)%s",
        source_name,
        str(meta.get("repo", "unknown")),
        f"[{','.join(frameworks)}]" if frameworks else "",
        counts["passed"],
        counts["failed"],
        counts["skipped"],
        len(checks),
        " severities=" + ",".join(
            f"{k}:{v}" for k, v in sorted(sev_counts.items())
        ) if sev_counts else "",
    )
    return "ingested"


def scan_once(conn: sqlite3.Connection, scans_dir: Path, severity_map: dict) -> None:
    processed = scans_dir / "processed"
    failed = scans_dir / "failed"
    for folder in (processed, failed):
        folder.mkdir(parents=True, exist_ok=True)

    candidates = sorted(
        p
        for p in scans_dir.glob("*.json")
        if not p.name.endswith(".meta.json")
    )
    for scan in candidates:
        try:
            outcome = ingest_file(conn, scan, severity_map)
        except sqlite3.Error as exc:
            log.error("database error on %s: %s", scan.name, exc)
            continue
        dest = processed if outcome in ("ingested", "duplicate") else failed
        for src in (scan, scan.with_name(scan.stem + ".meta.json")):
            if src.is_file():
                shutil.move(str(src), dest / src.name)



def apply_retention(conn: sqlite3.Connection, retention_days: int) -> tuple[int, int]:
    """Delete runs (and their results) whose scanned_at is older than
    ``retention_days`` days. Sources are kept on purpose: their content
    hashes stop expired scans from being re-ingested if an old file
    reappears in the watched folder. Returns (runs_deleted, results_deleted).
    """
    cutoff = int(time.time()) - retention_days * 86400
    try:
        cur = conn.execute(
            "DELETE FROM results WHERE run_id IN ("
            " SELECT id FROM runs"
            " WHERE CAST(strftime('%s', scanned_at) AS INTEGER) < ?)",
            (cutoff,),
        )
        deleted_results = cur.rowcount
        cur = conn.execute(
            "DELETE FROM runs WHERE CAST(strftime('%s', scanned_at) AS INTEGER) < ?",
            (cutoff,),
        )
        deleted_runs = cur.rowcount
        conn.commit()
    except sqlite3.Error as exc:
        conn.rollback()
        log.error("retention pass failed: %s", exc)
        return 0, 0
    if deleted_runs:
        log.info(
            "retention: removed %d runs (%d results) older than %d days",
            deleted_runs, deleted_results, retention_days,
        )
    return deleted_runs, deleted_results


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    parser.add_argument("--scans", default=os.environ.get("SCANS_DIR", "./scans"))
    parser.add_argument("--db", default=os.environ.get("DB_PATH", "./data/checkov.db"))
    parser.add_argument(
        "--interval",
        type=float,
        default=float(os.environ.get("POLL_INTERVAL", "10")),
    )
    parser.add_argument("--once", action="store_true", help="run a single pass and exit")
    parser.add_argument(
        "--retention-days",
        type=int,
        default=int(os.environ.get("RETENTION_DAYS", "180")),
        help="delete runs older than N days (0 = keep forever)",
    )
    retention_interval = float(os.environ.get("RETENTION_INTERVAL_DAYS", "1")) * 86400
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
        datefmt="%H:%M:%S",
    )

    scans_dir = Path(args.scans).resolve()
    scans_dir.mkdir(parents=True, exist_ok=True)
    log.info("watching %s (interval %ss), database: %s", scans_dir, args.interval, args.db)

    conn = connect(Path(args.db))
    severity_map = load_severity_map()
    log.info("severity map: %s (%d checks)", SEVERITY_MAP_FILE, len(severity_map))
    if args.retention_days > 0:
        log.info(
            "retention: keeping %d days of history (rechecked every %g day(s))",
            args.retention_days, retention_interval / 86400,
        )
    else:
        log.info("retention: disabled (RETENTION_DAYS unset or 0)")
    try:
        next_retention = 0.0
        while True:
            scan_once(conn, scans_dir, severity_map)
            if args.retention_days > 0 and time.time() >= next_retention:
                apply_retention(conn, args.retention_days)
                next_retention = time.time() + retention_interval
            if args.once:
                break
            time.sleep(args.interval)
    except KeyboardInterrupt:
        log.info("stopped")
    finally:
        conn.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
