#!/usr/bin/env python3
"""
Checkov History Dashboard - severity backfill.

Fills the ``severity`` column for results that were ingested before the
severity feature existed (or before a check was added to the mapping), using
the bundled ``severity_map.json``. Results that already have a severity
(e.g. provided in the scan output by custom policies or Prisma Cloud) are
never touched - scan output keeps precedence over the mapping.

Usage:
    python backfill_severity.py [--db /data/checkov.db]
    python backfill_severity.py --db /data/checkov.db --map my_overrides.json

Idempotent: re-running it does nothing (only NULL severities are updated).
"""
from __future__ import annotations

import argparse
import os
import sqlite3
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ingest import SEVERITIES, SEVERITY_MAP_FILE, connect, load_severity_map  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Backfill the severity column from the bundled mapping."
    )
    parser.add_argument(
        "--db",
        default=os.environ.get("DB_PATH", "./data/checkov.db"),
        help="SQLite database file (default: $DB_PATH or ./data/checkov.db)",
    )
    parser.add_argument(
        "--map",
        default=None,
        help="alternative severity map JSON (default: watcher/severity_map.json)",
    )
    args = parser.parse_args()

    if args.map:
        import json

        data = json.loads(Path(args.map).read_text(encoding="utf-8"))
    else:
        data = load_severity_map()
    severity_map = {
        k: str(v).strip().upper()
        for k, v in data.items()
        if str(v).strip().upper() in SEVERITIES
    }
    if not severity_map:
        print("error: severity map is empty or unreadable", file=sys.stderr)
        return 1

    conn = connect(Path(args.db))
    try:
        missing = conn.execute(
            "SELECT count(*) FROM results WHERE severity IS NULL"
        ).fetchone()[0]
        if missing == 0:
            print("nothing to do: every result already has a severity")
            return 0

        # chunked UPDATE per severity level (parameter limits are no issue at
        # ~1.5k keys, but per-level updates keep the SQL small and readable)
        updated = 0
        for level in SEVERITIES:
            ids = [k for k, v in severity_map.items() if v == level]
            if not ids:
                continue
            for i in range(0, len(ids), 500):  # chunk to stay well under limits
                chunk = ids[i : i + 500]
                placeholders = ",".join("?" * len(chunk))
                cur = conn.execute(
                    f"UPDATE results SET severity = ? "
                    f"WHERE severity IS NULL AND check_id IN ({placeholders})",
                    (level, *chunk),
                )
                updated += cur.rowcount
        conn.commit()

        remaining = conn.execute(
            "SELECT count(*) FROM results WHERE severity IS NULL"
        ).fetchone()[0]
        unmapped = conn.execute(
            "SELECT check_id, count(*) FROM results WHERE severity IS NULL "
            "GROUP BY check_id ORDER BY count(*) DESC"
        ).fetchall()
        print(f"updated {updated} results (of {missing} without severity)")
        if remaining:
            names = ", ".join(f"{cid} ({n}x)" for cid, n in unmapped[:10])
            print(
                f"{remaining} results left as UNKNOWN - check IDs not in the map: {names}"
            )
        return 0
    finally:
        conn.close()


if __name__ == "__main__":
    sys.exit(main())
