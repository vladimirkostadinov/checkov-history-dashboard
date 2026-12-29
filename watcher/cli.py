#!/usr/bin/env python3
"""
Checkov History Dashboard - single-scan ingestion CLI.

Ingests one Checkov JSON scan directly into the dashboard database, with the
run metadata passed as command-line arguments instead of a .meta.json
sidecar. Intended for CI pipelines:

    checkov -d . -o json > scan.json
    python cli.py --checkovjson scan.json \
        --org platform --repo eks-cluster --branch main \
        --commit 9z8y7x6 --environment staging \
        --timestamp "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
        --db /data/checkov.db

Only the scan file is required; every other argument has a default. The
database is created and migrated automatically if it does not exist yet, so
this CLI also works without the folder watcher (e.g. a scheduled CI job
writing straight into a shared volume).

Deduplication: runs are keyed by the SHA-256 of the scan file content, so
running the same command twice (or ingesting a file the folder watcher
already processed) stores the run once and reports "duplicate". A run with
identical content but different metadata is NOT stored twice.

Exit codes: 0 = stored (or duplicate, nothing to do), 1 = error.
"""
from __future__ import annotations

import argparse
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ingest import connect, load_severity_map, store_run  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Ingest one Checkov JSON scan into the history dashboard."
    )
    parser.add_argument(
        "--checkovjson",
        required=True,
        help="path to the scan output file (checkov -o json)",
    )
    parser.add_argument("--org", help="organization name; stored as 'org/repo'")
    parser.add_argument("--repo", required=True, help="repository name")
    parser.add_argument("--branch", help="branch name (default: unknown)")
    parser.add_argument("--commit", help="commit SHA of the scanned revision")
    parser.add_argument(
        "--environment", help="environment label, e.g. production/staging"
    )
    parser.add_argument(
        "--timestamp",
        help="when the scan really ran, RFC3339 (default: file modification time)",
    )
    parser.add_argument(
        "--db",
        default=os.environ.get("DB_PATH", "./data/checkov.db"),
        help="SQLite database file (default: $DB_PATH or ./data/checkov.db)",
    )
    args = parser.parse_args()

    scan = Path(args.checkovjson)
    if not scan.is_file():
        print(f"error: no such file: {scan}", file=sys.stderr)
        return 1

    repo = f"{args.org}/{args.repo}" if args.org else args.repo

    timestamp = args.timestamp
    if not timestamp:
        mtime = datetime.fromtimestamp(scan.stat().st_mtime, timezone.utc)
        timestamp = mtime.strftime("%Y-%m-%dT%H:%M:%SZ")

    meta = {
        "repo": repo,
        "branch": args.branch or "unknown",
        "commit": args.commit,
        "environment": args.environment,
        "timestamp": timestamp,
    }

    conn = connect(Path(args.db))
    try:
        severity_map = load_severity_map()
        outcome = store_run(conn, scan.name, scan.read_bytes(), meta, severity_map)
    except Exception as exc:  # noqa: BLE001 - CLI boundary
        print(f"error: {exc}", file=sys.stderr)
        return 1
    finally:
        conn.close()

    if outcome == "error":
        print(f"error: {scan.name} is not valid Checkov JSON", file=sys.stderr)
        return 1
    print(f"{outcome}: {scan.name} -> repo={repo} branch={meta['branch']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
