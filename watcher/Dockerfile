FROM python:3.12-slim

WORKDIR /app
COPY ingest.py cli.py backfill_severity.py schema.sql severity_map.json ./

ENV SCANS_DIR=/scans \
    DB_PATH=/data/checkov.db \
    POLL_INTERVAL=10

CMD ["python", "-u", "ingest.py"]
