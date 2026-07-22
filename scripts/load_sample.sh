#!/usr/bin/env sh
set -eu

curl -sS -X POST "http://127.0.0.1:8000/api/ingest/upload" \
  -F "file=@sample_logs/auth_demo.log;type=text/plain"
