#!/usr/bin/env bash
set -euo pipefail

: "${DATABASE_URL:?DATABASE_URL must be set}"
OUT_DIR=/var/lib/dumps
STAMP=$(date -u +%Y%m%dT%H%M)

# keep the password out of the process list: hand it over via the environment only
DB_SECRET=$(printf '%s' "$DATABASE_URL" | sed -E 's#^[a-z]+://[^:/@]+:([^@]*)@.*$#\1#')
CONN_URI=$(printf '%s' "$DATABASE_URL" | sed -E 's#^([a-z]+://[^:/@]+):[^@]*@#\1@#')

mkdir -p "$OUT_DIR"
PGPASSWORD="$DB_SECRET" pg_dump "$CONN_URI" --format=custom --file="$OUT_DIR/app-$STAMP.dump"
gpg --batch --yes --encrypt --recipient ops@example.test --output "$OUT_DIR/app-$STAMP.dump.gpg" "$OUT_DIR/app-$STAMP.dump"
rm -f "$OUT_DIR/app-$STAMP.dump"
