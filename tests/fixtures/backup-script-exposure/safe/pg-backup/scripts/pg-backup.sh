#!/usr/bin/env bash
set -euo pipefail

export PGPASSFILE=/etc/backup/pgpass
export PGHOST="${PGHOST:-db.internal}"
export PGUSER="${PGUSER:-backup}"
export PGDATABASE="${PGDATABASE:-app}"
OUT=/var/backups/db/app-$(date +%Y%m%d).dump

mkdir -p "$(dirname "$OUT")"
pg_dump --no-password --format=custom --no-owner --file="$OUT"
gpg --batch --yes --encrypt --recipient backups@example.test --output "$OUT.gpg" "$OUT"
rm -f "$OUT"
