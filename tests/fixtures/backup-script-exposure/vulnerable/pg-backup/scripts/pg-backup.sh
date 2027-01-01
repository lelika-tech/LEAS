#!/usr/bin/env bash
set -euo pipefail

: "${DATABASE_URL:?DATABASE_URL must be set}"
OUT=/var/backups/db/app-$(date +%Y%m%d).dump

mkdir -p "$(dirname "$OUT")"
pg_dump "$DATABASE_URL" --format=custom --no-owner --file="$OUT"
gpg --batch --yes --encrypt --recipient backups@example.test --output "$OUT.gpg" "$OUT"
rm -f "$OUT"
