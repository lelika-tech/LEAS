#!/bin/sh
set -eu

TARGET="/srv/dumps/orders-$(date +%F).sql.gz"

PGPASSWORD="$(cat /run/secrets/db_password)" pg_dump "$DATABASE_URL" --no-owner | gzip > "$TARGET"
chmod 600 "$TARGET"
