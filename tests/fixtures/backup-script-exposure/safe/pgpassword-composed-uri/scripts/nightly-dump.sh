#!/bin/sh
set -eu

DB_HOST="${DB_HOST:-postgres}"
DB_USER="${DB_USER:-backup}"
DB_NAME="${DB_NAME:-orders}"
TARGET="/srv/dumps/${DB_NAME}-$(date +%F).sql.gz"
READ_URI="postgresql://${DB_USER}@${DB_HOST}:5432/${DB_NAME}"

PGPASSWORD="$(cat /run/secrets/db_password)" psql "$READ_URI" -c 'select 1' >/dev/null
PGPASSWORD="$(cat /run/secrets/db_password)" pg_dump "postgresql://${DB_USER}@${DB_HOST}:5432/${DB_NAME}" --no-owner \
  | gzip > "$TARGET"
chmod 600 "$TARGET"
