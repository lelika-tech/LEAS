#!/bin/sh
set -eu

DB_URI="postgresql://${DB_USER}:${DB_PASSWORD}@${DB_HOST}:5432/${DB_NAME}"
pg_dump "$DB_URI" --format=custom --file="/srv/dumps/${DB_NAME}.dump"
