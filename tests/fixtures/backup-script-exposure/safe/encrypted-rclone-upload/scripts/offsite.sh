#!/usr/bin/env bash
set -euo pipefail

WORK=$(mktemp -d)
STAMP=$(date +%Y%m%d)
SNAPSHOT="$WORK/site-$STAMP.tar.gz"
UPLOAD_FILE="$WORK/site-$STAMP.tar.gz.age"

tar -czf "$SNAPSHOT" -C /srv/site public data
age --recipients-file /etc/offsite/recipients.txt --output "$UPLOAD_FILE" "$SNAPSHOT"
rclone copy "$UPLOAD_FILE" offsite:site-snapshots/ --immutable

pg_dump --no-password --dbname=site | age -R /etc/offsite/recipients.txt | rclone rcat "offsite:db/site-$STAMP.sql.age"
rm -rf "$WORK"
