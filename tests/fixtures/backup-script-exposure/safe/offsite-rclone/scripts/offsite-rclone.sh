#!/usr/bin/env bash
set -euo pipefail

SRC=/var/backups/app
STAGING=/var/backups/app-encrypted
REMOTE="b2:company-backups/app"
RECIPIENTS=/etc/backup/age-recipients.txt

mkdir -p "$STAGING"
for f in "$SRC"/*.tar.gz; do
  [ -e "$f" ] || continue
  age -R "$RECIPIENTS" -o "$STAGING/$(basename "$f").age" "$f"
done

rclone copy "$STAGING" "$REMOTE" --transfers 4 --min-age 5m
rm -f "$STAGING"/*.age
