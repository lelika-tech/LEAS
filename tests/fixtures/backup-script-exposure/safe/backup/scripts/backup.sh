#!/usr/bin/env bash
set -euo pipefail

APP_DIR=/srv/app
DEST=/var/backups/app
STAMP=$(date +%Y%m%d-%H%M%S)

mkdir -p "$DEST"
tar -czf "$DEST/app-$STAMP.tar.gz" \
  -C "$APP_DIR" \
  --exclude='.env' \
  --exclude='.env.*' \
  --exclude='*.key' \
  --exclude='*.pem' \
  config/ \
  uploads/

find "$DEST" -name 'app-*.tar.gz' -mtime +14 -delete
echo "backup written to $DEST/app-$STAMP.tar.gz"
