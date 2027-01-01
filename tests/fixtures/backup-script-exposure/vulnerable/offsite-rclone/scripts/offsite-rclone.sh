#!/usr/bin/env bash
set -euo pipefail

SRC=/var/backups/app
REMOTE="b2:company-backups/app"

if [ ! -d "$SRC" ]; then
  echo "nothing to sync" >&2
  exit 1
fi

rclone copy "$SRC" "$REMOTE" --transfers 4 --min-age 5m
rclone delete "$REMOTE" --min-age 30d
