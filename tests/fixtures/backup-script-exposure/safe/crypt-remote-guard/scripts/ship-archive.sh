#!/usr/bin/env bash
set -euo pipefail

BACKUP_REMOTE="${BACKUP_REMOTE:?set BACKUP_REMOTE, e.g. vault:nightly}"
REMOTE_NAME="${BACKUP_REMOTE%%:*}"
ARCHIVE="/var/tmp/data-$(date +%F).tar.gz"

REMOTE_TYPE=$(rclone config show "$REMOTE_NAME" | awk -F' = ' '$1 == "type" { print $2 }')
UPLOAD_ERROR=""
if [ "$REMOTE_TYPE" != "crypt" ]; then
  UPLOAD_ERROR="remote '$REMOTE_NAME' is of type '$REMOTE_TYPE', not an encrypting remote; refusing to upload"
fi

tar -czf "$ARCHIVE" -C /srv/app data

if [ -n "$UPLOAD_ERROR" ]; then
  echo "$UPLOAD_ERROR" >&2
  rm -f "$ARCHIVE"
  exit 2
fi
rclone copy "$ARCHIVE" "$BACKUP_REMOTE"
rm -f "$ARCHIVE"
