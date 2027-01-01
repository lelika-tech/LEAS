#!/usr/bin/env bash
set -euo pipefail

STAMP=$(date +%Y%m%d)
ARCHIVE="/var/tmp/site-$STAMP.tar.gz"

tar -czf "$ARCHIVE" -C /srv/site public data
rclone copy "$ARCHIVE" offsite:site-snapshots/ --immutable
rm -f "$ARCHIVE"
