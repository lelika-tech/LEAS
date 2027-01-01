#!/bin/sh
set -eu

STAMP=$(date +%F)
ARCHIVE="/var/backups/uploads-$STAMP.tar.gz"
BUCKET="s3://example-backups/uploads"

tar -czf "$ARCHIVE" -C /srv/app uploads
aws s3 cp "$ARCHIVE" "$BUCKET/" --storage-class STANDARD_IA
rm -f "$ARCHIVE"
