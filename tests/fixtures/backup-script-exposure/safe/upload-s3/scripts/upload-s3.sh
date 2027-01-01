#!/bin/sh
set -eu

STAMP=$(date +%F)
ARCHIVE="/var/backups/uploads-$STAMP.tar.gz"
BUCKET="s3://example-backups/uploads"

tar -czf "$ARCHIVE" -C /srv/app uploads
gpg --batch --yes --encrypt --recipient backups@example.test --output "$ARCHIVE.gpg" "$ARCHIVE"
aws s3 cp "$ARCHIVE.gpg" "$BUCKET/" --storage-class STANDARD_IA
rm -f "$ARCHIVE" "$ARCHIVE.gpg"
