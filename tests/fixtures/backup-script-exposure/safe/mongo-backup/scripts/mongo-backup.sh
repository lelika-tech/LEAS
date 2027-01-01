#!/usr/bin/env bash
set -euo pipefail

BACKUP_ROOT=/var/backups/mongo
STAMP=$(date +%Y%m%d%H%M)
mkdir -p "$BACKUP_ROOT"

mongodump --config=/etc/backup/mongodump.yaml --gzip --archive="$BACKUP_ROOT/mongo-$STAMP.gz"
age -R /etc/backup/age-recipients.txt \
  -o "$BACKUP_ROOT/mongo-$STAMP.gz.age" "$BACKUP_ROOT/mongo-$STAMP.gz"
rm -f "$BACKUP_ROOT/mongo-$STAMP.gz"
scp "$BACKUP_ROOT/mongo-$STAMP.gz.age" backup@offsite.example.test:/data/mongo/
