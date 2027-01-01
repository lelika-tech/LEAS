#!/usr/bin/env bash
set -euo pipefail

BACKUP_ROOT=/var/backups/mongo
STAMP=$(date +%Y%m%d%H%M)
mkdir -p "$BACKUP_ROOT"

mongodump --uri="$MONGO_URI" --gzip --archive="$BACKUP_ROOT/mongo-$STAMP.gz"
age -r age1exampleexampleexampleexampleexampleexampleexampleexamp0 \
  -o "$BACKUP_ROOT/mongo-$STAMP.gz.age" "$BACKUP_ROOT/mongo-$STAMP.gz"
rm -f "$BACKUP_ROOT/mongo-$STAMP.gz"
