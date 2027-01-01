#!/usr/bin/env bash
set -euo pipefail

TARGET=/mnt/nas/snapshots
STAMP=$(date +%Y%m%d)

tar --create --gzip --file "$TARGET/deploy-home-$STAMP.tgz" \
  --exclude='node_modules' \
  /srv/deploy/.ssh \
  /srv/deploy/app
