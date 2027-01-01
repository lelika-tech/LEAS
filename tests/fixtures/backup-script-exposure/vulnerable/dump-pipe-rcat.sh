#!/usr/bin/env bash
set -euo pipefail

STAMP=$(date +%Y%m%d%H%M)
mysqldump --defaults-extra-file=/etc/mysql/backup.cnf --single-transaction --all-databases \
  | gzip \
  | rclone rcat "nightly:mysql/all-$STAMP.sql.gz"
