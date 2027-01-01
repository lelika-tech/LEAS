#!/usr/bin/env bash
set -euo pipefail

DB_NAME=shop
OUT=/var/backups/shop-$(date +%F).sql.gz.enc

mysqldump --defaults-extra-file=/etc/backup/mysql-backup.cnf --single-transaction "$DB_NAME" \
  | gzip \
  | openssl enc -aes-256-cbc -pbkdf2 -salt -pass file:/etc/backup/backup.passphrase -out "$OUT"
scp "$OUT" backup@offsite.example.test:/data/shop/
rm -f "$OUT"
