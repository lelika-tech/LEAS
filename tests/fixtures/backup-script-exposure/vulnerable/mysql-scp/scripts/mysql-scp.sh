#!/usr/bin/env bash
set -euo pipefail

DB_NAME=shop
OUT=/var/backups/shop-$(date +%F).sql.gz

mysqldump --user="$DB_USER" --password="$DB_PASSWORD" --single-transaction "$DB_NAME" | gzip > "$OUT"
scp -i /srv/backup/.ssh/id_ed25519 "$OUT" backup@offsite.example.test:/data/shop/
rm -f "$OUT"
