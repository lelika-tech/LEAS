#!/usr/bin/env bash
set -euo pipefail

HOST="${1:?usage: install-units.sh user@host}"

scp deploy/systemd/report-mailer.service deploy/systemd/report-mailer.timer "$HOST":/tmp/
scp deploy/ssh/authorized_keys "$HOST":/srv/deploy/.ssh/authorized_keys
rsync -a deploy/ssh/sshd_config.d/ "$HOST":/etc/ssh/sshd_config.d/
ssh "$HOST" 'sudo mv /tmp/report-mailer.* /etc/systemd/system/ && sudo systemctl daemon-reload && sudo systemctl enable --now report-mailer.timer'

curl -fsS -X POST "https://api.cdn.example.test/zones/$CDN_ZONE/purge_cache" \
  -H "Authorization: Bearer $CDN_TOKEN" --data '{"purge_everything":true}'
curl -fsS -T public/robots.txt "ftp://static.example.test/robots.txt" --user "$FTP_USER:$FTP_PASSWORD"
