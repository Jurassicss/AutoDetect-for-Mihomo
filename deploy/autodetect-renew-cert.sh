#!/bin/sh
set -eu
cert=/etc/autodetect/letsencrypt/live/autodetect-ip/fullchain.pem
before=$(stat -Lc %Y "$cert")
docker run --rm \
  -v /etc/autodetect/letsencrypt:/etc/letsencrypt \
  -v /var/www/autodetect:/var/www/autodetect \
  certbot/certbot:latest renew --no-random-sleep-on-renew --cert-name autodetect-ip --non-interactive --quiet
after=$(stat -Lc %Y "$cert")
if [ "$before" != "$after" ]; then
  nginx -t
  systemctl reload nginx
fi
