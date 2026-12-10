#!/bin/sh
set -eu

mkdir -p /app/data/rules
if [ -f /app/data/snapshot.json ] && [ ! -e /app/data/rules/snapshot.json ]; then
    for name in snapshot.json proxy-domains.yaml proxy-ips.yaml direct-domains.yaml; do
        if [ -f "/app/data/$name" ]; then
            mv "/app/data/$name" "/app/data/rules/$name"
        fi
    done
fi

exec /usr/local/bin/autodetect "$@"
