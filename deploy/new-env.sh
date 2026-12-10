#!/bin/sh
# Create independent credentials for a new installation. Refuses to overwrite.
set -euC
if [ "$#" -ne 1 ] || [ -e "$1" ]; then
    echo "usage: sh deploy/new-env.sh NEW_FILE (must not exist)" >&2
    exit 1
fi
command -v openssl >/dev/null 2>&1 || { echo "openssl is required" >&2; exit 1; }
umask 077
{
    printf 'POSTGRES_PASSWORD=%s\n' "$(openssl rand -hex 32)"
    printf 'AUTODETECT_DOH_TOKEN=%s\n' "$(openssl rand -hex 32)"
    printf 'AUTODETECT_ADMIN_TOKEN=%s\n' "$(openssl rand -hex 32)"
    printf 'AUTODETECT_OVERLAY_TOKEN=%s\n' "$(openssl rand -hex 32)"
    printf 'AUTODETECT_PROBE_RU_TOKEN=%s\n' "$(openssl rand -hex 32)"
} > "$1"
echo "created $1 with mode 600"
