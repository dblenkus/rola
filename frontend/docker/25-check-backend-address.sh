#!/bin/sh
# 20-envsubst-on-templates.sh only logs an error when it cannot write
# /etc/nginx/conf.d, and an empty address renders an upstream that nginx
# accepts but cannot reach. The page answers either way, so a health check
# on it would pass: stop the container instead.
set -eu
address=${ROLA_BACKEND_ADDRESS:?Set ROLA_BACKEND_ADDRESS to host:port.}
if ! grep -q -F "set \$backend http://$address;" /etc/nginx/conf.d/default.conf; then
    echo "$0: ERROR: /etc/nginx/conf.d/default.conf does not pass to $address." >&2
    exit 1
fi
