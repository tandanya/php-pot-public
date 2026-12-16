#!/bin/bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
for ENV_CANDIDATE in "${SCRIPT_DIR}/private/.duckdns.env" "/opt/honeypot/env-stack/private/.duckdns.env" "/opt/honeypot/.duckdns.env"; do
    if [ -f "$ENV_CANDIDATE" ]; then
        # shellcheck disable=SC1090
        source "$ENV_CANDIDATE"
        break
    fi
done

if [ -z "${DUCKDNS_TOKEN:-}" ] || [ -z "${DUCKDNS_DOMAIN:-}" ]; then
    echo "ERROR: DUCKDNS_TOKEN and DUCKDNS_DOMAIN must be set in .duckdns.env." >&2
    exit 1
fi

curl -s "https://www.duckdns.org/update?domains=${DUCKDNS_DOMAIN}&token=${DUCKDNS_TOKEN}&txt=${CERTBOT_VALIDATION}"
echo ""
sleep 20
