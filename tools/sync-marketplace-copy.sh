#!/usr/bin/env bash
# Copies app/ into ~/Projects/pq-ready-marketplace (the Marketplace-listed copy, its own app id)
# and keeps that copy's app id. The judges' app (app/) stays unlisted so its install link works.
# Usage: tools/sync-marketplace-copy.sh [--deploy]
set -euo pipefail
SRC="$(cd "$(dirname "$0")/.." && pwd)/app"
DST="$HOME/Projects/pq-ready-marketplace"
ID=$(grep -m1 -o 'ari:cloud:ecosystem::app/[0-9a-f-]*' "$DST/manifest.yml")
case "$ID" in *f6c777ac-784a-4c6e-aab2-3e662d5aeb27) echo "Copy still has the judges' app id; run forge register in $DST first"; exit 1;; esac
rsync -a --delete --exclude node_modules --exclude .forge "$SRC/" "$DST/"
sed -i '' "s#ari:cloud:ecosystem::app/[0-9a-f-]*#$ID#" "$DST/manifest.yml"
(cd "$DST" && npm ci --silent)
echo "Synced; app id $ID"
if [[ "${1:-}" == "--deploy" ]]; then
  export PATH="$HOME/.local/node24/bin:$PATH"
  cd "$DST" && forge deploy -e development --non-interactive && forge deploy -e production --non-interactive
fi
