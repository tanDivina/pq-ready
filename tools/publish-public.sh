#!/bin/bash
# Copies the committed HEAD of this repo, minus private working notes, into the public mirror
# ~/Projects/pq-ready-public and pushes it to github.com/tanDivina/pq-ready as one new commit.
# The private history (and its commit e-mail) never leaves this machine.
set -euo pipefail
SRC="$(cd "$(dirname "$0")/.." && pwd)"
DST="$HOME/Projects/pq-ready-public"
EXCLUDE=(docs/DORIEN_STEPS.md docs/dorien-clipboard.sh docs/DEVPOST.md docs/VIDEO_SCRIPT.md docs/marketplace/ANTIGRAVITY_TASKS.md)
MSG="${1:-Update from $(git -C "$SRC" rev-parse --short HEAD)}"

[ -d "$DST/.git" ] || { echo "No mirror at $DST"; exit 1; }
find "$DST" -mindepth 1 -maxdepth 1 ! -name .git -exec rm -rf {} +
git -C "$SRC" archive HEAD | tar -x -C "$DST"
for f in "${EXCLUDE[@]}"; do rm -f "$DST/$f"; done
cd "$DST"
git add -A
git diff --cached --quiet && { echo "Nothing new to publish."; exit 0; }
git commit -q -m "$MSG"
git push -q origin main
echo "Pushed: $(git log -1 --format=%h) $MSG"
