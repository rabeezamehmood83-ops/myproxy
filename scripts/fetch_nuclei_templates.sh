#!/usr/bin/env bash
# fetch_nuclei_templates.sh — pull the OFFICIAL projectdiscovery/nuclei-templates
# repo (shallow clone) so myproxy can run the full community check set.
#
#   scripts/fetch_nuclei_templates.sh [dest_dir]
#
# Default destination: ./nuclei-templates-official (gitignored). Point
# `myproxy scan --nuclei-templates <dir>` at it, or set MYPROXY_NUCLEI_DIR.
set -euo pipefail
DEST="${1:-nuclei-templates-official}"
if [ -d "$DEST/.git" ]; then
  echo "updating existing clone in $DEST"
  git -C "$DEST" pull --ff-only
else
  git clone --depth 1 https://github.com/projectdiscovery/nuclei-templates.git "$DEST"
fi
echo
echo "templates fetched: $(rg -l --no-messages '^id:' "$DEST" | wc -l) files with ids"
echo "run against a target:"
echo "  myproxy scan --url http://host/ --nuclei-templates $DEST --nuclei-severity high,critical"
