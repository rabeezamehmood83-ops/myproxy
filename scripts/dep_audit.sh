#!/usr/bin/env bash
# Dependency audit (F11, v7.2) — the same gate CI runs, locally.
# Default: report + SBOM. Pass --strict to fail on any known CVE (same
# semantics as the repo variable STRICT_DEPS_AUDIT=1 in CI).
#
# Known baseline (2026-11-19): the pinned requirements.lock carries a
# large findings baseline (594 known CVEs across 52 pins). --strict will
# fail until the lock is refreshed on a machine with full PyPI access.
set -euo pipefail
cd "$(dirname "$0")/.."
STRICT="${1:-}"

if ! python -m pip_audit --version >/dev/null 2>&1; then
    echo "[dep-audit] installing pip-audit + cyclonedx-bom…"
    python -m pip install -q pip-audit cyclonedx-bom
fi

mkdir -p artifacts
echo "[dep-audit] pip-audit over requirements.lock…"
python -m pip_audit -r requirements.lock --format markdown \
    | tee artifacts/pip_audit.md || true

echo "[dep-audit] SBOM (CycloneDX JSON)…"
python -m cyclonedx_py requirements requirements.lock \
    --only-prod -o artifacts/sbom.json --format json 2>/dev/null \
  || python -m cyclonedx_py -r requirements.lock -o artifacts/sbom.json \
    --format json
echo "[dep-audit] SBOM written: artifacts/sbom.json"

if [ "$STRICT" = "--strict" ]; then
    echo "[dep-audit] STRICT: failing on any known CVE…"
    python -m pip_audit -r requirements.lock --strict
    echo "[dep-audit] clean."
fi
