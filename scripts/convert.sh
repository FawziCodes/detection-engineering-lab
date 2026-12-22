#!/usr/bin/env bash
# Sigma -> KQL + SPL. Pass --check to fail on drift instead of writing (what CI does).
set -euo pipefail
cd "$(dirname "$0")/.."
exec "${PYTHON:-python3}" scripts/convert.py "$@"
