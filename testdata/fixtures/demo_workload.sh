#!/bin/sh
# Minimal reproducible fixture workload for ELSEWHERE.
# Reads required_config.txt (fails if empty) and optional_cache.txt (ignored if empty).
set -eu
DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
if [ ! -s "$DIR/required_config.txt" ]; then
  echo "missing or empty required_config.txt" >&2
  exit 1
fi
cat "$DIR/optional_cache.txt" >/dev/null 2>&1 || true
echo "workload ok"
