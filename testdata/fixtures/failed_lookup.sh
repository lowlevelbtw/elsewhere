#!/bin/sh
# Fixture: attempts to read a missing file (failed lookup) while succeeding overall.
set -eu
cat "./nonexistent_optional_file_xyz.conf" >/dev/null 2>&1 || true
echo "failed lookup handled"
