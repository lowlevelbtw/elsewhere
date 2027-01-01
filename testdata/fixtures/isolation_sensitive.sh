#!/bin/sh
# Fixture: attempts to write inside project root (succeeds unisolated if writable, fails under read-only bwrap isolation).
set -eu
DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
touch "$DIR/.isolation_probe_write_test" 2>/dev/null
rm -f "$DIR/.isolation_probe_write_test"
