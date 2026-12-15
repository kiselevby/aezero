#!/bin/bash
# Builds the package and runs the vector self-test and the end-to-end CLI tests.
# Usage: tests/run_all.sh <path to vectors.json>
set -e
HERE="$(cd "$(dirname "$0")" && pwd)"
cd "$HERE/.."
swift build -c release
.build/release/aezero-selftest "${1:?path to vectors.json}"
"$HERE/e2e.sh" "$HERE/../.build/release/aezero"
