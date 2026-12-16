#!/bin/bash
# Builds the package and runs the vector self-test (positive and negative vectors) and the offline
# end-to-end CLI tests. Usage: tests/run_all.sh [path to vectors.json]
set -e
HERE="$(cd "$(dirname "$0")" && pwd)"
VECTORS="${1:-$HERE/../../../spec/vectors.json}"
cd "$HERE/.."
swift build -c release
.build/release/aezero-selftest "$VECTORS"
"$HERE/e2e.sh" "$HERE/../.build/release/aezero" "$VECTORS"
