#!/bin/sh
# Builds every release artifact locally and offline. Usage: sh release/build-artifacts.sh <out-dir>
# The review archive contains exactly the files tracked by version control at HEAD, so local
# notes, keys, build output, and untracked files are never included. Commit before running.
set -eu
OUT="${1:?output directory}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VERSION="$(node -p "require('$ROOT/ref/package.json').version")"
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"

if [ -n "$(git -C "$ROOT" status --porcelain)" ]; then
  echo "working tree has uncommitted changes; commit first" >&2
  exit 1
fi

(cd "$ROOT/ref" && node scripts/build-capsule.js "$OUT" >/dev/null)
TZ=UTC git -C "$ROOT" archive --format=zip --prefix="aezero-review-$VERSION/" -o "$OUT/aezero-review-$VERSION.zip" HEAD
(cd "$ROOT/ref" && npm pack --silent --pack-destination "$OUT" >/dev/null)

cd "$OUT"
rm -f SHA256SUMS
shasum -a 256 aezero-capsule-"$VERSION".tar aezero-review-"$VERSION".zip ./*.tgz | sed 's# \./# #' > SHA256SUMS
cat SHA256SUMS
