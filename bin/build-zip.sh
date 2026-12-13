#!/usr/bin/env bash
# Build an installable zip in build/pixelated-origin-lock.zip, excluding files in .distignore.
set -euo pipefail
cd "$(dirname "$0")/.."
SLUG=pixelated-origin-lock
rm -rf build && mkdir -p "build/$SLUG"
rsync -a --exclude-from=.distignore ./ "build/$SLUG/"
(cd build && zip -qr "$SLUG.zip" "$SLUG")
echo "Built build/$SLUG.zip"
