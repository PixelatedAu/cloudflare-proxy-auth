#!/usr/bin/env bash
# Copyright (C) 2026 Pixelated (https://pixelated.com.au, ABN 63 404 386 031). Licensed under GPL-3.0-or-later.
# Build an installable zip in build/pixelated-origin-lock.zip, excluding files in .distignore.
set -euo pipefail
cd "$(dirname "$0")/.."
SLUG=pixelated-origin-lock
rm -rf build && mkdir -p "build/$SLUG"
rsync -a --exclude-from=.distignore ./ "build/$SLUG/"
(cd build && zip -qr "$SLUG.zip" "$SLUG")
echo "Built build/$SLUG.zip"
