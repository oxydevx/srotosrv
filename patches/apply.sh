#!/usr/bin/env bash
set -euo pipefail

PATCH_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARGET="${1:-$PATCH_DIR/..}"

if [ ! -d "$TARGET" ]; then
  echo "Target not found: $TARGET" >&2
  echo "Usage: $0 [path-to-owpengram-android-client]" >&2
  exit 1
fi

shopt -s nullglob
patches=("$PATCH_DIR"/[0-9]*.patch)
if [ ${#patches[@]} -eq 0 ]; then
  echo "No patches found in $PATCH_DIR" >&2
  exit 1
fi

echo "Applying ${#patches[@]} patch(es) to $TARGET"
for p in "${patches[@]}"; do
  echo "==> $(basename "$p")"
  if command -v git >/dev/null 2>&1 && [ -d "$TARGET/.git" ]; then
    git -C "$TARGET" apply --whitespace=nowarn "$p"
  else
    patch -d "$TARGET" -p1 --forward --reject-file=- < "$p"
  fi
done

echo "Done."
