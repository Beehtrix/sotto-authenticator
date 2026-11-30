#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$repo_root"

target_dir="$(mktemp -d)"
trap 'rm -rf "$target_dir"' EXIT

CARGO_TARGET_DIR="$target_dir" ./scripts/generate-bindings.sh
git diff --exit-code -- apps/ios/Authenticator/Generated \
  apps/android/app/src/main/java/dev/getsotto/authenticator/authenticator_bridge.kt
