#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$repo_root"

library="$(cargo build -p authenticator-bridge --lib --message-format=json-render-diagnostics |
  python3 -c '
import json
import sys

for line in sys.stdin:
    message = json.loads(line)
    if message.get("reason") != "compiler-artifact":
        continue
    target = message["target"]
    if target["name"] != "authenticator_bridge" or "cdylib" not in target["crate_types"]:
        continue
    for filename in message["filenames"]:
        if filename.endswith((".dylib", ".so", ".dll")):
            print(filename)
')"
if [[ ! -f "$library" ]]; then
  echo "Cargo did not report an authenticator_bridge shared library" >&2
  exit 1
fi

cargo run -p authenticator-bindgen -- \
  generate --library "$library" --language swift --out-dir \
  apps/ios/Authenticator/Generated --no-format
cargo run -p authenticator-bindgen -- \
  generate --library "$library" --language kotlin --out-dir \
  apps/android/app/src/main/java --no-format

# UniFFI's no-format output has trailing spaces; normalize it so generated diffs
# stay clean without requiring a formatter installation on developer machines.
python3 - <<'PY'
from pathlib import Path

generated = [
    Path("apps/ios/Authenticator/Generated/authenticator_bridge.swift"),
    Path("apps/ios/Authenticator/Generated/authenticator_bridgeFFI.h"),
    Path("apps/ios/Authenticator/Generated/authenticator_bridgeFFI.modulemap"),
    Path("apps/android/app/src/main/java/dev/getsotto/authenticator/authenticator_bridge.kt"),
]
for path in generated:
    lines = path.read_text().splitlines()
    while lines and not lines[-1].strip():
        lines.pop()
    path.write_text("\n".join(line.rstrip() for line in lines) + "\n")
PY
