#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'USAGE'
Usage: check-recovery-android.sh <adb serial>
Probe the connected device for the Android API 37 HPKE recovery module.
Find the serial with: adb devices
The device must run Android API 37 or later.
USAGE
}

if [[ $# -eq 1 && ( "$1" == "-h" || "$1" == "--help" ) ]]; then
  usage
  exit 0
fi

if [[ $# -ne 1 ]]; then
  usage >&2
  exit 2
fi

sdk="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
if [[ -z "$sdk" ]]; then
  echo "Set ANDROID_HOME to the Android SDK path." >&2
  exit 2
fi

script_dir="$(cd "$(dirname "$0")" && pwd)"
serial="$1"
adb="$sdk/platform-tools/adb"
android_jar="$sdk/platforms/android-37.0/android.jar"
api="$("$adb" -s "$serial" shell getprop ro.build.version.sdk | tr -d '\r')"
if [[ ! "$api" =~ ^[0-9]+$ ]] || (( api < 37 )); then
  echo "The HPKE probe requires Android API 37 or later." >&2
  exit 1
fi

build_dir="$(mktemp -d)"
remote_dir=""
cleanup() {
  if [[ "$remote_dir" =~ ^/data/local/tmp/sotto-hpke\.[a-zA-Z0-9]+$ ]]; then
    "$adb" -s "$serial" shell rm -r "$remote_dir" || true
  fi
  rm -r "$build_dir"
}
trap cleanup EXIT

javac --release 17 -classpath "$android_jar" -d "$build_dir" "$script_dir/RecoveryHpkeProbe.java"
# This D8 supports API 36 bytecode. The probe checks for API 37 at runtime.
"$sdk/build-tools/37.0.0/d8" --min-api 36 --lib "$android_jar" \
  --output "$build_dir/probe.jar" "$build_dir/RecoveryHpkeProbe.class"

remote_dir="$("$adb" -s "$serial" shell mktemp -d /data/local/tmp/sotto-hpke.XXXXXX | tr -d '\r')"
if [[ ! "$remote_dir" =~ ^/data/local/tmp/sotto-hpke\.[a-zA-Z0-9]+$ ]]; then
  echo "Unexpected Android probe directory." >&2
  exit 1
fi

"$adb" -s "$serial" push "$build_dir/probe.jar" "$remote_dir/probe.jar"
"$adb" -s "$serial" push "$script_dir/fixtures/hpke-x25519-chacha20.json" "$remote_dir/vectors.json"
"$adb" -s "$serial" push "$script_dir/fixtures/hpke-base-sender-signature.json" "$remote_dir/signature.json"
"$adb" -s "$serial" push "$script_dir/fixtures/recovery-source-replacement-authorisation.json" "$remote_dir/replacement.json"
"$adb" -s "$serial" shell chmod 444 "$remote_dir/probe.jar"
"$adb" -s "$serial" shell "CLASSPATH='$remote_dir/probe.jar' app_process /system/bin RecoveryHpkeProbe '$remote_dir/vectors.json' '$remote_dir/signature.json' '$remote_dir/replacement.json'"
