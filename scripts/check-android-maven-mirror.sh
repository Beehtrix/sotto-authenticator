#!/usr/bin/env bash
# Checks that apps/android/settings.gradle.kts resolves Maven Central for an
# unset, empty, blank and configured SOTTO_MAVEN_CENTRAL_MIRROR. The URLs come
# from Gradle itself, and the init script stops the build before any project is
# configured, so the check needs no Android SDK and no dependency downloads.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
gradlew="$root/apps/android/gradlew"
init_script="$root/scripts/android-maven-mirror.init.gradle"
default_url="https://repo.maven.apache.org/maven2/"
mirror_url="https://maven-central.storage-download.googleapis.com/maven2/"

fail() {
  printf 'FAIL: %s\n' "$1" >&2
  exit 1
}

check_case() {
  local name="$1" expected="$2" output pm drm
  shift 2
  output="$(env "$@" "$gradlew" -p "$root/apps/android" --offline \
    --console=plain --init-script "$init_script" help 2>&1)" || true

  grep -Fq 'SOTTO_REPO_PRINTED' <<<"$output" ||
    fail "$name: settings evaluation did not reach the repository print:
$output"
  grep -Fq "Cannot convert" <<<"$output" &&
    fail "$name: settings evaluation rejected the mirror value:
$output"

  pm="$(sed -n 's/^SOTTO_REPO pluginManagement //p' <<<"$output")"
  drm="$(sed -n 's/^SOTTO_REPO dependencyResolutionManagement //p' <<<"$output")"
  [[ "$pm" == "$expected" ]] ||
    fail "$name: pluginManagement Maven Central is '$pm', expected '$expected'"
  [[ "$drm" == "$expected" ]] ||
    fail "$name: dependencyResolutionManagement Maven Central is '$drm', expected '$expected'"

  printf 'PASS: %-10s pluginManagement and dependencyResolutionManagement use %s\n' \
    "$name" "$expected"
}

check_case unset "$default_url" -u SOTTO_MAVEN_CENTRAL_MIRROR
check_case empty "$default_url" SOTTO_MAVEN_CENTRAL_MIRROR=
check_case blank "$default_url" 'SOTTO_MAVEN_CENTRAL_MIRROR=   '
check_case mirror "$mirror_url" "SOTTO_MAVEN_CENTRAL_MIRROR=$mirror_url"
