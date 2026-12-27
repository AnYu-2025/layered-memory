#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Build the standalone Chaquopy debug APK.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
SDK="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$HOME/Android/Sdk}}"
if [[ ! -d "$SDK" ]]; then
  echo "error: Android SDK not found at $SDK" >&2
  exit 1
fi
printf 'sdk.dir=%s\n' "$SDK" >"$ROOT/local.properties"
cd "$ROOT"
if [[ -x ./gradlew ]]; then
  ./gradlew assembleDebug --no-daemon
else
  gradle assembleDebug --no-daemon
fi
APK="$ROOT/app/build/outputs/apk/debug/app-debug.apk"
test -f "$APK"
mkdir -p "$ROOT/out"
cp "$APK" "$ROOT/out/layered-memory-standalone-debug.apk"
echo "built $ROOT/out/layered-memory-standalone-debug.apk"
