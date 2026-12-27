#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Install the debug APK on a running emulator or USB phone and smoke-launch it.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$ROOT/.." && pwd)"
APK="${APK:-$ROOT/out/layered-memory-debug.apk}"
PACKAGE="com.layeredmemory.app"
ACTIVITY="$PACKAGE/.MainActivity"
SHOT_DIR="${SHOT_DIR:-$ROOT/out/screenshots}"
PORT="${LM_WEB_PORT:-8765}"

detect_adb() {
  if command -v adb >/dev/null 2>&1; then
    command -v adb
    return
  fi
  for candidate in \
      "${ANDROID_HOME:-}/platform-tools/adb" \
      "${ANDROID_SDK_ROOT:-}/platform-tools/adb" \
      "${HOME}/Android/Sdk/platform-tools/adb"; do
    if [[ -x "$candidate" ]]; then
      printf '%s\n' "$candidate"
      return
    fi
  done
  echo "error: adb not found" >&2
  exit 1
}

ADB="$(detect_adb)"

if [[ ! -f "$APK" ]]; then
  echo "error: missing APK $APK (run android/build_apk.sh first)" >&2
  exit 1
fi

echo "== adb devices =="
"$ADB" devices
if ! "$ADB" get-state >/dev/null 2>&1; then
  echo "error: no emulator or device in 'device' state" >&2
  echo "hint: this host needs /dev/kvm (nested virtualization) to boot an emulator" >&2
  exit 1
fi

mkdir -p "$SHOT_DIR"

echo "== adb reverse tcp:${PORT} =="
"$ADB" reverse "tcp:${PORT}" "tcp:${PORT}"

echo "== install =="
"$ADB" install -r "$APK"

echo "== launch main activity =="
"$ADB" shell am force-stop "$PACKAGE" || true
"$ADB" logcat -c || true
# Quote the remote command so `am` sees a single argv vector. `-W` can time out
# on software-emulated devices even when the activity actually starts.
set +e
"$ADB" shell "am start -W -n $ACTIVITY"
LAUNCH_CODE=$?
set -e
sleep 8
if ! "$ADB" shell pidof "$PACKAGE" >/dev/null 2>&1; then
  echo "error: $PACKAGE did not stay running after launch (am start exit $LAUNCH_CODE)" >&2
  exit 1
fi
"$ADB" exec-out screencap -p >"$SHOT_DIR/01-main.png"

echo "== ACTION_SEND share target =="
SHARE_TEXT="layered-memory-share-smoke"
set +e
SHARE_OUT="$("$ADB" shell "am start -W -a android.intent.action.SEND -t text/plain --es android.intent.extra.TEXT $SHARE_TEXT -n $ACTIVITY" 2>&1)"
SHARE_CODE=$?
set -e
printf '%s\n' "$SHARE_OUT"
if [[ "$SHARE_CODE" -ne 0 ]] || printf '%s\n' "$SHARE_OUT" | grep -qi "unable to resolve Intent"; then
  echo "error: ACTION_SEND share intent failed" >&2
  exit 1
fi
sleep 6
"$ADB" exec-out screencap -p >"$SHOT_DIR/02-share.png"

echo "== logcat crash scan =="
LOG="$SHOT_DIR/logcat.txt"
"$ADB" logcat -d >"$LOG"
if grep -E "FATAL EXCEPTION|AndroidRuntime" "$LOG" | grep -F "$PACKAGE" >/dev/null 2>&1; then
  echo "error: crash detected in logcat" >&2
  grep -E "FATAL EXCEPTION|AndroidRuntime" "$LOG" >&2 || true
  exit 1
fi
if grep -F "FATAL EXCEPTION" "$LOG" >/dev/null 2>&1; then
  echo "error: FATAL EXCEPTION present in logcat" >&2
  grep -n "FATAL EXCEPTION" "$LOG" >&2 || true
  exit 1
fi

echo "SMOKE OK"
echo "screenshots: $SHOT_DIR"
echo "repo: $REPO"
