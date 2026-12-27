#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Deterministic debug APK build using Android SDK build-tools only (no Gradle).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT"

detect_sdk() {
  if [[ -n "${ANDROID_HOME:-}" && -d "${ANDROID_HOME}" ]]; then
    printf '%s\n' "$ANDROID_HOME"
    return
  fi
  if [[ -n "${ANDROID_SDK_ROOT:-}" && -d "${ANDROID_SDK_ROOT}" ]]; then
    printf '%s\n' "$ANDROID_SDK_ROOT"
    return
  fi
  for candidate in \
      "${HOME}/Android/Sdk" \
      "${HOME}/Library/Android/sdk" \
      "/usr/lib/android-sdk" \
      "/opt/android-sdk"; do
    if [[ -d "$candidate" ]]; then
      printf '%s\n' "$candidate"
      return
    fi
  done
  echo "error: ANDROID_HOME / ANDROID_SDK_ROOT not found" >&2
  exit 1
}

pick_build_tools() {
  local sdk="$1"
  local latest=""
  local dir
  if [[ ! -d "$sdk/build-tools" ]]; then
    echo "error: missing $sdk/build-tools" >&2
    exit 1
  fi
  for dir in "$sdk/build-tools"/*; do
    [[ -d "$dir" ]] || continue
    latest="$dir"
  done
  if [[ -z "$latest" ]]; then
    echo "error: no build-tools installed under $sdk/build-tools" >&2
    exit 1
  fi
  # Prefer the highest installed version (directory sort).
  latest="$(find "$sdk/build-tools" -mindepth 1 -maxdepth 1 -type d | sort -V | tail -n 1)"
  printf '%s\n' "$latest"
}

pick_platform() {
  local sdk="$1"
  local chosen=""
  local dir name api
  if [[ -d "$sdk/platforms/android-33" ]]; then
    printf '%s\n' "$sdk/platforms/android-33"
    return
  fi
  for dir in "$sdk/platforms"/android-*; do
    [[ -d "$dir" ]] || continue
    name="$(basename "$dir")"
    api="${name#android-}"
    if [[ "$api" =~ ^[0-9]+$ ]] && [[ "$api" -ge 33 ]]; then
      chosen="$dir"
    fi
  done
  if [[ -z "$chosen" ]]; then
    echo "error: platforms/android-33 (or newer) is required" >&2
    exit 1
  fi
  printf '%s\n' "$chosen"
}

pick_javac() {
  if [[ -n "${JAVA_HOME:-}" && -x "${JAVA_HOME}/bin/javac" ]]; then
    printf '%s\n' "${JAVA_HOME}/bin/javac"
    return
  fi
  if [[ -x /usr/lib/jvm/java-17-openjdk-amd64/bin/javac ]]; then
    printf '%s\n' /usr/lib/jvm/java-17-openjdk-amd64/bin/javac
    return
  fi
  command -v javac
}

SDK="$(detect_sdk)"
BUILD_TOOLS="$(pick_build_tools "$SDK")"
PLATFORM="$(pick_platform "$SDK")"
ANDROID_JAR="$PLATFORM/android.jar"
JAVAC="$(pick_javac)"
AAPT2="$BUILD_TOOLS/aapt2"
D8="$BUILD_TOOLS/d8"
ZIPALIGN="$BUILD_TOOLS/zipalign"
APKSIGNER="$BUILD_TOOLS/apksigner"

for tool in "$AAPT2" "$D8" "$ZIPALIGN" "$APKSIGNER" "$JAVAC"; do
  if [[ ! -x "$tool" ]] && ! command -v "$tool" >/dev/null 2>&1; then
    echo "error: missing tool $tool" >&2
    exit 1
  fi
done
if [[ ! -f "$ANDROID_JAR" ]]; then
  echo "error: missing $ANDROID_JAR" >&2
  exit 1
fi

OUT="$ROOT/out"
GEN="$OUT/gen"
CLASSES="$OUT/classes"
COMPILED="$OUT/compiled"
rm -rf "$OUT"
mkdir -p "$GEN" "$CLASSES" "$COMPILED" "$OUT/dex"

echo "== aapt2 compile =="
"$AAPT2" compile --dir "$ROOT/res" -o "$COMPILED/"

FLAT_ARGS=()
while IFS= read -r flat; do
  FLAT_ARGS+=("$flat")
done < <(find "$COMPILED" -name '*.flat' | sort)

echo "== aapt2 link =="
"$AAPT2" link \
  -o "$OUT/layered-memory-unsigned.apk" \
  -I "$ANDROID_JAR" \
  --manifest "$ROOT/AndroidManifest.xml" \
  --java "$GEN" \
  --min-sdk-version 24 \
  --target-sdk-version 33 \
  --auto-add-overlay \
  "${FLAT_ARGS[@]}"

echo "== javac =="
mapfile -t JAVA_SOURCES < <(find "$ROOT/src" "$GEN" -name '*.java' | sort)
# -parameters names synthetic inner-class constructor args so older D8 builds
# do not NPE on MethodParameters with a null name (common with JDK 17+).
"$JAVAC" --release 11 -parameters -encoding UTF-8 -classpath "$ANDROID_JAR" -d "$CLASSES" "${JAVA_SOURCES[@]}"

echo "== d8 =="
mapfile -t CLASS_FILES < <(find "$CLASSES" -name '*.class' | sort)
"$D8" --min-api 24 --lib "$ANDROID_JAR" --output "$OUT/dex" "${CLASS_FILES[@]}"

echo "== package classes.dex =="
cp "$OUT/layered-memory-unsigned.apk" "$OUT/layered-memory-with-dex.apk"
(
  cd "$OUT/dex"
  zip -q -X "$OUT/layered-memory-with-dex.apk" classes.dex
)

echo "== zipalign =="
"$ZIPALIGN" -f 4 "$OUT/layered-memory-with-dex.apk" "$OUT/layered-memory-aligned.apk"

KEYSTORE="$ROOT/debug.keystore"
if [[ ! -f "$KEYSTORE" ]]; then
  echo "== generate debug keystore (not committed) =="
  KEYTOOL="$(dirname "$JAVAC")/keytool"
  if [[ ! -x "$KEYTOOL" ]]; then
    KEYTOOL="$(command -v keytool)"
  fi
  "$KEYTOOL" -genkeypair \
    -keystore "$KEYSTORE" \
    -alias androiddebugkey \
    -storepass android \
    -keypass android \
    -keyalg RSA \
    -keysize 2048 \
    -validity 10000 \
    -dname "CN=Android Debug,O=Layered Memory,C=US" \
    >/dev/null
fi

echo "== apksigner =="
"$APKSIGNER" sign \
  --ks "$KEYSTORE" \
  --ks-key-alias androiddebugkey \
  --ks-pass pass:android \
  --key-pass pass:android \
  --out "$OUT/layered-memory-debug.apk" \
  "$OUT/layered-memory-aligned.apk"

"$APKSIGNER" verify --verbose "$OUT/layered-memory-debug.apk" >/dev/null
echo "APK OK: $OUT/layered-memory-debug.apk"
