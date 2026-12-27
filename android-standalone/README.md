# Layered Memory standalone Android APK

Debug APK for `com.layeredmemory.standalone` (`minSdk 24`, `targetSdk 34`).
This project embeds the real Python `layered_memory` engine with
[Chaquopy](https://chaquo.com/chaquopy/) so a phone can run Schema v4
`MemoryService` completely offline. No computer, `adb reverse`, or external
`layered-memory-web` process is required.

The live tree stays on package **0.4.2** and schema v4. This folder does not
change `upstream/layered_memory.py` or `src/layered_memory/service.py`.
The existing companion in `android/` (`com.layeredmemory.app`) is unchanged.

## Architecture

1. Gradle + Chaquopy 17.2 builds `arm64-v8a` (physical phones) and `x86_64`
   (Android emulators).
2. Chaquopy `srcDir` points at the repository `src/` tree. A `Copy` task
   (`syncLayeredMemoryEngine`) mirrors `layered_memory/` into
   `app/build/synced-layered-memory/` for inspection. Git never stores a
   second copy of the Python engine.
3. `app/src/main/python/mobile_runtime.py` starts in-process:
   - `MemoryService` on `context.getFilesDir()/layered_memory.db`
   - `PRAGMA application_id = 0x4D454D33` and `PRAGMA user_version = 4`
   - `layered_memory.web` on `http://127.0.0.1:<port>` (dynamic loopback)
4. Native tabs call the Python bridge: record, consolidate, confirm/pin,
   search (L1/L2/L3 + score), `preview_decay`, `doctor`, snapshot export.
5. The Workbench tab loads the in-process `/mobile` 10-tab UI in a `WebView`.
   If the Chromium renderer crashes (common on software TCG emulators), a
   native fallback stays usable.
6. `ACTION_SEND` / `text/plain` records shared text into the on-device engine.

Zero third-party Python runtime packages are installed. Chaquopy ships
CPython and the stdlib only.

## Build the APK

Need JDK 17+, Android SDK platform 34 (or 33+), Python 3.12 on the build
machine (Chaquopy `buildPython` must match the in-app Python version), and
network access for Gradle / Chaquopy artifacts.

```bash
export ANDROID_HOME="$HOME/Android/Sdk"   # or ANDROID_SDK_ROOT
cd android-standalone
printf 'sdk.dir=%s\n' "$ANDROID_HOME" > local.properties
./gradlew assembleDebug
# output: app/build/outputs/apk/debug/app-debug.apk
```

`local.properties`, `.gradle/`, `build/`, APKs, and keystores stay out of git.

GitHub Actions workflow `.github/workflows/android-apk.yml` builds both the
companion APK and `layered-memory-standalone-debug.apk`, runs
`apksigner verify`, and uploads the standalone APK plus `SHA256SUMS.txt`.

## Install on a phone or emulator

```bash
adb install -r android-standalone/app/build/outputs/apk/debug/app-debug.apk
adb shell am start -n com.layeredmemory.standalone/.MainActivity
```

The status banner should show **Standalone On-Device Python Engine (Schema v4)**,
the on-device DB path, `schema_version=4`, `application_id=0x4D454D33`, the
embedded Python version, and `http://127.0.0.1:<port>`.

Share text from another app to record it directly:

```bash
adb shell am start -a android.intent.action.SEND -t text/plain \
  --es android.intent.extra.TEXT "shared note from another app" \
  -n com.layeredmemory.standalone/.MainActivity
```

ABIs: install the same APK on `arm64-v8a` phones and `x86_64` emulators.
