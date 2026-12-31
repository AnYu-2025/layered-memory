# Layered Memory standalone Android APK

Debug APK for `com.layeredmemory.standalone` (`minSdk 24`, `targetSdk 34`).
Built as a **Java 17 native Android host** (`0` `.kt` files; `kotlin-bom` only
aligns transitive ML Kit/AndroidX deps) embedding the real Python
`layered_memory` engine with [Chaquopy](https://chaquo.com/chaquopy/) and
bundled Google ML Kit offline Chinese OCR so a phone can run Schema v4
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
   - `StudyWebApp` immediately on `http://127.0.0.1:<study_port>` (dynamic loopback); the 10-tab general workbench (`layered_memory.web`) starts lazily via `ensure_workbench_server()` only when the **Workbench** tab is opened, reducing phone cold-start latency and idle memory.
4. Native tabs call the Python bridge: **StudyLedger** (default tab, token-gated `StudyWebApp` on loopback with `memory.study.db` sidecar and retry/fallback loading overlay on main-frame error or renderer exit), **Capture & Consolidate**, **Backup & Sync** (clean top cards for `.json` offline sync & `.lmb` encrypted backup; legacy Search / Verify Claim / Preview Decay / Run Doctor collapsed under **Advanced diagnostics**), and **Workbench** (10-tab `/mobile` UI with native fallback).
5. **Offline Chinese OCR & Voice Capture (`OcrCaptureHelper.java`)**: bundled Google ML Kit Chinese Text Recognition (`com.google.mlkit:text-recognition-chinese:16.0.1`) handles camera/gallery board & PPT photos offline (`InputImage.fromFilePath` and EXIF-aware thumbnail generation both run off the main thread on `lm-ocr-thumbnail`; temporary camera photos stay inside private `FileProvider` cache, survive Activity recreation via `onSaveInstanceState`, are deleted immediately after OCR, and stale `board_*.jpg` leftovers are swept on startup). Voice capture sets `RecognizerIntent.EXTRA_PREFER_OFFLINE = true` (`zh-CN`; actual offline recognition depends on whether the device has an offline Chinese speech pack installed) and feeds StudyLedger's local desensitized draft extraction pipeline via `window.__studyReceiveNativeInput`. User OCR/voice text is never written to Logcat. If the StudyLedger WebView renderer crashes, `onRenderProcessGone` removes, destroys, and clears the stale instance so re-selecting the tab or tapping **Retry** recreates it automatically.
6. `ACTION_SEND` / `text/plain` still records and consolidates shared text into Capture. When StudyLedger is the active tab, the same text is also placed in the StudyLedger draft via `window.__studyReceiveNativeInput("share", text)`. Capture always offers **Send to StudyLedger Draft** so class notes from WeChat or a browser can be filed offline without losing the original share path.
7. **Recall & Decay → Verify Claim (Grounding)** calls on-device `mobile_runtime.verify_claim(...)`, which uses stdlib-only `grounding.py` against the local Schema v4 database and returns `supported` / `weakly_supported` / `contradicted` / `ungrounded` with no network.
8. On-device `mobile_runtime.export_sync_bundle(...)`, `export_sync_bundle_json(...)`, `preview_sync_import(...)`, and `apply_sync_import(...)` wrap stdlib `sync_bundle.py` so the phone can export, preview, or apply a Schema v4 L1 sync bundle without a network round-trip. Export and preview are read-only. Apply never overwrites confirmed/permanent local memories and never logs bundle contents or operator tokens.
9. **Recall & Decay** native offline sync uses the Storage Access Framework: **Export sync bundle** writes a user-chosen document (`ACTION_CREATE_DOCUMENT`) with the exact Python `dump_sync_bundle` text from `export_sync_bundle_json`, and **Open sync bundle** reads a user-chosen document (`ACTION_OPEN_DOCUMENT`) with a bounded 1 MiB streaming UTF-8 reader. The host does not reserialize through `org.json`, so integral floats such as `1798565094.0` keep their SHA-256. The app shows a read-only preview of new/identical/conflict counts, defaults the conflict policy to `skip`, and applies only after an explicit confirmation dialog. Document I/O runs off the main thread. User cancellation, Activity recreation, invalid UTF-8, oversized files, and tampered SHA-256 bundles are rejected without adding storage permissions or network access. Existing `ACTION_SEND` Share-to-StudyLedger behavior is unchanged.

Zero third-party Python runtime packages are installed. Chaquopy ships
CPython and the stdlib only. The Java host uses the lightweight Bouncy Castle
API for Argon2id and streaming AES-256-GCM (kept isolated in `backupProvider`),
plus ML Kit bundled Chinese OCR and AndroidX `FileProvider` in `implementation`.

## Export a phone backup

1. Select **Recall & Decay → Export encrypted backup**. Enter the same strong
   password twice. Keep it separately. Spaces and Unicode matter, and the
   limit is 4096 UTF-8 bytes on one nonblank line.
2. Keep the screen open while the app verifies and encrypts the databases.
   The backup covers all owners and the default StudyLedger sidecar when present.
   A missing or inconsistent paired ledger stops the export.
3. Choose a new `.lmb` document in the system picker. Use a trusted local
   destination for an offline export. Wait for **Encrypted backup saved and
   checked**. The app closes the output and compares every byte on readback.
   Some providers cannot read back immediately. An interrupted or failed save
   can leave a partial file. Keep your last known-good backup and retry locally.
4. Transfer the file to the desktop. From the checked-out repository root,
   substitute the real file name and a fresh destination folder. Both commands
   prompt for the original password.

```bash
python -m pip install ".[backup]"
layered-memory-backup verify phone.lmb --encrypt
layered-memory-backup restore phone.lmb --encrypt --to recovered-phone
```

Open `recovered-phone/memory.db` on the desktop. A paired backup also restores
`memory.study.db` beside it. The app supports export only. Removing an app can
destroy its private database, so verify the desktop copy first.

The phone needs room for roughly two additional copies of the databases
during export and at least 64 MiB for the Argon2id work area, plus runtime
overhead. Low memory or low storage can prevent export. The app never
falls back to plaintext. See [security notes](../SECURITY.md#android-standalone).

### Legacy snapshots

Early standalone builds wrote **plaintext, primary-only** gzip tar snapshots
in app-private storage with a misleading `.lmb` suffix. Existing files stay
untouched. If you already have a trusted copy of such a file, run
`layered-memory snapshot verify --bundle old.lmb` and then
`layered-memory snapshot restore --bundle old.lmb --db new-file.db` in a
private directory with an unused database name. Changing the extension does
not encrypt a file. The local Python `export_snapshot` helper now emits
verified, uniquely named `.tar.gz` files. The native export button always
uses the encrypted backup format.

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

With the desktop Python backup extra installed, run
`./gradlew :app:checkBackupInterop` inside `android-standalone/` to exercise
the Java writer and simulated document providers, then validate a real paired
export in desktop Python. It also checks wrong passwords and damaged input.
This host test requires JDK 17+ and Python 3.12. It does not drive a device.

GitHub Actions workflow `.github/workflows/android-apk.yml` runs this check, builds both the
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

Share text from another app to record it directly, then optionally send it to StudyLedger:

On **Recall & Decay**, type a claim and tap **Verify Claim (Grounding)** to check it against the on-device Schema v4 memories.

To move L1 memories between this phone and a desktop without a network:

1. On **Recall & Decay**, tap **Export sync bundle (.json)** and save the document with the system picker (`ACTION_CREATE_DOCUMENT`).
2. Copy that JSON file to the other device by USB, a local folder, or another offline transfer.
3. On the destination, tap **Open sync bundle** (`ACTION_OPEN_DOCUMENT`). Review the read-only new/identical/conflict counts, leave the conflict policy on **skip** unless you intend otherwise, then tap **Apply imported bundle** and confirm.
4. Confirmed or permanent local memories stay unchanged. Re-applying the same bundle writes nothing.

The StudyLedger ledger page still offers the same sync-bundle panel for paste/download. Native SAF actions are the offline phone path and do not require broad storage permissions.

```bash
adb shell am start -a android.intent.action.SEND -t text/plain \
  --es android.intent.extra.TEXT "shared note from another app" \
  -n com.layeredmemory.standalone/.MainActivity
```

ABIs: install the same APK on `arm64-v8a` phones and `x86_64` emulators.
