# Layered Memory Android companion

Debug APK for `com.layeredmemory.app` (`minSdk 24`, `targetSdk 33`). The project
builds with Android SDK build-tools only: `aapt2`, `javac`, `d8`, `zipalign`,
and `apksigner`. Gradle and third-party Android libraries are not used.

The live tree stays on package **0.4.2** and schema v4. This folder does not
change `upstream/layered_memory.py` or `src/layered_memory/service.py`.

## What the app does

1. **Workbench mode** — persisted server URL (default `http://127.0.0.1:8765`)
   with one-tap profiles for ADB reverse / Termux (`127.0.0.1`), the emulator
   host (`10.0.2.2`), and a custom **LAN IP** (`http://<lan-ip>:8765`).
   **Test Connection** probes `GET /api/health`, then authenticated
   `GET /api/workbench/capabilities` or `GET /api/health/doctor`, shows a
   read-only badge, and fills a doctor summary card that stays visible after
   the connection panel collapses. Opening **Connection settings** keeps the
   URL and token fields visible until you close the panel. After a successful
   probe a `WebView` loads the phone-width 10-tab workbench at `/mobile` and
   reports load errors instead of leaving a blank pane. If the WebView renderer crashes, the
   Workbench tab falls back to a native 10-tab panel. Desktop browsers can
   still open `/` for the full console.
2. **Quick-Capture & Recall** — native `POST /api/record`, L1 search
   (`GET /api/search`, falling back to `POST /api/search` or
   `GET /api/recall/explain`), and a doctor / capabilities summary.
3. **Offline SQLite** — `LocalMemoryDbHelper` stores captures in
   `layered_memory_mobile.db`. The Offline tab shows pending vs synced counts,
   **Inspect pending**, **Clear synced**, **Sync to Server**, and
   **Retry failed** syncs with per-item error messages. Sync uses
   `POST /api/record` (or `POST /api/staging/propose` if record is unavailable).
4. **Share target** — `ACTION_SEND` / `text/plain` opens Quick-Capture with the
   shared text prefilled.

The operator token and server URL persist in app `SharedPreferences`
(`MODE_PRIVATE`). The token field is masked. `layered-memory-web` prints
`Token : …` at startup; paste that value into the companion.

Cleartext HTTP is allowed for loopback, emulator aliases, and RFC1918 LAN
addresses so a phone on Wi-Fi can reach `http://<lan-ip>:8765`. The in-app URL
validator still rejects public HTTP hosts. Prefer `adb reverse` so a phone or
emulator can keep using `127.0.0.1`. The WebView loads `/mobile` and uses the
bootstrap token already embedded in the workbench HTML.

## Build the APK

Need JDK 17+ and Android SDK platform 33 (or newer) plus any recent build-tools.

```bash
export ANDROID_HOME="$HOME/Android/Sdk"   # or ANDROID_SDK_ROOT
bash android/build_apk.sh
# output: android/out/layered-memory-debug.apk
```

`android/build_apk.sh` auto-detects the SDK, generates `android/debug.keystore`
when missing, and never expects the keystore or APK to be committed.

GitHub Actions workflow `.github/workflows/android-apk.yml` builds the same
debug APK on `ubuntu-latest`, runs `apksigner verify`, and uploads
`layered-memory-debug.apk` plus `SHA256SUMS.txt` as a downloadable artifact.
Trigger it from the Actions tab (`workflow_dispatch`) or by pushing changes
under `android/**` or `src/layered_memory/web.py`.

## Emulator

The Android Emulator needs hardware virtualization (`/dev/kvm`). Nested
virtualization must be enabled on the host.

```bash
# start layered-memory-web on the development machine first
layered-memory-web --db memory.db --owner operator --port 8765

# boot an AVD, then:
bash android/emulator_smoke.sh
```

The smoke script runs `adb reverse tcp:8765 tcp:8765`, installs the APK, launches
the main activity, fires a share intent, checks logcat for `FATAL EXCEPTION`,
and writes screenshots under `android/out/screenshots/`.

Manual share-intent check:

```bash
adb reverse tcp:8765 tcp:8765
adb install -r android/out/layered-memory-debug.apk
adb shell am start -a android.intent.action.SEND -t text/plain \
  --es android.intent.extra.TEXT "shared note from another app"
```

Emulator profile `10.0.2.2` reaches the host loopback. The web console accepts
Host / Origin `10.0.2.2` for that alias. `adb reverse` plus `127.0.0.1` remains
the most reliable path.

## Physical phone

USB / Termux loopback:

1. Enable USB debugging and connect the phone.
2. Start `layered-memory-web` on the computer (loopback bind is enough).
3. `adb reverse tcp:8765 tcp:8765`
4. `adb install -r android/out/layered-memory-debug.apk`
5. Open **Layered Memory**, keep the **127.0.0.1** profile, paste the operator
   token printed at server startup, and tap **Test Connection**.

LAN IP on Wi-Fi (no USB reverse):

1. Bind the console on the LAN and allow the phone-visible host, for example:
   `layered-memory-web --db memory.db --owner operator --host 0.0.0.0 --port 8765 --allow-remote --allowed-host <lan-ip>`
2. Install the APK, tap **LAN IP**, edit the URL to `http://<lan-ip>:8765`,
   paste the token, and tap **Test Connection**.
3. Do not expose the console on an untrusted network.
