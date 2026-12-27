# Layered Memory Android companion

Debug APK for `com.layeredmemory.app` (`minSdk 24`, `targetSdk 33`). The project
builds with Android SDK build-tools only: `aapt2`, `javac`, `d8`, `zipalign`,
and `apksigner`. Gradle and third-party Android libraries are not used.

The live tree stays on package **0.4.2** and schema v4. This folder does not
change `upstream/layered_memory.py` or `src/layered_memory/service.py`.

## What the app does

1. **Workbench mode** — configurable server URL (default `http://127.0.0.1:8765`)
   with a one-tap toggle for the emulator host `http://10.0.2.2:8765`, a health
   probe (`GET /api/health`, then authenticated `GET /api/workbench/capabilities`
   or `GET /api/health/doctor`), a read-only badge, and a `WebView` that loads
   the 10-tab offline workbench.
2. **Quick-Capture & Recall** — native `POST /api/record`, L1 search
   (`GET /api/search`, falling back to `POST /api/search` or
   `GET /api/recall/explain`), and a doctor / capabilities summary.
3. **Offline SQLite** — `LocalMemoryDbHelper` stores captures in
   `layered_memory_mobile.db`, supports local keyword search, lists pending
   unsynced rows, and **Sync to Server** pushes them with `POST /api/record`
   (or `POST /api/staging/propose` if record is unavailable).
4. **Share target** — `ACTION_SEND` / `text/plain` opens Quick-Capture with the
   shared text prefilled.

Cleartext HTTP is limited by `res/xml/network_security_config.xml` to loopback
and emulator aliases. Prefer `adb reverse` so a phone or emulator can keep using
`127.0.0.1`. The operator token is the `X-LM-Operator-Token` printed by
`layered-memory-web` at startup (paste it into the token field). The WebView
loads `/` and uses the bootstrap token already embedded in the workbench HTML.

## Build the APK

Need JDK 17+ and Android SDK platform 33 (or newer) plus any recent build-tools.

```bash
export ANDROID_HOME="$HOME/Android/Sdk"   # or ANDROID_SDK_ROOT
bash android/build_apk.sh
# output: android/out/layered-memory-debug.apk
```

`android/build_apk.sh` auto-detects the SDK, generates `android/debug.keystore`
when missing, and never expects the keystore or APK to be committed.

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

Emulator toggle `10.0.2.2` reaches the host loopback. The web console accepts
Host / Origin `10.0.2.2` for that alias. `adb reverse` plus `127.0.0.1` remains
the most reliable path.

## Physical phone

1. Enable USB debugging and connect the phone.
2. Start `layered-memory-web` on the computer (loopback bind is enough).
3. `adb reverse tcp:8765 tcp:8765`
4. `adb install -r android/out/layered-memory-debug.apk`
5. Open **Layered Memory**, keep the URL at `http://127.0.0.1:8765`, paste the
   operator token, and tap **Probe**.

LAN experiments without reverse need `--allow-remote`, an explicit
`--allowed-host` for the phone-visible address, and a matching cleartext
`<domain>` entry if that IP is not already listed. Do not expose the console on
an untrusted network.
