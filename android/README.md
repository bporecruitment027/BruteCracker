# BruteCracker for Android (APK)

The same cracking engine as the desktop/web app, ported to pure Java
(framework-only, **zero third-party dependencies**) inside a WebView shell:

```
src/com/brutecracker/app/
  MainActivity.java   WebView + system file picker (no storage permissions)
  Bridge.java         JavascriptInterface mirroring the web JSON API
  Crypto.java         PBKDF2-HMAC-SHA1 (manual, via Mac), PMKID, PTK/PRF, MIC
  Formats.java        hashcat 22000/22001/16800 text + .hccapx parsing
  Pcap.java           pcap/pcapng + 802.11/EAPOL pairing + PMKID-in-M1
  Candidates.java     wordlist mutation rules + chunked brute force (unranking)
  Engine.java         grouped-PBKDF2 jobs, chunk/resume offsets, benchmark
  Target.java / Hex.java / CandidateFactory.java
assets/www/           the web UI (copy of ../static with a bridge-based JS
                      layer instead of fetch() to a Python server)
```

Everything runs **on-device and offline**: no network permission, no storage
permission (hash/wordlist files are picked through the system picker),
captures never leave the phone.

## Get the APK

**Direct download:** [**brutecracker.apk** (latest rolling release)](https://github.com/bporecruitment027/BruteCracker/releases/download/android-latest/brutecracker.apk)
— open it on your phone to install (Android 5.0+). The "latest" release is
refreshed automatically by CI on every successful build.

### Via GitHub Actions artifact

Pushing this branch runs **`.github/workflows/build-apk.yml`**, which builds
with `aapt2 + javac + d8 + zipalign + apksigner` (no Gradle/AndroidX needed)
and uploads **`brutecracker-apk`** as a workflow artifact:

1. Repo → **Actions** → latest completed *Build Android APK* run
2. Download the `brutecracker-apk` artifact (zip containing `brutecracker.apk`)
3. Copy to your phone and open it (allow “install from unknown sources” for
   your file manager/browser), or `adb install brutecracker.apk`

The APK is **debug-signed** — perfect for sideloading/testing. For a Play
Store / release build, sign with your own keystore (`apksigner sign
--ks your.keystore …` in place of the debug key in `build-apk.sh`).

## Build locally

Requires JDK 17 and Android SDK (`platforms;android-34`, `build-tools;34.0.0`):

```bash
export ANDROID_HOME=$HOME/Android/Sdk   # or ANDROID_SDK_ROOT
bash android/build-apk.sh               # -> android/dist/brutecracker.apk
```

Manual only: `workflow_dispatch` — Actions tab → *Build Android APK* → Run workflow.

## Notes / differences from the web app

- Requires Android 5.0 (API 21) or newer.

- Same inputs (22000/22001/16800, .hccapx, .pcap/.pcapng), wordlist rules,
  chunked brute force with start/limit resume, benchmark.
- Files are picked via the system picker and read natively in Java (large
  captures fine — no base64 through the WebView). After **Inspect**, tap
  "🎯 Crack only this one" on a handshake card to target a single detected
  handshake when a capture contains several (default: crack all, grouped
  by ESSID).
- `assets/www/` is a copy of `../static/` — if you change the web UI, re-copy
  and re-apply the small bridge changes in `app-android.js` (search for
  `AndroidBridge`) plus the relative asset paths in `index.html`.
- Authorised pentesting only, same as the desktop app: it cracks captures
  you provide; it does not capture traffic or deauthenticate clients.
