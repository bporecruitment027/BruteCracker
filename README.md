# 🔓 BruteCracker

> 📱 **Android APK:** [**Download `brutecracker.apk`**](https://github.com/bporecruitment027/BruteCracker/releases/download/android-latest/brutecracker.apk) — latest
> build, direct download (Android 5.0+; open the file on your phone to
> install). It's the same engine in a dependency-free Java app — see
> [`android/`](android/README.md). CI refreshes this link on every build.

**Offline WPA/WPA2 passphrase cracking for authorised pentesting.** Feed it a
captured handshake or hashfile and a wordlist (or a small brute-force space) —
it recovers the passphrase. No pip installs: pure Python 3.9+ standard library.

> ⚠️ **Authorised use only.** Only run this against networks you own or have
> explicit, written permission to assess. BruteCracker cracks captures you
> *already made* — it does not capture traffic, deauthenticate clients, or
> connect to any network. Getting a capture (e.g. with `hcxdumptool` /
> `airdump-ng` in monitor mode on your own lab/engagement network) is a
> separate, authorisation-gated step that stays with your existing tooling.

## Quick start

```bash
# 1. try the synthetic demo (no hardware needed) — password is hunter123
python3 -m examples.make_demo
python3 app.py crack examples/demo.22000 -w examples/demo_wordlist.txt --rules identity append123
#    [+] Password found: hunter123

# 2. or start the web UI
python3 app.py serve            # http://127.0.0.1:8765
```

In the web UI: **Load demo** → **Start cracking** does the same thing.
Drop in your own file instead of the demo for a real engagement target.

## What it accepts

Format is detected from file *content*, not the filename:

| Input | What it is | Cracked via |
|---|---|---|
| hashcat **22000** text (`WPA*01*…` / `WPA*02*…`) | PMKID and/or EAPOL MIC lines (from `hcxpcapngtool -o hash.22000 capture.pcapng`) | PMKID HMAC / EAPOL MIC |
| hashcat **22001** (`--raw-pmk`) | Same lines, but your wordlist contains raw PMKs (64 hex chars) | PMK used directly, no PBKDF2 |
| **16800** text (`*`- or `:`-separated) | standalone PMKID lines | PMKID HMAC |
| **.hccapx** (mode 2500-era binary, 393-byte records) | legacy hashcat handshake file | EAPOL MIC |
| **.pcap / .pcapng** monitor-mode capture | raw 802.11, radiotap, or Ethernet linktypes | Handshakes are paired from EAPOL M1–M4; PMKIDs are read from the M1 key data; ESSIDs come from beacons/probe responses |

Crypto, per IEEE 802.11i: `PMK = PBKDF2-HMAC-SHA1(passphrase, SSID, 4096)`,
`PMKID = HMAC-SHA1-128(PMK, "PMK Name"‖AP‖STA)`, PTK via PRF-512, MIC =
HMAC-SHA1-128 (WPA2, keyver 2) or HMAC-MD5-128 (WPA/TKIP, keyver 1).
Verified against hashcat's published example hashes in the test suite.

**Not supported:** WPA3-SAE handshakes (not offline-crackable this way),
802.11r FT targets (22000 types 03/04), keyver-3 AES-CMAC MICs, and
AKM-6/SHA-256 PMKIDs. For those, export a 22000 file and use hashcat.

## CLI

```bash
brutecracker inspect capture.pcapng                 # what's in this file?
brutecracker inspect hash.22000 --ssid "MyNet"      # force SSID (hidden/no beacons)
brutecracker convert capture.pcapng -o hash.22000   # → hashcat-ready text
brutecracker crack hash.22000 -w rockyou.txt
brutecracker crack hash.hccapx -w wordlist.txt --rules identity append_digits append2026
brutecracker crack hash.22000 -w pmks.txt --raw-pmk # wordlist of PMKs (22001)
brutecracker brute hash.22000 --charset digits --min 8 --max 8 --limit 100000   # first 100k only
brutecracker brute hash.22000 --charset digits --min 8 --max 8 --start 100000 --limit 100000  # next chunk
brutecracker benchmark                              # candidates/sec on this CPU
brutecracker serve --port 8765                      # web UI
```

`crack`/`inspect`/`convert`/`brute` all accept every input format above.
Exit codes: `0` found, `1` not found / nothing crackable, `2` error.

### Mutation rules (`--rules`, space-separated, repeatable per word)

`identity` `lower` `upper` `capitalize` `title` `reverse` `leet`
`append1` `append123` `append2024` `append2025` `append2026`
`append_bang` `append_bang123` `append_at123` `prepend123`
`append_digits` (word, +0-9, +00-99) · `append_years` (+1990…2030) ·
`append_digits4` (+0000…9999, slow!)

### Brute force — realistic expectations (and why it looks "stuck")

WPA passphrases are 8–63 chars, so brute force requires `--min >= 8`
(shorter candidates are never valid PSKs, and the engine rejects them
loudly instead of silently skipping them). Enumeration starts at the
first charset character (`00000000`, `00000001`, … / `aaaaaaaa`, …), so
it only ever reaches passwords **early in that ordering**.

The maths is brutal: `digits` × 8 = 10⁸ candidates (~3 days at 400/s,
~6 hours at 5,000/s), while `lower_digits` × 8 = 36⁸ ≈ 2.8 × 10¹²
(**centuries** — progress legitimately reads 0.00000003% while `tried`
climbs and the live readout shows the current candidate). Brute mode is
therefore only for short/PIN-like spaces, or verifying a password you
already nearly know. The web UI shows the candidate count and a
time-at-500/s vs 5,000/s estimate before you start, and includes a
seconds-long demo (`00001234`, 8-digit space).

Wordlist + rules is the practical attack; for multi-million-word lists,
convert to 22000 and use hashcat on a GPU — this tool optimises by
computing PBKDF2 **once per candidate per ESSID** and checking every
handshake for that network against it.

**Chunked runs.** Big spaces are meant to be chewed in slices:
`--start <offset>` jumps straight to that candidate (O(length) unranking,
no regeneration from zero) and `--limit <n>` caps a run. The job reports
`next_offset`, and the CLI prints the exact resume command; the web UI
defaults to a 100k chunk with **First 10k / 100k / 1M** presets and a
**Run next chunk** button. Wordlist `crack` accepts the same
`--start`/`--limit` slicing over its candidate stream.

Typical rates: run `brutecracker benchmark` — expect hundreds to a few
thousand candidates/sec depending on CPU (4096 HMAC-SHA1 rounds each).

## Web UI & API

`python3 app.py serve` → http://127.0.0.1:8765 (binds localhost by default).

- Paste hash lines or upload a file (drag & drop), inspect, optionally
  override the SSID, export back out as 22000 for hashcat.
- Wordlist upload + rule checkboxes, or charset brute force (min/max
  length + charset + start-offset/limit chunking, with a feasibility
  estimate), with live progress / speed / ETA / current candidate,
  one-click resume for the next chunk, stop button, and a log.
- Everything runs locally; files are sent to your own server as base64
  JSON and jobs live only in memory.

API: `GET /api/health`, `POST /api/inspect`, `POST /api/crack` →
`GET /api/jobs/<id>` (poll), `POST /api/jobs/<id>/stop`, `POST /api/benchmark`.

## Typical engagement workflow

```bash
# 1. (your tooling, authorised network) capture a handshake / PMKID, e.g.
hcxdumptool -i wlan0 -o capture.pcapng --enable_status=1
hcxpcapngtool -o hash.22000 capture.pcapng        # or feed the .pcapng straight in

# 2. audit it here
brutecracker inspect capture.pcapng
brutecracker crack capture.pcapng -w /usr/share/wordlists/rockyou.txt --rules identity append_digits

# 3. scale out with hashcat if the list is huge
brutecracker convert capture.pcapng -o hash.22000
hashcat -m 22000 hash.22000 rockyou.txt
```

## Project layout

```
app.py                  entrypoint (serve|crack|inspect|…)
brutecracker/
  crypto.py             PMK/PMKID/PTK/MIC primitives + EAPOL frame builder
  formats.py            22000/22001/16800 text + .hccapx parsing, content sniffing
  pcap.py               dependency-free pcap/pcapng + 802.11/EAPOL/PMKID extraction
  candidates.py         wordlist mutations, brute-force generators
  engine.py             grouped-PBKDF2 cracking engine, jobs, benchmark
  cli.py / server.py    CLI and stdlib web UI/API
static/                 web UI (index.html, style.css, app.js)
examples/make_demo.py   synthetic demo targets (TestNet / hunter123) + demo.pcap
tests/                  39 unit tests (crypto vectors, formats, pcap, engine, server)
```

## Tests

```bash
python3 -m unittest discover -s tests -v
```

Includes hashcat's published 22000/16800 example hashes (password
`hashcat!`) as independent vectors, synthetic pcap/pcapng/hccapx fixtures,
end-to-end server crack/brute jobs, and brute-force validation (<8-char and raw-PMK brute runs are rejected instead of silently checking nothing).

## Android APK

`android/` contains a dependency-free Java port (same engine, WebView UI,
works fully offline on-device). **[Download the latest APK](https://github.com/bporecruitment027/BruteCracker/releases/download/android-latest/brutecracker.apk)**
(rolling release, refreshed by CI on every successful build), or grab the
**Build Android APK** Actions artifact, or build locally with JDK 17 +
Android SDK 34 via `bash android/build-apk.sh`.
See [`android/README.md`](android/README.md).

## Install (optional)

```bash
pip install .            # provides the `brutecracker` command; zero dependencies
# …or just run from the checkout: python3 app.py …
```
