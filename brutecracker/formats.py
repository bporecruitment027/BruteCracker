"""Parsers for hashcat / aircrack hash formats and captured handshakes.

Supported inputs
----------------
* mode 22000 text   WPA*01*<pmkid|mic>*<mac_ap>*<mac_sta>*<essid_hex>*...
* mode 22001 text   same shape, field 3 is a raw PMK (64 hex)
* mode 16800 text   <pmkid>*<mac_ap>*<mac_sta>*<essid_hex>
* mode 2500/.hccapx binary records (393 bytes each, "HCPX")
* .pcap / .pcapng   802.11 captures (see pcap.py)

Detection is by content, never by filename, so a renamed file still works.
"""
from __future__ import annotations

import re
import struct

from .crypto import MIC_OFFSET, frame_mic, zero_mic
from .models import Target

HCCAPX_SIZE = 393
_HEX = re.compile(r"^[0-9a-fA-F]*$")


class FormatError(ValueError):
    pass


def _unhex(s: str, what: str) -> bytes:
    s = s.strip()
    if len(s) % 2 or not _HEX.match(s):
        raise FormatError(f"invalid hex in {what}: {s[:40]!r}")
    return bytes.fromhex(s) if s else b""


def parse_22000_line(line: str, source: str = "", raw_pmk: bool = False) -> Target:
    # raw_pmk=True selects hashcat mode 22001 semantics: identical line shape,
    # but candidates are raw PMKs (64 hex chars) used directly, no PBKDF2.
    parts = line.strip().split("*")
    if len(parts) != 9 or parts[0] != "WPA" or parts[1] not in ("01", "02"):
        raise FormatError("not a mode-22000 line (expected WPA*01|02*... with 9 fields)")
    typ, digest, mac_ap, mac_sta, essid_hex, nonce_hex, eapol_hex, mp = parts[1:]
    mac_ap_b = _unhex(mac_ap, "mac_ap")
    mac_sta_b = _unhex(mac_sta, "mac_sta")
    if len(mac_ap_b) != 6 or len(mac_sta_b) != 6:
        raise FormatError("MAC addresses must be 6 bytes (12 hex chars)")
    essid = _unhex(essid_hex, "essid")
    try:
        mp_int = int(mp, 16) if mp else 0
    except ValueError:
        mp_int = 0
    digest_b = _unhex(digest, "pmkid/mic")

    if typ == "01":
        if len(digest_b) == 32:
            # Non-standard convenience: the field itself is a raw PMK to match
            # against a candidate PMK directly (not a real 22000/22001 line).
            return Target(kind="pmk", essid=essid, mac_ap=mac_ap_b, mac_sta=mac_sta_b,
                          pmk_hex=digest_b, message_pair=mp_int, source=source)
        if len(digest_b) != 16:
            raise FormatError("PMKID must be 16 bytes (32 hex chars)")
        if nonce_hex or eapol_hex:
            raise FormatError("PMKID line must have empty nonce/eapol fields")
        return Target(kind="pmkid", essid=essid, mac_ap=mac_ap_b, mac_sta=mac_sta_b,
                      pmkid=digest_b, message_pair=mp_int, source=source,
                      raw_pmk=raw_pmk)
    # typ == "02"
    if len(digest_b) != 16:
        raise FormatError("MIC must be 16 bytes (32 hex chars)")
    anonce = _unhex(nonce_hex, "nonce")
    if len(anonce) != 32:
        raise FormatError("external nonce must be 32 bytes (64 hex chars)")
    eapol = _unhex(eapol_hex, "eapol")
    if len(eapol) < 99:
        raise FormatError("EAPOL frame too short")
    # Honour the EAPOL length field if extra padding was captured.
    declared = struct.unpack_from(">H", eapol, 2)[0] + 4
    if 0 < declared <= len(eapol):
        eapol = eapol[:declared]
    return Target(kind="eapol", essid=essid, mac_ap=mac_ap_b, mac_sta=mac_sta_b,
                  mic=digest_b, anonce=anonce, eapol=zero_mic(eapol),
                  message_pair=mp_int, source=source, raw_pmk=raw_pmk)


def parse_16800_line(line: str, source: str = "") -> Target:
    line = line.strip()
    # hashcat prints 16800 with '*', hcx tools / older files use ':' — take both.
    sep = "*" if "*" in line else ":"
    parts = line.split(sep)
    if len(parts) != 4:
        raise FormatError("not a mode-16800 line (expected pmkid*mac_ap*mac_sta*essid_hex "
                          "or the colon-separated form)")
    pmkid = _unhex(parts[0], "pmkid")
    mac_ap = _unhex(parts[1], "mac_ap")
    mac_sta = _unhex(parts[2], "mac_sta")
    essid = _unhex(parts[3], "essid")
    if len(pmkid) != 16 or len(mac_ap) != 6 or len(mac_sta) != 6:
        raise FormatError("mode-16800 fields have wrong lengths")
    return Target(kind="pmkid", essid=essid, mac_ap=mac_ap, mac_sta=mac_sta,
                  pmkid=pmkid, message_pair=0x02, source=source)


def looks_like_22000(line: str) -> bool:
    return line.strip().startswith("WPA*0")


def parse_text_hashes(text: str, raw_pmk: bool = False) -> tuple[list[Target], list[str]]:
    """Parse every recognisable line; return (targets, warnings)."""
    targets: list[Target] = []
    warnings: list[str] = []
    seen: set[tuple] = set()
    for i, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        src = f"line {i}"
        try:
            if looks_like_22000(line):
                t = parse_22000_line(line, src, raw_pmk=raw_pmk)
            elif "*" in line and len(line.split("*")) == 4:
                t = parse_16800_line(line, src)
                t.raw_pmk = raw_pmk
            elif line.count(":") == 3 and all(
                    _HEX.match(p) for p in line.split(":")):
                t = parse_16800_line(line, src)
                t.raw_pmk = raw_pmk
            else:
                warnings.append(f"{src}: unrecognised line skipped: {line[:60]!r}")
                continue
        except FormatError as e:
            warnings.append(f"{src}: {e}")
            continue
        key = (t.kind, t.essid, t.mac_ap, t.mac_sta, t.pmkid, t.mic, t.anonce, t.eapol)
        if key in seen:
            continue  # exact duplicate (22000 lines often repeat per message-pair)
        seen.add(key)
        targets.append(t)
    return targets, warnings


def parse_hccapx(data: bytes, raw_pmk: bool = False) -> tuple[list[Target], list[str]]:
    targets: list[Target] = []
    warnings: list[str] = []
    if len(data) % HCCAPX_SIZE != 0:
        warnings.append(
            f"hccapx size {len(data)} is not a multiple of {HCCAPX_SIZE}; "
            "trailing partial record ignored")
    for off in range(0, len(data) - HCCAPX_SIZE + 1, HCCAPX_SIZE):
        rec = data[off:off + HCCAPX_SIZE]
        if rec[:4] != b"HCPX":
            warnings.append(f"record at {off}: bad signature {rec[:4]!r}, skipped")
            continue
        _sig, _ver, mp, essid_len = struct.unpack_from("<4sIBB", rec, 0)
        essid = rec[10:10 + min(essid_len, 32)]
        keyver = rec[42]
        keymic = rec[43:59]
        mac_ap = rec[59:65]
        anonce = rec[65:97]
        mac_sta = rec[97:103]
        snonce = rec[103:135]
        eapol_len = struct.unpack_from("<H", rec, 135)[0]
        eapol = rec[137:137 + eapol_len]
        if len(eapol) < 99:
            warnings.append(f"record at {off}: EAPOL frame too short, skipped")
            continue
        # The external nonce is whichever nonce is *not* inside the EAPOL frame.
        inner = eapol[17:49]
        external = anonce if inner != anonce else snonce
        if inner == snonce and inner != anonce:
            external = anonce
        elif inner == anonce:
            external = snonce
        # Normalise message-pair to the 22000 low-3-bits encoding when known.
        mp_low = mp & 0x07 if (mp & 0x7F) <= 5 else mp & 0x07
        targets.append(Target(
            kind="eapol", essid=essid, mac_ap=mac_ap, mac_sta=mac_sta,
            mic=keymic, anonce=external, eapol=zero_mic(eapol),
            message_pair=mp_low, source=f"hccapx record @{off}",
            keyver=1 if keyver == 1 else 2, raw_pmk=raw_pmk))
    return targets, warnings


def detect_and_parse(data: bytes, filename: str = "", raw_pmk: bool = False
                     ) -> tuple[list[Target], list[str]]:
    """Sniff the format from content and parse. Filenames are only a hint.

    raw_pmk=True treats WPA*01/WPA*02 lines as hashcat mode 22001
    (candidates are raw PMKs, no PBKDF2)."""
    from .pcap import parse_pcap_bytes, looks_like_pcap

    if data[:4] == b"HCPX":
        return parse_hccapx(data, raw_pmk=raw_pmk)
    if looks_like_pcap(data):
        return parse_pcap_bytes(data, raw_pmk=raw_pmk)
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        text = data.decode("utf-8", errors="replace")
        if "�" in text[:200]:
            raise FormatError(
                "unrecognised binary format; expected a .22000/.16800 text "
                "hashfile, a .hccapx file, or a .pcap/.pcapng capture")
    targets, warnings = parse_text_hashes(text, raw_pmk=raw_pmk)
    if not targets:
        raise FormatError(
            "no recognisable WPA hashes found. Supported: hashcat 22000/22001/"
            "16800 text lines, .hccapx, .pcap/.pcapng. " +
            (" ".join(warnings[:3])))
    return targets, warnings


def dedupe(targets: list[Target]) -> list[Target]:
    seen: set[tuple] = set()
    out = []
    for t in targets:
        key = (t.kind, t.essid, t.mac_ap, t.mac_sta, t.pmkid, t.mic, t.anonce, t.eapol)
        if key not in seen:
            seen.add(key)
            out.append(t)
    return out
