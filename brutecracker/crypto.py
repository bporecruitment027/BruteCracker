"""WPA/WPA2 cryptographic primitives (IEEE 802.11i), stdlib only.

    PMK    = PBKDF2-HMAC-SHA1(passphrase, SSID, 4096, 32)
    PMKID  = HMAC-SHA1-128(PMK, "PMK Name" || MAC_AP || MAC_STA)
    PTK    = PRF-512(PMK, "Pairwise key expansion",
                     Min(AP,STA)||Max(AP,STA)||Min(ANonce,SNonce)||Max(...))
    MIC    = HMAC-SHA1-128(KCK, EAPOL-frame with MIC zeroed)   (WPA2, kv=2)
             HMAC-MD5-128(KCK, EAPOL-frame with MIC zeroed)    (WPA,  kv=1)
"""
from __future__ import annotations

import hashlib
import hmac
import struct

MIC_OFFSET = 81  # offset of the 16-byte MIC inside an EAPOL-Key frame


def derive_pmk(password: bytes, essid: bytes) -> bytes:
    if isinstance(password, str):
        password = password.encode()
    if isinstance(essid, str):
        essid = essid.encode()
    return hashlib.pbkdf2_hmac("sha1", password, essid, 4096, dklen=32)


def pmkid_for(pmk: bytes, mac_ap: bytes, mac_sta: bytes) -> bytes:
    return hmac.new(pmk, b"PMK Name" + mac_ap + mac_sta, hashlib.sha1).digest()[:16]


def _prf(key: bytes, label: bytes, data: bytes, out_len: int) -> bytes:
    out = b""
    i = 0
    while len(out) < out_len:
        out += hmac.new(key, label + b"\x00" + data + bytes([i]), hashlib.sha1).digest()
        i += 1
    return out[:out_len]


def derive_ptk(pmk: bytes, mac_ap: bytes, mac_sta: bytes,
               anonce: bytes, snonce: bytes) -> bytes:
    lo_mac, hi_mac = (mac_ap, mac_sta) if mac_ap < mac_sta else (mac_sta, mac_ap)
    lo_n, hi_n = (anonce, snonce) if anonce < snonce else (snonce, anonce)
    data = lo_mac + hi_mac + lo_n + hi_n
    return _prf(pmk, b"Pairwise key expansion", data, 64)


def eapol_keyinfo(frame: bytes) -> int:
    """Key Information field (big-endian bitfield) of an EAPOL-Key frame."""
    if len(frame) < 99:
        raise ValueError("EAPOL-Key frame too short")
    return struct.unpack_from(">H", frame, 5)[0]


def keyinfo_flags(frame: bytes) -> dict:
    ki = eapol_keyinfo(frame)
    return {
        "version": ki & 0x7,          # 1 = MD5 MIC, 2 = SHA1 MIC, 3 = AES-CMAC
        "pairwise": bool(ki & 0x08),
        "install": bool(ki & 0x40),
        "ack": bool(ki & 0x80),
        "mic": bool(ki & 0x100),
        "secure": bool(ki & 0x200),
        "encrypted": bool(ki & 0x1000),
        "raw": ki,
    }


def classify_message(frame: bytes) -> int | None:
    """Return 1..4 for a 4-way-handshake message, or None if unrecognisable."""
    try:
        f = keyinfo_flags(frame)
    except ValueError:
        return None
    if not f["pairwise"]:
        return None
    if f["ack"] and f["install"]:
        return 3
    if f["ack"] and not f["mic"]:
        return 1
    if not f["ack"] and f["mic"] and f["secure"]:
        return 4
    if not f["ack"] and f["mic"] and not f["secure"]:
        return 2
    if f["ack"] and f["mic"] and not f["install"]:
        return 3  # some APs omit Install on M3 retransmits
    return None


def zero_mic(frame: bytes) -> bytes:
    if len(frame) < MIC_OFFSET + 16:
        return frame
    return frame[:MIC_OFFSET] + b"\x00" * 16 + frame[MIC_OFFSET + 16:]


def compute_mic(ptk: bytes, eapol_frame_zeroed: bytes, keyver: int = 2) -> bytes:
    kck = ptk[:16]
    if keyver == 1:
        return hmac.new(kck, eapol_frame_zeroed, hashlib.md5).digest()[:16]
    return hmac.new(kck, eapol_frame_zeroed, hashlib.sha1).digest()[:16]


def frame_nonce(frame: bytes) -> bytes:
    return frame[17:49]


def frame_mic(frame: bytes) -> bytes:
    return frame[MIC_OFFSET:MIC_OFFSET + 16]


def verify_pmkid(pmk: bytes, pmkid: bytes, mac_ap: bytes, mac_sta: bytes) -> bool:
    return hmac.compare_digest(pmkid_for(pmk, mac_ap, mac_sta), pmkid)


def verify_eapol(pmk: bytes, mac_ap: bytes, mac_sta: bytes,
                 external_nonce: bytes, eapol_frame: bytes, mic: bytes,
                 keyver: int | None = None) -> bool:
    """Verify an EAPOL MIC.

    `external_nonce` is the nonce *not* inside `eapol_frame` (ANonce when the
    frame is M2/M4, SNonce when it is M3). The nonce inside the frame is read
    directly, so either direction works.
    """
    inner = frame_nonce(eapol_frame)
    if keyver is None:
        try:
            ver = keyinfo_flags(eapol_frame)["version"]
        except ValueError:
            ver = 2
        keyver = 1 if ver == 1 else 2
    ptk = derive_ptk(pmk, mac_ap, mac_sta, external_nonce, inner)
    calc = compute_mic(ptk, zero_mic(eapol_frame), keyver)
    return hmac.compare_digest(calc, mic)


def make_eapol_frame(msg: int, nonce: bytes, mic: bytes = b"\x00" * 16,
                     replay: int = 1, key_data: bytes = b"", keyver: int = 2) -> bytes:
    """Build a synthetic EAPOL-Key frame (used for demos/tests/fixtures)."""
    if msg == 1:
        ki = 0x0080
    elif msg == 2:
        ki = 0x0100
    elif msg == 3:
        ki = 0x13C0  # Encrypted | Secure | MIC | ACK | Install
    elif msg == 4:
        ki = 0x0300
    else:
        raise ValueError("msg must be 1..4")
    ki |= 0x08 | keyver  # pairwise + descriptor version
    body_len = 95 + len(key_data)
    frame = struct.pack(">BBH", 2, 3, body_len)
    frame += bytes([2 if keyver == 2 else 0xFE])  # descriptor type RSN / WPA
    frame += struct.pack(">HHQ", ki, 16, replay)
    frame += nonce
    frame += b"\x00" * 16  # Key IV
    frame += b"\x00" * 8   # Key RSC
    frame += b"\x00" * 8   # reserved
    frame += mic
    frame += struct.pack(">H", len(key_data))
    frame += key_data
    return frame


def sign_eapol_frame(pmk: bytes, mac_ap: bytes, mac_sta: bytes,
                     anonce: bytes, snonce: bytes, frame: bytes,
                     from_ap: bool, keyver: int = 2) -> bytes:
    """Return `frame` with a correctly computed MIC filled in."""
    external = snonce if from_ap else anonce
    ptk = derive_ptk(pmk, mac_ap, mac_sta, anonce, snonce)
    mic = compute_mic(ptk, zero_mic(frame), keyver)
    return frame[:MIC_OFFSET] + mic + frame[MIC_OFFSET + 16:]
