"""Generate synthetic demo targets you can crack without any real capture.

Creates, in examples/:
  demo.22000   one PMKID line + one EAPOL (M1+M2) line
  demo.pcap    a synthetic monitor-mode capture (beacon + M1+M2, PMKID in M1)
               for the same network — same password, try the pcap path
               ESSID "TestNet", password "hunter123"
  demo_wordlist.txt  a tiny wordlist. With the `append_digits` rule
               (or append123) you will find "hunter123":
                 brutecracker crack examples/demo.22000 \
                     -w examples/demo_wordlist.txt --rules identity append123

These are made-up credentials for a made-up network — safe to share/commit.
Run:  python -m examples.make_demo    (or: brutecracker make-demo)
"""
from __future__ import annotations

import os
import struct

from brutecracker.crypto import (derive_pmk, make_eapol_frame, pmkid_for,
                                 sign_eapol_frame)
from brutecracker.models import Target

ESSID = b"TestNet"
PASSWORD = b"hunter123"
MAC_AP = bytes.fromhex("001318aabbcc")
MAC_STA = bytes.fromhex("3825d3a5f624")
ANONCE = bytes(range(0xA0, 0xA0 + 32))
SNONCE = bytes(range(0x50, 0x50 + 32))


def demo_targets() -> list[Target]:
    pmk = derive_pmk(PASSWORD, ESSID)
    pmkid_t = Target(kind="pmkid", essid=ESSID, mac_ap=MAC_AP, mac_sta=MAC_STA,
                     pmkid=pmkid_for(pmk, MAC_AP, MAC_STA), message_pair=0x02,
                     source="demo (synthetic)")
    # M2 frame: key data = a minimal RSN IE-ish blob (opaque to the MIC math)
    m2 = make_eapol_frame(msg=2, nonce=SNONCE, replay=7,
                          key_data=bytes.fromhex("30140100000fac040100000fac040100000fac020000"))
    m2 = sign_eapol_frame(pmk, MAC_AP, MAC_STA, ANONCE, SNONCE, m2, from_ap=False)
    from brutecracker.crypto import frame_mic, zero_mic
    eapol_t = Target(kind="eapol", essid=ESSID, mac_ap=MAC_AP, mac_sta=MAC_STA,
                     mic=frame_mic(m2), anonce=ANONCE, eapol=zero_mic(m2),
                     message_pair=0x00, source="demo (synthetic M1+M2)")
    return [pmkid_t, eapol_t]



# --- synthetic .pcap (raw 802.11, linktype 105) -------------------------------
def _beacon(ap: bytes, essid: bytes) -> bytes:
    hdr = bytes([0x80, 0x00]) + b"\x00\x00" + b"\xff" * 6 + ap + ap + struct.pack("<H", 0x10)
    body = b"\x00" * 8 + struct.pack("<HH", 0x64, 0x01)
    return hdr + body + bytes([0, len(essid)]) + essid + bytes([3, 1, 6])


def _data(to_ds: bool, from_ds: bool, a1: bytes, a2: bytes, a3: bytes, payload: bytes) -> bytes:
    fc1 = (0x01 if to_ds else 0) | (0x02 if from_ds else 0)
    hdr = bytes([0x08, fc1]) + b"\x00\x00" + a1 + a2 + a3 + struct.pack("<H", 0x20)
    return hdr + payload


def write_demo_pcap(path: str):
    pmk = derive_pmk(PASSWORD, ESSID)
    pmkid_kde = b"\xdd\x14\x00\x0f\xac\x04" + pmkid_for(pmk, MAC_AP, MAC_STA)
    m1 = make_eapol_frame(msg=1, nonce=ANONCE, replay=7,
                          key_data=bytes.fromhex("30140100000fac040100000fac040100000fac020000")
                          + pmkid_kde)
    m2 = make_eapol_frame(msg=2, nonce=SNONCE, replay=7,
                          key_data=bytes.fromhex("30140100000fac040100000fac040100000fac020000"))
    m2 = sign_eapol_frame(pmk, MAC_AP, MAC_STA, ANONCE, SNONCE, m2, from_ap=False)
    llc = b"\xaa\xaa\x03\x00\x00\x00\x88\x8e"
    pkts = [
        _beacon(MAC_AP, ESSID),
        _data(False, True, MAC_STA, MAC_AP, MAC_AP, llc + m1),
        _data(True, False, MAC_AP, MAC_STA, MAC_AP, llc + m2),
    ]
    out = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 105)
    for pkt in pkts:
        out += struct.pack("<IIII", 0, 0, len(pkt), len(pkt)) + pkt
    with open(path, "wb") as fh:
        fh.write(out)
    return path

WORDLIST = """\
password
letmein
dragon
hunter
sunshine
qwerty
admin1234
CorrectHorseBatteryStaple
welcome1
iloveyou
"""


def main(out_dir: str | None = None):
    out_dir = out_dir or os.path.join(os.path.dirname(__file__))
    os.makedirs(out_dir, exist_ok=True)
    lines = [t.to_22000() for t in demo_targets()]
    hash_path = os.path.join(out_dir, "demo.22000")
    with open(hash_path, "w") as fh:
        fh.write("\n".join(lines) + "\n")
    pcap_path = write_demo_pcap(os.path.join(out_dir, "demo.pcap"))
    print(f"wrote {pcap_path}")
    wl_path = os.path.join(out_dir, "demo_wordlist.txt")
    with open(wl_path, "w") as fh:
        fh.write(WORDLIST)
    print(f"wrote {hash_path}")
    print(f"wrote {wl_path}")
    print(f"demo password is {PASSWORD.decode()!r} for ESSID {ESSID.decode()!r} "
          "(it is synthetic — safe to commit)")
    return hash_path, wl_path


if __name__ == "__main__":
    main()
