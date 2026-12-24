"""Minimal, dependency-free pcap / pcapng + IEEE 802.11 parser.

Just enough to find, in a monitor-mode capture you already own:
  * beacons / probe responses  -> BSSID -> ESSID map
  * EAPOL-Key messages 1-4     -> paired into crackable handshakes
  * PMKID KDEs in message 1    -> PMKID targets

It deliberately does *not* capture traffic or deauthenticate anyone —
that is your adapter/tooling's job (e.g. airodump-ng, hcxdumptool) under
your authorisation. This module only reads files you hand it.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field

from .crypto import classify_message, frame_mic, frame_nonce, zero_mic
from .models import Target

LINKTYPE_ETHERNET = 1
LINKTYPE_RAW_80211 = 105
# libpcap LINKTYPE_IEEE802_11_RADIOTAP is 127 in the wire format. (119 is the
# legacy Prism2 monitor format; confusing them made real radiotap captures -
# airodump-ng .cap, hcxdumptool .pcapng - parse to zero handshakes.)
LINKTYPE_RADIOTAP = 127
LINKTYPE_PPI = 192


def looks_like_pcap(data: bytes) -> bool:
    if len(data) < 4:
        return False
    magic = data[:4]
    # classic pcap (us/ns, LE/BE)
    if magic in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4",
                 b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"):
        return True
    # pcapng section-header block type 0x0A0D0D0A (palindromic)
    if magic == b"\x0a\x0d\x0d\x0a":
        return True
    return False


@dataclass
class EapolMsg:
    num: int
    replay: int
    nonce: bytes
    mic: bytes
    frame: bytes          # trimmed to 4 + declared length, MIC intact
    from_ap: bool
    mac_ap: bytes
    mac_sta: bytes


@dataclass
class Collector:
    essid_by_bssid: dict = field(default_factory=dict)
    messages: dict = field(default_factory=dict)  # (ap, sta) -> list[EapolMsg]
    pmkids: list = field(default_factory=list)
    frame_count: int = 0
    eapol_count: int = 0

    def add_eapol(self, mac_ap: bytes, mac_sta: bytes, frame: bytes, from_ap: bool):
        if len(frame) < 99 or frame[1] != 3:  # EAPOL-Key
            return
        declared = struct.unpack_from(">H", frame, 2)[0] + 4
        if 0 < declared <= len(frame):
            frame = frame[:declared]
        num = classify_message(frame)
        if num is None:
            return
        replay = struct.unpack_from(">Q", frame, 9)[0]
        self.eapol_count += 1
        key = (mac_ap, mac_sta)
        self.messages.setdefault(key, []).append(EapolMsg(
            num=num, replay=replay, nonce=frame_nonce(frame), mic=frame_mic(frame),
            frame=frame, from_ap=from_ap, mac_ap=mac_ap, mac_sta=mac_sta))
        if num == 1:
            self._extract_pmkid(mac_ap, mac_sta, frame)

    def _extract_pmkid(self, mac_ap: bytes, mac_sta: bytes, frame: bytes):
        # PMKID KDE: DD 14 00-0F-AC 04 <16-byte PMKID> inside Key Data.
        idx = frame.find(b"\xdd\x14\x00\x0f\xac\x04")
        if idx >= 0 and idx + 22 <= len(frame):
            self.pmkids.append((mac_ap, mac_sta, frame[idx + 6:idx + 22]))


def _handle_80211(collector: Collector, frame: bytes):
    if len(frame) < 24:
        return
    fc0, fc1 = frame[0], frame[1]
    ftype = (fc0 >> 2) & 0x3
    subtype = (fc0 >> 4) & 0xF
    to_ds = bool(fc0 & 0x40)
    from_ds = bool(fc0 & 0x80)
    addr1 = frame[4:10]
    addr2 = frame[10:16]
    addr3 = frame[16:22]

    hdr = 24
    if to_ds and from_ds and len(frame) >= hdr + 6:
        hdr += 6  # addr4
    if ftype == 2 and (subtype & 0x8) and len(frame) >= hdr + 2:
        hdr += 2  # QoS control
    if ftype == 2 and (fc1 & 0x80) and len(frame) >= hdr + 4:
        hdr += 4  # HT control (+QoS present)

    if ftype == 0 and subtype in (5, 8):  # probe response / beacon
        bssid = addr3
        body = frame[hdr + 12:]  # timestamp(8) interval(2) capability(2)
        i = 0
        while i + 2 <= len(body):
            tag, ln = body[i], body[i + 1]
            if i + 2 + ln > len(body):
                break
            if tag == 0 and ln:
                collector.essid_by_bssid.setdefault(bssid, body[i + 2:i + 2 + ln])
            i += 2 + ln
        return

    if ftype != 2:
        return
    payload = frame[hdr:]
    # LLC/SNAP: AA AA 03 00 00 00 88 8E  -> EAPOL
    if len(payload) < 8 or payload[:8] != b"\xaa\xaa\x03\x00\x00\x00\x88\x8e":
        return
    if to_ds and not from_ds:
        mac_ap, mac_sta, from_ap = addr1, addr2, False
    elif from_ds and not to_ds:
        mac_ap, mac_sta, from_ap = addr2, addr1, True
    elif not to_ds and not from_ds:
        mac_ap, mac_sta = addr3, (addr1 if addr2 == addr3 else addr2)
        from_ap = addr2 == addr3
    else:
        mac_ap, mac_sta, from_ap = addr1, addr2, False
    collector.add_eapol(mac_ap, mac_sta, payload[8:], from_ap)


def _handle_ethernet(collector: Collector, frame: bytes):
    if len(frame) < 14:
        return
    ethertype = struct.unpack_from(">H", frame, 12)[0]
    off = 14
    if ethertype == 0x8100 and len(frame) >= 18:  # VLAN tag
        ethertype = struct.unpack_from(">H", frame, 16)[0]
        off = 18
    if ethertype != 0x888E:
        return
    dst, src = frame[0:6], frame[6:12]
    payload = frame[off:]
    # Direction inferred later is unnecessary for PTK (min/max MACs); pick a
    # plausible AP: the sender for ACK-bearing messages, else the receiver.
    ack = False
    if len(payload) >= 7:
        ack = bool(struct.unpack_from(">H", payload, 5)[0] & 0x80)
    mac_ap, mac_sta = (src, dst) if ack else (dst, src)
    collector.add_eapol(mac_ap, mac_sta, payload, ack)


def _feed_packet(collector: Collector, data: bytes, linktype: int):
    collector.frame_count += 1
    try:
        if linktype == LINKTYPE_PPI:
            if len(data) < 8:
                return
            plen = struct.unpack_from("<H", data, 2)[0]
            if plen <= len(data):
                _handle_80211(collector, data[plen:])
        elif linktype == LINKTYPE_RADIOTAP:
            if len(data) < 8:
                return
            rlen = struct.unpack_from("<H", data, 2)[0]
            _handle_80211(collector, data[rlen:])
        elif linktype == LINKTYPE_RAW_80211:
            _handle_80211(collector, data)
        elif linktype == LINKTYPE_ETHERNET:
            _handle_ethernet(collector, data)
        else:
            # Unknown linktype: most monitor captures that reach here are raw
            # 802.11; try it, silently giving up if it is not.
            _handle_80211(collector, data)
    except Exception:
        return  # one malformed frame must never sink a whole capture


def _parse_classic_pcap(data: bytes, collector: Collector):
    magic = data[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        endian = "<"  # written little-endian (byteswap on read)
    else:
        endian = ">"
    if len(data) < 24:
        raise ValueError("truncated pcap global header")
    # global header after magic: ver_major(2) ver_minor(2) thiszone(4)
    # sigfigs(4) snaplen(4) network/linktype(4)
    linktype = struct.unpack_from(endian + "I", data, 20)[0]
    off = 24
    while off + 16 <= len(data):
        _ts, _tu, incl, _orig = struct.unpack_from(endian + "IIII", data, off)
        off += 16
        pkt = data[off:off + incl]
        if len(pkt) < incl:
            break
        _feed_packet(collector, pkt, linktype)
        off += incl


def _parse_pcapng(data: bytes, collector: Collector):
    off = 0
    endian = "<"
    interfaces: list[int] = []
    while off + 12 <= len(data):
        btype_raw = data[off:off + 4]
        if btype_raw == b"\x0a\x0d\x0d\x0a":  # section header
            if off + 16 > len(data):
                break
            bom = data[off + 8:off + 12]
            # A little-endian writer stores 0x1A2B3C4D as 4D 3C 2B 1A.
            if bom == b"\x4d\x3c\x2b\x1a":
                endian = "<"
            elif bom == b"\x1a\x2b\x3c\x4d":
                endian = ">"
            interfaces = []
        try:
            btype, total = struct.unpack_from(endian + "II", data, off)
        except struct.error:
            break
        if total < 12 or off + total > len(data) + 12:
            break
        body_start = off + 8
        body_end = min(off + total - 4, len(data))
        if btype == 1 and body_end - body_start >= 8:  # interface description
            linktype = struct.unpack_from(endian + "H", data, body_start)[0]
            interfaces.append(linktype)
        elif btype == 6 and body_end - body_start >= 20:  # enhanced packet
            if_id, _ts_hi, _ts_lo, caplen, _plen = struct.unpack_from(
                endian + "IIIII", data, body_start)
            pkt = data[body_start + 20:body_start + 20 + caplen]
            lt = interfaces[if_id] if if_id < len(interfaces) else LINKTYPE_RAW_80211
            _feed_packet(collector, pkt, lt)
        elif btype == 3 and body_end - body_start >= 4:  # simple packet
            caplen = struct.unpack_from(endian + "I", data, body_start)[0]
            pkt = data[body_start + 4:body_start + 4 + caplen]
            lt = interfaces[0] if interfaces else LINKTYPE_RAW_80211
            _feed_packet(collector, pkt, lt)
        off += total
        if total % 4:
            off += 4 - (total % 4)


def _pair_messages(msgs: list[EapolMsg]):
    """Yield (eapol_msg, external_nonce, message_pair) crackable combos."""
    def find(num, replay=None):
        for m in msgs:
            if m.num == num and (replay is None or m.replay == replay):
                return m
        return None

    combos = []
    m1, m2, m3, m4 = find(1), find(2), find(3), find(4)
    if m1 and m2 and m2.replay == m1.replay:
        combos.append((m2, m1.nonce, 0x00))                    # M1+M2
    if m1 and m2 and m3 and m3.replay == m2.replay + 1:
        combos.append((m2, m3.nonce, 0x02))                    # M2+M3, eapol=m2
    if m3 and m4 and m3.replay == m4.replay and m2:
        combos.append((m3, m2.nonce, 0x03))                    # M2+M3, eapol=m3
    if m3 and m4 and m3.replay == m4.replay and m4.nonce.strip(b"\x00"):
        combos.append((m4, m3.nonce, 0x05))                    # M3+M4, eapol=m4
    if m1 and m4 and m4.nonce.strip(b"\x00") and not m2:
        combos.append((m4, m1.nonce, 0x01))                    # M1+M4
    return combos


def parse_pcap_bytes(data: bytes, essid_override: bytes | None = None,
                     raw_pmk: bool = False) -> tuple[list[Target], list[str]]:
    if not looks_like_pcap(data):
        raise ValueError("not a pcap/pcapng file")
    collector = Collector()
    if data[:4] == b"\x0a\x0d\x0d\x0a":
        _parse_pcapng(data, collector)
    else:
        _parse_classic_pcap(data, collector)

    warnings: list[str] = []
    targets: list[Target] = []

    def essid_for(bssid: bytes) -> bytes:
        if essid_override:
            return essid_override
        return collector.essid_by_bssid.get(bssid, b"")

    seen_pmkid = set()
    for mac_ap, mac_sta, pmkid in collector.pmkids:
        key = (mac_ap, mac_sta, pmkid)
        if key in seen_pmkid:
            continue
        seen_pmkid.add(key)
        t = Target(kind="pmkid", essid=essid_for(mac_ap), mac_ap=mac_ap,
                   mac_sta=mac_sta, pmkid=pmkid, message_pair=0x02,
                   source="pcap (PMKID from M1)", raw_pmk=raw_pmk)
        if not t.essid:
            t.notes.append("ESSID not seen in capture for this BSSID — "
                           "supply the SSID (--ssid) to crack a PMKID")
        targets.append(t)

    for (mac_ap, mac_sta), msgs in sorted(collector.messages.items()):
        combos = _pair_messages(msgs)
        if not combos:
            nums = ",".join(str(m.num) for m in sorted(msgs, key=lambda x: x.num))
            warnings.append(
                f"{mac_ap.hex()} <-> {mac_sta.hex()}: captured EAPOL message(s) "
                f"[{nums}] but no crackable pair (need M1+M2, M2+M3 or M3+M4)")
            continue
        for msg, external, mp in combos:
            t = Target(kind="eapol", essid=essid_for(mac_ap), mac_ap=mac_ap,
                       mac_sta=mac_sta, mic=msg.mic, anonce=external,
                       eapol=zero_mic(msg.frame), message_pair=mp,
                       source=f"pcap (M{msg.num} of pair, mp={mp:02x})", raw_pmk=raw_pmk,
                       keyver=1 if (msg.frame[5] & 7) == 1 or msg.frame[6] & 7 == 1 else 2)
            # keyver properly from KeyInfo descriptor-version bits:
            from .crypto import keyinfo_flags
            try:
                t.keyver = 1 if keyinfo_flags(msg.frame)["version"] == 1 else 2
            except Exception:
                pass
            if not t.essid:
                t.notes.append("ESSID not seen in capture for this BSSID — "
                               "supply the SSID (--ssid) to crack this handshake")
            targets.append(t)
    warnings.insert(0, f"capture: {collector.frame_count} frames, "
                       f"{collector.eapol_count} EAPOL-Key messages, "
                       f"{len(collector.essid_by_bssid)} BSSID(s) named")
    return targets, warnings
