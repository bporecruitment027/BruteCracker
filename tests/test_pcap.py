import struct
import unittest

from brutecracker.crypto import derive_pmk, make_eapol_frame, sign_eapol_frame
from brutecracker.engine import check_candidate, group_targets
from brutecracker.pcap import parse_pcap_bytes

AP = bytes.fromhex("001318aabbcc")
STA = bytes.fromhex("3825d3a5f624")
ANONCE = bytes(range(0xA0, 0xA0 + 32))
SNONCE = bytes(range(0x50, 0x50 + 32))
LLC = b"\xaa\xaa\x03\x00\x00\x00\x88\x8e"


def beacon(ap, essid):
    hdr = bytes([0x80, 0x00]) + b"\x00\x00" + b"\xff" * 6 + ap + ap + struct.pack("<H", 0x10)
    body = b"\x00" * 8 + struct.pack("<HH", 0x64, 0x01)
    body += bytes([0, len(essid)]) + essid
    body += bytes([3, 1, 6])  # DS params channel tag, harmless filler
    return hdr + body


def data_frame(to_ds, from_ds, addr1, addr2, addr3, payload):
    fc0 = 0x08  # type=Data(2), subtype=0
    fc1 = (0x01 if to_ds else 0) | (0x02 if from_ds else 0)  # ToDS/FromDS live in byte 1
    hdr = bytes([fc0, fc1]) + b"\x00\x00" + addr1 + addr2 + addr3 + struct.pack("<H", 0x20)
    return hdr + payload


def frames():
    pmk = derive_pmk(b"hunter123", b"TestNet")
    m1 = make_eapol_frame(1, ANONCE, replay=7)
    m2raw = make_eapol_frame(2, SNONCE, replay=7, key_data=b"\x30\x04\x01\x00\x00\x0f\xac\x04")
    m2 = sign_eapol_frame(pmk, AP, STA, ANONCE, SNONCE, m2raw, from_ap=False)
    return [
        beacon(AP, b"TestNet"),
        data_frame(False, True, STA, AP, AP, LLC + m1),   # AP -> STA
        data_frame(True, False, AP, STA, AP, LLC + m2),   # STA -> AP
    ]


def classic_pcap(pkts, linktype=105):
    out = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, linktype)
    for p in pkts:
        out += struct.pack("<IIII", 0, 0, len(p), len(p)) + p
    return out


def _ng_block(btype, body):
    body = body + b"\x00" * (-len(body) % 4)
    total = 12 + len(body)
    return struct.pack("<II", btype, total) + body + struct.pack("<I", total)


def pcapng(pkts, linktype=105):
    out = b""
    shb_body = struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)
    # section header block: type, total, body(byte-order magic, ver, section len), total
    body = shb_body + b"\x00" * (-len(shb_body) % 4)
    total = 12 + len(body)
    out += struct.pack("<II", 0x0A0D0D0A, total) + body + struct.pack("<I", total)
    out += _ng_block(1, struct.pack("<HHI", linktype, 0, 65535))
    for p in pkts:
        epb = struct.pack("<IIIII", 0, 0, 0, len(p), len(p)) + p
        out += _ng_block(6, epb)
    return out


class TestPcap(unittest.TestCase):
    def test_classic_pcap_m1m2(self):
        targets, warnings = parse_pcap_bytes(classic_pcap(frames()))
        self.assertTrue(targets, warnings)
        t = targets[0]
        self.assertEqual(t.kind, "eapol")
        self.assertEqual(t.essid, b"TestNet")
        self.assertEqual(t.mac_ap, AP)
        self.assertEqual(t.mac_sta, STA)
        self.assertIsNotNone(check_candidate("hunter123", group_targets(targets)))
        self.assertIsNone(check_candidate("hunter124", group_targets(targets)))

    def test_pcapng_m1m2(self):
        targets, warnings = parse_pcap_bytes(pcapng(frames()))
        self.assertTrue(targets, warnings)
        self.assertIsNotNone(check_candidate("hunter123", group_targets(targets)))

    def test_no_beacon_needs_ssid_override(self):
        pkts = frames()[1:]  # drop the beacon
        targets, _ = parse_pcap_bytes(classic_pcap(pkts))
        self.assertTrue(targets)
        self.assertEqual(targets[0].essid, b"")
        self.assertTrue(targets[0].notes)
        targets2, _ = parse_pcap_bytes(classic_pcap(pkts), essid_override=b"TestNet")
        self.assertIsNotNone(check_candidate("hunter123", group_targets(targets2)))

    def test_radiotap_linktype(self):
        # radiotap header: version(0) pad(0) len(8 LE) flags-present(4 zero)
        rt = b"\x00\x00\x08\x00\x00\x00\x00\x00"
        pkts = [rt + f for f in frames()]
        # 127 is the literal wire value for radiotap (independent of the
        # module constant, so a wrong constant can't self-confirm again).
        targets, warnings = parse_pcap_bytes(classic_pcap(pkts, linktype=127))
        self.assertTrue(targets, warnings)
        self.assertIsNotNone(check_candidate("hunter123", group_targets(targets)))

    def test_radiotap_linktype_constant_is_127(self):
        # Regression guard: 119 is Prism; radiotap (airodump/hcxdumptool
        # captures) is 127 in libpcap.
        from brutecracker.pcap import LINKTYPE_RADIOTAP
        self.assertEqual(LINKTYPE_RADIOTAP, 127)

    def test_ppi_linktype(self):
        # PPI header: version(0) flags(0) len(8 LE) dlt(105 LE), then 802.11
        ppi = struct.pack("<BBHI", 0, 0, 8, 105)
        pkts = [ppi + f for f in frames()]
        targets, warnings = parse_pcap_bytes(classic_pcap(pkts, linktype=192))
        self.assertTrue(targets, warnings)
        self.assertIsNotNone(check_candidate("hunter123", group_targets(targets)))


if __name__ == "__main__":
    unittest.main()
