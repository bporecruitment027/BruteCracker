import struct
import unittest

from brutecracker.crypto import derive_pmk, frame_mic, make_eapol_frame, sign_eapol_frame, zero_mic
from brutecracker.formats import (FormatError, detect_and_parse, parse_16800_line,
                                  parse_22000_line, parse_hccapx, parse_text_hashes)
from brutecracker.engine import check_candidate, group_targets
from examples.make_demo import demo_targets

AP = bytes.fromhex("001318aabbcc")
STA = bytes.fromhex("3825d3a5f624")
ANONCE = bytes(range(0xA0, 0xA0 + 32))
SNONCE = bytes(range(0x50, 0x50 + 32))


class TestFormats(unittest.TestCase):
    def test_demo_22000_lines_parse_and_crack(self):
        for t in demo_targets():
            line = t.to_22000()
            parsed = parse_22000_line(line)
            self.assertEqual(parsed.kind, t.kind)
            self.assertEqual(parsed.essid, b"TestNet")
            self.assertEqual(parsed.mac_ap, AP)
            self.assertIsNotNone(check_candidate(b"hunter123", group_targets([parsed])))
            self.assertIsNone(check_candidate(b"hunter124", group_targets([parsed])))

    def test_16800_roundtrip(self):
        t = demo_targets()[0]
        line = f"{t.pmkid.hex()}*{t.mac_ap.hex()}*{t.mac_sta.hex()}*{t.essid.hex()}"
        parsed = parse_16800_line(line)
        self.assertEqual(parsed.kind, "pmkid")
        self.assertEqual(parsed.pmkid, t.pmkid)

    def test_text_hashes_skips_junk_and_dedupes(self):
        a = demo_targets()[0].to_22000()
        text = f"# comment\n{a}\n{a}\nnot a hash\n\n{a}\n"
        targets, warnings = parse_text_hashes(text)
        self.assertEqual(len(targets), 1)
        self.assertTrue(any("unrecognised" in w for w in warnings))

    def test_bad_22000_raises(self):
        with self.assertRaises(FormatError):
            parse_22000_line("WPA*02*xyz*001318aabbcc*3825d3a5f624*54657374**00")
        with self.assertRaises(FormatError):
            parse_22000_line("WPA*01*abcd*001318aabbcc*3825d3a5f624*54657374***02")

    def _hccapx_record(self):
        pmk = derive_pmk(b"hunter123", b"TestNet")
        m2 = make_eapol_frame(2, SNONCE, replay=3, key_data=b"\x30\x04\x01\x00\x00\x0f\xac\x04")
        signed = sign_eapol_frame(pmk, AP, STA, ANONCE, SNONCE, m2, from_ap=False)
        rec = bytearray(393)
        struct.pack_into("<4sI", rec, 0, b"HCPX", 4)
        rec[8] = 0      # message_pair M1+M2
        rec[9] = 7      # essid_len
        rec[10:17] = b"TestNet"
        rec[42] = 2     # keyver WPA2
        rec[43:59] = frame_mic(signed)
        rec[59:65] = AP
        rec[65:97] = ANONCE
        rec[97:103] = STA
        rec[103:135] = SNONCE
        struct.pack_into("<H", rec, 135, len(signed))
        rec[137:137 + len(signed)] = signed
        return bytes(rec)

    def test_hccapx_parse_and_crack(self):
        targets, warnings = parse_hccapx(self._hccapx_record())
        self.assertEqual(len(targets), 1, warnings)
        t = targets[0]
        self.assertEqual(t.essid, b"TestNet")
        self.assertIsNotNone(check_candidate("hunter123", group_targets(targets)))
        self.assertIsNone(check_candidate("hunter124", group_targets(targets)))

    def test_hashcat_published_examples(self):
        # Independent interop vectors: hashcat's own published example hashes
        # (docs/hashcat-example-hashes.md; password "hashcat!" per footnote 7).
        line22000 = ("WPA*01*4d4fe7aac3a2cecab195321ceb99a7d0*fc690c158264*"
                     "f4747f87f9f4*686173686361742d6573736964***")
        t = parse_22000_line(line22000)
        self.assertEqual(t.essid, b"hashcat-essid")
        self.assertIsNotNone(check_candidate("hashcat!", group_targets([t])))
        self.assertIsNone(check_candidate("hashcat?", group_targets([t])))

        colon16800 = ("2582a8281bf9d4308d6f5731d0e61c61:4604ba734d4e:"
                      "89acf0e761f4:ed487162465a774bfba60eb603a39f3a")
        targets, warnings = parse_text_hashes(colon16800)
        self.assertEqual(len(targets), 1, warnings)
        self.assertIsNotNone(check_candidate("hashcat!", group_targets(targets)))
        # and the star-separated equivalent parses identically
        star = colon16800.replace(":", "*")
        targets2, _ = parse_text_hashes(star)
        self.assertEqual(targets2[0].pmkid, targets[0].pmkid)
        self.assertEqual(targets2[0].essid, targets[0].essid)

    def test_detect_and_parse_by_content(self):
        targets, _ = detect_and_parse(self._hccapx_record(), "whatever.bin")
        self.assertEqual(len(targets), 1)
        text = ("\n".join(t.to_22000() for t in demo_targets())).encode()
        targets, _ = detect_and_parse(text, "renamed.dat")
        self.assertEqual(len(targets), 2)
        with self.assertRaises(FormatError):
            detect_and_parse(b"\x00\x01\x02not anything", "x.bin")


if __name__ == "__main__":
    unittest.main()
