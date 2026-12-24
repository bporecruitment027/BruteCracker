import unittest

from brutecracker.crypto import (classify_message, derive_pmk, frame_mic,
                                 make_eapol_frame, pmkid_for, sign_eapol_frame,
                                 verify_eapol, verify_pmkid, zero_mic)

ESSID = b"IEEE"
AP = bytes.fromhex("001318aabbcc")
STA = bytes.fromhex("3825d3a5f624")
ANONCE = bytes(range(0xA0, 0xA0 + 32))
SNONCE = bytes(range(0x50, 0x50 + 32))


class TestCrypto(unittest.TestCase):
    def test_pmk_known_vector(self):
        # Published 802.11i example: "password" / "IEEE"
        pmk = derive_pmk(b"password", b"IEEE")
        self.assertEqual(
            pmk.hex(),
            "f42c6fc52df0ebef9ebb4b90b38a5f902e83fe1b135a70e23aed762e9710a12e")

    def test_pmkid_roundtrip(self):
        pmk = derive_pmk(b"hunter123", b"TestNet")
        pmkid = pmkid_for(pmk, AP, STA)
        self.assertTrue(verify_pmkid(pmk, pmkid, AP, STA))
        wrong = derive_pmk(b"hunter124", b"TestNet")
        self.assertFalse(verify_pmkid(wrong, pmkid, AP, STA))
        # swapped MACs must fail (PMKID is order-sensitive)
        self.assertFalse(verify_pmkid(pmk, pmkid, STA, AP))

    def test_eapol_mic_roundtrip_m2(self):
        pmk = derive_pmk(b"hunter123", b"TestNet")
        m2 = make_eapol_frame(2, SNONCE, replay=7, key_data=b"\x30\x14\x01\x00\x00\x0f\xac\x04")
        signed = sign_eapol_frame(pmk, AP, STA, ANONCE, SNONCE, m2, from_ap=False)
        self.assertTrue(verify_eapol(pmk, AP, STA, ANONCE, zero_mic(signed), frame_mic(signed)))
        wrong = derive_pmk(b"nope-nope1", b"TestNet")
        self.assertFalse(verify_eapol(wrong, AP, STA, ANONCE, zero_mic(signed), frame_mic(signed)))

    def test_eapol_mic_roundtrip_m3_direction(self):
        # M3: nonce inside frame is ANonce, external nonce is SNonce
        pmk = derive_pmk(b"hunter123", b"TestNet")
        m3 = make_eapol_frame(3, ANONCE, replay=8)
        signed = sign_eapol_frame(pmk, AP, STA, ANONCE, SNONCE, m3, from_ap=True)
        self.assertTrue(verify_eapol(pmk, AP, STA, SNONCE, zero_mic(signed), frame_mic(signed)))

    def test_classify_messages(self):
        self.assertEqual(classify_message(make_eapol_frame(1, ANONCE)), 1)
        self.assertEqual(classify_message(make_eapol_frame(2, SNONCE)), 2)
        self.assertEqual(classify_message(make_eapol_frame(3, ANONCE)), 3)
        self.assertEqual(classify_message(make_eapol_frame(4, SNONCE)), 4)


if __name__ == "__main__":
    unittest.main()
