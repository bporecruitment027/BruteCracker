import unittest

from brutecracker.candidates import (brute_candidates, brute_count,
                                     candidates_from_words, expand_word)
from brutecracker.crypto import derive_pmk, pmkid_for
from brutecracker.engine import (CrackJob, benchmark, check_candidate,
                                 group_targets)
from brutecracker.models import Target
from examples.make_demo import demo_targets

AP = bytes.fromhex("001318aabbcc")
STA = bytes.fromhex("3825d3a5f624")


def pmkid_target(password=b"hunter123", essid=b"TestNet"):
    pmk = derive_pmk(password, essid)
    return Target(kind="pmkid", essid=essid, mac_ap=AP, mac_sta=STA,
                  pmkid=pmkid_for(pmk, AP, STA))


class TestCandidates(unittest.TestCase):
    def test_rules(self):
        self.assertEqual(list(expand_word("Hunter", ["lower"])), ["hunter"])
        self.assertIn("hunter123", list(expand_word("hunter", ["append123"])))
        cands = list(expand_word("word", ["append_digits"]))
        self.assertIn("word", cands)
        self.assertIn("word9", cands)
        self.assertIn("word99", cands)
        self.assertNotIn("word100", cands)

    def test_brute_count(self):
        self.assertEqual(brute_count("digits", 4, 4), 10000)
        self.assertEqual(brute_count("digits", 1, 2), 110)

    def test_brute_order(self):
        gen = brute_candidates("digits", 2, 2)
        self.assertEqual([next(gen) for _ in range(3)], ["00", "01", "02"])

    def test_brute_start_limit_slicing(self):
        import itertools
        expected = []
        for ln in (1, 2):
            expected += ["".join(c) for c in itertools.product("0123456789", repeat=ln)]
        self.assertEqual(list(brute_candidates("digits", 1, 2)), expected)
        self.assertEqual(list(brute_candidates("digits", 1, 2, start=57, limit=20)),
                         expected[57:77])
        self.assertEqual(list(brute_candidates("digits", 8, 8, start=1230, limit=3)),
                         ["00001230", "00001231", "00001232"])
        self.assertEqual(list(brute_candidates("digits", 8, 8, start=99_999_999, limit=5)),
                         ["99999999"])
        with self.assertRaises(ValueError):
            list(brute_candidates("digits", 8, 8, start=-1))
        with self.assertRaises(ValueError):
            list(brute_candidates("digits", 8, 8, limit=0))


class TestEngine(unittest.TestCase):
    def test_wordlist_with_rule_finds(self):
        targets = demo_targets()
        job = CrackJob(
            "t1", targets,
            lambda: candidates_from_words(iter(["wrongpass", "hunter", "x"]),
                                          ["identity", "append123"]))
        job.start()
        job._thread.join(timeout=30)
        self.assertEqual(job.status, "found")
        self.assertEqual(job.result.password, "hunter123")
        self.assertLessEqual(job.tried, 4)

    def test_exhausted(self):
        job = CrackJob("t2", [pmkid_target()],
                       lambda: iter(["password1", "password2"]))
        job.start()
        job._thread.join(timeout=30)
        self.assertEqual(job.status, "exhausted")
        self.assertFalse(job.result.found)

    def test_short_password_never_matches(self):
        # WPA PSKs are 8-63 chars; even a "matching" 5-char PMK is rejected.
        t = pmkid_target(b"short", b"TestNet")
        self.assertIsNone(check_candidate(b"short", group_targets([t])))

    def test_brute_digits_early_hit(self):
        t = pmkid_target(b"00000001", b"TestNet")
        job = CrackJob("t3", [t], lambda: brute_candidates("digits", 8, 8),
                       total=brute_count("digits", 8, 8))
        job.start()
        job._thread.join(timeout=30)
        self.assertEqual(job.status, "found")
        self.assertEqual(job.result.password, "00000001")
        self.assertEqual(job.current, "00000001")
        self.assertEqual(job.to_dict()["current"], "00000001")

    def test_brute_chunk_and_resume(self):
        # chunk 1: first 50 candidates of digits/8 - miss, resume at offset 50
        t = pmkid_target(b"00000100", b"TestNet")
        job = CrackJob("chunk1", [t],
                       lambda: brute_candidates("digits", 8, 8, start=0, limit=50),
                       total=50, start_offset=0, full_total=100_000_000)
        job.start(); job._thread.join(timeout=30)
        self.assertEqual(job.status, "exhausted")
        d = job.to_dict()
        self.assertEqual((d["start_offset"], d["next_offset"], d["full_total"]), (0, 50, 100_000_000))
        self.assertTrue(any("chunk complete" in line for line in d["log"]), d["log"])
        # chunk 2: resume at 50 - finds index 100 ("00000100") after 51 tries
        job2 = CrackJob("chunk2", [t],
                        lambda: brute_candidates("digits", 8, 8, start=50, limit=100),
                        total=100, start_offset=50, full_total=100_000_000)
        job2.start(); job2._thread.join(timeout=30)
        self.assertEqual(job2.status, "found")
        self.assertEqual(job2.result.password, "00000100")
        self.assertEqual(job2.tried, 51)
        self.assertEqual(job2.to_dict()["next_offset"], 101)

    def test_grouping_same_essid(self):
        # PMKID + EAPOL for the same ESSID in one grouped pass
        grouped = group_targets(demo_targets())
        self.assertEqual(len(grouped[(b"TestNet", False)]), 2)
        self.assertIsNotNone(check_candidate("hunter123", grouped))

    def test_raw_pmk_mode_22001(self):
        # candidate is the PMK itself (64 hex), no PBKDF2/ESSID derivation
        raw_pmk = bytes(range(32))
        t = Target(kind="pmkid", essid=b"", mac_ap=AP, mac_sta=STA,
                   pmkid=pmkid_for(raw_pmk, AP, STA), raw_pmk=True)
        grouped = group_targets([t])
        self.assertIsNotNone(check_candidate(raw_pmk.hex(), grouped))
        self.assertIsNone(check_candidate("hunter123", grouped))
        self.assertIsNone(check_candidate("00" * 32, grouped))

    def test_cli_brute_rejects_short_and_raw_pmk(self):
        # Regression: <8-char brute runs used to silently "try" millions of
        # candidates/sec while testing none of them; raw-PMK brute can never
        # reach a 64-hex candidate. Both must now fail fast with exit 2.
        import os
        from brutecracker.cli import main
        demo = os.path.join(os.path.dirname(__file__), "..", "examples", "demo.22000")
        demo = os.path.normpath(demo)
        self.assertEqual(main(["brute", demo, "--charset", "digits",
                               "--min", "6", "--max", "6"]), 2)
        self.assertEqual(main(["brute", demo, "--charset", "digits",
                               "--min", "8", "--max", "8", "--raw-pmk"]), 2)

    def test_cli_brute_chunks(self):
        import os, tempfile
        from brutecracker.cli import main
        path = None
        try:
            with tempfile.NamedTemporaryFile("w", suffix=".22000", delete=False) as fh:
                fh.write(pmkid_target(b"00000042", b"TestNet").to_22000() + "\n")
                path = fh.name
            base = ["brute", path, "--charset", "digits", "--min", "8", "--max", "8"]
            self.assertEqual(main(base + ["--start", "40", "--limit", "2"]), 1)   # miss chunk
            self.assertEqual(main(base + ["--start", "42", "--limit", "10"]), 0)  # resume -> found
            self.assertEqual(main(base + ["--start", "100000000", "--limit", "10"]), 2)  # beyond space
        finally:
            if path and os.path.exists(path):
                os.unlink(path)

    def test_benchmark(self):
        b = benchmark(0.5)
        self.assertGreater(b["candidates_per_second"], 0)


if __name__ == "__main__":
    unittest.main()
