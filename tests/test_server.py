import json
import threading
import unittest
import urllib.request
from http.server import ThreadingHTTPServer

from brutecracker.crypto import derive_pmk, pmkid_for
from brutecracker.models import Target
from brutecracker.server import Handler
from examples.make_demo import demo_targets


class TestServer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.port = cls.srv.server_address[1]
        cls.thread = threading.Thread(target=cls.srv.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def _post(self, path, obj):
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}{path}",
            data=json.dumps(obj).encode(),
            headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req, timeout=30) as r:
            return json.loads(r.read())

    def _get(self, path):
        with urllib.request.urlopen(f"http://127.0.0.1:{self.port}{path}", timeout=30) as r:
            return json.loads(r.read())

    def test_health_and_ui(self):
        h = self._get("/api/health")
        self.assertTrue(h["ok"])
        self.assertIn("append_digits", h["rules"])
        with urllib.request.urlopen(f"http://127.0.0.1:{self.port}/", timeout=10) as r:
            self.assertIn(b"BruteCracker", r.read())

    def test_inspect_then_crack_job(self):
        text = "\n".join(t.to_22000() for t in demo_targets())
        insp = self._post("/api/inspect", {"text": text})
        self.assertEqual(insp["count"], 2)
        self.assertTrue(insp["targets"][0]["line22000"].startswith("WPA*01*"))

        job = self._post("/api/crack", {
            "hash": {"text": text},
            "mode": "wordlist",
            "words": ["password", "hunter"],
            "rules": ["identity", "append123"],
        })
        import time
        for _ in range(100):
            time.sleep(0.1)
            d = self._get(f"/api/jobs/{job['id']}")
            if d["status"] in ("found", "exhausted", "error"):
                break
        self.assertEqual(d["status"], "found", d)
        self.assertEqual(d["result"]["password"], "hunter123")

    def _crack_error(self, payload):
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self._post("/api/crack", payload)
        body = json.loads(ctx.exception.read().decode())
        return ctx.exception.code, body.get("error", "")

    def test_brute_short_is_400(self):
        # Regression: min_len<8 used to start a job that "tried" millions of
        # candidates/sec while the engine skipped every one of them.
        text = demo_targets()[0].to_22000()
        code, err = self._crack_error({
            "hash": {"text": text}, "mode": "brute",
            "charset": "digits", "min_len": 6, "max_len": 6})
        self.assertEqual(code, 400)
        self.assertIn("8-63", err)

    def test_brute_raw_pmk_is_400(self):
        text = demo_targets()[0].to_22000()
        code, err = self._crack_error({
            "hash": {"text": text, "raw_pmk": True}, "mode": "brute",
            "charset": "digits", "min_len": 8, "max_len": 8})
        self.assertEqual(code, 400)
        self.assertIn("raw PMK", err)

    def test_brute_finds_early_digits(self):
        ap, sta = bytes.fromhex("001318aabbcc"), bytes.fromhex("3825d3a5f624")
        pmk = derive_pmk(b"00000042", b"TestNet")
        line = Target(kind="pmkid", essid=b"TestNet", mac_ap=ap, mac_sta=sta,
                      pmkid=pmkid_for(pmk, ap, sta)).to_22000()
        import time
        job = self._post("/api/crack", {
            "hash": {"text": line}, "mode": "brute",
            "charset": "digits", "min_len": 8, "max_len": 8})
        self.assertEqual(job["total"], 100_000_000)
        for _ in range(100):
            time.sleep(0.1)
            d = self._get(f"/api/jobs/{job['id']}")
            if d["status"] in ("found", "exhausted", "error"):
                break
        self.assertEqual(d["status"], "found", d)
        self.assertEqual(d["result"]["password"], "00000042")
        self.assertEqual(d["current"], "00000042")

    def _digits_line(self, password=b"00000042"):
        ap, sta = bytes.fromhex("001318aabbcc"), bytes.fromhex("3825d3a5f624")
        pmk = derive_pmk(password, b"TestNet")
        return Target(kind="pmkid", essid=b"TestNet", mac_ap=ap, mac_sta=sta,
                      pmkid=pmkid_for(pmk, ap, sta)).to_22000()

    def _poll(self, job_id):
        import time
        d = {}
        for _ in range(200):
            time.sleep(0.05)
            d = self._get(f"/api/jobs/{job_id}")
            if d["status"] in ("found", "exhausted", "stopped", "error"):
                break
        return d

    def test_brute_chunk_start_limit(self):
        # candidates #40..#49 only: "00000042" is the 3rd in this chunk
        job = self._post("/api/crack", {
            "hash": {"text": self._digits_line()}, "mode": "brute",
            "charset": "digits", "min_len": 8, "max_len": 8,
            "start": 40, "limit": 10})
        self.assertEqual(job["total"], 10)
        self.assertEqual(job["full_total"], 100_000_000)
        self.assertEqual(job["start_offset"], 40)
        d = self._poll(job["id"])
        self.assertEqual(d["status"], "found", d)
        self.assertEqual(d["result"]["password"], "00000042")
        self.assertEqual(d["tried"], 3)
        self.assertEqual(d["next_offset"], 43)

    def test_brute_chunk_complete_fields(self):
        # a 2-candidate chunk that misses reports where to resume from
        job = self._post("/api/crack", {
            "hash": {"text": self._digits_line()}, "mode": "brute",
            "charset": "digits", "min_len": 8, "max_len": 8,
            "start": 0, "limit": 2})
        d = self._poll(job["id"])
        self.assertEqual(d["status"], "exhausted", d)
        self.assertEqual((d["start_offset"], d["next_offset"], d["full_total"]),
                         (0, 2, 100_000_000))
        self.assertTrue(any("chunk complete" in line for line in d["log"]), d["log"])

    def test_brute_start_beyond_space_is_400(self):
        code, err = self._crack_error({
            "hash": {"text": self._digits_line()}, "mode": "brute",
            "charset": "digits", "min_len": 8, "max_len": 8,
            "start": 100_000_000, "limit": 10})
        self.assertEqual(code, 400)
        self.assertIn("beyond", err)

    def test_inspect_bad_input_is_400(self):
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self._post("/api/inspect", {"text": "hello world"})
        self.assertEqual(ctx.exception.code, 400)


    def test_crack_target_index_selects_one(self):
        text = "\n".join(t.to_22000() for t in demo_targets())
        job = self._post("/api/crack", {
            "hash": {"text": text}, "mode": "wordlist",
            "words": ["hunter"], "rules": ["identity", "append123"], "target_index": 1})
        import time
        d = {}
        for _ in range(100):
            time.sleep(0.1)
            d = self._get(f"/api/jobs/{job['id']}")
            if d["status"] in ("found", "exhausted", "error", "stopped"):
                break
        self.assertEqual(d["status"], "found")
        self.assertEqual(len(d["targets"]), 1)
        self.assertEqual(d["result"]["password"], "hunter123")

    def test_crack_target_index_out_of_range_is_400(self):
        import urllib.error
        text = "\n".join(t.to_22000() for t in demo_targets())
        with self.assertRaises(urllib.error.HTTPError) as cm:
            self._post("/api/crack", {
                "hash": {"text": text}, "mode": "wordlist",
                "words": ["hunter"], "rules": ["identity"], "target_index": 99})
        self.assertEqual(cm.exception.code, 400)


if __name__ == "__main__":
    unittest.main()
