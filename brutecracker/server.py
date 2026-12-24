"""Web UI + JSON API, stdlib only (no pip installs needed).

Run:  python app.py serve          (or: brutecracker serve)
Open: http://127.0.0.1:8765

API
---
GET  /api/health
POST /api/inspect    {text?, file_b64?, filename?, ssid?}        -> targets
POST /api/crack      {hash:{...same...}, mode:"wordlist"|"brute",
                      wordlist_b64?|words?:[], rules:[...],
                      charset, min_len, max_len, start?, limit?}  -> job
GET  /api/jobs/<id>                                            -> job status
POST /api/jobs/<id>/stop
POST /api/benchmark

Files are sent as base64 JSON (not multipart) — simpler and works with any
client. Jobs live in memory; restarting the server forgets them, and no
capture ever leaves the machine running this server.
"""
from __future__ import annotations

import base64
import itertools
import json
import os
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

from . import __version__
from .candidates import (ALL_RULES, CHARSETS, brute_candidates, brute_count,
                         candidates_from_words)
from .engine import CrackJob, benchmark
from .formats import FormatError, detect_and_parse

STATIC_DIR = os.path.join(os.path.dirname(__file__), "..", "static")
JOBS: dict[str, CrackJob] = {}
JOBS_LOCK = threading.Lock()
MAX_BODY = 64 * 1024 * 1024  # 64 MiB uploads (captures can be chunky)


def _decode_payload(payload: dict) -> tuple[list, list]:
    ssid = payload.get("ssid") or None
    raw_pmk = bool(payload.get("raw_pmk"))
    if payload.get("file_b64"):
        data = base64.b64decode(payload["file_b64"])
        targets, warnings = detect_and_parse(data, payload.get("filename", ""), raw_pmk=raw_pmk)
    elif payload.get("text"):
        targets, warnings = detect_and_parse(payload["text"].encode(), "", raw_pmk=raw_pmk)
    else:
        raise FormatError("provide either `text` (hash lines) or `file_b64` (file)")
    if ssid:
        for t in targets:
            if not t.essid:
                t.essid = ssid.encode()
                t.notes = [n for n in t.notes if "ESSID not seen" not in n]
    return targets, warnings


class Handler(BaseHTTPRequestHandler):
    server_version = "BruteCracker/1.0"

    # -- helpers -------------------------------------------------------------
    def _json(self, obj, status=200):
        body = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self):
        ln = int(self.headers.get("Content-Length") or 0)
        if ln > MAX_BODY:
            raise FormatError("upload too large (64 MiB max)")
        raw = self.rfile.read(ln) if ln else b"{}"
        return json.loads(raw.decode() or "{}")

    def log_message(self, fmt, *args):  # keep the console readable
        pass

    # -- routing ---------------------------------------------------------------
    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/api/health":
            return self._json({"ok": True, "version": __version__,
                               "rules": ALL_RULES, "charsets": sorted(CHARSETS)})
        if path.startswith("/api/jobs/"):
            job_id = path.split("/")[3]
            with JOBS_LOCK:
                job = JOBS.get(job_id)
            if not job:
                return self._json({"error": "no such job"}, 404)
            return self._json(job.to_dict())
        if path in ("/", "/index.html"):
            return self._static("index.html", "text/html; charset=utf-8")
        if path == "/style.css":
            return self._static("style.css", "text/css; charset=utf-8")
        if path == "/app.js":
            return self._static("app.js", "application/javascript; charset=utf-8")
        return self._json({"error": "not found"}, 404)

    def do_POST(self):
        path = urlparse(self.path).path
        try:
            if path == "/api/inspect":
                payload = self._read_json()
                targets, warnings = _decode_payload(payload)
                return self._json({"targets": [t.to_dict() for t in targets],
                                   "count": len(targets), "warnings": warnings})
            if path == "/api/crack":
                return self._start_crack()
            if path == "/api/benchmark":
                self._read_json()
                return self._json(benchmark(3.0))
            if path.startswith("/api/jobs/") and path.endswith("/stop"):
                job_id = path.split("/")[3]
                with JOBS_LOCK:
                    job = JOBS.get(job_id)
                if not job:
                    return self._json({"error": "no such job"}, 404)
                job.stop()
                return self._json({"ok": True})
            return self._json({"error": "not found"}, 404)
        except FormatError as e:
            return self._json({"error": str(e)}, 400)
        except Exception as e:  # never leak a stack trace to the browser
            return self._json({"error": f"{type(e).__name__}: {e}"}, 500)

    def _start_crack(self):
        payload = self._read_json()
        targets, warnings = _decode_payload(payload.get("hash") or payload)
        crackable = [t for t in targets if t.essid or t.kind == "pmk" or t.raw_pmk]
        # Optional: crack only the handshake the user picked in the UI
        # (index into the /api/inspect list for the same input).
        ti = payload.get("target_index")
        if ti is not None:
            try:
                ti = int(ti)
            except (TypeError, ValueError):
                raise FormatError("target_index must be an integer")
            if ti < 0 or ti >= len(targets):
                raise FormatError(f"target_index {ti} out of range (0..{len(targets) - 1})")
            sel = targets[ti]
            if not (sel.essid or sel.kind == "pmk" or sel.raw_pmk):
                raise FormatError("selected handshake has no ESSID - supply the SSID to crack it")
            crackable = [sel]
        if not crackable:
            raise FormatError("no crackable targets (a target without an ESSID "
                              "cannot be cracked — supply the SSID)")
        mode = payload.get("mode", "wordlist")
        # Chunking: run only candidates [start, start+limit) of the space,
        # so a huge brute/wordlist run can be done 100k at a time and resumed.
        try:
            start = int(payload.get("start", payload.get("offset", 0)) or 0)
        except (TypeError, ValueError):
            raise FormatError("start offset must be a non-negative integer")
        limit = payload.get("limit")
        try:
            limit = int(limit) if limit not in (None, "", 0) else None
        except (TypeError, ValueError):
            raise FormatError("limit must be a positive integer (or omitted/0 for all remaining)")
        if start < 0:
            raise FormatError("start offset must be >= 0")
        if limit is not None and limit <= 0:
            raise FormatError("limit must be > 0 (or omitted/0 for all remaining)")
        total = None
        full_total = None
        if mode == "wordlist":
            rules = payload.get("rules") or ["identity"]
            bad = [r for r in rules if r not in ALL_RULES]
            if bad:
                raise FormatError(f"unknown rules: {bad}")
            if payload.get("wordlist_b64"):
                wl_bytes = base64.b64decode(payload["wordlist_b64"])
                words = wl_bytes.decode("utf-8", errors="ignore").splitlines()

                def factory(words=words, rules=rules, start=start, limit=limit):
                    stream = candidates_from_words((w for w in words if w), rules)
                    yield from itertools.islice(stream, start,
                                                None if limit is None else start + limit)
            elif payload.get("words"):
                words = list(payload["words"])

                def factory(words=words, rules=rules, start=start, limit=limit):
                    stream = candidates_from_words(words, rules)
                    yield from itertools.islice(stream, start,
                                                None if limit is None else start + limit)
            else:
                raise FormatError("wordlist mode needs `wordlist_b64` or `words`")
        elif mode == "brute":
            charset = payload.get("charset", "lower_digits")
            if charset not in CHARSETS:
                raise FormatError(f"unknown charset {charset!r}")
            mn = int(payload.get("min_len", 8))
            mx = int(payload.get("max_len", 8))
            if mx < mn or mx > 63:
                raise FormatError("need min_len <= max_len <= 63")
            if mn < 8:
                # The checker never tests <8-char candidates (not valid WPA
                # passphrases), so a shorter brute run would silently burn
                # through the space checking nothing. Fail loudly instead.
                raise FormatError(
                    "WPA passphrases are 8-63 characters, so min_len must be "
                    ">= 8 (shorter candidates are never tested).")
            if any(t.raw_pmk for t in crackable):
                raise FormatError(
                    "brute force cannot generate raw PMKs (22001 needs a "
                    "64-hex-char PMK per candidate) - use Wordlist mode "
                    "with a file of PMKs instead.")
            full_total = brute_count(charset, mn, mx)
            if start >= full_total:
                raise FormatError(
                    f"start offset {start:,} is beyond the {full_total:,} "
                    "candidates in this search space - nothing to run")
            total = full_total - start if limit is None else min(limit, full_total - start)

            def factory(charset=charset, mn=mn, mx=mx, start=start, limit=limit):
                yield from brute_candidates(charset, mn, mx, start=start, limit=limit)
        else:
            raise FormatError(f"unknown mode {mode!r}")

        job_id = uuid.uuid4().hex
        job = CrackJob(job_id, crackable, factory, total=total,
                       label=f"{mode} attack on {len(crackable)} target(s)",
                       start_offset=start, full_total=full_total)
        with JOBS_LOCK:
            JOBS[job_id] = job
        job.start()
        d = job.to_dict()
        d["warnings"] = warnings
        return self._json(d, 201)

    def _static(self, name, ctype):
        path = os.path.normpath(os.path.join(STATIC_DIR, name))
        if not os.path.isfile(path):
            return self._json({"error": "static file missing"}, 404)
        with open(path, "rb") as fh:
            body = fh.read()
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def serve(host: str = "127.0.0.1", port: int = 8765):
    srv = ThreadingHTTPServer((host, port), Handler)
    print(f"BruteCracker web UI: http://{host}:{port}")
    print("Authorised pentesting only — only crack captures you are permitted to test.")
    print("Ctrl-C to stop.")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped")
    finally:
        srv.server_close()
