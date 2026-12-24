"""Cracking engine: tries candidates against one or more targets.

Optimisation that matters: PBKDF2 (4096 HMAC-SHA1 rounds) dominates the
cost, and the PMK depends only on (passphrase, SSID). So candidates are
grouped by ESSID — one PBKDF2 per candidate per distinct ESSID, then every
PMKID/EAPOL target for that ESSID is checked cheaply against that PMK.
A file with 50 handshakes for one network costs the same as one.
"""
from __future__ import annotations

import hashlib
import hmac
import threading
import time
from dataclasses import dataclass, field

from .crypto import derive_pmk, verify_eapol, verify_pmkid
from .models import Target

MIN_PSK_LEN = 8    # IEEE 802.11 passphrase rules
MAX_PSK_LEN = 63


def check_candidate(pw, targets_by_essid: dict) -> Target | None:
    """Return the first target cracked by `pw`, or None.

    Groups are keyed by (essid, raw_pmk) — see group_targets(). Normal
    groups PBKDF2-derive the PMK (passphrases must be 8-63 chars); raw-PMK
    groups (mode 22001) take the candidate itself as a 64-hex-char PMK.
    """
    pw_b = pw.encode() if isinstance(pw, str) else pw
    cand_pmk = None
    if len(pw_b) == 64:
        try:
            cand_pmk = bytes.fromhex(pw_b.decode())
        except Exception:
            cand_pmk = None
    # Convenience targets whose hash field is a raw PMK to match directly.
    for t in targets_by_essid.get(None, []):
        if cand_pmk is not None and hmac.compare_digest(cand_pmk, t.pmk_hex):
            return t
    for key, targets in targets_by_essid.items():
        if key is None:
            continue
        essid, raw_pmk = key if isinstance(key, tuple) else (key, False)
        if raw_pmk:
            if cand_pmk is None:
                continue
            pmk = cand_pmk
        else:
            if not (MIN_PSK_LEN <= len(pw_b) <= MAX_PSK_LEN):
                continue
            pmk = derive_pmk(pw_b, essid)
        for t in targets:
            if t.kind == "pmkid":
                if verify_pmkid(pmk, t.pmkid, t.mac_ap, t.mac_sta):
                    return t
            elif t.kind == "eapol":
                if verify_eapol(pmk, t.mac_ap, t.mac_sta, t.anonce, t.eapol,
                                t.mic, keyver=t.keyver):
                    return t
    return None


def group_targets(targets: list[Target]) -> dict:
    """Group by (essid, raw_pmk); kind-targets matching a raw PMK use None."""
    grouped: dict = {}
    for t in targets:
        key = None if t.kind == "pmk" else (t.essid, bool(t.raw_pmk))
        grouped.setdefault(key, []).append(t)
    return grouped


@dataclass
class CrackResult:
    found: bool = False
    password: str | None = None
    target: Target | None = None
    tried: int = 0
    elapsed: float = 0.0
    total: int | None = None     # None = unknown (streamed wordlist)

    @property
    def rate(self) -> float:
        return self.tried / self.elapsed if self.elapsed > 0 else 0.0

    def to_dict(self) -> dict:
        return {
            "found": self.found,
            "password": self.password,
            "target": self.target.to_dict() if self.target else None,
            "tried": self.tried,
            "elapsed": round(self.elapsed, 3),
            "rate": round(self.rate, 1),
            "total": self.total,
        }


class CrackJob:
    """A background cracking job with progress, for the web UI / API."""

    def __init__(self, job_id: str, targets: list[Target], candidate_factory,
                 total: int | None = None, label: str = "",
                 start_offset: int = 0, full_total: int | None = None):
        self.id = job_id
        self.targets = targets
        self._factory = candidate_factory  # callable -> fresh iterator
        self.total = total            # candidates in THIS run/slice (for progress)
        self.start_offset = start_offset
        self.full_total = full_total if full_total is not None else total
        self.label = label
        self.status = "queued"   # queued|running|found|exhausted|stopped|error
        self.result: CrackResult | None = None
        self.tried = 0
        self.started_at: float | None = None
        self.finished_at: float | None = None
        self.error: str | None = None
        self.log: list[str] = []
        self.current: str | None = None   # candidate being tried right now
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    # -- lifecycle -----------------------------------------------------------
    def start(self):
        if self._thread and self._thread.is_alive():
            return
        self._thread = threading.Thread(target=self._run, daemon=True,
                                        name=f"crack-{self.id[:8]}")
        self._thread.start()

    def stop(self):
        self._stop.set()

    def _log(self, msg: str):
        stamp = time.strftime("%H:%M:%S")
        self.log.append(f"[{stamp}] {msg}")
        del self.log[:-200]

    def _run(self):
        self.status = "running"
        self.started_at = time.time()
        msg = f"started: {len(self.targets)} target(s)"
        if self.total:
            msg += f", {self.total:,} candidates in this run"
        if self.start_offset:
            msg += f", resuming at offset {self.start_offset:,}"
        if self.full_total and self.total != self.full_total:
            msg += f" (full space: {self.full_total:,})"
        self._log(msg)
        grouped = group_targets(self.targets)
        result = CrackResult(total=self.total)
        try:
            for cand in self._factory():
                if self._stop.is_set():
                    self.status = "stopped"
                    break
                self.tried += 1
                self.current = cand if isinstance(cand, str) else cand.decode(errors="replace")
                hit = check_candidate(cand, grouped)
                if hit is not None:
                    result.found = True
                    result.password = cand if isinstance(cand, str) else cand.decode(errors="replace")
                    result.target = hit
                    self.status = "found"
                    self._log(f"FOUND {result.password!r} for "
                              f"{hit.essid_str or hit.mac_ap.hex()} ({hit.kind}) "
                              f"after {self.tried} candidates")
                    break
        except Exception as e:  # surfaced to the user, never swallowed silently
            self.status = "error"
            self.error = f"{type(e).__name__}: {e}"
            self._log(f"error: {self.error}")
        finally:
            if self.status == "running":
                self.status = "exhausted"
                nxt = self.start_offset + self.tried
                if self.full_total is not None and nxt < self.full_total:
                    self._log(f"chunk complete ({self.tried} candidates, not found); "
                              f"resume at offset {nxt:,} (--start {nxt})")
                else:
                    self._log(f"search space exhausted ({self.tried} candidates, not found)")
            result.tried = self.tried
            result.elapsed = time.time() - (self.started_at or time.time())
            self.result = result
            self.finished_at = time.time()

    # -- reporting ------------------------------------------------------------
    def to_dict(self) -> dict:
        elapsed = 0.0
        if self.started_at:
            elapsed = (self.finished_at or time.time()) - self.started_at
        rate = self.tried / elapsed if elapsed > 0 else 0.0
        progress = None
        if self.total:
            progress = min(100.0, 100.0 * self.tried / self.total)
        eta = None
        if rate > 0 and self.total:
            eta = max(0.0, (self.total - self.tried) / rate)
        return {
            "id": self.id,
            "label": self.label,
            "status": self.status,
            "tried": self.tried,
            "total": self.total,
            "progress": progress,
            "rate": round(rate, 1),
            "elapsed": round(elapsed, 2),
            "eta_seconds": round(eta, 1) if eta is not None else None,
            "error": self.error,
            "current": self.current,
            "start_offset": self.start_offset,
            "next_offset": self.start_offset + self.tried,
            "full_total": self.full_total,
            "targets": [t.to_dict() for t in self.targets],
            "result": self.result.to_dict() if self.result else None,
            "log": list(self.log),
        }


def benchmark(seconds: float = 3.0, essid: bytes = b"benchmark") -> dict:
    """Measure candidates/second for PBKDF2-PMKID checking on this machine."""
    pmkid = b"\x11" * 16
    mac_ap, mac_sta = b"\x00\x11\x22\x33\x44\x55", b"\x66\x77\x88\x99\xaa\xbb"
    tried = 0
    start = time.time()
    while time.time() - start < seconds:
        pmk = derive_pmk(b"benchmark-password", essid)
        verify_pmkid(pmk, pmkid, mac_ap, mac_sta)
        tried += 1
    elapsed = time.time() - start
    return {"candidates_per_second": round(tried / elapsed, 1) if elapsed else 0,
            "tried": tried, "seconds": round(elapsed, 2),
            "note": "PBKDF2-HMAC-SHA1 x4096 per candidate; rate scales with CPU. "
                    "Use hashcat (GPU) for multi-million-word lists."}
