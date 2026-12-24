"""Core data model for a captured WPA target (PMKID or EAPOL handshake)."""
from __future__ import annotations

from dataclasses import dataclass, field


def mac_str(b: bytes) -> str:
    return ":".join(f"{x:02x}" for x in b)


def mac_hex(b: bytes) -> str:
    return b.hex()


@dataclass
class Target:
    """One crackable target.

    kind == "pmkid":  verify via PMKID = HMAC-SHA1-128(PMK, "PMK Name"||AP||STA)
    kind == "eapol":  verify via the EAPOL-Key MIC in `eapol` (MIC field zeroed
                      on storage in `mic`, the frame itself keeps zero there too
                      in our normalised form).
    kind == "pmk":    raw PMK hex (hashcat 22001) — candidate is the PMK itself,
                      checked directly without PBKDF2. Handled by the engine.
    """

    kind: str  # "pmkid" | "eapol" | "pmk"
    essid: bytes = b""
    mac_ap: bytes = b""
    mac_sta: bytes = b""
    pmkid: bytes = b""          # 16 bytes, pmkid kind
    pmk_hex: bytes = b""        # raw PMK bytes, pmk kind
    mic: bytes = b""            # 16 bytes, eapol kind
    anonce: bytes = b""         # external nonce (the *other* party's nonce)
    eapol: bytes = b""          # EAPOL-Key frame, MIC zeroed
    message_pair: int = 0
    source: str = ""            # human readable origin, e.g. "line 3 (22000)"
    keyver: int = 2             # 1 = WPA/TKIP (MD5 MIC), 2 = WPA2 (SHA1 MIC)
    raw_pmk: bool = False       # 22001: candidates are PMKs (64 hex), skip PBKDF2
    notes: list = field(default_factory=list)

    @property
    def essid_str(self) -> str:
        try:
            return self.essid.decode("utf-8")
        except UnicodeDecodeError:
            return self.essid.hex()

    def to_dict(self) -> dict:
        d = {
            "kind": self.kind,
            "essid": self.essid_str,
            "essid_hex": self.essid.hex(),
            "mac_ap": mac_str(self.mac_ap) if self.mac_ap else "",
            "mac_sta": mac_str(self.mac_sta) if self.mac_sta else "",
            "pmkid": self.pmkid.hex() if self.pmkid else "",
            "mic": self.mic.hex() if self.mic else "",
            "anonce": self.anonce.hex() if self.anonce else "",
            "eapol_len": len(self.eapol),
            "message_pair": f"{self.message_pair:02x}",
            "keyver": self.keyver,
            "raw_pmk": self.raw_pmk,
            "source": self.source,
            "notes": list(self.notes),
        }
        try:
            d["line22000"] = self.to_22000()
        except Exception:
            d["line22000"] = ""
        return d

    def to_22000(self) -> str:
        """Serialise back to a hashcat mode-22000 line (22001 for raw PMK)."""
        if self.kind == "pmkid":
            return (
                f"WPA*01*{self.pmkid.hex()}*{self.mac_ap.hex()}*{self.mac_sta.hex()}"
                f"*{self.essid.hex()}***{self.message_pair:02x}"
            )
        if self.kind == "eapol":
            return (
                f"WPA*02*{self.mic.hex()}*{self.mac_ap.hex()}*{self.mac_sta.hex()}"
                f"*{self.essid.hex()}*{self.anonce.hex()}*{self.eapol.hex()}"
                f"*{self.message_pair:02x}"
            )
        if self.kind == "pmk":
            # 22001 carries the PMK in the pmkid/mic field
            return (
                f"WPA*01*{self.pmk_hex.hex()}*{self.mac_ap.hex()}*{self.mac_sta.hex()}"
                f"*{self.essid.hex()}***{self.message_pair:02x}"
            )
        raise ValueError(f"unknown kind {self.kind!r}")
