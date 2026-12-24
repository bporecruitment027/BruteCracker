package com.brutecracker.app;

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/** One crackable target: a PMKID or an EAPOL handshake (mirror of models.py). */
public class Target {
    public String kind;                 // "pmkid" | "eapol" | "pmk"
    public byte[] essid = new byte[0];
    public byte[] macAp = new byte[0];
    public byte[] macSta = new byte[0];
    public byte[] pmkid = new byte[0];  // 16 bytes (pmkid)
    public byte[] pmkHex = new byte[0]; // raw PMK bytes (pmk)
    public byte[] mic = new byte[0];    // 16 bytes (eapol)
    public byte[] anonce = new byte[0]; // external nonce (eapol)
    public byte[] eapol = new byte[0];  // EAPOL-Key frame, MIC zeroed (eapol)
    public int messagePair = 0;
    public String source = "";
    public int keyver = 2;              // 1 = WPA/MD5 MIC, 2 = WPA2/SHA1 MIC
    public boolean rawPmk = false;      // 22001: candidates are PMKs
    public List<String> notes = new ArrayList<String>();

    public String essidStr() {
        if (essid == null || essid.length == 0) return "";
        CharsetDecoder dec = StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT);
        try {
            CharBuffer cb = dec.decode(ByteBuffer.wrap(essid));
            return cb.toString();
        } catch (CharacterCodingException e) {
            return Hex.toHex(essid);
        }
    }

    public String to22000() {
        if ("pmkid".equals(kind)) {
            return "WPA*01*" + Hex.toHex(pmkid) + "*" + Hex.toHex(macAp) + "*"
                    + Hex.toHex(macSta) + "*" + Hex.toHex(essid) + "***"
                    + String.format("%02x", messagePair);
        }
        if ("eapol".equals(kind)) {
            return "WPA*02*" + Hex.toHex(mic) + "*" + Hex.toHex(macAp) + "*"
                    + Hex.toHex(macSta) + "*" + Hex.toHex(essid) + "*"
                    + Hex.toHex(anonce) + "*" + Hex.toHex(eapol) + "*"
                    + String.format("%02x", messagePair);
        }
        if ("pmk".equals(kind)) {
            return "WPA*01*" + Hex.toHex(pmkHex) + "*" + Hex.toHex(macAp) + "*"
                    + Hex.toHex(macSta) + "*" + Hex.toHex(essid) + "***"
                    + String.format("%02x", messagePair);
        }
        throw new IllegalArgumentException("unknown kind " + kind);
    }
}
