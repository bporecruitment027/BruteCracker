package com.brutecracker.app;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/** Hash-format parsers (mirror of formats.py): 22000/22001, 16800, hccapx. */
public final class Formats {
    private Formats() {}

    public static class FormatError extends RuntimeException {
        public FormatError(String msg) { super(msg); }
    }

    public static class Parsed {
        public final List<Target> targets = new ArrayList<Target>();
        public final List<String> warnings = new ArrayList<String>();
    }

    public static final int HCCAPX_SIZE = 393;

    private static byte[] unhex(String s, String what) {
        try {
            return Hex.fromHex(s == null ? "" : s.trim());
        } catch (IllegalArgumentException e) {
            throw new FormatError("invalid hex in " + what + ": " + abbrev(s));
        }
    }

    private static String abbrev(String s) {
        if (s == null) return "";
        return s.length() > 40 ? s.substring(0, 40) : s;
    }

    private static String[] splitKeep(String line, char sep) {
        List<String> parts = new ArrayList<String>();
        int start = 0;
        for (int i = 0; i <= line.length(); i++) {
            if (i == line.length() || line.charAt(i) == sep) {
                parts.add(line.substring(start, i));
                start = i + 1;
            }
        }
        return parts.toArray(new String[0]);
    }

    public static Target parse22000Line(String line, String source, boolean rawPmk) {
        String[] parts = splitKeep(line.trim(), '*');
        if (parts.length != 9 || !"WPA".equals(parts[0])
                || !("01".equals(parts[1]) || "02".equals(parts[1]))) {
            throw new FormatError("not a mode-22000 line (expected WPA*01|02*... with 9 fields)");
        }
        String typ = parts[1];
        byte[] digest = unhex(parts[2], "pmkid/mic");
        byte[] macAp = unhex(parts[3], "mac_ap");
        byte[] macSta = unhex(parts[4], "mac_sta");
        if (macAp.length != 6 || macSta.length != 6) {
            throw new FormatError("MAC addresses must be 6 bytes (12 hex chars)");
        }
        byte[] essid = unhex(parts[5], "essid");
        int mpInt = 0;
        if (!parts[8].isEmpty()) {
            try {
                mpInt = Integer.parseInt(parts[8], 16);
            } catch (NumberFormatException e) {
                mpInt = 0;
            }
        }
        Target t = new Target();
        t.essid = essid;
        t.macAp = macAp;
        t.macSta = macSta;
        t.messagePair = mpInt;
        t.source = source;
        t.rawPmk = rawPmk;
        if ("01".equals(typ)) {
            if (digest.length == 32) {
                t.kind = "pmk";
                t.pmkHex = digest;
                return t;
            }
            if (digest.length != 16) {
                throw new FormatError("PMKID must be 16 bytes (32 hex chars)");
            }
            if (!parts[6].isEmpty() || !parts[7].isEmpty()) {
                throw new FormatError("PMKID line must have empty nonce/eapol fields");
            }
            t.kind = "pmkid";
            t.pmkid = digest;
            return t;
        }
        // type 02
        if (digest.length != 16) {
            throw new FormatError("MIC must be 16 bytes (32 hex chars)");
        }
        byte[] anonce = unhex(parts[6], "nonce");
        if (anonce.length != 32) {
            throw new FormatError("external nonce must be 32 bytes (64 hex chars)");
        }
        byte[] eapol = unhex(parts[7], "eapol");
        if (eapol.length < 99) {
            throw new FormatError("EAPOL frame too short");
        }
        int declared = (((eapol[2] & 0xFF) << 8) | (eapol[3] & 0xFF)) + 4;
        if (declared > 0 && declared <= eapol.length) {
            eapol = Arrays.copyOf(eapol, declared);
        }
        t.kind = "eapol";
        t.mic = digest;
        t.anonce = anonce;
        t.eapol = Crypto.zeroMic(eapol);
        return t;
    }

    public static Target parse16800Line(String line, String source) {
        String trimmed = line.trim();
        char sep = trimmed.indexOf('*') >= 0 ? '*' : ':';
        String[] parts = splitKeep(trimmed, sep);
        if (parts.length != 4) {
            throw new FormatError("not a mode-16800 line (expected "
                    + "pmkid*mac_ap*mac_sta*essid_hex or the colon-separated form)");
        }
        byte[] pmkid = unhex(parts[0], "pmkid");
        byte[] macAp = unhex(parts[1], "mac_ap");
        byte[] macSta = unhex(parts[2], "mac_sta");
        byte[] essid = unhex(parts[3], "essid");
        if (pmkid.length != 16 || macAp.length != 6 || macSta.length != 6) {
            throw new FormatError("mode-16800 fields have wrong lengths");
        }
        Target t = new Target();
        t.kind = "pmkid";
        t.essid = essid;
        t.macAp = macAp;
        t.macSta = macSta;
        t.pmkid = pmkid;
        t.messagePair = 0x02;
        t.source = source;
        return t;
    }

    public static boolean looksLike22000(String line) {
        return line.trim().startsWith("WPA*0");
    }

    private static String dedupeKey(Target t) {
        return t.kind + "|" + Hex.toHex(t.essid) + "|" + Hex.toHex(t.macAp) + "|"
                + Hex.toHex(t.macSta) + "|" + Hex.toHex(t.pmkid) + "|" + Hex.toHex(t.mic)
                + "|" + Hex.toHex(t.anonce) + "|" + Hex.toHex(t.eapol);
    }

    public static Parsed parseTextHashes(String text, boolean rawPmk) {
        Parsed result = new Parsed();
        Set<String> seen = new HashSet<String>();
        String[] lines = text.split("\n", -1);
        for (int i = 0; i < lines.length; i++) {
            String line = lines[i].trim();
            if (line.isEmpty() || line.startsWith("#")) continue;
            String src = "line " + (i + 1);
            Target t;
            try {
                if (looksLike22000(line)) {
                    t = parse22000Line(line, src, rawPmk);
                } else if (line.indexOf('*') >= 0 && splitKeep(line, '*').length == 4) {
                    t = parse16800Line(line, src);
                    t.rawPmk = rawPmk;
                } else if (countChar(line, ':') == 3 && allHexParts(line)) {
                    t = parse16800Line(line, src);
                    t.rawPmk = rawPmk;
                } else {
                    result.warnings.add(src + ": unrecognised line skipped: " + abbrev(line));
                    continue;
                }
            } catch (FormatError e) {
                result.warnings.add(src + ": " + e.getMessage());
                continue;
            }
            String key = dedupeKey(t);
            if (seen.contains(key)) continue;
            seen.add(key);
            result.targets.add(t);
        }
        return result;
    }

    private static int countChar(String s, char c) {
        int n = 0;
        for (int i = 0; i < s.length(); i++) if (s.charAt(i) == c) n++;
        return n;
    }

    private static boolean allHexParts(String line) {
        String[] parts = splitKeep(line, ':');
        for (String p : parts) if (!Hex.isHex(p)) return false;
        return true;
    }

    public static Parsed parseHccapx(byte[] data, boolean rawPmk) {
        Parsed result = new Parsed();
        if (data.length % HCCAPX_SIZE != 0) {
            result.warnings.add("hccapx size " + data.length + " is not a multiple of "
                    + HCCAPX_SIZE + "; trailing partial record ignored");
        }
        for (int off = 0; off + HCCAPX_SIZE <= data.length; off += HCCAPX_SIZE) {
            if (!(data[off] == 'H' && data[off + 1] == 'C' && data[off + 2] == 'P' && data[off + 3] == 'X')) {
                result.warnings.add("record at " + off + ": bad signature, skipped");
                continue;
            }
            int mp = data[off + 8] & 0xFF;
            int essidLen = data[off + 9] & 0xFF;
            int essidTake = Math.min(essidLen, 32);
            byte[] essid = Arrays.copyOfRange(data, off + 10, off + 10 + essidTake);
            int keyverByte = data[off + 42] & 0xFF;
            byte[] keymic = Arrays.copyOfRange(data, off + 43, off + 59);
            byte[] macAp = Arrays.copyOfRange(data, off + 59, off + 65);
            byte[] anonce = Arrays.copyOfRange(data, off + 65, off + 97);
            byte[] macSta = Arrays.copyOfRange(data, off + 97, off + 103);
            byte[] snonce = Arrays.copyOfRange(data, off + 103, off + 135);
            int eapolLen = (data[off + 135] & 0xFF) | ((data[off + 136] & 0xFF) << 8);
            if (137 + eapolLen > HCCAPX_SIZE) eapolLen = HCCAPX_SIZE - 137;
            byte[] eapol = Arrays.copyOfRange(data, off + 137, off + 137 + Math.max(0, eapolLen));
            if (eapol.length < 99) {
                result.warnings.add("record at " + off + ": EAPOL frame too short, skipped");
                continue;
            }
            byte[] inner = Crypto.frameNonce(eapol);
            byte[] external;
            if (Arrays.equals(inner, anonce) && !Arrays.equals(inner, snonce)) {
                external = snonce;
            } else {
                external = anonce;
            }
            int mpLow = mp & 0x07;
            Target t = new Target();
            t.kind = "eapol";
            t.essid = essid;
            t.macAp = macAp;
            t.macSta = macSta;
            t.mic = keymic;
            t.anonce = external;
            t.eapol = Crypto.zeroMic(eapol);
            t.messagePair = mpLow;
            t.source = "hccapx record @" + off;
            t.keyver = (keyverByte == 1) ? 1 : 2;
            t.rawPmk = rawPmk;
            result.targets.add(t);
        }
        return result;
    }

    public static Parsed detectAndParse(byte[] data, boolean rawPmk) {
        if (data.length >= 4 && data[0] == 'H' && data[1] == 'C' && data[2] == 'P' && data[3] == 'X') {
            return parseHccapx(data, rawPmk);
        }
        if (Pcap.looksLikePcap(data)) {
            return Pcap.parsePcapBytes(data, null, rawPmk);
        }
        String text = new String(data, StandardCharsets.UTF_8);
        int checkLen = Math.min(200, text.length());
        boolean replacement = false;
        for (int i = 0; i < checkLen; i++) {
            if (text.charAt(i) == '�') { replacement = true; break; }
        }
        if (replacement) {
            throw new FormatError("unrecognised binary format; expected a .22000/.16800 text "
                    + "hashfile, a .hccapx file, or a .pcap/.pcapng capture");
        }
        Parsed parsed = parseTextHashes(text, rawPmk);
        if (parsed.targets.isEmpty()) {
            StringBuilder sb = new StringBuilder(
                    "no recognisable WPA hashes found. Supported: hashcat 22000/22001/"
                    + "16800 text lines, .hccapx, .pcap/.pcapng. ");
            for (int i = 0; i < Math.min(3, parsed.warnings.size()); i++) {
                sb.append(parsed.warnings.get(i)).append(' ');
            }
            throw new FormatError(sb.toString().trim());
        }
        return parsed;
    }

    public static List<Target> dedupe(List<Target> targets) {
        List<Target> out = new ArrayList<Target>();
        Set<String> seen = new HashSet<String>();
        for (Target t : targets) {
            String key = dedupeKey(t);
            if (!seen.contains(key)) {
                seen.add(key);
                out.add(t);
            }
        }
        return out;
    }
}
