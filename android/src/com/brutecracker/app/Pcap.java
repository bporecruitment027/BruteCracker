package com.brutecracker.app;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Minimal pcap/pcapng + 802.11/EAPOL/PMKID extraction (mirror of pcap.py).
 * Reads files you hand it only - never captures or transmits anything.
 */
public final class Pcap {
    private Pcap() {}

    private static final int LINKTYPE_ETHERNET = 1;
    private static final int LINKTYPE_RAW_80211 = 105;
    // libpcap LINKTYPE_IEEE802_11_RADIOTAP is 127 on the wire. (119 is the
    // legacy Prism2 monitor format; confusing them made real radiotap
    // captures - airodump-ng .cap, hcxdumptool .pcapng - parse to nothing.)
    private static final int LINKTYPE_RADIOTAP = 127;
    private static final int LINKTYPE_PPI = 192;

    public static boolean looksLikePcap(byte[] data) {
        if (data.length < 4) return false;
        if (data[0] == (byte) 0x0A && data[1] == 0x0D && data[2] == 0x0D && data[3] == 0x0A) {
            return true; // pcapng section header block type (palindromic)
        }
        // classic pcap magics (us/ns, LE/BE byte orders)
        return (data[0] == (byte) 0xD4 && data[1] == (byte) 0xC3 && data[2] == (byte) 0xB2 && data[3] == (byte) 0xA1)
                || (data[0] == (byte) 0xA1 && data[1] == (byte) 0xB2 && data[2] == (byte) 0xC3 && data[3] == (byte) 0xD4)
                || (data[0] == (byte) 0x4D && data[1] == (byte) 0x3C && data[2] == (byte) 0xB2 && data[3] == (byte) 0xA1)
                || (data[0] == (byte) 0xA1 && data[1] == (byte) 0xB2 && data[2] == (byte) 0x3C && data[3] == (byte) 0x4D);
    }

    private static int u16le(byte[] d, int o) { return (d[o] & 0xFF) | ((d[o + 1] & 0xFF) << 8); }
    private static int u16be(byte[] d, int o) { return ((d[o] & 0xFF) << 8) | (d[o + 1] & 0xFF); }
    private static int u16(byte[] d, int o, boolean le) { return le ? u16le(d, o) : u16be(d, o); }
    private static long u32le(byte[] d, int o) {
        return (d[o] & 0xFFL) | ((d[o + 1] & 0xFFL) << 8) | ((d[o + 2] & 0xFFL) << 16) | ((d[o + 3] & 0xFFL) << 24);
    }
    private static long u32be(byte[] d, int o) {
        return ((d[o] & 0xFFL) << 24) | ((d[o + 1] & 0xFFL) << 16) | ((d[o + 2] & 0xFFL) << 8) | (d[o + 3] & 0xFFL);
    }
    private static long u32(byte[] d, int o, boolean le) { return le ? u32le(d, o) : u32be(d, o); }
    private static long u64be(byte[] d, int o) {
        long v = 0;
        for (int i = 0; i < 8; i++) v = (v << 8) | (d[o + i] & 0xFFL);
        return v;
    }

    private static class EapolMsg {
        int num;
        long replay;
        byte[] nonce;
        byte[] mic;
        byte[] frame;
        boolean fromAp;
        byte[] macAp;
        byte[] macSta;
    }

    private static class PmkidRec {
        byte[] macAp;
        byte[] macSta;
        byte[] pmkid;
    }

    private static class Combo {
        EapolMsg msg;
        byte[] external;
        int mp;
    }

    private static class Collector {
        Map<String, byte[]> essidByBssid = new HashMap<String, byte[]>();
        Map<String, List<EapolMsg>> messages = new HashMap<String, List<EapolMsg>>();
        List<PmkidRec> pmkids = new ArrayList<PmkidRec>();
        int frameCount = 0;
        int eapolCount = 0;

        void addEapol(byte[] macAp, byte[] macSta, byte[] frame, boolean fromAp) {
            if (frame.length < 99 || frame[1] != 3) return;
            int declared = u16be(frame, 2) + 4;
            if (declared > 0 && declared <= frame.length) {
                frame = Arrays.copyOf(frame, declared);
            }
            int num = Crypto.classifyMessage(frame);
            if (num == 0) return;
            EapolMsg m = new EapolMsg();
            m.num = num;
            m.replay = u64be(frame, 9);
            m.nonce = Crypto.frameNonce(frame);
            m.mic = Crypto.frameMic(frame);
            m.frame = frame;
            m.fromAp = fromAp;
            m.macAp = macAp;
            m.macSta = macSta;
            eapolCount++;
            String key = Hex.toHex(macAp) + "|" + Hex.toHex(macSta);
            List<EapolMsg> list = messages.get(key);
            if (list == null) {
                list = new ArrayList<EapolMsg>();
                messages.put(key, list);
            }
            list.add(m);
            if (num == 1) extractPmkid(macAp, macSta, frame);
        }

        void extractPmkid(byte[] macAp, byte[] macSta, byte[] frame) {
            byte[] needle = new byte[]{(byte) 0xDD, 0x14, 0x00, 0x0F, (byte) 0xAC, 0x04};
            for (int i = 0; i + 22 <= frame.length; i++) {
                boolean match = true;
                for (int j = 0; j < needle.length; j++) {
                    if (frame[i + j] != needle[j]) { match = false; break; }
                }
                if (match) {
                    PmkidRec r = new PmkidRec();
                    r.macAp = macAp;
                    r.macSta = macSta;
                    r.pmkid = Arrays.copyOfRange(frame, i + 6, i + 22);
                    pmkids.add(r);
                    return;
                }
            }
        }
    }

    private static void handle80211(Collector collector, byte[] frame) {
        if (frame.length < 24) return;
        int fc0 = frame[0] & 0xFF;
        int fc1 = frame[1] & 0xFF;
        int ftype = (fc0 >> 2) & 0x3;
        int subtype = (fc0 >> 4) & 0xF;
        boolean toDs = (fc1 & 0x01) != 0;
        boolean fromDs = (fc1 & 0x02) != 0;
        byte[] addr1 = Arrays.copyOfRange(frame, 4, 10);
        byte[] addr2 = Arrays.copyOfRange(frame, 10, 16);
        byte[] addr3 = Arrays.copyOfRange(frame, 16, 22);

        int hdr = 24;
        if (toDs && fromDs && frame.length >= hdr + 6) hdr += 6;
        if (ftype == 2 && (subtype & 0x8) != 0 && frame.length >= hdr + 2) hdr += 2;
        if (ftype == 2 && (fc1 & 0x80) != 0 && frame.length >= hdr + 4) hdr += 4;

        if (ftype == 0 && (subtype == 5 || subtype == 8)) {
            byte[] bssid = addr3;
            int bodyStart = hdr + 12;
            if (bodyStart > frame.length) return;
            int i = bodyStart;
            while (i + 2 <= frame.length) {
                int tag = frame[i] & 0xFF;
                int ln = frame[i + 1] & 0xFF;
                if (i + 2 + ln > frame.length) break;
                if (tag == 0 && ln > 0 && !collector.essidByBssid.containsKey(Hex.toHex(bssid))) {
                    collector.essidByBssid.put(Hex.toHex(bssid),
                            Arrays.copyOfRange(frame, i + 2, i + 2 + ln));
                }
                i += 2 + ln;
            }
            return;
        }

        if (ftype != 2) return;
        if (frame.length < hdr + 8) return;
        byte[] llc = new byte[]{(byte) 0xAA, (byte) 0xAA, 0x03, 0x00, 0x00, 0x00, (byte) 0x88, (byte) 0x8E};
        for (int j = 0; j < 8; j++) {
            if (frame[hdr + j] != llc[j]) return;
        }
        byte[] macAp;
        byte[] macSta;
        boolean fromAp;
        if (toDs && !fromDs) {
            macAp = addr1; macSta = addr2; fromAp = false;
        } else if (fromDs && !toDs) {
            macAp = addr2; macSta = addr1; fromAp = true;
        } else if (!toDs && !fromDs) {
            macAp = addr3;
            macSta = Arrays.equals(addr2, addr3) ? addr1 : addr2;
            fromAp = Arrays.equals(addr2, addr3);
        } else {
            macAp = addr1; macSta = addr2; fromAp = false;
        }
        collector.addEapol(macAp, macSta, Arrays.copyOfRange(frame, hdr + 8, frame.length), fromAp);
    }

    private static void handleEthernet(Collector collector, byte[] frame) {
        if (frame.length < 14) return;
        int ethertype = u16be(frame, 12);
        int off = 14;
        if (ethertype == 0x8100 && frame.length >= 18) {
            ethertype = u16be(frame, 16);
            off = 18;
        }
        if (ethertype != 0x888E) return;
        byte[] dst = Arrays.copyOfRange(frame, 0, 6);
        byte[] src = Arrays.copyOfRange(frame, 6, 12);
        byte[] payload = Arrays.copyOfRange(frame, off, frame.length);
        boolean ack = false;
        if (payload.length >= 7) {
            ack = (u16be(payload, 5) & 0x80) != 0;
        }
        byte[] macAp = ack ? src : dst;
        byte[] macSta = ack ? dst : src;
        collector.addEapol(macAp, macSta, payload, ack);
    }

    private static void feedPacket(Collector collector, byte[] data, int linktype) {
        collector.frameCount++;
        try {
            if (linktype == LINKTYPE_PPI) {
                if (data.length < 8) return;
                int plen = u16le(data, 2);
                if (plen <= data.length) {
                    handle80211(collector, Arrays.copyOfRange(data, plen, data.length));
                }
            } else if (linktype == LINKTYPE_RADIOTAP) {
                if (data.length < 8) return;
                int rlen = u16le(data, 2);
                if (rlen > data.length) return;
                handle80211(collector, Arrays.copyOfRange(data, rlen, data.length));
            } else if (linktype == LINKTYPE_RAW_80211) {
                handle80211(collector, data);
            } else if (linktype == LINKTYPE_ETHERNET) {
                handleEthernet(collector, data);
            } else {
                handle80211(collector, data);
            }
        } catch (RuntimeException e) {
            // one malformed frame must never sink a whole capture
        }
    }

    private static void parseClassicPcap(byte[] data, Collector collector) {
        if (data.length < 24) throw new IllegalArgumentException("truncated pcap global header");
        boolean le = !(data[0] == (byte) 0xA1 && data[1] == (byte) 0xB2
                && data[2] == (byte) 0xC3 && data[3] == (byte) 0xD4)
                && !(data[0] == (byte) 0xA1 && data[1] == (byte) 0xB2
                && data[2] == (byte) 0x3C && data[3] == (byte) 0x4D);
        // LE magics start D4 C3 (usec) / 4D 3C (nsec); BE magics start A1 B2.
        if (data[0] == (byte) 0xA1) le = false;
        int linktype = (int) u32(data, 20, le);
        int off = 24;
        while (off + 16 <= data.length) {
            long incl = u32(data, off + 8, le);
            off += 16;
            if (incl > data.length - off) break;
            byte[] pkt = Arrays.copyOfRange(data, off, off + (int) incl);
            feedPacket(collector, pkt, linktype);
            off += incl;
        }
    }

    private static void parsePcapng(byte[] data, Collector collector) {
        int off = 0;
        boolean le = true;
        List<Integer> interfaces = new ArrayList<Integer>();
        while (off + 12 <= data.length) {
            if (data[off] == 0x0A && data[off + 1] == 0x0D && data[off + 2] == 0x0D && data[off + 3] == 0x0A) {
                if (off + 16 > data.length) break;
                // A little-endian writer stores 0x1A2B3C4D as 4D 3C 2B 1A.
                if (data[off + 8] == (byte) 0x4D && data[off + 9] == (byte) 0x3C
                        && data[off + 10] == (byte) 0x2B && data[off + 11] == (byte) 0x1A) {
                    le = true;
                } else if (data[off + 8] == (byte) 0x1A && data[off + 9] == (byte) 0x2B
                        && data[off + 10] == (byte) 0x3C && data[off + 11] == (byte) 0x4D) {
                    le = false;
                }
                interfaces.clear();
            }
            long btype = u32(data, off, le);
            long totalLong = u32(data, off + 4, le);
            if (totalLong < 12 || totalLong > Integer.MAX_VALUE) break;
            int total = (int) totalLong;
            if (off + total > data.length + 12) break;
            int bodyStart = off + 8;
            int bodyEnd = Math.min(off + total - 4, data.length);
            if (btype == 1 && bodyEnd - bodyStart >= 8) {
                interfaces.add(u16(data, bodyStart, le));
            } else if (btype == 6 && bodyEnd - bodyStart >= 20) {
                long ifId = u32(data, bodyStart, le);
                long caplen = u32(data, bodyStart + 12, le);
                int start = bodyStart + 20;
                int end = (int) Math.min(start + caplen, data.length);
                if (start <= end) {
                    int lt = (ifId < interfaces.size()) ? interfaces.get((int) ifId) : LINKTYPE_RAW_80211;
                    feedPacket(collector, Arrays.copyOfRange(data, start, end), lt);
                }
            } else if (btype == 3 && bodyEnd - bodyStart >= 4) {
                long caplen = u32(data, bodyStart, le);
                int start = bodyStart + 4;
                int end = (int) Math.min(start + caplen, data.length);
                if (start <= end) {
                    int lt = interfaces.isEmpty() ? LINKTYPE_RAW_80211 : interfaces.get(0);
                    feedPacket(collector, Arrays.copyOfRange(data, start, end), lt);
                }
            }
            off += total;
            if (total % 4 != 0) off += 4 - (total % 4);
        }
    }

    private static EapolMsg findAny(List<EapolMsg> msgs, int num) {
        for (EapolMsg m : msgs) if (m.num == num) return m;
        return null;
    }

    private static EapolMsg findReplay(List<EapolMsg> msgs, int num, long replay) {
        for (EapolMsg m : msgs) if (m.num == num && m.replay == replay) return m;
        return null;
    }

    private static boolean allZero(byte[] b) {
        for (byte x : b) if (x != 0) return false;
        return true;
    }

    private static void addCombo(List<Combo> combos, EapolMsg msg, byte[] external, int mp) {
        Combo c = new Combo();
        c.msg = msg;
        c.external = external;
        c.mp = mp;
        combos.add(c);
    }

    private static List<Combo> pairMessages(List<EapolMsg> msgs) {
        List<Combo> combos = new ArrayList<Combo>();
        EapolMsg m1 = findAny(msgs, 1);
        EapolMsg m2 = findAny(msgs, 2);
        EapolMsg m3 = findAny(msgs, 3);
        EapolMsg m4 = findAny(msgs, 4);
        if (m1 != null && m2 != null && m2.replay == m1.replay) {
            addCombo(combos, m2, m1.nonce, 0x00);
        }
        if (m1 != null && m2 != null && m3 != null
                && findReplay(msgs, 3, m2.replay + 1) != null) {
            addCombo(combos, m2, m3.nonce, 0x02);
        }
        if (m3 != null && m4 != null && m3.replay == m4.replay && m2 != null) {
            addCombo(combos, m3, m2.nonce, 0x03);
        }
        if (m3 != null && m4 != null && m3.replay == m4.replay && !allZero(m4.nonce)) {
            addCombo(combos, m4, m3.nonce, 0x05);
        }
        if (m1 != null && m4 != null && !allZero(m4.nonce) && m2 == null) {
            addCombo(combos, m4, m1.nonce, 0x01);
        }
        return combos;
    }

    public static Formats.Parsed parsePcapBytes(byte[] data, byte[] essidOverride, boolean rawPmk) {
        if (!looksLikePcap(data)) {
            throw new IllegalArgumentException("not a pcap/pcapng file");
        }
        Collector collector = new Collector();
        if (data[0] == 0x0A && data[1] == 0x0D && data[2] == 0x0D && data[3] == 0x0A) {
            parsePcapng(data, collector);
        } else {
            parseClassicPcap(data, collector);
        }

        Formats.Parsed result = new Formats.Parsed();
        List<String> warnings = new ArrayList<String>();

        // PMKID targets (de-duplicated like the Python version)
        java.util.Set<String> seenPmkid = new java.util.HashSet<String>();
        for (PmkidRec rec : collector.pmkids) {
            String key = Hex.toHex(rec.macAp) + "|" + Hex.toHex(rec.macSta) + "|" + Hex.toHex(rec.pmkid);
            if (seenPmkid.contains(key)) continue;
            seenPmkid.add(key);
            Target t = new Target();
            t.kind = "pmkid";
            t.essid = essidOverride != null ? essidOverride
                    : collector.essidByBssid.get(Hex.toHex(rec.macAp));
            if (t.essid == null) t.essid = new byte[0];
            t.macAp = rec.macAp;
            t.macSta = rec.macSta;
            t.pmkid = rec.pmkid;
            t.messagePair = 0x02;
            t.source = "pcap (PMKID from M1)";
            t.rawPmk = rawPmk;
            if (t.essid.length == 0) {
                t.notes.add("ESSID not seen in capture for this BSSID - "
                        + "supply the SSID to crack a PMKID");
            }
            result.targets.add(t);
        }

        List<String> keys = new ArrayList<String>(collector.messages.keySet());
        Collections.sort(keys);
        for (String key : keys) {
            List<EapolMsg> msgs = collector.messages.get(key);
            List<Combo> combos = pairMessages(msgs);
            String[] macParts = key.split("\\|");
            if (combos.isEmpty()) {
                StringBuilder nums = new StringBuilder();
                List<EapolMsg> sorted = new ArrayList<EapolMsg>(msgs);
                Collections.sort(sorted, new java.util.Comparator<EapolMsg>() {
                    public int compare(EapolMsg a, EapolMsg b) { return a.num - b.num; }
                });
                for (int i = 0; i < sorted.size(); i++) {
                    if (i > 0) nums.append(',');
                    nums.append(sorted.get(i).num);
                }
                warnings.add(macParts[0] + " <-> " + macParts[1]
                        + ": captured EAPOL message(s) [" + nums
                        + "] but no crackable pair (need M1+M2, M2+M3 or M3+M4)");
                continue;
            }
            byte[] macAp = msgs.get(0).macAp;
            byte[] macSta = msgs.get(0).macSta;
            for (Combo combo : combos) {
                Target t = new Target();
                t.kind = "eapol";
                byte[] ess = essidOverride != null ? essidOverride
                        : collector.essidByBssid.get(Hex.toHex(macAp));
                t.essid = ess == null ? new byte[0] : ess;
                t.macAp = macAp;
                t.macSta = macSta;
                t.mic = combo.msg.mic;
                t.anonce = combo.external;
                t.eapol = Crypto.zeroMic(combo.msg.frame);
                t.messagePair = combo.mp;
                t.source = "pcap (M" + combo.msg.num + " of pair, mp="
                        + String.format("%02x", combo.mp) + ")";
                t.rawPmk = rawPmk;
                try {
                    t.keyver = (Crypto.keyInfoVersion(combo.msg.frame) == 1) ? 1 : 2;
                } catch (RuntimeException e) {
                    t.keyver = 2;
                }
                if (t.essid.length == 0) {
                    t.notes.add("ESSID not seen in capture for this BSSID - "
                            + "supply the SSID to crack this handshake");
                }
                result.targets.add(t);
            }
        }
        warnings.add(0, "capture: " + collector.frameCount + " frames, "
                + collector.eapolCount + " EAPOL-Key messages, "
                + collector.essidByBssid.size() + " BSSID(s) named");
        result.warnings.addAll(warnings);
        return result;
    }
}
