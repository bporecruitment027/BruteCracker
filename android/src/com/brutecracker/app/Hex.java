package com.brutecracker.app;

/** Hex helpers shared by the pure-Java core (no Android dependencies). */
public final class Hex {
    private Hex() {}

    public static String toHex(byte[] data) {
        if (data == null) return "";
        StringBuilder sb = new StringBuilder(data.length * 2);
        for (byte b : data) {
            sb.append(Character.forDigit((b >> 4) & 0xF, 16));
            sb.append(Character.forDigit(b & 0xF, 16));
        }
        return sb.toString();
    }

    public static byte[] fromHex(String s) {
        if (s == null) throw new IllegalArgumentException("null hex string");
        s = s.trim();
        if ((s.length() % 2) != 0) throw new IllegalArgumentException("odd-length hex string");
        byte[] out = new byte[s.length() / 2];
        for (int i = 0; i < out.length; i++) {
            int hi = Character.digit(s.charAt(i * 2), 16);
            int lo = Character.digit(s.charAt(i * 2 + 1), 16);
            if (hi < 0 || lo < 0) throw new IllegalArgumentException("invalid hex character");
            out[i] = (byte) ((hi << 4) | lo);
        }
        return out;
    }

    public static boolean isHex(String s) {
        if (s == null) return false;
        for (int i = 0; i < s.length(); i++) {
            if (Character.digit(s.charAt(i), 16) < 0) return false;
        }
        return true;
    }

    public static String macStr(byte[] mac) {
        if (mac == null || mac.length == 0) return "";
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < mac.length; i++) {
            if (i > 0) sb.append(':');
            sb.append(Character.forDigit((mac[i] >> 4) & 0xF, 16));
            sb.append(Character.forDigit(mac[i] & 0xF, 16));
        }
        return sb.toString();
    }

    /** Constant-time byte equality (avoids MessageDigest.isEqual, API 26+). */
    public static boolean bytesEqual(byte[] a, byte[] b) {
        if (a == null || b == null) return a == b;
        if (a.length != b.length) return false;
        int diff = 0;
        for (int i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
        return diff == 0;
    }

    /** Unsigned lexicographic comparison (matches Python bytes ordering). */
    public static int compareUnsigned(byte[] a, byte[] b) {
        int n = Math.min(a.length, b.length);
        for (int i = 0; i < n; i++) {
            int av = a[i] & 0xFF;
            int bv = b[i] & 0xFF;
            if (av != bv) return av < bv ? -1 : 1;
        }
        if (a.length == b.length) return 0;
        return a.length < b.length ? -1 : 1;
    }
}
