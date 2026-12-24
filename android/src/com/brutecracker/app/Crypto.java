package com.brutecracker.app;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * WPA/WPA2 primitives (mirror of crypto.py), pure Java.
 * PMK = PBKDF2-HMAC-SHA1(pass, SSID, 4096, 32) implemented manually with
 * Mac("HmacSHA1") so it works on every Android version.
 */
public final class Crypto {
    public static final int MIC_OFFSET = 81;

    private Crypto() {}

    private static byte[] hmac(String algo, byte[] key, byte[] data) {
        try {
            Mac mac = Mac.getInstance(algo);
            mac.init(new SecretKeySpec(key, algo));
            return mac.doFinal(data);
        } catch (Exception e) {
            throw new RuntimeException("HMAC failed: " + e.getMessage(), e);
        }
    }

    public static byte[] pbkdf2HmacSha1(byte[] password, byte[] salt, int iterations, int dkLen) {
        try {
            Mac mac = Mac.getInstance("HmacSHA1");
            mac.init(new SecretKeySpec(password, "HmacSHA1"));
            int hLen = 20;
            int blocks = (dkLen + hLen - 1) / hLen;
            byte[] dk = new byte[dkLen];
            int produced = 0;
            for (int block = 1; block <= blocks; block++) {
                byte[] msg = new byte[salt.length + 4];
                System.arraycopy(salt, 0, msg, 0, salt.length);
                msg[salt.length] = (byte) (block >>> 24);
                msg[salt.length + 1] = (byte) (block >>> 16);
                msg[salt.length + 2] = (byte) (block >>> 8);
                msg[salt.length + 3] = (byte) block;
                byte[] u = mac.doFinal(msg);
                byte[] t = u.clone();
                for (int i = 1; i < iterations; i++) {
                    u = mac.doFinal(u);
                    for (int j = 0; j < t.length; j++) t[j] ^= u[j];
                }
                int take = Math.min(hLen, dkLen - produced);
                System.arraycopy(t, 0, dk, produced, take);
                produced += take;
            }
            return dk;
        } catch (Exception e) {
            throw new RuntimeException("PBKDF2 failed: " + e.getMessage(), e);
        }
    }

    public static byte[] derivePmk(byte[] password, byte[] essid) {
        return pbkdf2HmacSha1(password, essid, 4096, 32);
    }

    public static byte[] derivePmk(String password, String essid) {
        return derivePmk(password.getBytes(StandardCharsets.UTF_8),
                essid.getBytes(StandardCharsets.UTF_8));
    }

    public static byte[] pmkidFor(byte[] pmk, byte[] macAp, byte[] macSta) {
        byte[] label = "PMK Name".getBytes(StandardCharsets.US_ASCII);
        byte[] data = new byte[label.length + macAp.length + macSta.length];
        System.arraycopy(label, 0, data, 0, label.length);
        System.arraycopy(macAp, 0, data, label.length, macAp.length);
        System.arraycopy(macSta, 0, data, label.length + macAp.length, macSta.length);
        return Arrays.copyOf(hmac("HmacSHA1", pmk, data), 16);
    }

    private static byte[] prf(byte[] key, byte[] label, byte[] data, int outLen) {
        byte[] out = new byte[outLen];
        int produced = 0;
        int counter = 0;
        while (produced < outLen) {
            byte[] msg = new byte[label.length + 1 + data.length + 1];
            System.arraycopy(label, 0, msg, 0, label.length);
            msg[label.length] = 0;
            System.arraycopy(data, 0, msg, label.length + 1, data.length);
            msg[msg.length - 1] = (byte) counter;
            byte[] block = hmac("HmacSHA1", key, msg);
            int take = Math.min(block.length, outLen - produced);
            System.arraycopy(block, 0, out, produced, take);
            produced += take;
            counter++;
        }
        return out;
    }

    public static byte[] derivePtk(byte[] pmk, byte[] macAp, byte[] macSta,
                                   byte[] anonce, byte[] snonce) {
        byte[] loMac = Hex.compareUnsigned(macAp, macSta) <= 0 ? macAp : macSta;
        byte[] hiMac = Hex.compareUnsigned(macAp, macSta) <= 0 ? macSta : macAp;
        byte[] loNonce = Hex.compareUnsigned(anonce, snonce) <= 0 ? anonce : snonce;
        byte[] hiNonce = Hex.compareUnsigned(anonce, snonce) <= 0 ? snonce : anonce;
        byte[] data = new byte[loMac.length + hiMac.length + loNonce.length + hiNonce.length];
        int off = 0;
        System.arraycopy(loMac, 0, data, off, loMac.length); off += loMac.length;
        System.arraycopy(hiMac, 0, data, off, hiMac.length); off += hiMac.length;
        System.arraycopy(loNonce, 0, data, off, loNonce.length); off += loNonce.length;
        System.arraycopy(hiNonce, 0, data, off, hiNonce.length);
        return prf(pmk, "Pairwise key expansion".getBytes(StandardCharsets.US_ASCII), data, 64);
    }

    public static int keyInfo(byte[] frame) {
        if (frame.length < 99) throw new IllegalArgumentException("EAPOL-Key frame too short");
        return ((frame[5] & 0xFF) << 8) | (frame[6] & 0xFF);
    }

    public static int keyInfoVersion(byte[] frame) {
        return keyInfo(frame) & 0x7;
    }

    /** 1..4 for 4-way handshake message, 0 if unrecognisable. */
    public static int classifyMessage(byte[] frame) {
        int ki;
        try {
            ki = keyInfo(frame);
        } catch (IllegalArgumentException e) {
            return 0;
        }
        boolean pairwise = (ki & 0x08) != 0;
        boolean install = (ki & 0x40) != 0;
        boolean ack = (ki & 0x80) != 0;
        boolean mic = (ki & 0x100) != 0;
        boolean secure = (ki & 0x200) != 0;
        if (!pairwise) return 0;
        if (ack && install) return 3;
        if (ack && !mic) return 1;
        if (!ack && mic && secure) return 4;
        if (!ack && mic && !secure) return 2;
        if (ack && mic && !install) return 3;
        return 0;
    }

    public static byte[] zeroMic(byte[] frame) {
        byte[] copy = frame.clone();
        if (copy.length >= MIC_OFFSET + 16) {
            Arrays.fill(copy, MIC_OFFSET, MIC_OFFSET + 16, (byte) 0);
        }
        return copy;
    }

    public static byte[] frameNonce(byte[] frame) {
        return Arrays.copyOfRange(frame, 17, 49);
    }

    public static byte[] frameMic(byte[] frame) {
        return Arrays.copyOfRange(frame, MIC_OFFSET, MIC_OFFSET + 16);
    }

    public static byte[] computeMic(byte[] ptk, byte[] eapolZeroed, int keyver) {
        byte[] kck = Arrays.copyOf(ptk, 16);
        if (keyver == 1) {
            return Arrays.copyOf(hmac("HmacMD5", kck, eapolZeroed), 16);
        }
        return Arrays.copyOf(hmac("HmacSHA1", kck, eapolZeroed), 16);
    }

    public static boolean verifyPmkid(byte[] pmk, byte[] pmkid, byte[] macAp, byte[] macSta) {
        return MessageDigest.isEqual(pmkidFor(pmk, macAp, macSta), pmkid);
    }

    public static boolean verifyEapol(byte[] pmk, byte[] macAp, byte[] macSta,
                                      byte[] externalNonce, byte[] eapolFrame, byte[] mic,
                                      int keyver) {
        byte[] inner = frameNonce(eapolFrame);
        int kv = keyver;
        if (kv == 0) {
            int ver;
            try {
                ver = keyInfoVersion(eapolFrame);
            } catch (IllegalArgumentException e) {
                ver = 2;
            }
            kv = (ver == 1) ? 1 : 2;
        }
        byte[] ptk = derivePtk(pmk, macAp, macSta, externalNonce, inner);
        byte[] calc = computeMic(ptk, zeroMic(eapolFrame), kv);
        return MessageDigest.isEqual(calc, mic);
    }

    /** Build a synthetic EAPOL-Key frame (demos/tests parity with crypto.py). */
    public static byte[] makeEapolFrame(int msg, byte[] nonce, byte[] mic, long replay,
                                        byte[] keyData, int keyver) {
        int ki;
        if (msg == 1) ki = 0x0080;
        else if (msg == 2) ki = 0x0100;
        else if (msg == 3) ki = 0x13C0;
        else if (msg == 4) ki = 0x0300;
        else throw new IllegalArgumentException("msg must be 1..4");
        ki |= 0x08 | keyver;
        int bodyLen = 95 + keyData.length;
        byte[] frame = new byte[4 + 1 + 2 + 2 + 8 + 32 + 16 + 8 + 8 + 16 + 2 + keyData.length];
        frame[0] = 2;
        frame[1] = 3;
        frame[2] = (byte) (bodyLen >>> 8);
        frame[3] = (byte) bodyLen;
        frame[4] = (byte) (keyver == 2 ? 2 : 0xFE);
        frame[5] = (byte) (ki >>> 8);
        frame[6] = (byte) ki;
        frame[7] = 0;
        frame[8] = 16;
        for (int i = 0; i < 8; i++) {
            frame[9 + i] = (byte) (replay >>> (56 - 8 * i));
        }
        System.arraycopy(nonce, 0, frame, 17, 32);
        if (mic != null) System.arraycopy(mic, 0, frame, MIC_OFFSET, 16);
        int kdOff = MIC_OFFSET + 16;
        frame[kdOff] = (byte) (keyData.length >>> 8);
        frame[kdOff + 1] = (byte) keyData.length;
        System.arraycopy(keyData, 0, frame, kdOff + 2, keyData.length);
        return frame;
    }

    public static byte[] signEapolFrame(byte[] pmk, byte[] macAp, byte[] macSta,
                                        byte[] anonce, byte[] snonce, byte[] frame,
                                        boolean fromAp, int keyver) {
        byte[] external = fromAp ? snonce : anonce;
        byte[] ptk = derivePtk(pmk, macAp, macSta, anonce, snonce);
        byte[] mic = computeMic(ptk, zeroMic(frame), keyver);
        byte[] signed = frame.clone();
        System.arraycopy(mic, 0, signed, MIC_OFFSET, 16);
        return signed;
    }
}
