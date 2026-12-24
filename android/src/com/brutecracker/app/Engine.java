package com.brutecracker.app;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.HashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/** Cracking engine (mirror of engine.py): grouped PBKDF2 + chunked jobs. */
public final class Engine {
    private Engine() {}

    public static final int MIN_PSK_LEN = 8;
    public static final int MAX_PSK_LEN = 63;

    public static Map<String, List<Target>> groupTargets(List<Target> targets) {
        Map<String, List<Target>> grouped = new HashMap<String, List<Target>>();
        for (Target t : targets) {
            String key = "pmk".equals(t.kind) ? "" : Hex.toHex(t.essid) + "|" + (t.rawPmk ? "1" : "0");
            List<Target> list = grouped.get(key);
            if (list == null) {
                list = new ArrayList<Target>();
                grouped.put(key, list);
            }
            list.add(t);
        }
        return grouped;
    }

    public static Target checkCandidate(String pw, Map<String, List<Target>> grouped) {
        byte[] pwBytes = pw.getBytes(StandardCharsets.UTF_8);
        byte[] candPmk = null;
        if (pwBytes.length == 64) {
            try {
                candPmk = Hex.fromHex(new String(pwBytes, StandardCharsets.US_ASCII));
            } catch (IllegalArgumentException e) {
                candPmk = null;
            }
        }
        List<Target> pmkKind = grouped.get("");
        if (pmkKind != null) {
            for (Target t : pmkKind) {
                if (candPmk != null && MessageDigest.isEqual(candPmk, t.pmkHex)) return t;
            }
        }
        for (Map.Entry<String, List<Target>> entry : grouped.entrySet()) {
            String key = entry.getKey();
            if (key.isEmpty()) continue;
            boolean rawPmk = key.endsWith("|1");
            List<Target> targets = entry.getValue();
            byte[] pmk;
            if (rawPmk) {
                if (candPmk == null) continue;
                pmk = candPmk;
            } else {
                if (pwBytes.length < MIN_PSK_LEN || pwBytes.length > MAX_PSK_LEN) continue;
                pmk = Crypto.derivePmk(pwBytes, targets.get(0).essid);
            }
            for (Target t : targets) {
                if ("pmkid".equals(t.kind)) {
                    if (Crypto.verifyPmkid(pmk, t.pmkid, t.macAp, t.macSta)) return t;
                } else if ("eapol".equals(t.kind)) {
                    if (Crypto.verifyEapol(pmk, t.macAp, t.macSta, t.anonce, t.eapol, t.mic, t.keyver)) {
                        return t;
                    }
                }
            }
        }
        return null;
    }

    public static class BenchmarkResult {
        public double candidatesPerSecond;
        public long tried;
        public double seconds;
    }

    public static BenchmarkResult benchmark(double seconds) {
        byte[] pmkid = new byte[16];
        java.util.Arrays.fill(pmkid, (byte) 0x11);
        byte[] macAp = Hex.fromHex("001122334455");
        byte[] macSta = Hex.fromHex("66778899aabb");
        byte[] essid = "benchmark".getBytes(StandardCharsets.UTF_8);
        long tried = 0;
        long start = System.nanoTime();
        double limitNanos = seconds * 1_000_000_000.0;
        while ((System.nanoTime() - start) < limitNanos) {
            byte[] pmk = Crypto.derivePmk("benchmark-password".getBytes(StandardCharsets.UTF_8), essid);
            Crypto.verifyPmkid(pmk, pmkid, macAp, macSta);
            tried++;
        }
        double elapsed = (System.nanoTime() - start) / 1_000_000_000.0;
        BenchmarkResult r = new BenchmarkResult();
        r.tried = tried;
        r.seconds = elapsed;
        r.candidatesPerSecond = elapsed > 0 ? tried / elapsed : 0;
        return r;
    }

    public static class CrackJob {
        public final String id;
        public final List<Target> targets;
        public final long total;        // candidates in THIS run/slice, -1 = unknown
        public final long startOffset;
        public final long fullTotal;    // -1 = unknown
        public final String label;
        private final CandidateFactory factory;

        public volatile String status = "queued"; // queued|running|found|exhausted|stopped|error
        public volatile long tried = 0;
        public volatile String current = null;
        public volatile String error = null;
        public volatile boolean found = false;
        public volatile String foundPassword = null;
        public volatile Target foundTarget = null;
        public volatile long startedAtMs = 0;
        public volatile long finishedAtMs = 0;
        public volatile boolean finished = false;
        public final List<String> log = new ArrayList<String>();

        private volatile boolean stopRequested = false;
        private Thread thread = null;

        public CrackJob(String id, List<Target> targets, CandidateFactory factory,
                        long total, String label, long startOffset, long fullTotal) {
            this.id = id;
            this.targets = targets;
            this.factory = factory;
            this.total = total;
            this.label = label;
            this.startOffset = startOffset;
            this.fullTotal = fullTotal;
        }

        public synchronized void start() {
            if (thread != null && thread.isAlive()) return;
            thread = new Thread(new Runnable() {
                public void run() { runLoop(); }
            });
            thread.setName("crack-" + id.substring(0, Math.min(8, id.length())));
            thread.setDaemon(true);
            thread.start();
        }

        public void stop() {
            stopRequested = true;
        }

        private void logLine(String msg) {
            String stamp = new SimpleDateFormat("HH:mm:ss", Locale.US).format(new Date());
            synchronized (log) {
                log.add("[" + stamp + "] " + msg);
                while (log.size() > 200) log.remove(0);
            }
        }

        public List<String> logSnapshot() {
            synchronized (log) {
                return new ArrayList<String>(log);
            }
        }

        private void runLoop() {
            status = "running";
            startedAtMs = System.currentTimeMillis();
            StringBuilder sb = new StringBuilder();
            sb.append("started: ").append(targets.size()).append(" target(s)");
            if (total > 0) sb.append(", ").append(total).append(" candidates in this run");
            if (startOffset > 0) sb.append(", resuming at offset ").append(startOffset);
            if (fullTotal > 0 && total != fullTotal) sb.append(" (full space: ").append(fullTotal).append(")");
            logLine(sb.toString());
            Map<String, List<Target>> grouped = groupTargets(targets);
            try {
                Iterator<String> it = factory.create();
                while (it.hasNext()) {
                    if (stopRequested) {
                        status = "stopped";
                        break;
                    }
                    String cand = it.next();
                    tried++;
                    current = cand;
                    Target hit = checkCandidate(cand, grouped);
                    if (hit != null) {
                        found = true;
                        foundPassword = cand;
                        foundTarget = hit;
                        status = "found";
                        String ess = hit.essidStr();
                        if (ess == null || ess.isEmpty()) ess = Hex.toHex(hit.macAp);
                        logLine("FOUND '" + cand + "' for " + ess + " (" + hit.kind
                                + ") after " + tried + " candidates");
                        break;
                    }
                }
            } catch (RuntimeException e) {
                status = "error";
                error = e.getClass().getSimpleName() + ": " + e.getMessage();
                logLine("error: " + error);
            } finally {
                if ("running".equals(status)) {
                    status = "exhausted";
                    long nxt = startOffset + tried;
                    if (fullTotal > 0 && nxt < fullTotal) {
                        logLine("chunk complete (" + tried + " candidates, not found); "
                                + "resume at offset " + nxt + " (--start " + nxt + ")");
                    } else {
                        logLine("search space exhausted (" + tried + " candidates, not found)");
                    }
                }
                finishedAtMs = System.currentTimeMillis();
                finished = true;
            }
        }

        public double elapsedSeconds() {
            if (startedAtMs == 0) return 0;
            long end = finishedAtMs > 0 ? finishedAtMs : System.currentTimeMillis();
            return (end - startedAtMs) / 1000.0;
        }

        public double rate() {
            double e = elapsedSeconds();
            return e > 0 ? tried / e : 0;
        }
    }
}
