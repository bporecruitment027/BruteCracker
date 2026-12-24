package com.brutecracker.app;

import android.webkit.JavascriptInterface;

import org.json.JSONArray;
import org.json.JSONObject;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * JavascriptInterface mirroring the Python server's JSON API, so the existing
 * web UI runs offline in the WebView with synchronous bridge calls.
 */
public class Bridge {
    public static final String VERSION = "1.0.0";
    private static final Map<String, Engine.CrackJob> JOBS =
            Collections.synchronizedMap(new HashMap<String, Engine.CrackJob>());

    // Files picked natively (system picker -> bytes read in Java, see
    // MainActivity). JS references them by id ("hash"/"wordlist") instead of
    // pushing megabytes of base64 through the WebView bridge.
    private static volatile byte[] pickedHashData = null;
    private static volatile byte[] pickedWordlistData = null;
    private static volatile String pickedHashName = "";
    private static volatile String pickedWordlistName = "";
    private static volatile String pickedHashError = null;
    private static volatile String pickedWordlistError = null;
    static volatile android.app.Activity hostActivity = null;
    static volatile String pendingPickKind = null;

    static synchronized void setPickedFile(String kind, byte[] data, String name, String error) {
        if ("wordlist".equals(kind)) {
            pickedWordlistData = data;
            pickedWordlistName = name == null ? "" : name;
            pickedWordlistError = error;
        } else {
            pickedHashData = data;
            pickedHashName = name == null ? "" : name;
            pickedHashError = error;
        }
    }

    private static byte[] pickedData(String kind) {
        return "wordlist".equals(kind) ? pickedWordlistData : pickedHashData;
    }

    private static String errorJson(Exception e) {
        try {
            JSONObject o = new JSONObject();
            if (e instanceof Formats.FormatError) {
                o.put("error", e.getMessage());
            } else {
                o.put("error", e.getClass().getSimpleName() + ": " + e.getMessage());
            }
            return o.toString();
        } catch (Exception ignored) {
            return "{\"error\":\"internal error\"}";
        }
    }

    private static Formats.Parsed decodePayload(JSONObject h) throws Exception {
        boolean rawPmk = h.optBoolean("raw_pmk", false);
        Formats.Parsed parsed;
        if (h.has("file_b64") && !h.isNull("file_b64")) {
            byte[] data = android.util.Base64.decode(h.optString("file_b64"), android.util.Base64.DEFAULT);
            parsed = Formats.detectAndParse(data, rawPmk);
        } else if (h.has("file_id") && !h.isNull("file_id")) {
            byte[] data = pickedData(h.optString("file_id", ""));
            if (data == null) {
                throw new Formats.FormatError("no handshake file chosen yet - tap the file box to pick one");
            }
            parsed = Formats.detectAndParse(data, rawPmk);
        } else if (h.has("text") && !h.isNull("text")) {
            parsed = Formats.detectAndParse(h.optString("text").getBytes(StandardCharsets.UTF_8), rawPmk);
        } else {
            throw new Formats.FormatError("provide either `text` (hash lines) or `file_b64`/`file_id` (file)");
        }
        String ssid = h.optString("ssid", "");
        if (!ssid.isEmpty()) {
            byte[] ssidBytes = ssid.getBytes(StandardCharsets.UTF_8);
            for (Target t : parsed.targets) {
                if (t.essid == null || t.essid.length == 0) {
                    t.essid = ssidBytes;
                    List<String> kept = new ArrayList<String>();
                    for (String n : t.notes) {
                        if (!n.contains("ESSID not seen")) kept.add(n);
                    }
                    t.notes = kept;
                }
            }
        }
        return parsed;
    }

    private static JSONObject targetToJson(Target t) throws Exception {
        JSONObject o = new JSONObject();
        o.put("kind", t.kind);
        o.put("essid", t.essidStr());
        o.put("essid_hex", Hex.toHex(t.essid));
        o.put("mac_ap", Hex.macStr(t.macAp));
        o.put("mac_sta", Hex.macStr(t.macSta));
        o.put("pmkid", Hex.toHex(t.pmkid));
        o.put("mic", Hex.toHex(t.mic));
        o.put("anonce", Hex.toHex(t.anonce));
        o.put("eapol_len", t.eapol == null ? 0 : t.eapol.length);
        o.put("message_pair", String.format(Locale.US, "%02x", t.messagePair));
        o.put("keyver", t.keyver);
        o.put("raw_pmk", t.rawPmk);
        o.put("source", t.source == null ? "" : t.source);
        JSONArray notes = new JSONArray();
        for (String n : t.notes) notes.put(n);
        o.put("notes", notes);
        String line = "";
        try {
            line = t.to22000();
        } catch (RuntimeException ignored) {
            line = "";
        }
        o.put("line22000", line);
        return o;
    }

    private static JSONObject jobToJson(Engine.CrackJob job) throws Exception {
        JSONObject o = new JSONObject();
        o.put("id", job.id);
        o.put("label", job.label == null ? "" : job.label);
        o.put("status", job.status);
        o.put("tried", job.tried);
        o.put("total", job.total < 0 ? JSONObject.NULL : job.total);
        o.put("full_total", job.fullTotal < 0 ? JSONObject.NULL : job.fullTotal);
        o.put("start_offset", job.startOffset);
        o.put("next_offset", job.startOffset + job.tried);
        double rate = job.rate();
        o.put("rate", Math.round(rate * 10) / 10.0);
        double elapsed = job.elapsedSeconds();
        o.put("elapsed", Math.round(elapsed * 1000) / 1000.0);
        if (job.total > 0) {
            double progress = Math.min(100.0, 100.0 * job.tried / job.total);
            o.put("progress", progress);
        } else {
            o.put("progress", JSONObject.NULL);
        }
        if (rate > 0 && job.total > 0) {
            double eta = Math.max(0.0, (job.total - job.tried) / rate);
            o.put("eta_seconds", Math.round(eta * 10) / 10.0);
        } else {
            o.put("eta_seconds", JSONObject.NULL);
        }
        o.put("current", job.current == null ? JSONObject.NULL : job.current);
        o.put("error", job.error == null ? JSONObject.NULL : job.error);
        JSONArray targets = new JSONArray();
        for (Target t : job.targets) targets.put(targetToJson(t));
        o.put("targets", targets);
        if (!job.finished) {
            o.put("result", JSONObject.NULL);
        } else {
            JSONObject r = new JSONObject();
            r.put("found", job.found);
            r.put("password", job.foundPassword == null ? JSONObject.NULL : job.foundPassword);
            r.put("target", job.foundTarget == null ? JSONObject.NULL : targetToJson(job.foundTarget));
            r.put("tried", job.tried);
            r.put("elapsed", Math.round(elapsed * 1000) / 1000.0);
            r.put("rate", Math.round(rate * 10) / 10.0);
            r.put("total", job.total < 0 ? JSONObject.NULL : job.total);
            o.put("result", r);
        }
        JSONArray log = new JSONArray();
        for (String line : job.logSnapshot()) log.put(line);
        o.put("log", log);
        return o;
    }

    @JavascriptInterface
    public String health() {
        try {
            JSONObject o = new JSONObject();
            o.put("ok", true);
            o.put("version", VERSION);
            o.put("rules", new JSONArray(Candidates.ALL_RULES));
            o.put("charsets", new JSONArray(Candidates.CHARSET_NAMES));
            return o.toString();
        } catch (Exception e) {
            return errorJson(e);
        }
    }

    @JavascriptInterface
    public String inspect(String jsonStr) {
        try {
            JSONObject payload = new JSONObject(jsonStr);
            Formats.Parsed parsed = decodePayload(payload);
            JSONObject o = new JSONObject();
            JSONArray targets = new JSONArray();
            for (Target t : parsed.targets) targets.put(targetToJson(t));
            o.put("targets", targets);
            o.put("count", parsed.targets.size());
            o.put("warnings", new JSONArray(parsed.warnings));
            return o.toString();
        } catch (Exception e) {
            return errorJson(e);
        }
    }

    @JavascriptInterface
    public String startCrack(String jsonStr) {
        try {
            JSONObject payload = new JSONObject(jsonStr);
            JSONObject hashObj = (payload.has("hash") && !payload.isNull("hash"))
                    ? payload.getJSONObject("hash") : payload;
            Formats.Parsed parsed = decodePayload(hashObj);
            List<Target> crackable = new ArrayList<Target>();
            for (Target t : parsed.targets) {
                if ((t.essid != null && t.essid.length > 0) || "pmk".equals(t.kind) || t.rawPmk) {
                    crackable.add(t);
                }
            }
            if (payload.has("target_index") && !payload.isNull("target_index")) {
                int ti = payload.optInt("target_index", -1);
                if (ti < 0 || ti >= parsed.targets.size()) {
                    throw new Formats.FormatError("target_index " + ti + " out of range");
                }
                Target sel = parsed.targets.get(ti);
                if (!((sel.essid != null && sel.essid.length > 0) || "pmk".equals(sel.kind) || sel.rawPmk)) {
                    throw new Formats.FormatError("selected handshake #" + (ti + 1)
                            + " has no ESSID - supply the SSID to crack it");
                }
                crackable = new ArrayList<Target>();
                crackable.add(sel);
            }
            if (crackable.isEmpty()) {
                throw new Formats.FormatError("no crackable targets (a target without an ESSID "
                        + "cannot be cracked - supply the SSID)");
            }
            String mode = payload.optString("mode", "wordlist");
            long start = payload.has("start") && !payload.isNull("start")
                    ? payload.optLong("start", 0) : 0L;
            if (payload.has("offset") && !payload.isNull("offset")) {
                start = payload.optLong("offset", start);
            }
            Long limit = null;
            if (payload.has("limit") && !payload.isNull("limit")) {
                long lv = payload.optLong("limit", 0);
                if (lv != 0) limit = Long.valueOf(lv);
            }
            if (start < 0) throw new Formats.FormatError("start offset must be >= 0");
            if (limit != null && limit.longValue() <= 0) {
                throw new Formats.FormatError("limit must be > 0 (or omitted/0 for all remaining)");
            }

            long total = -1;
            long fullTotal = -1;
            CandidateFactory factory;
            if ("wordlist".equals(mode)) {
                final List<String> rules = new ArrayList<String>();
                if (payload.has("rules") && !payload.isNull("rules")) {
                    JSONArray arr = payload.getJSONArray("rules");
                    for (int i = 0; i < arr.length(); i++) rules.add(arr.getString(i));
                }
                if (rules.isEmpty()) rules.add("identity");
                List<String> bad = new ArrayList<String>();
                for (String r : rules) {
                    if (!Candidates.ALL_RULES.contains(r)) bad.add(r);
                }
                if (!bad.isEmpty()) {
                    throw new Formats.FormatError("unknown rules: " + bad);
                }
                final List<String> words = new ArrayList<String>();
                byte[] wlBytes = null;
                if (payload.has("wordlist_file_id") && !payload.isNull("wordlist_file_id")) {
                    wlBytes = pickedData(payload.optString("wordlist_file_id", ""));
                    if (wlBytes == null) {
                        throw new Formats.FormatError("no wordlist chosen yet - tap Choose wordlist file");
                    }
                } else if (payload.has("wordlist_b64") && !payload.isNull("wordlist_b64")) {
                    wlBytes = android.util.Base64.decode(
                            payload.optString("wordlist_b64"), android.util.Base64.DEFAULT);
                }
                if (wlBytes != null) {
                    String text = new String(wlBytes, StandardCharsets.UTF_8);
                    String[] lines = text.split("\n", -1);
                    for (String ln : lines) {
                        String w = ln.endsWith("\r") ? ln.substring(0, ln.length() - 1) : ln;
                        if (!w.isEmpty()) words.add(w);
                    }
                } else if (payload.has("words") && !payload.isNull("words")) {
                    JSONArray arr = payload.getJSONArray("words");
                    for (int i = 0; i < arr.length(); i++) words.add(arr.getString(i));
                } else {
                    throw new Formats.FormatError("wordlist mode needs a wordlist file or `words`");
                }
                final long fStart = start;
                final Long fLimit = limit;
                factory = new CandidateFactory() {
                    public Iterator<String> create() {
                        Iterator<String> stream = Candidates.wordIterator(words.iterator(), rules);
                        if (fStart > 0 || fLimit != null) {
                            stream = Candidates.sliceIterator(stream, fStart, fLimit);
                        }
                        return stream;
                    }
                };
            } else if ("brute".equals(mode)) {
                final String charset = payload.optString("charset", "lower_digits");
                // validate charset name early (throws IllegalArgumentException if bad)
                Candidates.charsetChars(charset);
                final int mn = payload.optInt("min_len", 8);
                final int mx = payload.optInt("max_len", 8);
                if (mx < mn || mx > 63) {
                    throw new Formats.FormatError("need min_len <= max_len <= 63");
                }
                if (mn < 8) {
                    throw new Formats.FormatError("WPA passphrases are 8-63 characters, so min_len "
                            + "must be >= 8 (shorter candidates are never tested).");
                }
                for (Target t : crackable) {
                    if (t.rawPmk) {
                        throw new Formats.FormatError("brute force cannot generate raw PMKs "
                                + "(22001 needs a 64-hex-char PMK per candidate) - use Wordlist "
                                + "mode with a file of PMKs instead.");
                    }
                }
                fullTotal = Candidates.bruteCount(charset, mn, mx);
                if (start >= fullTotal) {
                    throw new Formats.FormatError("start offset " + start + " is beyond the "
                            + fullTotal + " candidates in this search space - nothing to run");
                }
                total = (limit == null)
                        ? (fullTotal - start)
                        : Math.min(limit.longValue(), fullTotal - start);
                final long fStart = start;
                final Long fLimit = limit;
                factory = new CandidateFactory() {
                    public Iterator<String> create() {
                        return Candidates.bruteIterator(charset, mn, mx, fStart, fLimit);
                    }
                };
            } else {
                throw new Formats.FormatError("unknown mode " + mode);
            }

            String jobId = UUID.randomUUID().toString().replace("-", "");
            Engine.CrackJob job = new Engine.CrackJob(jobId, crackable, factory, total,
                    mode + " attack on " + crackable.size() + " target(s)", start, fullTotal);
            JOBS.put(jobId, job);
            job.start();
            JSONObject o = jobToJson(job);
            o.put("warnings", new JSONArray(parsed.warnings));
            return o.toString();
        } catch (Exception e) {
            return errorJson(e);
        }
    }

    @JavascriptInterface
    public String getJob(String jobId) {
        try {
            Engine.CrackJob job;
            synchronized (JOBS) {
                job = JOBS.get(jobId);
            }
            if (job == null) {
                JSONObject o = new JSONObject();
                o.put("error", "no such job");
                return o.toString();
            }
            return jobToJson(job).toString();
        } catch (Exception e) {
            return errorJson(e);
        }
    }

    @JavascriptInterface
    public String stopJob(String jobId) {
        try {
            Engine.CrackJob job;
            synchronized (JOBS) {
                job = JOBS.get(jobId);
            }
            if (job == null) {
                JSONObject o = new JSONObject();
                o.put("error", "no such job");
                return o.toString();
            }
            job.stop();
            JSONObject o = new JSONObject();
            o.put("ok", true);
            return o.toString();
        } catch (Exception e) {
            return errorJson(e);
        }
    }

    /** Launch the system document picker; bytes are read natively in
     *  MainActivity and announced back via window.onNativeFilePicked. */
    @JavascriptInterface
    public String pickFile(String kind) {
        final android.app.Activity act = hostActivity;
        if (act == null) return "{\"error\":\"native picker unavailable\"}";
        final String k = "wordlist".equals(kind) ? "wordlist" : "hash";
        pendingPickKind = k;
        act.runOnUiThread(new Runnable() {
            public void run() {
                try {
                    android.content.Intent intent =
                            new android.content.Intent(android.content.Intent.ACTION_OPEN_DOCUMENT);
                    intent.addCategory(android.content.Intent.CATEGORY_OPENABLE);
                    intent.setType("*/*");
                    act.startActivityForResult(intent, MainActivity.PICK_FILE_REQUEST);
                } catch (Exception e) {
                    setPickedFile(k, null, "", "could not open file picker: " + e.getMessage());
                    MainActivity.notifyFilePicked(k);
                }
            }
        });
        return "{}";
    }

    @JavascriptInterface
    public String getFileMeta(String kind) {
        try {
            JSONObject o = new JSONObject();
            boolean wl = "wordlist".equals(kind);
            String err = wl ? pickedWordlistError : pickedHashError;
            byte[] data = pickedData(kind);
            if (data == null) {
                o.put("error", err != null ? err : "no file chosen yet");
                return o.toString();
            }
            o.put("name", wl ? pickedWordlistName : pickedHashName);
            o.put("size", data.length);
            return o.toString();
        } catch (Exception e) {
            return errorJson(e);
        }
    }

    @JavascriptInterface
    public String benchmark() {
        try {
            Engine.BenchmarkResult b = Engine.benchmark(3.0);
            JSONObject o = new JSONObject();
            o.put("candidates_per_second", Math.round(b.candidatesPerSecond));
            o.put("tried", b.tried);
            o.put("seconds", Math.round(b.seconds * 100) / 100.0);
            o.put("note", "PBKDF2-HMAC-SHA1 x4096 per candidate; rate scales with CPU. "
                    + "Use hashcat (GPU) for multi-million-word lists.");
            return o.toString();
        } catch (Exception e) {
            return errorJson(e);
        }
    }
}
