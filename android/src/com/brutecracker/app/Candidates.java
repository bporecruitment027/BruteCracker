package com.brutecracker.app;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;
import java.util.Iterator;
import java.util.List;
import java.util.NoSuchElementException;

/** Candidate generators: wordlist mutations + chunkable brute force. */
public final class Candidates {
    private Candidates() {}

    public static final List<String> ALL_RULES = Arrays.asList(
            "append1", "append123", "append2024", "append2025", "append2026",
            "append_at123", "append_bang", "append_bang123", "append_digits",
            "append_digits4", "append_years", "capitalize", "identity", "leet",
            "lower", "prepend123", "reverse", "title", "upper");

    public static final List<String> CHARSET_NAMES = Arrays.asList(
            "alnum", "alpha", "digits", "lower", "lower_digits", "printable", "upper");

    public static String charsetChars(String name) {
        if ("digits".equals(name)) return "0123456789";
        if ("lower".equals(name)) return "abcdefghijklmnopqrstuvwxyz";
        if ("upper".equals(name)) return "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
        if ("lower_digits".equals(name)) return "abcdefghijklmnopqrstuvwxyz0123456789";
        if ("alpha".equals(name)) return "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
        if ("alnum".equals(name)) return "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
        if ("printable".equals(name)) {
            StringBuilder sb = new StringBuilder();
            sb.append("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789");
            for (char c = 33; c <= 47; c++) sb.append(c);
            for (char c = 58; c <= 64; c++) sb.append(c);
            for (char c = 91; c <= 96; c++) sb.append(c);
            for (char c = 123; c <= 126; c++) sb.append(c);
            return sb.toString();
        }
        throw new IllegalArgumentException("unknown charset " + name);
    }

    private static String applyRule(String w, String rule) {
        if ("identity".equals(rule)) return w;
        if ("lower".equals(rule)) return w.toLowerCase(java.util.Locale.ROOT);
        if ("upper".equals(rule)) return w.toUpperCase(java.util.Locale.ROOT);
        if ("capitalize".equals(rule)) {
            if (w.isEmpty()) return w;
            return Character.toUpperCase(w.charAt(0)) + w.substring(1).toLowerCase(java.util.Locale.ROOT);
        }
        if ("title".equals(rule)) {
            StringBuilder sb = new StringBuilder();
            boolean start = true;
            for (int i = 0; i < w.length(); i++) {
                char c = w.charAt(i);
                if (Character.isWhitespace(c)) {
                    sb.append(c);
                    start = true;
                } else if (start) {
                    sb.append(Character.toUpperCase(c));
                    start = false;
                } else {
                    sb.append(Character.toLowerCase(c));
                }
            }
            return sb.toString();
        }
        if ("reverse".equals(rule)) return new StringBuilder(w).reverse().toString();
        if ("append123".equals(rule)) return w + "123";
        if ("append1".equals(rule)) return w + "1";
        if ("append2024".equals(rule)) return w + "2024";
        if ("append2025".equals(rule)) return w + "2025";
        if ("append2026".equals(rule)) return w + "2026";
        if ("append_bang".equals(rule)) return w + "!";
        if ("append_bang123".equals(rule)) return w + "!123";
        if ("append_at123".equals(rule)) return w + "@123";
        if ("prepend123".equals(rule)) return "123" + w;
        if ("leet".equals(rule)) {
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < w.length(); i++) {
                char c = w.charAt(i);
                if (c == 'a') sb.append('@');
                else if (c == 'e') sb.append('3');
                else if (c == 'i') sb.append('1');
                else if (c == 'o') sb.append('0');
                else if (c == 's') sb.append('$');
                else if (c == 't') sb.append('7');
                else sb.append(c);
            }
            return sb.toString();
        }
        throw new IllegalArgumentException("unknown rule " + rule);
    }

    public static List<String> expandWord(String word, List<String> rules) {
        List<String> out = new ArrayList<String>();
        Set<String> seen = new HashSet<String>();
        for (String rule : rules) {
            if ("append_digits".equals(rule)) {
                addUnique(out, seen, word);
                for (char d = '0'; d <= '9'; d++) addUnique(out, seen, word + d);
                for (int n = 10; n < 100; n++) addUnique(out, seen, word + n);
            } else if ("append_years".equals(rule)) {
                addUnique(out, seen, word);
                for (int y = 1990; y <= 2030; y++) addUnique(out, seen, word + y);
            } else if ("append_digits4".equals(rule)) {
                addUnique(out, seen, word);
                for (int n = 0; n < 10000; n++) addUnique(out, seen, word + String.format("%04d", n));
                for (int y = 1990; y <= 2030; y++) addUnique(out, seen, word + y);
            } else {
                addUnique(out, seen, applyRule(word, rule));
            }
        }
        return out;
    }

    private static void addUnique(List<String> list, Set<String> seen, String value) {
        if (seen.add(value)) list.add(value);
    }

    /** Lazy iterator over mutated words (one word expanded at a time). */
    public static Iterator<String> wordIterator(final Iterator<String> words,
                                                final List<String> rules) {
        return new Iterator<String>() {
            private Iterator<String> current = null;
            private String nextReady = null;
            private boolean computed = false;

            private void compute() {
                if (computed) return;
                computed = true;
                nextReady = null;
                while (true) {
                    if (current != null && current.hasNext()) {
                        nextReady = current.next();
                        return;
                    }
                    if (!words.hasNext()) return;
                    String w = words.next();
                    if (w == null || w.isEmpty()) continue;
                    current = expandWord(w, rules).iterator();
                }
            }

            public boolean hasNext() {
                compute();
                return nextReady != null;
            }

            public String next() {
                compute();
                if (nextReady == null) throw new NoSuchElementException();
                String r = nextReady;
                nextReady = null;
                computed = false;
                return r;
            }
        };
    }

    /** islice equivalent: skip `start`, then take at most `limit` (null = all). */
    public static Iterator<String> sliceIterator(final Iterator<String> source,
                                                 final long start, final Long limit) {
        return new Iterator<String>() {
            private long toSkip = start;
            private long taken = 0;
            private String nextReady = null;
            private boolean computed = false;
            private boolean exhausted = false;

            private void compute() {
                if (computed || exhausted) return;
                computed = true;
                nextReady = null;
                if (limit != null && taken >= limit.longValue()) { exhausted = true; return; }
                while (toSkip > 0) {
                    if (!source.hasNext()) { exhausted = true; return; }
                    source.next();
                    toSkip--;
                }
                if (source.hasNext()) {
                    nextReady = source.next();
                    taken++;
                } else {
                    exhausted = true;
                }
            }

            public boolean hasNext() {
                compute();
                return nextReady != null;
            }

            public String next() {
                compute();
                if (nextReady == null) throw new NoSuchElementException();
                String r = nextReady;
                nextReady = null;
                computed = false;
                return r;
            }
        };
    }

    static String nthCandidate(String chars, int length, long idx) {
        int base = chars.length();
        char[] out = new char[length];
        long v = idx;
        for (int pos = length - 1; pos >= 0; pos--) {
            out[pos] = chars.charAt((int) (v % base));
            v /= base;
        }
        return new String(out);
    }

    /**
     * Brute-force iterator in product order, sliced by global offset.
     * Jumping to `start` is O(length) via unranking, not O(start) regeneration.
     */
    public static Iterator<String> bruteIterator(final String charsetName,
                                                 final int minLen, final int maxLen,
                                                 final long start, final Long limit) {
        final String chars = charsetChars(charsetName);
        if (start < 0) throw new IllegalArgumentException("start offset must be >= 0");
        if (limit != null && limit.longValue() <= 0) {
            throw new IllegalArgumentException("limit must be > 0 (or null for unlimited)");
        }
        return new Iterator<String>() {
            private int length = minLen;
            private long offsetInLength = 0;
            private long skip = start;
            private long remaining = (limit == null ? Long.MAX_VALUE : limit.longValue());
            private String nextReady = null;
            private boolean computed = false;
            private boolean done = false;

            private void compute() {
                if (computed || done) return;
                computed = true;
                nextReady = null;
                if (remaining <= 0) { done = true; return; }
                while (length <= maxLen) {
                    long count = powSaturating(chars.length(), length);
                    if (skip >= count) {
                        skip -= count;
                        length++;
                        offsetInLength = 0;
                        continue;
                    }
                    if (offsetInLength < skip) offsetInLength = skip;
                    if (offsetInLength >= count) {
                        length++;
                        offsetInLength = 0;
                        skip = 0;
                        continue;
                    }
                    nextReady = nthCandidate(chars, length, offsetInLength);
                    offsetInLength++;
                    skip = 0;
                    remaining--;
                    return;
                }
                done = true;
            }

            public boolean hasNext() {
                compute();
                return nextReady != null;
            }

            public String next() {
                compute();
                if (nextReady == null) throw new NoSuchElementException();
                String r = nextReady;
                nextReady = null;
                computed = false;
                return r;
            }
        };
    }

    static long powSaturating(long base, int exp) {
        long result = 1;
        for (int i = 0; i < exp; i++) {
            if (result > Long.MAX_VALUE / base) return Long.MAX_VALUE;
            result *= base;
        }
        return result;
    }

    /** Total candidates, saturated at Long.MAX_VALUE for absurd spaces. */
    public static long bruteCount(String charsetName, int minLen, int maxLen) {
        long base = charsetChars(charsetName).length();
        long total = 0;
        for (int len = minLen; len <= maxLen; len++) {
            long p = powSaturating(base, len);
            if (total > Long.MAX_VALUE - p) return Long.MAX_VALUE;
            total += p;
        }
        return total;
    }
}
