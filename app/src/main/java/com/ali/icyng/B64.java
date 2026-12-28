package com.ali.icyng;

/** Base64 codec for API 24/25 (java.util.Base64 is API 26+). */
public final class B64 {
    private B64() {}
    private static final char[] STD =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".toCharArray();
    private static final char[] URL =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_".toCharArray();

    public static String encode(byte[] data) { return encode(data, STD, true); }
    public static String encodeUrlNoPad(byte[] data) { return encode(data, URL, false); }

    private static String encode(byte[] data, char[] alpha, boolean pad) {
        StringBuilder sb = new StringBuilder(((data.length + 2) / 3) * 4);
        for (int i = 0; i < data.length; i += 3) {
            int b0 = data[i] & 0xff;
            int b1 = i + 1 < data.length ? data[i + 1] & 0xff : 0;
            int b2 = i + 2 < data.length ? data[i + 2] & 0xff : 0;
            sb.append(alpha[b0 >> 2]);
            sb.append(alpha[((b0 & 3) << 4) | (b1 >> 4)]);
            if (i + 1 < data.length) sb.append(alpha[((b1 & 15) << 2) | (b2 >> 6)]);
            else if (pad) sb.append('=');
            if (i + 2 < data.length) sb.append(alpha[b2 & 63]);
            else if (pad) sb.append('=');
        }
        return sb.toString();
    }

    /** Tolerant decode: standard or URL alphabet, padding optional. */
    public static byte[] decode(String s) {
        String t = s.trim().replaceAll("\\s", "");
        while (t.length() % 4 != 0) t += "=";
        int pad = t.endsWith("==") ? 2 : t.endsWith("=") ? 1 : 0;
        byte[] out = new byte[t.length() / 4 * 3 - pad];
        int o = 0;
        for (int i = 0; i < t.length(); i += 4) {
            int[] v = new int[4];
            for (int j = 0; j < 4; j++) {
                char c = t.charAt(i + j);
                v[j] = c == '=' ? 0 : value(c);
            }
            int triple = (v[0] << 18) | (v[1] << 12) | (v[2] << 6) | v[3];
            if (o < out.length) out[o++] = (byte) (triple >> 16);
            if (o < out.length) out[o++] = (byte) (triple >> 8);
            if (o < out.length) out[o++] = (byte) triple;
        }
        return out;
    }

    /** Strict canonical decode for keys: single standard alphabet,
     *  correct padding placement/count, zero trailing bits, and
     *  re-encoding must reproduce the input exactly. Returns null
     *  instead of throwing so validators can report a field error. */
    public static byte[] decodeCanonical(String s) {
        if (s == null) return null;
        String t = s.trim();
        if (t.isEmpty() || t.length() % 4 != 0) return null;
        int pad = t.endsWith("==") ? 2 : t.endsWith("=") ? 1 : 0;
        for (int i = 0; i < t.length() - pad; i++) {
            char c = t.charAt(i);
            boolean ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
                    || (c >= '0' && c <= '9') || c == '+' || c == '/';
            if (!ok) return null;
        }
        try {
            byte[] out = decode(t);
            return encode(out).equals(t) ? out : null;
        } catch (RuntimeException e) {
            return null;
        }
    }

    private static int value(char c) {
        if (c >= 'A' && c <= 'Z') return c - 'A';
        if (c >= 'a' && c <= 'z') return c - 'a' + 26;
        if (c >= '0' && c <= '9') return c - '0' + 52;
        if (c == '+' || c == '-') return 62;
        if (c == '/' || c == '_') return 63;
        throw new IllegalArgumentException("bad base64 character");
    }
}
