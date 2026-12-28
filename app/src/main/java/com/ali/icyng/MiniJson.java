package com.ali.icyng;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Minimal original JSON parser/serializer (pure Java, JVM-testable).
 * Used for VMess legacy links, xhttp extra validation and the v2 store
 * schema so core logic does not depend on Android's org.json.
 * Values: Map(String,Object) / List(Object) / String / Long / Double /
 * Boolean / null. Duplicate keys are rejected (a duplicated
 * insecure/ech/outbounds key must never silently override).
 * The parser itself caps input size, node count and nesting.
 */
public final class MiniJson {
    private MiniJson() {}

    /** Hard in-parser caps: no caller can forget them. 32M chars
     *  still fits a large store blob / full custom config. */
    public static final int MAX_INPUT_CHARS = 32_000_000;
    public static final int MAX_NODES = 2_000_000;

    public static Object parse(String s) {
        if (s == null) throw new IllegalArgumentException("null json");
        if (s.length() > MAX_INPUT_CHARS)
            throw new IllegalArgumentException("json too large");
        Parser p = new Parser(s);
        p.ws();
        Object v = p.value(0);
        p.ws();
        if (p.i != s.length()) throw new IllegalArgumentException("trailing data at " + p.i);
        return v;
    }

    @SuppressWarnings("unchecked")
    public static Map<String, Object> parseObject(String s) {
        Object v = parse(s);
        if (!(v instanceof Map)) throw new IllegalArgumentException("not a json object");
        return (Map<String, Object>) v;
    }

    public static String stringify(Object v) {
        StringBuilder sb = new StringBuilder();
        write(sb, v);
        return sb.toString();
    }

    static void write(StringBuilder sb, Object v) {
        if (v == null) { sb.append("null"); return; }
        if (v instanceof String) { writeString(sb, (String) v); return; }
        if (v instanceof Boolean || v instanceof Number) { sb.append(v.toString()); return; }
        if (v instanceof Map) {
            sb.append('{');
            boolean first = true;
            for (Map.Entry<?, ?> e : ((Map<?, ?>) v).entrySet()) {
                if (!first) sb.append(',');
                first = false;
                writeString(sb, String.valueOf(e.getKey()));
                sb.append(':');
                write(sb, e.getValue());
            }
            sb.append('}');
            return;
        }
        if (v instanceof List) {
            sb.append('[');
            boolean first = true;
            for (Object o : (List<?>) v) {
                if (!first) sb.append(',');
                first = false;
                write(sb, o);
            }
            sb.append(']');
            return;
        }
        writeString(sb, String.valueOf(v));
    }

    static void writeString(StringBuilder sb, String s) {
        sb.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"': sb.append("\\\""); break;
                case '\\': sb.append("\\\\"); break;
                case '\n': sb.append("\\n"); break;
                case '\r': sb.append("\\r"); break;
                case '\t': sb.append("\\t"); break;
                case '\b': sb.append("\\b"); break;
                case '\f': sb.append("\\f"); break;
                default:
                    if (c < 0x20) sb.append(String.format("\\u%04x", (int) c));
                    else sb.append(c);
            }
        }
        sb.append('"');
    }

    public static String str(Map<String, Object> m, String key, String def) {
        Object v = m == null ? null : m.get(key);
        return v == null ? def : String.valueOf(v);
    }

    public static long lng(Map<String, Object> m, String key, long def) {
        Object v = m == null ? null : m.get(key);
        if (v instanceof Number) return ((Number) v).longValue();
        if (v instanceof String) {
            try { return Long.parseLong(((String) v).trim()); } catch (Exception e) { return def; }
        }
        return def;
    }

    public static boolean bool(Map<String, Object> m, String key, boolean def) {
        Object v = m == null ? null : m.get(key);
        if (v instanceof Boolean) return (Boolean) v;
        if (v instanceof String) {
            String t = ((String) v).trim().toLowerCase(java.util.Locale.ROOT);
            if (t.equals("true") || t.equals("1") || t.equals("yes")
                    || t.equals("on")) return true;
            if (t.equals("false") || t.equals("0") || t.equals("no")
                    || t.equals("off") || t.isEmpty()) return false;
            return def;
        }
        if (v instanceof Number) return ((Number) v).longValue() != 0;
        return def;
    }

    private static final class Parser {
        final String s;
        int i;
        int nodes;
        Parser(String s) { this.s = s; }
        void ws() { while (i < s.length() && " \t\r\n".indexOf(s.charAt(i)) >= 0) i++; }
        char peek() {
            if (i >= s.length()) throw new IllegalArgumentException("unexpected end of json");
            return s.charAt(i);
        }
        Object value(int depth) {
            if (++nodes > MAX_NODES)
                throw new IllegalArgumentException("json too many nodes");
            if (depth > 64) throw new IllegalArgumentException("json too deep");
            ws();
            char c = peek();
            if (c == '{') return object(depth);
            if (c == '[') return array(depth);
            if (c == '"') return string();
            if (c == 't') { expect("true"); return Boolean.TRUE; }
            if (c == 'f') { expect("false"); return Boolean.FALSE; }
            if (c == 'n') { expect("null"); return null; }
            return number();
        }
        void expect(String lit) {
            if (!s.startsWith(lit, i)) throw new IllegalArgumentException("bad literal at " + i);
            i += lit.length();
        }
        Map<String, Object> object(int depth) {
            LinkedHashMap<String, Object> m = new LinkedHashMap<>();
            i++; ws();
            if (peek() == '}') { i++; return m; }
            while (true) {
                ws();
                String k = string();
                ws();
                if (peek() != ':') throw new IllegalArgumentException("expected ':' at " + i);
                i++;
                if (m.containsKey(k))
                    throw new IllegalArgumentException("duplicate key: " + k);
                m.put(k, value(depth + 1));
                ws();
                char c = peek(); i++;
                if (c == '}') return m;
                if (c != ',') throw new IllegalArgumentException("expected ',' at " + (i - 1));
            }
        }
        List<Object> array(int depth) {
            ArrayList<Object> l = new ArrayList<>();
            i++; ws();
            if (peek() == ']') { i++; return l; }
            while (true) {
                l.add(value(depth + 1));
                ws();
                char c = peek(); i++;
                if (c == ']') return l;
                if (c != ',') throw new IllegalArgumentException("expected ',' at " + (i - 1));
            }
        }
        String string() {
            if (peek() != '"') throw new IllegalArgumentException("expected string at " + i);
            i++;
            StringBuilder sb = new StringBuilder();
            while (true) {
                if (i >= s.length()) throw new IllegalArgumentException("unterminated string");
                char c = s.charAt(i++);
                if (c == '"') return sb.toString();
                if (c == '\\') {
                    if (i >= s.length()) throw new IllegalArgumentException("bad escape");
                    char e = s.charAt(i++);
                    switch (e) {
                        case '"': sb.append('"'); break;
                        case '\\': sb.append('\\'); break;
                        case '/': sb.append('/'); break;
                        case 'b': sb.append('\b'); break;
                        case 'f': sb.append('\f'); break;
                        case 'n': sb.append('\n'); break;
                        case 'r': sb.append('\r'); break;
                        case 't': sb.append('\t'); break;
                        case 'u':
                            if (i + 4 > s.length()) throw new IllegalArgumentException("bad \\u escape");
                            int code = Integer.parseInt(s.substring(i, i + 4), 16);
                            i += 4;
                            // Surrogate pair
                            if (Character.isHighSurrogate((char) code)
                                    && i + 6 <= s.length() && s.charAt(i) == '\\' && s.charAt(i + 1) == 'u') {
                                int lo = Integer.parseInt(s.substring(i + 2, i + 6), 16);
                                if (Character.isLowSurrogate((char) lo)) {
                                    sb.append((char) code).append((char) lo);
                                    i += 6;
                                    break;
                                }
                            }
                            sb.append((char) code);
                            break;
                        default: throw new IllegalArgumentException("bad escape \\" + e);
                    }
                } else {
                    sb.append(c);
                }
            }
        }
        Object number() {
            int start = i;
            if (i < s.length() && s.charAt(i) == '-') i++;
            boolean floating = false;
            while (i < s.length()) {
                char c = s.charAt(i);
                if (c >= '0' && c <= '9') { i++; continue; }
                if (c == '.' || c == 'e' || c == 'E' || c == '+' || c == '-') {
                    if (c == '.' || c == 'e' || c == 'E') floating = true;
                    i++; continue;
                }
                break;
            }
            if (start == i) throw new IllegalArgumentException("bad value at " + i);
            String n = s.substring(start, i);
            try {
                if (!floating) return Long.valueOf(n);
                double d = Double.parseDouble(n);
                // 1e999 -> Infinity would stringify back as invalid
                // JSON into a core config (audit v2.38).
                if (Double.isInfinite(d) || Double.isNaN(d))
                    throw new IllegalArgumentException("bad number " + n);
                return d;
            } catch (NumberFormatException e) {
                try {
                    double d = Double.parseDouble(n);
                    if (Double.isInfinite(d) || Double.isNaN(d))
                        throw new IllegalArgumentException("bad number " + n);
                    return d;
                } catch (NumberFormatException e2) { throw new IllegalArgumentException("bad number " + n); }
            }
        }
    }
}
