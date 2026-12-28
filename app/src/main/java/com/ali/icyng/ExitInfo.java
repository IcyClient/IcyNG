package com.ali.icyng;

import java.util.Locale;
import java.util.Map;

/**
 * Exit IP / country parsing (pure, original). The values come only from
 * the real response of the check service reached through the tunnel:
 * Cloudflare trace text (ip=..., loc=CC) or a JSON body with
 * ip + country_name/country_code. When the service does not return a
 * country, country stays empty and the UI shows the IP only — a country
 * is never guessed or faked.
 */
public final class ExitInfo {
    private ExitInfo() {}

    public static final class Result {
        public String ip = "";
        /** Country name when returned, else 2-letter code, else "". */
        public String country = "";
        /** Real measured exit city when the service returns one. */
        public String city = "";
        public boolean hasIp() { return !ip.isEmpty(); }
        /** "1.2.3.4 (New York, US)" / "(US)" / just the IP. The
         *  city is measured after connecting, never promised. */
        public String display() {
            return ExitInfo.display(ip, city, country);
        }
        // No merge(): fields from two responses can describe two
        // different exits; only one response is ever displayed.
    }

    /** Complete exit line shared by Home and widget: IP plus
     *  city/country, no dangling comma when one is missing. */
    public static String display(String ip, String city,
                                 String country) {
        if (ip == null || ip.isEmpty()) return "";
        String ci = city == null ? "" : city.trim();
        String co = country == null ? "" : country.trim();
        String place = ci.isEmpty() ? co
                : co.isEmpty() ? ci : ci + ", " + co;
        return place.isEmpty() ? ip : ip + " (" + place + ")";
    }

    /** Parse a check-service response body (trace text or JSON). */
    public static Result parse(String body) {
        Result r = new Result();
        if (body == null) return r;
        String t = body.trim();
        if (t.isEmpty()) return r;
        if (t.startsWith("{")) {
            try {
                Map<String, Object> m = MiniJson.parseObject(t);
                r.ip = str(m.get("ip"));
                String name = str(m.get("country_name"));
                if (name.isEmpty()) name = str(m.get("country"));
                String code = str(m.get("country_code"));
                if (code.isEmpty()) code = str(m.get("countryCode"));
                r.country = (name.length() <= 60
                        && name.matches("[\\p{L} .'-]+"))
                        ? name : validCode(code);
                String city = str(m.get("city"));
                if (city.length() <= 60 && city.matches("[\\p{L} .'-]+")) {
                    r.city = city;
                }
            } catch (Exception ignored) {
                // malformed JSON: no values claimed
            }
            r.ip = validIp(r.ip);
            if (r.ip.isEmpty()) { r.country = ""; r.city = ""; }
            return r;
        }
        for (String line : t.split("\\R")) {
            int eq = line.indexOf('=');
            if (eq <= 0) continue;
            String key = line.substring(0, eq).trim().toLowerCase(Locale.ROOT);
            String value = line.substring(eq + 1).trim();
            if (key.equals("ip")) r.ip = validIp(value);
            else if (key.equals("loc")) r.country = validCode(value);
        }
        // Bare IP body (plain-text IP services).
        if (r.ip.isEmpty()) r.ip = validIp(t);
        return r;
    }

    private static String str(Object o) {
        return o == null ? "" : String.valueOf(o).trim();
    }

    /** Accept only a plausible IP literal; anything else is dropped. */
    static String validIp(String v) {
        if (v == null) return "";
        String t = v.trim();
        if (t.isEmpty() || t.length() > 45) return "";
        if (Routing.ipv4ToLong(t) >= 0
                && t.matches("(0|[1-9][0-9]{0,2})(\\.(0|[1-9][0-9]{0,2})){3}")) {
            return t;
        }
        if (t.contains(":")) {
            try {
                java.net.InetAddress a = java.net.InetAddress.getByName(t);
                if (a instanceof java.net.Inet6Address) return t;
            } catch (Exception ignored) { /* invalid literal */ }
        }
        return "";
    }

    /** Accept only a 2-letter country code (XX/T1 placeholders dropped). */
    static String validCode(String v) {
        if (v == null) return "";
        String t = v.trim().toUpperCase(Locale.ROOT);
        if (!t.matches("[A-Z]{2}") || t.equals("XX")) return "";
        return t;
    }
}
