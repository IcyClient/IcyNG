package com.ali.icyng;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Custom routing rules + presets + offline tester (pure Java).
 * A rule matches when ALL of its non-empty conditions match (Xray field
 * rule semantics). Geo conditions (geosite:/geoip:) cannot be decided
 * offline: the evaluator reports GEO so the UI can say "core decides"
 * instead of guessing.
 */
public final class Routing {
    private Routing() {}

    public static final String ACTION_PROXY = "proxy";
    public static final String ACTION_DIRECT = "direct";
    public static final String ACTION_BLOCK = "block";

    public static class Rule {
        public String id = "";
        public String name = "";
        public boolean enabled = true;
        public String action = ACTION_PROXY; // proxy|direct|block
        /** Domain matchers: "domain:example.com" (suffix), "full:a.b.c",
         *  "keyword:ads", "geosite:category-ads-all", or bare = suffix. */
        public final List<String> domains = new ArrayList<>();
        /** IP matchers: CIDR, single IP, or "geoip:ir" / "geoip:private". */
        public final List<String> ips = new ArrayList<>();
        public String ports = "";    // "443" or "80,443" or "1000-2000"
        public String network = "";  // "" | tcp | udp | tcp,udp

        public Rule() {}
        public Rule(String name, String action) {
            this.name = name;
            this.action = action;
            this.id = "r" + Profile.sha256Hex(name + "|" + action + "|"
                    + System.nanoTime()).substring(0, 12);
        }
        public int dropped = 0;
        public boolean isEmpty() {
            return domains.isEmpty() && ips.isEmpty() && ports.isEmpty() && network.isEmpty();
        }
        public Map<String, Object> toMap() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", id); m.put("name", name); m.put("enabled", enabled);
            m.put("action", action);
            m.put("domains", new ArrayList<>(domains));
            m.put("ips", new ArrayList<>(ips));
            m.put("ports", ports); m.put("network", network);
            return m;
        }
        @SuppressWarnings("unchecked")
        public static Rule fromMap(Map<String, Object> m) {
            Rule r = new Rule();
            r.id = MiniJson.str(m, "id", "");
            r.name = MiniJson.str(m, "name", "");
            r.enabled = MiniJson.bool(m, "enabled", true);
            String act = MiniJson.str(m, "action", ACTION_PROXY)
                    .trim().toLowerCase(Locale.ROOT);
            boolean widened = false;
            if (ACTION_DIRECT.equals(act) || ACTION_BLOCK.equals(act)
                    || ACTION_PROXY.equals(act)) r.action = act;
            else { r.action = ACTION_PROXY; widened = true; }
            Object d = m.get("domains");
            if (d instanceof List) for (Object o : (List<Object>) d) {
                if (o instanceof String && r.domains.size() < 200) {
                    String v = ((String) o).trim();
                    if (!v.isEmpty() && v.length() <= 512) r.domains.add(v);
                    else if (!v.isEmpty()) r.dropped++;
                } else r.dropped++;
            }
            Object i = m.get("ips");
            if (i instanceof List) for (Object o : (List<Object>) i) {
                if (o instanceof String && r.ips.size() < 200) {
                    String v = ((String) o).trim();
                    if (!v.isEmpty() && v.length() <= 128) r.ips.add(v);
                    else if (!v.isEmpty()) r.dropped++;
                } else r.dropped++;
            }
            r.ports = MiniJson.str(m, "ports", "").trim();
            if (r.ports.length() > 128) { r.ports = ""; r.dropped++; widened = true; }
            r.network = MiniJson.str(m, "network", "").trim().toLowerCase(Locale.ROOT);
            if (!r.network.isEmpty() && !r.network.equals("tcp")
                    && !r.network.equals("udp")
                    && !r.network.equals("tcp,udp") && !r.network.equals("udp,tcp")) {
                r.network = ""; widened = true;
            }
            if (r.id.isEmpty()) r.id = "r" + Profile.sha256Hex(r.name + r.action).substring(0, 12);
            // Imported/backup rules are validated at decode: an
            // invalid rule verbatim in the core config broke every
            // later connect (audit v2.30).
            if (widened || !validate(r).isEmpty()) {
                r.enabled = false;
                r.dropped++;
            }
            return r;
        }
    }

    // ------------------------------------------------------------- presets

    public static Rule presetIranDirect() {
        Rule r = new Rule("preset-iran", ACTION_DIRECT);
        r.id = "preset-iran";
        r.domains.add("geosite:category-ir");
        r.domains.add("domain:.ir");
        r.ips.add("geoip:ir");
        return r;
    }
    /** Iran-direct as TWO rules: Xray ANDs domain+ip in one field rule,
     *  so a combined rule would match almost nothing. */
    public static java.util.List<Rule> presetIranDirectRules() {
        Rule d = new Rule("preset-iran-domain", ACTION_DIRECT);
        d.id = "preset-iran-domain";
        d.domains.add("geosite:category-ir");
        d.domains.add("domain:.ir");
        Rule i = new Rule("preset-iran-ip", ACTION_DIRECT);
        i.id = "preset-iran-ip";
        i.ips.add("geoip:ir");
        java.util.List<Rule> out = new java.util.ArrayList<>();
        out.add(d); out.add(i);
        return out;
    }
    public static Rule presetAdsBlock() {
        Rule r = new Rule("preset-ads", ACTION_BLOCK);
        r.id = "preset-ads";
        r.domains.add("geosite:category-ads-all");
        return r;
    }
    /** Adult (+18) block (owner): geosite category-porn ships in
     *  the bundled geosite.dat (verified CATEGORY-PORN present). */
    public static Rule presetAdultBlock() {
        Rule r = new Rule("preset-adult", ACTION_BLOCK);
        r.id = "preset-adult";
        r.domains.add("geosite:category-porn");
        return r;
    }
    public static Rule presetLanDirect() {
        Rule r = new Rule("preset-lan", ACTION_DIRECT);
        r.id = "preset-lan";
        r.ips.add("geoip:private");
        return r;
    }
    /** Block QUIC: UDP/443 to block so apps fall back to TCP/TLS. */
    public static Rule presetBlockQuic() {
        Rule r = new Rule("preset-block-quic", ACTION_BLOCK);
        r.id = "preset-block-quic";
        r.network = "udp";
        r.ports = "443";
        return r;
    }

    // ------------------------------------------------------- offline tester

    public enum Verdict { MATCH, NO_MATCH, GEO_CORE_DECIDES }

    public static final class EvalResult {
        public final Verdict verdict;
        public final Rule rule;       // null when nothing matched
        public final String action;   // final action (proxy default)
        EvalResult(Verdict v, Rule r, String a) { verdict = v; rule = r; action = a; }
    }

    /**
     * Evaluate rules in order for a destination. domain may be "" when
     * only an IP is known and vice versa; port -1 / network "" = unknown
     * (conditions on unknown fields make the rule undecidable -> treated
     * as NO_MATCH unless geo, so the tester never over-claims).
     */
    public static EvalResult evaluate(List<Rule> rules, String domain, String ip,
                                      int port, String network) {
        EvalResult geoPending = null;
        for (Rule r : rules) {
            if (!r.enabled || r.isEmpty()) continue;
            Verdict v = matchRule(r, domain, ip, port, network);
            if (v == Verdict.MATCH) return new EvalResult(v, r, r.action);
            if (v == Verdict.GEO_CORE_DECIDES && geoPending == null) {
                geoPending = new EvalResult(v, r, r.action);
            }
        }
        if (geoPending != null) return geoPending;
        return new EvalResult(Verdict.NO_MATCH, null, ACTION_PROXY);
    }

    static Verdict matchRule(Rule r, String domain, String ip, int port, String network) {
        boolean geoPending = false;
        if (!r.domains.isEmpty()) {
            Verdict v = matchDomains(r.domains, domain);
            if (v == Verdict.NO_MATCH) return Verdict.NO_MATCH;
            if (v == Verdict.GEO_CORE_DECIDES) geoPending = true;
        }
        if (!r.ips.isEmpty()) {
            Verdict v = matchIps(r.ips, ip);
            if (v == Verdict.NO_MATCH) return Verdict.NO_MATCH;
            if (v == Verdict.GEO_CORE_DECIDES) geoPending = true;
        }
        if (!r.ports.isEmpty()) {
            if (port < 0 || !portMatches(r.ports, port)) return Verdict.NO_MATCH;
        }
        if (!r.network.isEmpty()) {
            if (network == null || network.isEmpty()) return Verdict.NO_MATCH;
            boolean ok = false;
            for (String n : r.network.split(",")) {
                if (n.trim().equalsIgnoreCase(network.trim())) ok = true;
            }
            if (!ok) return Verdict.NO_MATCH;
        }
        return geoPending ? Verdict.GEO_CORE_DECIDES : Verdict.MATCH;
    }

    static Verdict matchDomains(List<String> matchers, String domain) {
        boolean geo = false;
        String d = domain == null ? "" : domain.trim().toLowerCase(Locale.ROOT);
        for (String raw : matchers) {
            String m = raw.trim().toLowerCase(Locale.ROOT);
            if (m.startsWith("geosite:")) { geo = true; continue; }
            if (d.isEmpty()) continue;
            if (m.startsWith("full:")) {
                if (d.equals(m.substring(5))) return Verdict.MATCH;
            } else if (m.startsWith("keyword:")) {
                if (d.contains(m.substring(8))) return Verdict.MATCH;
            } else {
                String suffix = m.startsWith("domain:") ? m.substring(7) : m;
                if (suffix.startsWith(".")) suffix = suffix.substring(1);
                if (d.equals(suffix) || d.endsWith("." + suffix)) return Verdict.MATCH;
            }
        }
        return geo ? Verdict.GEO_CORE_DECIDES : Verdict.NO_MATCH;
    }

    static Verdict matchIps(List<String> matchers, String ip) {
        boolean geo = false;
        for (String raw : matchers) {
            String m = raw.trim().toLowerCase(Locale.ROOT);
            if (m.startsWith("geoip:")) {
                if (m.equals("geoip:private") && ip != null && isPrivateIp(ip)) {
                    return Verdict.MATCH;
                }
                geo = true;
                continue;
            }
            if (ip != null && !ip.isEmpty() && cidrMatches(m, ip)) return Verdict.MATCH;
        }
        return geo ? Verdict.GEO_CORE_DECIDES : Verdict.NO_MATCH;
    }

    /** inet_aton numeric spellings (2130706433, 0x7f000001,
     *  0177.0.0.1, 127.1) as a dotted quad, or null. Guards must
     *  judge the address, not the spelling (audit v2.47). */
    static String numericIpv4Dotted(String ip) {
        if (ip == null) return null;
        String h = ip.trim().toLowerCase(Locale.ROOT);
        if (h.isEmpty() || h.contains(":")) return null;
        String[] parts = h.split("\\.", -1);
        if (parts.length > 4) return null;
        long[] vals = new long[parts.length];
        for (int i = 0; i < parts.length; i++) {
            String part = parts[i];
            try {
                if (part.matches("0x[0-9a-f]+")) {
                    vals[i] = Long.parseLong(part.substring(2), 16);
                } else if (part.matches("0[0-7]+")) {
                    vals[i] = Long.parseLong(part, 8);
                } else if (part.matches("[0-9]+")) {
                    vals[i] = Long.parseLong(part, 10);
                } else {
                    return null;
                }
            } catch (NumberFormatException e) {
                return null;
            }
        }
        // inet_aton: the last part fills the remaining bytes.
        int n = parts.length;
        for (int i = 0; i < n - 1; i++) if (vals[i] > 255) return null;
        long lastMax = (1L << (8 * (5 - n))) - 1;
        if (vals[n - 1] > lastMax) return null;
        long v = vals[n - 1];
        for (int i = 0; i < n - 1; i++) v |= vals[i] << (8 * (3 - i));
        return (v >> 24) + "." + ((v >> 16) & 0xff) + "."
                + ((v >> 8) & 0xff) + "." + (v & 0xff);
    }

    public static boolean isPrivateIp(String ip) {
        if (ip != null && !isIpv4Literal(ip.trim())) {
            // Non-canonical spellings only: a canonical dotted
            // quad is judged as written below.
            String dotted = numericIpv4Dotted(ip);
            if (dotted != null) return isPrivateIp(dotted);
        }
        long v = ipv4ToLong(ip);
        if (v >= 0) {
            return cidrMatches("0.0.0.0/8", ip)
                    || cidrMatches("10.0.0.0/8", ip) || cidrMatches("172.16.0.0/12", ip)
                    || cidrMatches("192.168.0.0/16", ip) || cidrMatches("127.0.0.0/8", ip)
                    || cidrMatches("169.254.0.0/16", ip) || cidrMatches("100.64.0.0/10", ip)
                    || cidrMatches("192.0.0.0/24", ip) || cidrMatches("198.18.0.0/15", ip)
                    || cidrMatches("224.0.0.0/4", ip) || cidrMatches("240.0.0.0/4", ip);
        }
        String x = ip.trim().toLowerCase(Locale.ROOT).split("%")[0];
        // Expanded spellings (0:0:0:0:0:0:0:1,
        // 0:0:0:0:0:ffff:7f00:1) are the same addresses as the
        // compressed forms; judge the expanded groups, not the
        // spelling (audit v2.31 SSRF bypass).
        int[] g = expandIpv6(x);
        if (g != null) {
            boolean headZero = g[0]==0 && g[1]==0 && g[2]==0 && g[3]==0
                    && g[4]==0;
            if (headZero && g[5]==0 && g[6]==0 && g[7]<=1) return true;
            if (headZero && g[5]==0xffff) {
                return isPrivateIp((g[6]>>8)+"."+(g[6]&0xff)+"."
                        +(g[7]>>8)+"."+(g[7]&0xff));
            }
            // Embedded-IPv4 spellings (audit v2.38): compatible
            // ::a.b.c.d, translated ::ffff:0:a.b.c.d, NAT64
            // 64:ff9b::a.b.c.d and 6to4 2002:xxxx:: all carry an
            // IPv4 that guards must judge, not the spelling.
            if (headZero && g[5]==0)
                return isPrivateIp((g[6]>>8)+"."+(g[6]&0xff)+"."
                        +(g[7]>>8)+"."+(g[7]&0xff));
            if (g[0]==0 && g[1]==0 && g[2]==0 && g[3]==0 && g[4]==0xffff
                    && g[5]==0)
                return isPrivateIp((g[6]>>8)+"."+(g[6]&0xff)+"."
                        +(g[7]>>8)+"."+(g[7]&0xff));
            if (g[0]==0x64 && g[1]==0xff9b && g[2]==0 && g[3]==0
                    && g[4]==0 && g[5]==0)
                return isPrivateIp((g[6]>>8)+"."+(g[6]&0xff)+"."
                        +(g[7]>>8)+"."+(g[7]&0xff));
            if (g[0]==0x64 && g[1]==0xff9b && g[2]==1) return true;
            if (g[0]==0x2002)
                return isPrivateIp((g[1]>>8)+"."+(g[1]&0xff)+"."
                        +(g[2]>>8)+"."+(g[2]&0xff));
            if ((g[0] & 0xff00) == 0xff00) return true; // ff00::/8 multicast
            if (g[0]==0x0100 && g[1]==0 && g[2]==0 && g[3]==0) return true; // 100::/64 discard
            if (g[0]==0x2001 && g[1]==0) return true; // Teredo embeds IPv4
            if ((g[0] & 0xffc0) == 0xfe80) return true; // fe80::/10
            if ((g[0] & 0xfe00) == 0xfc00) return true; // fc00::/7
            return false;
        }
        if (x.startsWith("::ffff:")) return true; // fail closed
        return x.equals("::1") || x.equals("::");
    }

    static long ipv4ToLong(String ip) {
        if (ip == null) return -1;
        String[] parts = ip.trim().split("\\.");
        if (parts.length != 4) return -1;
        long v = 0;
        for (String part : parts) {
            try {
                int n = Integer.parseInt(part);
                if (n < 0 || n > 255) return -1;
                v = (v << 8) | n;
            } catch (NumberFormatException e) { return -1; }
        }
        return v;
    }

    /** IPv4 CIDR/single-IP match; IPv6 only exact / prefix-length via bytes. */
    public static boolean cidrMatches(String cidr, String ip) {
        String c = cidr.trim();
        int slash = c.indexOf('/');
        String base = slash >= 0 ? c.substring(0, slash) : c;
        int prefix = slash >= 0 ? Profile.parseInt(c.substring(slash + 1)) : -1;
        long b = ipv4ToLong(base), v = ipv4ToLong(ip);
        if (b >= 0 && v >= 0) {
            if (prefix < 0) return b == v;
            if (prefix == 0) return true;
            if (prefix > 32) return false;
            long mask = (0xffffffffL << (32 - prefix)) & 0xffffffffL;
            return (b & mask) == (v & mask);
        }
        // IPv6: compare expanded groups
        int[] bg = expandIpv6(base), vg = expandIpv6(ip);
        if (bg == null || vg == null) return base.equalsIgnoreCase(ip.trim());
        if (prefix < 0) prefix = 128;
        for (int i = 0; i < 8; i++) {
            int bits = Math.min(16, Math.max(0, prefix - i * 16));
            if (bits == 0) break;
            int mask = bits == 16 ? 0xffff : (0xffff << (16 - bits)) & 0xffff;
            if ((bg[i] & mask) != (vg[i] & mask)) return false;
        }
        return true;
    }

    static int[] expandIpv6(String ip) {
        if (ip == null || !ip.contains(":")) return null;
        String s = ip.trim().toLowerCase(Locale.ROOT);
        int dc = s.indexOf("::");
        List<String> head = new ArrayList<>(), tail = new ArrayList<>();
        if (dc >= 0) {
            String h = s.substring(0, dc), t = s.substring(dc + 2);
            if (!h.isEmpty()) for (String g : h.split(":")) head.add(g);
            if (!t.isEmpty()) for (String g : t.split(":")) tail.add(g);
        } else {
            for (String g : s.split(":")) head.add(g);
        }
        // Embedded IPv4 tail (::ffff:8.8.8.8) counts as two groups.
        List<String> lastList = !tail.isEmpty() ? tail : head;
        if (!lastList.isEmpty()
                && lastList.get(lastList.size() - 1).contains(".")) {
            long v = ipv4ToLong(lastList.remove(lastList.size() - 1));
            if (v < 0) return null;
            lastList.add(Integer.toHexString((int) (v >> 16)));
            lastList.add(Integer.toHexString((int) (v & 0xffff)));
        }
        if (head.size() + tail.size() > 8) return null;
        if (dc < 0 && head.size() != 8) return null;
        int[] out = new int[8];
        try {
            for (int i = 0; i < head.size(); i++) {
                out[i] = Integer.parseInt(head.get(i), 16);
                if (out[i] < 0 || out[i] > 0xffff) return null;
            }
            for (int i = 0; i < tail.size(); i++) {
                out[8 - tail.size() + i] = Integer.parseInt(tail.get(i), 16);
                if (out[8 - tail.size() + i] < 0
                        || out[8 - tail.size() + i] > 0xffff) return null;
            }
        } catch (NumberFormatException e) { return null; }
        return out;
    }

    public static boolean portMatches(String spec, int port) {
        for (String part : spec.split(",")) {
            String p = part.trim();
            int dash = p.indexOf('-');
            if (dash > 0) {
                int lo = Profile.parseInt(p.substring(0, dash));
                int hi = Profile.parseInt(p.substring(dash + 1));
                if (lo >= 0 && hi >= lo && port >= lo && port <= hi) return true;
            } else if (Profile.parseInt(p) == port) {
                return true;
            }
        }
        return false;
    }

    /** Validate a rule before saving; returns error code or "". */
    public static String validate(Rule r) {
        if (r == null) return "empty";
        if (!ACTION_PROXY.equals(r.action) && !ACTION_DIRECT.equals(r.action)
                && !ACTION_BLOCK.equals(r.action)) return "bad-action";
        if (r.isEmpty()) return "empty";
        for (String d : r.domains) {
            String m = d.trim().toLowerCase(Locale.ROOT);
            if (m.isEmpty() || m.contains(" ") || m.contains("://")) return "bad-domain";
            // Matcher syntax (audit v2.50): an invalid regexp or
            // empty geosite/domain/keyword reached the core and
            // rejected the WHOLE config, not just this rule.
            if (m.startsWith("regexp:")) {
                String rx = d.trim().substring(7);
                if (rx.isEmpty()) return "bad-domain";
                try { java.util.regex.Pattern.compile(rx); }
                catch (Exception e) { return "bad-domain"; }
            } else if (m.startsWith("geosite:")) {
                if (!m.substring(8).matches("[a-z0-9_@!.-]+"))
                    return "bad-domain";
            } else if (m.startsWith("domain:")
                    || m.startsWith("full:")) {
                String v = m.substring(m.indexOf(':') + 1);
                if (!v.matches("[a-z0-9.-]+") || v.startsWith(".")
                        && v.length() < 3) return "bad-domain";
            } else if (m.startsWith("keyword:")) {
                if (m.length() <= 8) return "bad-domain";
            } else if (m.contains(":")) {
                return "bad-domain";
            }
        }
        for (String i : r.ips) {
            String m = i.trim().toLowerCase(Locale.ROOT);
            if (m.startsWith("geoip:")) {
                if (!m.substring(6).matches("[a-z0-9_@!.-]+"))
                    return "bad-ip";
            } else {
                String addr = m.split("/")[0];
                boolean v4 = ipv4ToLong(addr) >= 0;
                if (!v4 && expandIpv6(addr) == null) return "bad-ip";
                int slash = m.indexOf('/');
                if (slash >= 0) {
                    int prefix = Profile.parseInt(m.substring(slash + 1));
                    if (prefix < 0 || prefix > (v4 ? 32 : 128))
                        return "bad-ip";
                }
            }
        }
        if (!r.ports.isEmpty()) {
            for (String part : r.ports.split(",")) {
                String p = part.trim();
                int dash = p.indexOf('-');
                int lo = Profile.parseInt(dash > 0 ? p.substring(0, dash) : p);
                int hi = dash > 0 ? Profile.parseInt(p.substring(dash + 1)) : lo;
                if (lo < 1 || hi > 65535 || hi < lo) return "bad-port";
            }
        }
        if (!r.network.isEmpty()) {
            for (String n : r.network.split(",")) {
                String x = n.trim().toLowerCase(Locale.ROOT);
                if (!x.equals("tcp") && !x.equals("udp")) return "bad-network";
            }
        }
        // A direct rule whose every matcher category is absent or
        // universal sends ALL TUN traffic direct (audit v2.38):
        // ports 1-65535 alone, regexp:.* alone, 0.0.0.0/0 alone.
        if (ACTION_DIRECT.equals(r.action) && isCatchAll(r))
            return "catch-all-direct";
        return "";
    }

    static boolean domainUniversal(String d) {
        String m = d.trim().toLowerCase(Locale.ROOT);
        if (m.equals("regexp:.*") || m.equals("regexp:.+")
                || m.equals("regexp:.") || m.equals("regexp:^.*$")
                || m.equals("regexp:^.+ $".replace(" ",""))
                || m.equals("regexp:^.*") || m.equals("regexp:.*$")
                || m.equals("keyword:") || m.equals("keyword:.")
                || m.equals("domain:") || m.equals("domain:*")
                || m.equals("full:")
                || m.equals("geosite:") || m.equals("geosite:all")
                || m.equals(".") || m.equals("*")) return true;
        // Probe other regexp spellings against sample domains
        // instead of enumerating them (same check as the custom
        // config guard): a pattern matching every sample excludes
        // no domain in practice. Scoped patterns such as
        // regexp:.*\.ir$ match none of the samples.
        if (m.startsWith("regexp:")) {
            try {
                java.util.regex.Pattern pat =
                        java.util.regex.Pattern.compile(m.substring(7));
                return pat.matcher("example.com").find()
                        && pat.matcher("a.b").find()
                        && pat.matcher("x").find();
            } catch (Exception ignored) { return false; }
        }
        return false;
    }
    static boolean ipUniversal(String i) {
        String m = i.trim().toLowerCase(Locale.ROOT);
        return m.equals("0.0.0.0/0") || m.equals("::/0")
                || m.equals("geoip:") || m.equals("geoip:all");
    }
    /** Domain matchers in one rule are OR-ed by the core: the
     *  category excludes nothing when it is absent OR when ANY
     *  entry is universal, even beside a scoped matcher
     *  (regexp:.* + domain:example.com still matches everything,
     *  audit v2.42). */
    static boolean domainCategoryUniversal(java.util.List<String> domains) {
        if (domains == null || domains.isEmpty()) return true;
        for (String d : domains) if (domainUniversal(d)) return true;
        return false;
    }
    /** Same OR semantics for ip matchers: geoip:all (or a CIDR
     *  union covering a whole family) beside geoip:ir is still
     *  universal (audit v2.42). */
    static boolean ipCategoryUniversal(java.util.List<String> ips) {
        if (ips == null || ips.isEmpty()) return true;
        for (String i : ips) if (ipUniversal(i)) return true;
        return cidrUnionUniversal(ips);
    }
    static boolean portsUniversal(String ports) {
        if (ports == null || ports.trim().isEmpty()) return true;
        boolean[] cov = new boolean[65536];
        for (String part : ports.split(",")) {
            String p = part.trim();
            int dash = p.indexOf('-');
            int lo = Profile.parseInt(dash > 0 ? p.substring(0, dash) : p);
            int hi = dash > 0 ? Profile.parseInt(p.substring(dash + 1)) : lo;
            if (lo < 1 || hi > 65535 || hi < lo) return false;
            for (int x = lo; x <= hi; x++) cov[x] = true;
        }
        for (int x = 1; x <= 65535; x++) if (!cov[x]) return false;
        return true;
    }
    /** True when the rule matches every connection: each matcher
     *  category absent or universal (categories AND together). */
    /** CIDR list whose union covers all IPv4 or all IPv6
     *  (0.0.0.0/1+128.0.0.0/1, ::/1+8000::/1, audit v2.39). */
    static boolean cidrUnionUniversal(java.util.Collection<String> ips) {
        for (int fam = 0; fam < 2; fam++) {
            java.util.List<java.math.BigInteger[]> iv =
                    new java.util.ArrayList<>();
            int bits = fam == 0 ? 32 : 128;
            for (String raw : ips) {
                String m = raw.trim().toLowerCase(Locale.ROOT);
                int slash = m.indexOf('/');
                if (slash < 0) continue;
                String addr = m.substring(0, slash);
                boolean v6 = addr.contains(":");
                if ((fam == 1) != v6) continue;
                int prefix;
                try { prefix = Integer.parseInt(m.substring(slash + 1)); }
                catch (NumberFormatException e) { continue; }
                if (prefix < 0 || prefix > bits) continue;
                java.math.BigInteger base = parseIpBig(addr, v6);
                if (base == null) continue;
                java.math.BigInteger size = java.math.BigInteger.ONE
                        .shiftLeft(bits - prefix);
                base = base.divide(size).multiply(size);
                iv.add(new java.math.BigInteger[]{base,
                        base.add(size).subtract(java.math.BigInteger.ONE)});
            }
            if (iv.isEmpty()) continue;
            iv.sort((a, b) -> a[0].compareTo(b[0]));
            java.math.BigInteger cur = java.math.BigInteger.ZERO;
            java.math.BigInteger max = java.math.BigInteger.ONE
                    .shiftLeft(bits).subtract(java.math.BigInteger.ONE);
            for (java.math.BigInteger[] x : iv) {
                if (x[0].compareTo(cur) > 0) break;
                if (x[1].compareTo(cur) >= 0)
                    cur = x[1].add(java.math.BigInteger.ONE);
                if (cur.compareTo(max) > 0) return true;
            }
            if (cur.compareTo(max) > 0) return true;
        }
        return false;
    }
    static java.math.BigInteger parseIpBig(String addr, boolean v6) {
        try {
            if (!v6) {
                String[] p = addr.split("\\.", -1);
                if (p.length != 4) return null;
                long v = 0;
                for (String x : p) {
                    int n = Integer.parseInt(x);
                    if (n < 0 || n > 255) return null;
                    v = (v << 8) | n;
                }
                return java.math.BigInteger.valueOf(v);
            }
            String a = addr;
            int zone = a.indexOf('%');
            if (zone >= 0) a = a.substring(0, zone);
            String[] halves = a.split("::", -1);
            if (halves.length > 2) return null;
            java.util.List<Integer> groups = new java.util.ArrayList<>();
            java.util.function.Function<String, java.util.List<Integer>>
                    parseSide = side -> {
                java.util.List<Integer> out = new java.util.ArrayList<>();
                if (side.isEmpty()) return out;
                for (String g : side.split(":", -1)) {
                    if (g.contains(".")) {
                        java.math.BigInteger v4 = parseIpBig(g, false);
                        if (v4 == null) return null;
                        out.add(v4.intValue() >>> 16);
                        out.add(v4.intValue() & 0xffff);
                    } else {
                        int n = Integer.parseInt(g, 16);
                        if (n < 0 || n > 0xffff) return null;
                        out.add(n);
                    }
                }
                return out;
            };
            java.util.List<Integer> left = parseSide.apply(halves[0]);
            if (left == null) return null;
            if (halves.length == 2) {
                java.util.List<Integer> right = parseSide.apply(halves[1]);
                if (right == null || left.size() + right.size() > 8)
                    return null;
                groups.addAll(left);
                for (int i = left.size() + right.size(); i < 8; i++)
                    groups.add(0);
                groups.addAll(right);
            } else {
                if (left.size() != 8) return null;
                groups.addAll(left);
            }
            java.math.BigInteger v = java.math.BigInteger.ZERO;
            for (int g : groups)
                v = v.shiftLeft(16).or(java.math.BigInteger.valueOf(g));
            return v;
        } catch (RuntimeException e) { return null; }
    }
    public static boolean isCatchAll(Rule r) {
        // Categories AND together, entries inside a category OR
        // together: a universal entry beside a scoped one still
        // makes its category universal (audit v2.42).
        if (!domainCategoryUniversal(r.domains)) return false;
        if (!ipCategoryUniversal(r.ips)) return false;
        if (!portsUniversal(r.ports)) return false;
        String n = r.network.trim().toLowerCase(Locale.ROOT);
        return n.isEmpty() || n.equals("tcp,udp") || n.equals("udp,tcp");
    }

    /** One contributor rectangle: ip interval [lo,hi) x ports. */
    private static final class Rect {
        final java.math.BigInteger lo, hi;
        final java.util.List<int[]> ports;
        final boolean portsFull;
        Rect(java.math.BigInteger lo, java.math.BigInteger hi,
             java.util.List<int[]> ports) {
            this.lo = lo; this.hi = hi; this.ports = ports;
            this.portsFull = portIntervalsCoverAll(ports);
        }
    }
    /** Port intervals cover 1..65535, except possibly 53 (the
     *  core DNS rule pre-empts it, audit v2.38). */
    static boolean portIntervalsCoverAll(java.util.List<int[]> iv) {
        java.util.List<int[]> sorted = new java.util.ArrayList<>(iv);
        sorted.sort((a, b) -> Integer.compare(a[0], b[0]));
        int cur = 1;
        for (int[] x : sorted) {
            if (x[0] > cur) {
                if (cur == 53 && x[0] == 54) cur = 54;
                else return false;
            }
            if (x[1] >= cur) cur = x[1] + 1;
            if (cur > 65535) return true;
        }
        return cur > 65535;
    }
    static java.util.List<int[]> portIntervals(String ports) {
        java.util.List<int[]> out = new java.util.ArrayList<>();
        if (ports == null || ports.trim().isEmpty()) {
            out.add(new int[]{1, 65535});
            return out;
        }
        for (String part : ports.split(",")) {
            String p = part.trim();
            int dash = p.indexOf('-');
            int lo = Profile.parseInt(dash > 0 ? p.substring(0, dash) : p);
            int hi = dash > 0 ? Profile.parseInt(p.substring(dash + 1)) : lo;
            if (lo < 1 || hi > 65535 || hi < lo) continue;
            out.add(new int[]{lo, hi});
        }
        return out;
    }

    /** Catch-all across SEPARATE direct rules (audits v2.38-v2.42):
     *  split port ranges (1-32767 + 32768-65535), CIDR halves
     *  (0.0.0.0/1 + 128.0.0.0/1), and their cross products with
     *  network (halves on tcp + halves on udp, quarter rules
     *  ip-half x port-half) are still all-direct. Judged per
     *  (address family, network) slice, as before: covering every
     *  port of one family on tcp alone already sends that slice
     *  direct. Contributors are enabled direct rules whose domain
     *  category is universal (absent, or any universal entry such
     *  as regexp:.* beside a scoped matcher); a genuinely scoped
     *  domain category (domain:example.com, geosite:category-ir)
     *  never contributes. Geoip entries other than geoip:all
     *  (geoip:ir, geoip:private) contribute no rectangle, so
     *  legitimate scoped direct rules stay. */
    public static String validateAll(java.util.List<Rule> rules) {
        if (rules == null) return "";
        for (int fam = 0; fam < 2; fam++)
            for (String net : new String[]{"tcp", "udp"})
                if (sliceCatchAll(rules, fam == 1, net))
                    return "catch-all-direct";
        return "";
    }
    private static boolean sliceCatchAll(java.util.List<Rule> rules,
                                         boolean v6, String net) {
        int bits = v6 ? 128 : 32;
        java.math.BigInteger space = java.math.BigInteger.ONE
                .shiftLeft(bits);
        java.util.List<Rect> rects = new java.util.ArrayList<>();
        java.util.Set<String> seen = new java.util.HashSet<>();
        for (Rule r : rules) {
            if (r == null || !r.enabled
                    || !ACTION_DIRECT.equals(r.action)) continue;
            if (!domainCategoryUniversal(r.domains)) continue;
            String n = r.network.trim().toLowerCase(Locale.ROOT);
            if (!n.isEmpty()) {
                boolean has = false;
                for (String t : n.split(","))
                    if (t.trim().equals(net)) has = true;
                if (!has) continue;
            }
            java.util.List<int[]> ports = portIntervals(r.ports);
            if (ports.isEmpty()) continue;
            java.util.List<java.math.BigInteger[]> iv =
                    new java.util.ArrayList<>();
            if (r.ips.isEmpty()) {
                iv.add(new java.math.BigInteger[]{
                        java.math.BigInteger.ZERO, space});
            } else {
                for (String raw : r.ips) {
                    String m = raw.trim().toLowerCase(Locale.ROOT);
                    if (m.equals("geoip:all") || m.equals("geoip:")) {
                        iv.add(new java.math.BigInteger[]{
                                java.math.BigInteger.ZERO, space});
                        continue;
                    }
                    if (m.startsWith("geoip:")) continue; // scoped
                    int slash = m.indexOf('/');
                    String addr = slash >= 0 ? m.substring(0, slash) : m;
                    if (addr.contains(":") != v6) continue;
                    int prefix = slash >= 0
                            ? Profile.parseInt(m.substring(slash + 1))
                            : bits;
                    if (prefix < 0 || prefix > bits) continue;
                    java.math.BigInteger base = parseIpBig(addr, v6);
                    if (base == null) continue;
                    java.math.BigInteger size = java.math.BigInteger.ONE
                            .shiftLeft(bits - prefix);
                    base = base.divide(size).multiply(size);
                    iv.add(new java.math.BigInteger[]{base,
                            base.add(size)});
                }
            }
            if (iv.isEmpty()) continue;
            // Merge overlapping/adjacent ip intervals of this rule.
            iv.sort((a, b) -> a[0].compareTo(b[0]));
            java.util.List<java.math.BigInteger[]> merged =
                    new java.util.ArrayList<>();
            for (java.math.BigInteger[] x : iv) {
                if (!merged.isEmpty()
                        && x[0].compareTo(
                                merged.get(merged.size() - 1)[1]) <= 0) {
                    java.math.BigInteger[] last =
                            merged.get(merged.size() - 1);
                    if (x[1].compareTo(last[1]) > 0) last[1] = x[1];
                } else merged.add(x);
            }
            StringBuilder portKey = new StringBuilder();
            for (int[] p : ports)
                portKey.append(p[0]).append('-').append(p[1]).append(',');
            for (java.math.BigInteger[] x : merged) {
                String key = x[0] + ":" + x[1] + ":" + portKey;
                if (seen.add(key)) rects.add(new Rect(x[0], x[1], ports));
            }
            // Pathological backups must not make decode quadratic;
            // fail closed (contributors get disabled) instead of
            // silently passing an unchecked union.
            if (rects.size() > 2048) return true;
        }
        if (rects.isEmpty()) return false;
        java.util.TreeSet<java.math.BigInteger> bounds =
                new java.util.TreeSet<>();
        bounds.add(java.math.BigInteger.ZERO);
        bounds.add(space);
        for (Rect rc : rects) { bounds.add(rc.lo); bounds.add(rc.hi); }
        java.util.List<java.math.BigInteger> pts =
                new java.util.ArrayList<>(bounds);
        long work = 0;
        for (int i = 0; i + 1 < pts.size(); i++) {
            java.math.BigInteger seg = pts.get(i);
            if (seg.compareTo(space) >= 0) break;
            boolean full = false;
            boolean[] cov = null;
            for (Rect rc : rects) {
                if (++work > 4000000L) return true; // fail closed
                if (rc.lo.compareTo(seg) > 0
                        || rc.hi.compareTo(seg) <= 0) continue;
                if (rc.portsFull) { full = true; break; }
                if (cov == null) cov = new boolean[65536];
                for (int[] p : rc.ports)
                    for (int x = p[0]; x <= p[1]; x++) cov[x] = true;
            }
            if (!full) {
                if (cov == null) return false;
                for (int x = 1; x <= 65535; x++)
                    if (x != 53 && !cov[x]) return false;
            }
        }
        return true;
    }
    /** Disable every domain-universal direct rule when their union
     *  is a catch-all; domain-scoped direct rules stay. A rule
     *  like regexp:.* + domain:example.com contributed through its
     *  universal entry, so it is disabled too (audit v2.42).
     *  Returns count. */
    public static int disableCatchAllUnion(java.util.List<Rule> rules) {
        if (rules == null || validateAll(rules).isEmpty()) return 0;
        int n = 0;
        for (Rule r : rules) {
            if (r == null || !r.enabled
                    || !ACTION_DIRECT.equals(r.action)) continue;
            if (domainCategoryUniversal(r.domains)) {
                r.enabled = false; r.dropped++; n++;
            }
        }
        return n;
    }

    // --------------------------------------------------------- per-app data

    public static final String PER_APP_OFF = "off";
    public static final String PER_APP_ALLOW = "allow";   // only these use VPN
    public static final String PER_APP_DISALLOW = "disallow"; // these bypass VPN

    /** Per-app split-tunnel selection (data layer; Builder wiring in service). */
    /** Canonical per-app mode; legacy spellings from older builds /
     *  backups map onto the three real modes, unknown stays unknown
     *  (reported, never silently treated as off = all-apps VPN). */
    public static String normalizePerAppMode(String mode) {
        String m = mode == null ? "" : mode.trim().toLowerCase(Locale.ROOT);
        switch (m) {
            case "": case "off": case "none": case "disabled": return PER_APP_OFF;
            case "allow": case "only": case "allowlist": case "whitelist":
            case "selected": return PER_APP_ALLOW;
            case "disallow": case "bypass": case "disallowlist":
            case "blacklist": case "exclude": case "excluded":
                return PER_APP_DISALLOW;
            default: return m;
        }
    }
    public static boolean isValidPackageName(String pkg) {
        return pkg != null && pkg.length() <= 255
                && pkg.matches("[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)+");
    }
    /** Packages that can actually be handed to the TUN builder:
     *  valid, de-duplicated, own package excluded (loop prevention).
     *  Deleted packages are NOT known here; the service skips those
     *  individually and only fails when nothing could be applied. */
    public static List<String> perAppCandidates(PerApp perApp, String ownPackage) {
        List<String> out = new ArrayList<>();
        if (perApp == null || perApp.packages == null) return out;
        for (String pkg : perApp.packages) {
            if (pkg == null) continue;
            String v = pkg.trim();
            if (!isValidPackageName(v) || v.equals(ownPackage)) continue;
            if (!out.contains(v)) out.add(v);
        }
        return out;
    }
    /** Explicit per-app configuration problem, or "" when usable.
     *  Allow-mode with no selected app must never silently become
     *  "all apps through VPN". */
    public static String perAppIssue(PerApp perApp, boolean proxyOnly) {
        return perAppIssue(perApp, proxyOnly, null);
    }
    public static String perAppIssue(PerApp perApp, boolean proxyOnly,
                                     String ownPackage) {
        if (perApp == null) return "";
        String mode = normalizePerAppMode(perApp.mode);
        if (PER_APP_OFF.equals(mode)) return "";
        if (!PER_APP_ALLOW.equals(mode) && !PER_APP_DISALLOW.equals(mode)) {
            return "perapp-mode";
        }
        if (proxyOnly) return "perapp-proxy-only";
        if (PER_APP_ALLOW.equals(mode)
                && perAppCandidates(perApp, ownPackage).isEmpty()) {
            return "perapp-empty-allow";
        }
        return "";
    }
    /** True for a canonical dotted-quad IPv4 literal: decimal
     *  parts, no sign, no leading zeros (octal spellings are a
     *  different address to inet_aton). */
    public static boolean isIpv4Literal(String s) {
        if (s == null) return false;
        String[] parts = s.trim().split("\\.", -1);
        if (parts.length != 4) return false;
        for (String part : parts) {
            if (!part.matches("[0-9]+")) return false;
            if (part.length() > 1 && part.startsWith("0")) return false;
            try {
                if (Integer.parseInt(part) > 255) return false;
            } catch (NumberFormatException e) { return false; }
        }
        return true;
    }

    /** Usable TUN interface address: canonical private unicast
     *  host inside its /30 (not network/broadcast/loopback/
     *  multicast/public). */
    public static boolean isValidTunAddrV4(String s) {
        if (!isIpv4Literal(s)) return false;
        String v = s.trim();
        long n = ipv4ToLong(v);
        int last = (int) (n & 0xff);
        if (last % 4 == 0 || last % 4 == 3) return false;
        return cidrMatches("10.0.0.0/8", v)
                || cidrMatches("172.16.0.0/12", v)
                || cidrMatches("192.168.0.0/16", v);
    }

    /** Private/loopback literal host in any spelling: dotted,
     *  mapped, integer (2130706433), hex, octal/short inet_aton
     *  forms and localhost. Shared by subscription, Aether and
     *  custom-DNS guards (audit v2.45). */
    public static boolean privateLiteralHost(String host) {
        if (host == null) return true;
        String h = host.trim().toLowerCase(Locale.ROOT);
        if (h.startsWith("[") && h.endsWith("]"))
            h = h.substring(1, h.length() - 1);
        while (h.endsWith(".")) h = h.substring(0, h.length() - 1);
        if (h.equals("localhost") || h.endsWith(".localhost")
                || h.equals("0.0.0.0") || h.equals("::")) return true;
        if (h.matches("0x[0-9a-f]+")) {
            try {
                long v = Long.parseLong(h.substring(2), 16);
                if (v > 0xffffffffL) return true;
                return isPrivateIp((v >> 24) + "." + ((v >> 16) & 0xff)
                        + "." + ((v >> 8) & 0xff) + "." + (v & 0xff));
            } catch (NumberFormatException e) { return true; }
        }
        String[] parts = h.split("\\.", -1);
        boolean allNumeric = parts.length > 1;
        for (String part : parts)
            if (!part.matches("0x[0-9a-f]+|[0-9]+")) allNumeric = false;
        if (allNumeric && !isIpv4Literal(h)) return true;
        if (isPrivateIp(h)) return true;
        if (h.matches("[0-9]+")) {
            if (h.length() > 1 && h.startsWith("0")) return true;
            try {
                long v = Long.parseLong(h);
                if (v < 0 || v > 0xffffffffL) return true;
                return isPrivateIp((v >> 24) + "." + ((v >> 16) & 0xff)
                        + "." + ((v >> 8) & 0xff) + "." + (v & 0xff));
            } catch (NumberFormatException e) { return true; }
        }
        return false;
    }
    public static boolean isIpLiteral(String s) {
        if (s == null) return false;
        String v = s.trim();
        return isIpv4Literal(v) || expandIpv6(v) != null;
    }

    /** Normalize a pasted site link/domain to a bare host, or null. */
    public static String siteDomain(String input) {
        if (input == null) return null;
        String v = input.trim().toLowerCase(java.util.Locale.ROOT);
        if (v.startsWith("https://")) v = v.substring(8);
        else if (v.startsWith("http://")) v = v.substring(7);
        int slash = v.indexOf('/');
        if (slash >= 0) v = v.substring(0, slash);
        int at = v.lastIndexOf('@');
        if (at >= 0) v = v.substring(at + 1);
        int colon = v.indexOf(':');
        if (colon >= 0) v = v.substring(0, colon);
        if (v.startsWith("www.")) v = v.substring(4);
        if (!v.matches("[a-z0-9]([a-z0-9-]*[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+")) return null;
        return v;
    }

    public static class PerApp {
        public String mode = PER_APP_OFF;
        /** Mode to restore when re-enabled (turning per-app off and
         *  back on must not silently flip bypass -> allow-only). */
        public String lastMode = PER_APP_ALLOW;
        public final List<String> packages = new ArrayList<>();
        public int dropped = 0;
        public PerApp copy() {
            PerApp c = new PerApp();
            c.mode = mode; c.lastMode = lastMode;
            c.packages.addAll(packages);
            c.dropped = dropped;
            return c;
        }
        /** Switch mode, remembering the last active one. */
        public void setMode(String newMode) {
            String m = normalizePerAppMode(newMode);
            if (PER_APP_ALLOW.equals(mode) || PER_APP_DISALLOW.equals(mode)) {
                lastMode = mode;
            }
            mode = m;
            if (PER_APP_ALLOW.equals(m) || PER_APP_DISALLOW.equals(m)) {
                lastMode = m;
            }
        }
        /** Re-enable with the previous mode (allow only as default). */
        public void enable() {
            mode = PER_APP_DISALLOW.equals(normalizePerAppMode(lastMode))
                    ? PER_APP_DISALLOW : PER_APP_ALLOW;
            lastMode = mode;
        }
        public Map<String, Object> toMap() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("mode", normalizePerAppMode(mode));
            m.put("lastMode", normalizePerAppMode(lastMode));
            m.put("packages", new ArrayList<>(packages));
            return m;
        }
        @SuppressWarnings("unchecked")
        public static PerApp fromMap(Map<String, Object> m) {
            PerApp p = new PerApp();
            if (m == null) return p;
            p.mode = normalizePerAppMode(MiniJson.str(m, "mode", PER_APP_OFF));
            String last = normalizePerAppMode(
                    MiniJson.str(m, "lastMode", ""));
            p.lastMode = (PER_APP_ALLOW.equals(last)
                    || PER_APP_DISALLOW.equals(last)) ? last
                    : (PER_APP_DISALLOW.equals(p.mode)
                            ? PER_APP_DISALLOW : PER_APP_ALLOW);
            Object pkgs = m.get("packages");
            if (pkgs instanceof List) {
                for (Object o : (List<Object>) pkgs) {
                    if (!(o instanceof String)) { p.dropped++; continue; }
                    String pkg = ((String) o).trim();
                    if (isValidPackageName(pkg) && p.packages.size() < 500
                            && !p.packages.contains(pkg)) p.packages.add(pkg);
                    else if (!p.packages.contains(pkg)) p.dropped++;
                }
            }
            return p;
        }
    }
}
