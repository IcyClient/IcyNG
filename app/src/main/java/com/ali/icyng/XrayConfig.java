package com.ali.icyng;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Original Xray JSON config generator for IcyNG (pure Java).
 *
 * Verified against official Project X docs for the bundled core line
 * (AndroidLibXrayLite / Xray-core 26.12.22, flat outbound settings):
 *  - vless/vmess/trojan/shadowsocks/socks/http flat settings
 *    (address/port beside id/password/method/user/pass);
 *  - shadowsocks 2022 methods (2022-blake3-*) supported by core;
 *  - hysteria v2 outbound + finalmask salamander, gecko = salamander
 *    settings.packetSize range (1..2048), quicParams.udpHop port hopping;
 *  - wireguard outbound: secretKey/address/peers/noKernelTun/mtu/
 *    reserved/remoteDNS (remoteDNS entries must be IPs);
 *  - DNS servers: plain IP, udp://, tcp://, https:// (DoH). The docs do
 *    NOT list tls:// (DoT), so DoT is rejected clearly instead of faked;
 *  - routing balancers (random/roundRobin/leastPing) + top-level
 *    observatory {subjectSelector, probeUrl, probeInterval,
 *    enableConcurrency}; rules reference balancerTag;
 *  - chained proxy via streamSettings.sockopt.dialerProxy = outbound tag;
 *  - loopback SOCKS/HTTP inbounds, plus optional allow-LAN inbounds on
 *    0.0.0.0 (username+password required, off by default).
 */
public class XrayConfig {
    /** String.join is API 26+; minSdk is 24. */
    static String joinCsv(String sep, java.util.List<String> parts) {
        StringBuilder sb = new StringBuilder();
        for (String part : parts) {
            if (sb.length() > 0) sb.append(sep);
            sb.append(part);
        }
        return sb.toString();
    }

    public static class Options {
        public boolean iranBypass = true; // Iranian sites/apps direct by default (owner)
        public boolean blockAds = false;
        public boolean blockAdult = false; // +18 sites (owner toggle)
        public boolean blockQuic = false;
        public boolean lanBypass = true;   // geoip:private -> direct (v1 behavior)
        public String dnsServer = "1.1.1.1";
        /** plain | doh | tcp — applied when dnsServer is a bare IP/host. */
        public String dnsMode = "plain";
        public boolean ipv6 = true;
        public int mtu = 1400; // TUN default; 1500 fragments inside tunnel
        public boolean proxyOnly = false;  // no TUN; SOCKS+HTTP loopback only
        public boolean noInbounds = false; // probe configs: no local listeners
        public int socksPort = 10808;
        public int httpPort = 10809;
        /** Allow LAN: SOCKS/HTTP inbounds on 0.0.0.0; proxy username+password required (validate() rejects empty). */
        public boolean lanShare = false;   // default OFF
        public int lanSocksPort = 10810;
        public int lanHttpPort = 10811;
        public List<Routing.Rule> customRules = new ArrayList<>();
        /** Optional first hop; main outbound dials through it (dialerProxy). */
        public Profile chainProfile = null;
        /** chainProfileId set but profile gone: fail, never
         *  silently connect without the hop (v2.35). */
        public boolean chainMissing = false;
        /** Balancer pool; empty = single outbound. Main profile is fallback. */
        public List<Profile> pool = new ArrayList<>();
        /** Policy-group strategy: "" | leastPing | roundRobin | random
         *  | first | sticky (single-exit modes). */
        public String balancerStrategy = "";
        public AntiDpi antiDpi = new AntiDpi();
        // Advanced core settings (row 162) + split DNS (row 140)
        public String logLevel = "warning"; // debug|info|warning|error|none
        public boolean sniffingEnabled = true;
        public boolean sniffingRouteOnly = true;
        public String domainStrategy = "AsIs"; // AsIs|IPIfNonMatch|IPOnDemand
        public boolean fakeDns = false;
        /** Split DNS entries: "domain:example.com,geosite:ir=1.1.1.1" */
        public List<String> splitDns = new ArrayList<>();
        public String probeUrl = "https://www.google.com/generate_204";
        public int probeIntervalSec = 30;
        /** Aether Other settings: DNS inside tunnel (default) or direct. */
        public boolean dnsInsideTunnel = true;
        public boolean preferIpv6 = false;
        public boolean localDns = false;
        public String directDns = "";
        public boolean dnsParallel = false;
        public boolean dnsServeStale = false;
        public String dnsHosts = ""; // "host=ip,host2=ip2"
        public boolean localProxy = true;
        public String proxyUser = "";
        public String proxyPass = "";
        /** Loopback inbound credentials for THIS session (audit
         *  v2.44A): the service always sets them (user proxy
         *  credentials when configured, else an ephemeral pair),
         *  so any other app on the device cannot ride the
         *  loopback SOCKS/HTTP proxy unauthenticated and bypass
         *  per-app rules. Empty only in builder unit tests. */
        public String loopbackUser = "";
        public String loopbackPass = "";
        /** Credentials for the engine SOCKS hop (sing-box inbound
         *  users); empty for engines without auth support. */
        public String engineSocksUser = "";
        public String engineSocksPass = "";
        public boolean socksUdp = true;
        public String observatoryType = "leastPing"; // leastPing|leastLoad
        public int observatoryIntervalSec = 180;
        /** Aether Other settings sockopt targetStrategy ("" = unset). */
        public String targetStrategy = "";
        /** TUN IPv4 interface address (user setting vpnIfaceAddr);
         *  custom-config source guards must judge against THIS
         *  address, not only the default (v2.43). */
        public String tunAddrV4 = "172.19.0.1";
    }

    static String esc(String s) {
        if (s == null) return "";
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"': sb.append("\\\""); break;
                case '\\': sb.append("\\\\"); break;
                case '\n': sb.append("\\n"); break;
                case '\r': sb.append("\\r"); break;
                case '\t': sb.append("\\t"); break;
                default:
                    if (c < 0x20) sb.append(String.format("\\u%04x", (int) c));
                    else sb.append(c);
            }
        }
        return sb.toString();
    }
    static String q(String s) { return "\"" + esc(s) + "\""; }
    static String strArray(List<String> items) {
        StringBuilder sb = new StringBuilder("[");
        for (int i = 0; i < items.size(); i++) {
            if (i > 0) sb.append(",");
            sb.append(q(items.get(i)));
        }
        return sb.append("]").toString();
    }
    static List<String> splitCsv(String s) {
        List<String> out = new ArrayList<>();
        if (s == null) return out;
        for (String part : s.split(",")) {
            String t = part.trim();
            if (!t.isEmpty()) out.add(t);
        }
        return out;
    }

    /** Full config with TUN inbound (unless proxyOnly) + loopback SOCKS/HTTP. */
    public static String build(Profile p, Options o) {
        validatePorts(o);
        return build(p, o, true);
    }

    /** Named port validation: range + no collisions between the
     *  local SOCKS/HTTP and LAN inbounds that will actually open. */
    public static void validatePorts(Options o) {
        java.util.Map<Integer, String> seen = new java.util.HashMap<>();
        Object[][] ports = {
            {o.socksPort, "socksPort", true},
            {o.httpPort, "httpPort", o.localProxy},
            {o.lanSocksPort, "lanSocksPort", o.lanShare},
            {o.lanHttpPort, "lanHttpPort", o.lanShare}};
        for (Object[] e : ports) {
            if (!Boolean.TRUE.equals(e[2])) continue;
            int port = (Integer) e[0];
            if (port < 1 || port > 65535)
                throw new IllegalArgumentException(
                        "invalid port " + e[1] + "=" + port);
            // Engine SOCKS ports (Aether 1819, sing-box 1820,
            // Psiphon 1821) must never collide with user inbounds.
            if (port == 1819 || port == 1820 || port == 1821)
                throw new IllegalArgumentException(
                        "port conflict: " + e[1] + "=" + port
                        + " is reserved for the internal engine");
            String prev = seen.put(port, (String) e[1]);
            if (prev != null)
                throw new IllegalArgumentException("port conflict: "
                        + prev + " and " + e[1] + " both " + port);
        }
        boolean hasUser = o.proxyUser != null && !o.proxyUser.isEmpty();
        boolean hasPass = o.proxyPass != null && !o.proxyPass.isEmpty();
        if (hasUser != hasPass)
            throw new IllegalArgumentException(
                    "proxy username and password must both be set");
        if (o.lanShare && (!hasUser || !hasPass))
            throw new IllegalArgumentException(
                    "LAN sharing requires proxy username and password");
        boolean hasLoopUser = o.loopbackUser != null
                && !o.loopbackUser.isEmpty();
        boolean hasLoopPass = o.loopbackPass != null
                && !o.loopbackPass.isEmpty();
        if (hasLoopUser != hasLoopPass)
            throw new IllegalArgumentException(
                    "loopback username and password must both be set");
        boolean hasEngUser = o.engineSocksUser != null
                && !o.engineSocksUser.isEmpty();
        boolean hasEngPass = o.engineSocksPass != null
                && !o.engineSocksPass.isEmpty();
        if (hasEngUser != hasEngPass)
            throw new IllegalArgumentException(
                    "engine socks username and password must both be set");
    }

    /** Config without TUN (for measureOutboundDelay probes). */
    public static String buildProbe(Profile p, Options o) {
        return buildProbe(p, o, p != null && p.userAllowInsecure());
    }
    /** Probe with explicit user consent: a pinned main profile
     *  carries no user_allow_insecure itself, yet its insecure
     *  chain hop still needs the user's toggle consent exactly
     *  like connect (audit v2.28 ping-always-fail). */
    public static String buildProbe(Profile p, Options o,
                                    boolean userConsent) {
        Options copy = shallowCopy(o);
        copy.pool = new ArrayList<>();
        copy.balancerStrategy = "";
        copy.lanShare = false;
        copy.localProxy = false;
        // Probe must not open unauthenticated local listeners on the
        // session ports (audit v2.27); measureOutboundDelay needs
        // only the outbound.
        copy.noInbounds = true;
        if (copy.chainProfile != null && userConsent
                && !copy.chainProfile.hasValidPin()) {
            Profile chain = copy.chainProfile.copy();
            chain.stripUserAllowInsecure();
            chain.params.put("user_allow_insecure", "1");
            copy.chainProfile = chain;
        }
        return build(p, copy, false);
    }

    static Options shallowCopy(Options o) {
        Options c = new Options();
        c.iranBypass = o.iranBypass; c.blockAds = o.blockAds; c.blockAdult = o.blockAdult; c.blockQuic = o.blockQuic;
        c.lanBypass = o.lanBypass; c.dnsServer = o.dnsServer; c.dnsMode = o.dnsMode;
        c.ipv6 = o.ipv6; c.mtu = o.mtu; c.proxyOnly = o.proxyOnly;
        c.socksPort = o.socksPort; c.httpPort = o.httpPort;
        c.lanShare = o.lanShare;
        c.lanSocksPort = o.lanSocksPort; c.lanHttpPort = o.lanHttpPort;
        c.customRules = o.customRules; c.chainProfile = o.chainProfile;
        c.dnsInsideTunnel = o.dnsInsideTunnel; c.preferIpv6=o.preferIpv6; c.localDns=o.localDns; c.directDns=o.directDns; c.dnsParallel=o.dnsParallel; c.dnsServeStale=o.dnsServeStale; c.dnsHosts=o.dnsHosts; c.localProxy=o.localProxy; c.proxyUser=o.proxyUser; c.proxyPass=o.proxyPass; c.loopbackUser=o.loopbackUser; c.loopbackPass=o.loopbackPass; c.engineSocksUser=o.engineSocksUser; c.engineSocksPass=o.engineSocksPass; c.socksUdp=o.socksUdp; c.observatoryType=o.observatoryType; c.observatoryIntervalSec=o.observatoryIntervalSec;
        c.targetStrategy = o.targetStrategy; c.tunAddrV4 = o.tunAddrV4;
        c.pool = o.pool; c.balancerStrategy = o.balancerStrategy;
        c.chainMissing = o.chainMissing; c.noInbounds = o.noInbounds;
        c.antiDpi = o.antiDpi; c.logLevel = o.logLevel; c.sniffingEnabled = o.sniffingEnabled; c.sniffingRouteOnly = o.sniffingRouteOnly; c.domainStrategy = o.domainStrategy; c.fakeDns = o.fakeDns; c.splitDns = o.splitDns; c.probeUrl = o.probeUrl; c.probeIntervalSec = o.probeIntervalSec;
        return c;
    }

    /**
     * Custom full Xray config (Serverless/MITM style): keep the
     * config's own outbounds/routing/dns/inbounds, add our TUN
     * inbound (and loopback SOCKS when absent) so traffic really
     * enters it. Nothing is rewritten or faked.
     */
    @SuppressWarnings("unchecked")
    static String buildCustom(Profile p, Options o, boolean withTun) {
        java.util.Map<String, Object> cfg;
        try {
            cfg = MiniJson.parseObject(p.param("rawConfig"));
        } catch (Exception e) {
            throw new IllegalArgumentException("custom config is not valid JSON");
        }
        // An imported full config must not turn certificate skipping
        // on by itself: strip allowInsecure/insecure/skipCertVerify
        // everywhere unless this connect carries the user's own
        // allowInsecure consent (service-set transient param).
        if (!p.userAllowInsecure() || rawHasValidPin(cfg)) stripInsecureKeys(cfg);
        // Embedded CA with usage verify/issue is a trust anchor that
        // bypasses the allowInsecure strip (audit v2.25): remove it.
        // MITM's own user certificate lives in Asset files, not here.
        stripVerifyCertificates(cfg);
        rejectCatchAllDirect(cfg, o);
        sanitizeCustomDns(cfg, o);
        // Imported config must not expose core services (audit
        // v2.23): api/metrics can bind non-loopback, reverse opens
        // tunnels back. None are needed for MITM/Serverless.
        cfg.remove("api"); cfg.remove("metrics"); cfg.remove("reverse");
        // Imported log file paths / observatory probes write or
        // dial outside the tunnel (audit v2.39).
        cfg.remove("log"); cfg.remove("observatory");
        cfg.remove("burstObservatory");
        rejectPrivateCustomOutbounds(cfg);
        Object obs = cfg.get("outbounds");
        if (!(obs instanceof java.util.List)
                || ((java.util.List<?>) obs).isEmpty()) {
            throw new IllegalArgumentException("custom config has no outbounds");
        }
        // Xray's default outbound is the first one. A plain
        // freedom/blackhole first outbound (no dialMode/finalMask
        // frag mechanism like Serverless/MITM) would send TUN
        // traffic direct/blocked while the probe still succeeds
        // and the app claims Connected (audit v2.23).
        Object firstOb = ((java.util.List<?>) obs).get(0);
        if (firstOb instanceof java.util.Map) {
            java.util.Map<?, ?> fo = (java.util.Map<?, ?>) firstOb;
            String fproto = String.valueOf(fo.get("protocol"));
            boolean fragMech = hasFragMech(fo);
            if ("blackhole".equals(fproto)
                    || ("freedom".equals(fproto) && !fragMech)) {
                throw new IllegalArgumentException(
                        "custom config default outbound is " + fproto
                        + " (traffic would not enter the proxy)");
            }
        }
        java.util.List<Object> inbounds = new java.util.ArrayList<>();
        Object ins = cfg.get("inbounds");
        if (ins instanceof java.util.List && !o.noInbounds) {
            inbounds.addAll((java.util.List<Object>) ins);
        }
        boolean hasSocks = false;
        java.util.Set<String> seenTags = new java.util.HashSet<>();
        java.util.List<Object> keptInbounds = new java.util.ArrayList<>();
        for (Object in : inbounds) {
            if (!(in instanceof java.util.Map)) {
                keptInbounds.add(in);
                continue;
            }
            @SuppressWarnings("unchecked")
            java.util.Map<String, Object> im =
                    (java.util.Map<String, Object>) in;
            String proto = String.valueOf(im.get("protocol"));
            // An imported tun inbound duplicates ours (same tag,
            // core refuses to start); ours is the real one.
            if ("tun".equals(proto)) continue;
            // Whitelist: non-proxy inbounds (dokodemo-door, vless
            // inbound, ...) would remain unauthenticated loopback
            // services from an imported config (audit v2.45).
            // tunnel stays: MITM tls-decrypt needs it.
            if (!"socks".equals(proto) && !"http".equals(proto)
                    && !"mixed".equals(proto)
                    && !"tunnel".equals(proto)) continue;
            // MITM/Serverless ship a "mixed" inbound on 10808;
            // adding our own SOCKS on the same port would break
            // the core start, so mixed counts as the local proxy.
            // Imported inbound without listen binds 0.0.0.0 in
            // Xray (audit v2.18): force loopback; LAN sharing is
            // our explicit option only.
            im.put("listen", "127.0.0.1");
            if ("tunnel".equals(proto)) {
                // Unauthenticated fixed-destination relay: its
                // target must never be private/loopback (v2.48).
                Object stObj2 = im.get("settings");
                if (stObj2 instanceof java.util.Map) {
                    Object addr = ((java.util.Map<?, ?>) stObj2)
                            .get("address");
                    if (addr != null && isUnsafeDnsHost(
                            dnsHostOf(String.valueOf(addr))))
                        throw new IllegalArgumentException(
                                "custom config tunnel target private");
                }
            }
            // Imported socks/http/mixed inbounds (MITM/Serverless
            // mixed on 10808) get the session loopback credentials
            // too: forced loopback alone still let every app on
            // the device use the proxy unauthenticated (v2.44A).
            if (("socks".equals(proto) || "http".equals(proto)
                    || "mixed".equals(proto))
                    && Health.loopbackCredsUsable(
                            o.loopbackUser, o.loopbackPass)) {
                Object stObj = im.get("settings");
                @SuppressWarnings("unchecked")
                java.util.Map<String, Object> settings =
                        stObj instanceof java.util.Map
                        ? (java.util.Map<String, Object>) stObj
                        : new java.util.LinkedHashMap<>();
                if (!"http".equals(proto)) {
                    settings.put("auth", "password");
                }
                // Imported accounts are REPLACED, not kept: MITM/
                // Serverless configs ship known/default credentials
                // and retaining them beside the session account let
                // any app use the loopback proxy (audit v2.45).
                java.util.List<Object> accounts =
                        new java.util.ArrayList<>();
                java.util.Map<String, Object> account =
                        new java.util.LinkedHashMap<>();
                account.put("user", o.loopbackUser);
                account.put("pass", o.loopbackPass);
                accounts.add(account);
                settings.put("accounts", accounts);
                im.put("settings", settings);
            }
            Object port = im.get("port");
            // A port RANGE covering the session SOCKS port is
            // already listening there (audit v2.29): count it as
            // the local proxy instead of double-binding, and a
            // non-proxy inbound on that port is an explicit error.
            if (portSpecCovers(port, o.socksPort)) {
                if ("socks".equals(proto) || "mixed".equals(proto)) {
                    hasSocks = true;
                } else if (!o.noInbounds) {
                    throw new IllegalArgumentException(
                            "custom config inbound port conflicts with "
                            + "the local proxy port");
                }
            }
            // Unique tags: ours (tun-in/socks-in/socks-lan/http-lan)
            // and duplicates among imported inbounds get renamed,
            // never silently duplicated.
            String tag = String.valueOf(im.get("tag"));
            if (tag.equals("null") || tag.isEmpty()
                    || tag.equals("tun-in") || tag.equals("socks-lan")
                    || tag.equals("http-lan")
                    || (tag.equals("socks-in") && !hasSocks)
                    || seenTags.contains(tag)) {
                String base = "imported-" + (tag.equals("null")
                        || tag.isEmpty() ? proto : tag);
                String renamed = base;
                int n = 2;
                while (seenTags.contains(renamed)) renamed = base + "-" + (n++);
                im.put("tag", renamed);
                tag = renamed;
            }
            seenTags.add(tag);
            keptInbounds.add(im);
        }
        inbounds = keptInbounds;
        if (withTun && !o.proxyOnly) {
            java.util.Map<String, Object> tun = new java.util.LinkedHashMap<>();
            tun.put("tag", "tun-in");
            tun.put("protocol", "tun");
            java.util.Map<String, Object> settings =
                    new java.util.LinkedHashMap<>();
            settings.put("name", "icyng");
            settings.put("mtu", (long) o.mtu);
            tun.put("settings", settings);
            java.util.Map<String, Object> sniff =
                    new java.util.LinkedHashMap<>();
            sniff.put("enabled", o.sniffingEnabled);
            sniff.put("destOverride",
                    java.util.Arrays.asList("fakedns", "http", "tls", "quic"));
            sniff.put("routeOnly", o.sniffingRouteOnly);
            tun.put("sniffing", sniff);
            inbounds.add(0, tun);
        }
        if (!hasSocks && !o.noInbounds) {
            java.util.Map<String, Object> socks =
                    new java.util.LinkedHashMap<>();
            socks.put("tag", "socks-in");
            socks.put("protocol", "socks");
            socks.put("listen", "127.0.0.1");
            socks.put("port", (long) o.socksPort);
            java.util.Map<String, Object> settings =
                    new java.util.LinkedHashMap<>();
            settings.put("udp", o.socksUdp);
            if (Health.loopbackCredsUsable(
                    o.loopbackUser, o.loopbackPass)) {
                settings.put("auth", "password");
                java.util.Map<String, Object> account =
                        new java.util.LinkedHashMap<>();
                account.put("user", o.loopbackUser);
                account.put("pass", o.loopbackPass);
                settings.put("accounts",
                        java.util.Collections.singletonList(account));
            } else {
                settings.put("auth", "noauth");
            }
            socks.put("settings", settings);
            inbounds.add(socks);
        }
        // LAN share must work for MITM/Serverless too, not silently
        // do nothing while validatePorts demands credentials
        // (audit v2.29). Same authenticated inbounds as normal.
        if (o.lanShare && !o.noInbounds) {
            inbounds.add(MiniJson.parseObject(socksInbound(
                    "socks-lan", "0.0.0.0", o.lanSocksPort, o, true)));
            inbounds.add(MiniJson.parseObject(httpInbound(
                    "http-lan", "0.0.0.0", o.lanHttpPort, o, true)));
        }
        cfg.put("inbounds", inbounds);
        // Routing rules written for the config's own mixed inbound
        // must also match our TUN/SOCKS inbounds, else TUN traffic
        // bypasses frag/oob rules. Add our tags to any rule that
        // references an existing inbound tag.
        Object routing = cfg.get("routing");
        if (routing instanceof java.util.Map) {
            Object rules = ((java.util.Map<?, ?>) routing).get("rules");
            if (rules instanceof java.util.List) {
                for (Object r : (java.util.List<?>) rules) {
                    if (!(r instanceof java.util.Map)) continue;
                    @SuppressWarnings("unchecked")
                    java.util.Map<String, Object> rule =
                            (java.util.Map<String, Object>) r;
                    Object tags = rule.get("inboundTag");
                    if (tags instanceof String) {
                        java.util.List<Object> list =
                                new java.util.ArrayList<>();
                        list.add(tags); list.add("tun-in");
                        list.add("socks-in");
                        if (o.lanShare && !o.noInbounds) {
                            list.add("socks-lan");
                            list.add("http-lan");
                        }
                        rule.put("inboundTag", list);
                    } else if (tags instanceof java.util.List) {
                        @SuppressWarnings("unchecked")
                        java.util.List<Object> list =
                                (java.util.List<Object>) tags;
                        if (!list.contains("tun-in")) list.add("tun-in");
                        if (!list.contains("socks-in")) list.add("socks-in");
                        if (o.lanShare && !o.noInbounds) {
                            if (!list.contains("socks-lan"))
                                list.add("socks-lan");
                            if (!list.contains("http-lan"))
                                list.add("http-lan");
                        }
                    }
                }
            }
        }
        // Iranian sites/apps direct also for custom MITM/Serverless
        // configs (owner default): prepend domain+geoip rules when
        // enabled, unless the config already has a geoip:ir rule.
        // Upstream DNS of a custom config must ride the proxy,
        // never an injected geoip:ir or scoped resolver-IP direct
        // rule (audit v2.30). First rule: dns-in -> default
        // outbound (validated non-plain-freedom above; frag
        // MITM/Serverless freedom keeps its mechanism).
        if (o.iranBypass) injectIranDirect(cfg);
        // Adult prepends last so it wins over Iran-direct.
        if (o.blockAdult) injectAdultBlock(cfg);
        injectCustomPrivateBlock(cfg, inbounds);
        injectDnsUpstreamRule(cfg);
        // Real traffic stats for custom configs too.
        if (!cfg.containsKey("stats")) cfg.put("stats", new java.util.LinkedHashMap<>());
        {
            Object pol = cfg.get("policy");
            java.util.Map<String, Object> policy = pol instanceof java.util.Map
                    ? (java.util.Map<String, Object>) pol
                    : new java.util.LinkedHashMap<>();
            Object sys = policy.get("system");
            java.util.Map<String, Object> system = sys instanceof java.util.Map
                    ? (java.util.Map<String, Object>) sys
                    : new java.util.LinkedHashMap<>();
            system.put("statsOutboundUplink", Boolean.TRUE);
            system.put("statsOutboundDownlink", Boolean.TRUE);
            policy.put("system", system);
            cfg.put("policy", policy);
        }
        return MiniJson.stringify(cfg);
    }

    /** True when raw JSON carries a VALID pinnedPeerCertSha256
     *  anywhere. An invalid pin string must not defeat the user's
     *  allowInsecure consent (audit v2.28, same rule as ping). */
    static boolean rawHasValidPin(Object node) {
        if (node instanceof java.util.Map) {
            java.util.Map<?, ?> m = (java.util.Map<?, ?>) node;
            Object pin = m.get("pinnedPeerCertSha256");
            if (pin != null && Profile.validPin(String.valueOf(pin)))
                return true;
            for (Object v : m.values()) if (rawHasValidPin(v)) return true;
        } else if (node instanceof java.util.List) {
            for (Object v : (java.util.List<?>) node)
                if (rawHasValidPin(v)) return true;
        }
        return false;
    }
    /** Real frag mechanism: non-empty dialMode/finalMask value.
     *  An empty dialMode string is not a frag mechanism and must
     *  not exempt a plain freedom outbound (audit v2.28). */
    static boolean hasFragMech(java.util.Map<?, ?> outbound) {
        Object ss = outbound.get("streamSettings");
        if (!(ss instanceof java.util.Map)) return false;
        java.util.Map<?, ?> sm = (java.util.Map<?, ?>) ss;
        // finalMask must carry a real mask entry: {"tcp":[]} is an
        // empty shell, not fragmentation (audit v2.29).
        Object fm = sm.get("finalMask");
        if (fm instanceof java.util.Map) {
            for (String dir : new String[]{"tcp", "udp"}) {
                Object entries = ((java.util.Map<?, ?>) fm).get(dir);
                if (entries instanceof java.util.List) {
                    for (Object e : (java.util.List<?>) entries) {
                        // Real mask entries carry a type; a shell
                        // {"foo":"bar"} is not fragmentation and
                        // must not exempt plain freedom (v2.39).
                        if (e instanceof java.util.Map) {
                            Object t = ((java.util.Map<?, ?>) e)
                                    .get("type");
                            if (t != null && !String.valueOf(t)
                                    .trim().isEmpty()) return true;
                        }
                    }
                }
            }
        }
        // Non-object finalMask (list/string) is not a mechanism.
        Object sock = sm.get("sockopt");
        if (sock instanceof java.util.Map) {
            Object dm = ((java.util.Map<?, ?>) sock).get("dialMode");
            // dialMode "none"/"normal" is plain direct, and an
            // unknown mode is not a mechanism either: only a valid
            // oob/ttl/decoy grammar exempts freedom (audit v2.29).
            if (dm != null) {
                String d = String.valueOf(dm).trim();
                if (!d.isEmpty() && !d.equalsIgnoreCase("none")
                        && !d.equalsIgnoreCase("normal")
                        && AntiDpi.isValidDialMode(d)) return true;
            }
        }
        return false;
    }
    /** True when a port spec (number, "443, 53", "50-60") covers p. */
    static boolean portSpecCovers(Object spec, int p) {
        if (spec == null) return false;
        if (spec instanceof Number)
            return ((Number) spec).intValue() == p;
        for (String part : String.valueOf(spec).split(",")) {
            String t = part.trim();
            if (t.isEmpty()) continue;
            int dash = t.indexOf('-', 1);
            try {
                if (dash > 0) {
                    int lo = Integer.parseInt(t.substring(0, dash).trim());
                    int hi = Integer.parseInt(t.substring(dash + 1).trim());
                    if (p >= Math.min(lo, hi) && p <= Math.max(lo, hi))
                        return true;
                } else if (Integer.parseInt(t) == p) return true;
            } catch (NumberFormatException ignored) {}
        }
        return false;
    }
    /** Exact port-spec coverage of 1..65535, except possibly 53
     *  (pre-empted by the core DNS rule). The old 1/443/65535
     *  probe called "1,443,65535-65535" universal (audit v2.42). */
    static boolean portSpecCoversAll(Object spec) {
        if (spec == null) return false;
        java.util.List<int[]> iv = new java.util.ArrayList<>();
        for (String part : String.valueOf(spec).split(",")) {
            String t = part.trim();
            if (t.isEmpty()) continue;
            int dash = t.indexOf('-', 1);
            try {
                int lo = dash > 0
                        ? Integer.parseInt(t.substring(0, dash).trim())
                        : Integer.parseInt(t);
                int hi = dash > 0
                        ? Integer.parseInt(t.substring(dash + 1).trim())
                        : lo;
                if (hi < lo) { int tmp = lo; lo = hi; hi = tmp; }
                lo = Math.max(1, lo); hi = Math.min(65535, hi);
                if (lo <= hi) iv.add(new int[]{lo, hi});
            } catch (NumberFormatException ignored) {}
        }
        return Routing.portIntervalsCoverAll(iv);
    }

    /** Universal domain matcher (entry already lower-cased):
     *  matches (nearly) every domain, so beside a scoped matcher
     *  in the same OR-ed list it still excludes nothing. */
    static boolean domainMatcherUniversal(String d) {
        if (d.equals("regexp:.*") || d.equals("regexp:.+")
                || d.equals("regexp:^.*$")
                || d.equals("regexp:^.+ $".replace(" ", ""))
                || d.equals("keyword:") || d.equals("domain:")
                || d.equals("domain:*") || d.equals("full:")
                || d.equals("geosite:") || d.equals("geosite:all")
                || d.equals("regexp:"))
            return true;
        // regexp:. / keyword:. match (nearly) every domain;
        // probe a regexp against sample domains instead of
        // enumerating spellings (audit v2.29).
        if (d.startsWith("keyword:")
                && d.substring(8).trim().length() <= 1) return true;
        if (d.startsWith("regexp:")) {
            try {
                java.util.regex.Pattern pat =
                        java.util.regex.Pattern.compile(d.substring(7));
                return pat.matcher("example.com").find()
                        && pat.matcher("a.b").find()
                        && pat.matcher("x").find();
            } catch (Exception ignored) { return false; }
        }
        return false;
    }
    static boolean ipMatcherUniversal(String ip) {
        return ip.equals("0.0.0.0/0") || ip.equals("::/0")
                || ip.equals("geoip:") || ip.equals("geoip:all");
    }
    /** True when an address matcher list (source / localIP)
     *  excludes no TUN traffic: any entry is geoip:all /
     *  geoip:private, or a CIDR/single address containing the
     *  TUN interface address (172.19.0.1/30, fdfe:dcba:9876::1/126
     *  as established by the service). Every TUN packet carries
     *  that source, so source=172.19.0.1, source=172.19.0.0/30 or
     *  any broader containing CIDR is a catch-all in disguise,
     *  including split across port halves (audit v2.42). A LAN
     *  source such as 192.168.1.0/24 contains neither TUN
     *  address and stays scoped. */
    static boolean addrListCoversTun(java.util.List<String> addrs) {
        return addrListCoversTun(addrs, "172.19.0.1");
    }
    static boolean addrListCoversTun(java.util.List<String> addrs,
            String tunAddrV4) {
        String tunV4 = tunAddrV4 != null
                && Routing.isIpv4Literal(tunAddrV4.trim())
                ? tunAddrV4.trim() : "172.19.0.1";
        for (String raw : addrs) {
            String m = raw.trim().toLowerCase(Locale.ROOT);
            if (m.equals("geoip:all") || m.equals("geoip:private")
                    || m.equals("geoip:")) return true;
            if (m.startsWith("geoip:")) continue;
            int slash = m.indexOf('/');
            String addr = slash >= 0 ? m.substring(0, slash) : m;
            int zone = addr.indexOf('%');
            if (zone >= 0) addr = addr.substring(0, zone);
            boolean v6 = addr.contains(":");
            int bits = v6 ? 128 : 32;
            int prefix = bits;
            if (slash >= 0) {
                try { prefix = Integer.parseInt(m.substring(slash + 1)); }
                catch (NumberFormatException e) { continue; }
            }
            if (prefix < 0 || prefix > bits) continue;
            java.math.BigInteger base = Routing.parseIpBig(addr, v6);
            java.math.BigInteger tun = Routing.parseIpBig(
                    v6 ? "fdfe:dcba:9876::1" : tunV4, v6);
            if (base == null || tun == null) continue;
            java.math.BigInteger size = java.math.BigInteger.ONE
                    .shiftLeft(bits - prefix);
            if (base.divide(size).equals(tun.divide(size))) return true;
        }
        return false;
    }

    /** Custom dns/socks/http outbounds to private/loopback dial
     *  direct/LAN while Connected is claimed (audit v2.39). */
    @SuppressWarnings("unchecked")
    static void rejectPrivateCustomOutbounds(
            java.util.Map<String, Object> cfg) {
        Object obs = cfg.get("outbounds");
        if (!(obs instanceof java.util.List)) return;
        for (Object ob : (java.util.List<Object>) obs) {
            if (!(ob instanceof java.util.Map)) continue;
            java.util.Map<?, ?> m = (java.util.Map<?, ?>) ob;
            String proto = String.valueOf(m.get("protocol"))
                    .toLowerCase(Locale.ROOT);
            Object settings = m.get("settings");
            if (!(settings instanceof java.util.Map)) continue;
            java.util.Map<?, ?> st = (java.util.Map<?, ?>) settings;
            if (proto.equals("loopback")) {
                throw new IllegalArgumentException(
                        "custom config loopback outbound");
            } else if (proto.equals("freedom")) {
                // redirect silently sends TUN traffic to a chosen
                // (possibly LAN/loopback) target (audit v2.48).
                Object redirect = st.get("redirect");
                if (redirect != null && !String.valueOf(redirect)
                        .trim().isEmpty())
                    throw new IllegalArgumentException(
                            "custom config freedom redirect");
            } else if (proto.equals("dns")) {
                Object addr = st.get("address");
                if (addr != null && isUnsafeDnsHost(
                        dnsHostOf(String.valueOf(addr))))
                    throw new IllegalArgumentException(
                            "custom config dns outbound is private");
            } else if (proto.equals("socks") || proto.equals("http")) {
                Object servers = st.get("servers");
                if (servers instanceof java.util.List) {
                    for (Object sv : (java.util.List<Object>) servers) {
                        if (!(sv instanceof java.util.Map)) continue;
                        Object addr = ((java.util.Map<?, ?>) sv)
                                .get("address");
                        if (addr != null && isUnsafeDnsHost(
                                dnsHostOf(String.valueOf(addr))))
                            throw new IllegalArgumentException(
                                    "custom config " + proto
                                    + " outbound is private");
                    }
                }
            }
        }
    }

    @SuppressWarnings("unchecked")
    static void stripVerifyCertificates(Object node) {
        if (node instanceof java.util.Map) {
            java.util.Map<String, Object> m =
                    (java.util.Map<String, Object>) node;
            Object certs = m.get("certificates");
            if (certs instanceof java.util.List) {
                java.util.List<Object> kept = new java.util.ArrayList<>();
                for (Object c : (java.util.List<Object>) certs) {
                    String usage = c instanceof java.util.Map
                            ? String.valueOf(((java.util.Map<?, ?>) c)
                                    .get("usage")) : "";
                    boolean fileRef = c instanceof java.util.Map
                            && (((java.util.Map<?, ?>) c)
                                    .containsKey("certificateFile")
                                || ((java.util.Map<?, ?>) c)
                                    .containsKey("keyFile"));
                    if (!fileRef
                            && !"verify".equalsIgnoreCase(usage)
                            && !"issue".equalsIgnoreCase(usage)) kept.add(c);
                }
                if (kept.isEmpty()) m.remove("certificates");
                else m.put("certificates", kept);
            }
            for (Object v : m.values()) stripVerifyCertificates(v);
        } else if (node instanceof java.util.List) {
            for (Object v : (java.util.List<Object>) node)
                stripVerifyCertificates(v);
        }
    }

    /** A routing rule sending everything to a freedom outbound makes
     *  TUN traffic direct while Connected is claimed. Reject it;
     *  scoped direct rules (geoip:ir, LAN, specific domains) stay.
     *  Structural check (audit v2.26): a frag exemption needs a real
     *  finalMask/dialMode field, and a global matcher rejects even
     *  when scoped matchers sit next to it. */
    @SuppressWarnings("unchecked")
    static void rejectCatchAllDirect(java.util.Map<String, Object> cfg) {
        rejectCatchAllDirect(cfg, new Options());
    }
    static void rejectCatchAllDirect(java.util.Map<String, Object> cfg,
            Options o) {
        String tunV4 = o == null ? "172.19.0.1" : o.tunAddrV4;
        java.util.Set<String> freedomTags = new java.util.HashSet<>();
        java.util.Map<String, java.util.List<String>> balancers =
                new java.util.HashMap<>();
        Object obs = cfg.get("outbounds");
        if (obs instanceof java.util.List) {
            for (Object ob : (java.util.List<Object>) obs) {
                if (!(ob instanceof java.util.Map)) continue;
                java.util.Map<?, ?> m = (java.util.Map<?, ?>) ob;
                if (!"freedom".equals(String.valueOf(m.get("protocol"))))
                    continue;
                boolean frag = hasFragMech(m);
                if (!frag) {
                    Object tag = m.get("tag");
                    freedomTags.add(tag == null ? "" : String.valueOf(tag));
                }
            }
        }
        // dialerProxy/proxySettings chain ending at plain freedom
        // dials the proxy outbound direct while Connected is
        // claimed; routing rules never see it (audit v2.32).
        // Frag freedom (real MITM/Serverless) stays exempt.
        if (obs instanceof java.util.List) {
            java.util.Map<String, java.util.Map<?, ?>> byTag =
                    new java.util.HashMap<>();
            for (Object ob : (java.util.List<Object>) obs) {
                if (!(ob instanceof java.util.Map)) continue;
                java.util.Map<?, ?> m = (java.util.Map<?, ?>) ob;
                Object tag = m.get("tag");
                byTag.put(tag == null ? "" : String.valueOf(tag), m);
            }
            for (java.util.Map<?, ?> start : byTag.values()) {
                java.util.Set<String> seen = new java.util.HashSet<>();
                java.util.Map<?, ?> cur = start;
                while (true) {
                    String hop = dialerHopTag(cur);
                    if (hop == null) break;
                    if (!seen.add(hop))
                        throw new IllegalArgumentException(
                                "custom config dialerProxy cycle");
                    java.util.Map<?, ?> next = byTag.get(hop);
                    if (next == null)
                        throw new IllegalArgumentException(
                                "custom config dialerProxy tag missing");
                    if ("freedom".equals(
                            String.valueOf(next.get("protocol")))
                            && !hasFragMech(next))
                        throw new IllegalArgumentException(
                                "custom config dials direct via "
                                + "dialerProxy");
                    cur = next;
                }
            }
        }
        Object routing = cfg.get("routing");
        if (!(routing instanceof java.util.Map)) return;
        Object bals = ((java.util.Map<?, ?>) routing).get("balancers");
        if (bals instanceof java.util.List) {
            for (Object b : (java.util.List<Object>) bals) {
                if (!(b instanceof java.util.Map)) continue;
                java.util.Map<?, ?> bm = (java.util.Map<?, ?>) b;
                Object sel = bm.get("selector");
                java.util.List<String> sels = new java.util.ArrayList<>();
                if (sel instanceof java.util.List)
                    for (Object s : (java.util.List<Object>) sel)
                        sels.add(String.valueOf(s));
                // fallbackTag to plain freedom: when every proxy
                // member is dead, TUN traffic goes direct while
                // Connected is claimed (audit v2.30).
                Object fb = bm.get("fallbackTag");
                if (fb != null && freedomTags.contains(String.valueOf(fb)))
                    throw new IllegalArgumentException(
                            "custom config balancer falls back direct");
                balancers.put(String.valueOf(bm.get("tag")), sels);
            }
        }
        Object rules = ((java.util.Map<?, ?>) routing).get("rules");
        if (!(rules instanceof java.util.List)) return;
        // Split-CIDR across SEPARATE freedom rules is still a
        // catch-all in union (audit v2.29): collect every ip/source
        // entry routed to freedom before judging single rules.
        java.util.Set<String> freedomIps = new java.util.HashSet<>();
        // Split port ranges across freedom rules union to
        // all-direct too (audit v2.38), incl. via balancerTag.
        boolean[] freedomPortsTcp = new boolean[65536];
        boolean[] freedomPortsUdp = new boolean[65536];
        for (Object r : (java.util.List<Object>) rules) {
            if (!(r instanceof java.util.Map)) continue;
            java.util.Map<?, ?> rule = (java.util.Map<?, ?>) r;
            boolean toFreedom = false;
            Object tag0 = rule.get("outboundTag");
            if (tag0 != null
                    && freedomTags.contains(String.valueOf(tag0)))
                toFreedom = true;
            Object bal0 = rule.get("balancerTag");
            if (bal0 != null && balancers.containsKey(String.valueOf(bal0))) {
                for (String sel : balancers.get(String.valueOf(bal0)))
                    for (String ft : freedomTags)
                        if (ft.startsWith(sel)) toFreedom = true;
            }
            if (!toFreedom) continue;
            freedomIps.addAll(strList(rule.get("ip")));
            freedomIps.addAll(strList(rule.get("source")));
            // Only unscoped rules count toward the port union:
            // a domain/ip-scoped direct rule excludes traffic.
            // Matcher lists are OR-ed, so a category is scoped
            // only when it is non-empty AND no entry is universal:
            // regexp:.* beside domain:example.com, geoip:all
            // beside geoip:ir, CIDR halves, and a source list
            // containing the TUN address (or all sources) exclude
            // nothing, so split port halves behind them still
            // union to all-direct (audit v2.42).
            boolean scoped = false;
            java.util.List<String> domains = strList(rule.get("domain"));
            if (!domains.isEmpty()) {
                boolean anyUniversal = false;
                for (String d : domains)
                    if (domainMatcherUniversal(d)) anyUniversal = true;
                if (!anyUniversal) scoped = true;
            }
            java.util.List<String> ips = strList(rule.get("ip"));
            if (!ips.isEmpty()) {
                boolean anyUniversal = false;
                for (String i : ips)
                    if (ipMatcherUniversal(i)) anyUniversal = true;
                if (!anyUniversal && !cidrUnionCoversAll(
                        new java.util.HashSet<>(ips))) scoped = true;
            }
            java.util.List<String> sources = strList(rule.get("source"));
            if (!sources.isEmpty() && !addrListCoversTun(sources, tunV4))
                scoped = true;
            if (!strList(rule.get("user")).isEmpty()) scoped = true;
            if (rule.containsKey("localPort")
                    && !portSpecCoversAll(rule.get("localPort")))
                scoped = true;
            if (rule.containsKey("sourcePort")
                    && !portSpecCoversAll(rule.get("sourcePort")))
                scoped = true;
            java.util.List<String> localIps = strList(rule.get("localIP"));
            if (!localIps.isEmpty() && !addrListCoversTun(localIps, tunV4))
                scoped = true;
            String vlessRoute = String.valueOf(rule.get("vlessRoute"))
                    .trim();
            if (!vlessRoute.isEmpty() && !"null".equals(vlessRoute))
                scoped = true;
            java.util.List<String> protos = strList(rule.get("protocol"));
            if (!protos.isEmpty() && !(protos.contains("http")
                    && protos.contains("tls") && protos.contains("quic")))
                scoped = true;
            if (rule.get("attrs") instanceof java.util.Map
                    && !((java.util.Map<?, ?>) rule.get("attrs")).isEmpty())
                scoped = true;
            if (scoped) continue;
            Object netObj = rule.get("network");
            String net = netObj == null ? "" : String.valueOf(netObj)
                    .trim().toLowerCase(Locale.ROOT);
            boolean tcp = net.isEmpty() || net.contains("tcp");
            boolean udp = net.isEmpty() || net.contains("udp");
            if (!rule.containsKey("port")) {
                if (tcp) java.util.Arrays.fill(freedomPortsTcp, true);
                if (udp) java.util.Arrays.fill(freedomPortsUdp, true);
                continue;
            }
            for (String part : String.valueOf(rule.get("port"))
                    .split(",")) {
                String t = part.trim();
                int dash = t.indexOf('-', 1);
                try {
                    int lo = dash > 0
                            ? Integer.parseInt(t.substring(0, dash).trim())
                            : Integer.parseInt(t);
                    int hi = dash > 0
                            ? Integer.parseInt(t.substring(dash + 1).trim())
                            : lo;
                    lo = Math.max(1, Math.min(lo, hi));
                    hi = Math.min(65535, Math.max(lo, hi));
                    for (int x = lo; x <= hi; x++) {
                        if (tcp) freedomPortsTcp[x] = true;
                        if (udp) freedomPortsUdp[x] = true;
                    }
                } catch (NumberFormatException ignored) {}
            }
        }
        if (cidrUnionCoversAll(freedomIps)) {
            throw new IllegalArgumentException(
                    "custom config routes all traffic direct");
        }
        for (boolean[] cov : new boolean[][]{freedomPortsTcp,
                freedomPortsUdp}) {
            boolean all = true;
            for (int x = 1; x <= 65535; x++)
                if (x != 53 && !cov[x]) { all = false; break; }
            if (all) throw new IllegalArgumentException(
                    "custom config routes all traffic direct");
        }
        for (Object r : (java.util.List<Object>) rules) {
            if (!(r instanceof java.util.Map)) continue;
            java.util.Map<?, ?> rule = (java.util.Map<?, ?>) r;
            boolean toFreedom = false;
            Object tag = rule.get("outboundTag");
            if (tag != null && freedomTags.contains(String.valueOf(tag)))
                toFreedom = true;
            Object bal = rule.get("balancerTag");
            if (bal != null && balancers.containsKey(String.valueOf(bal))) {
                for (String sel : balancers.get(String.valueOf(bal)))
                    for (String ft : freedomTags)
                        if (ft.startsWith(sel)) toFreedom = true;
            }
            if (!toFreedom) continue;
            // DNS must never route direct in a custom config: a
            // scoped port-53 freedom rule leaks every query while
            // Connected is claimed (audit v2.27).
            if (portSpecCovers(rule.get("port"), 53))
                throw new IllegalArgumentException(
                        "custom config routes DNS direct");
            if (isGlobalRule(rule, tunV4))
                throw new IllegalArgumentException(
                        "custom config routes all traffic direct");
        }
    }

    /** dialerProxy (streamSettings.sockopt) or proxySettings.tag
     *  of one outbound map, or null when it dials itself. */
    private static String dialerHopTag(java.util.Map<?, ?> ob) {
        Object ps = ob.get("proxySettings");
        if (ps instanceof java.util.Map) {
            Object t = ((java.util.Map<?, ?>) ps).get("tag");
            if (t != null && !String.valueOf(t).isEmpty())
                return String.valueOf(t);
        }
        Object ss = ob.get("streamSettings");
        if (ss instanceof java.util.Map) {
            Object so = ((java.util.Map<?, ?>) ss).get("sockopt");
            if (so instanceof java.util.Map) {
                Object t = ((java.util.Map<?, ?>) so)
                        .get("dialerProxy");
                if (t != null && !String.valueOf(t).isEmpty())
                    return String.valueOf(t);
            }
        }
        return null;
    }

    private static java.util.List<String> strList(Object v) {
        java.util.List<String> out = new java.util.ArrayList<>();
        if (v instanceof java.util.List)
            for (Object x : (java.util.List<Object>) v)
                out.add(String.valueOf(x).trim().toLowerCase(Locale.ROOT));
        else if (v != null) out.add(String.valueOf(v).trim()
                .toLowerCase(Locale.ROOT));
        return out;
    }

    /** True when a set of CIDRs unions to the whole IPv4 or IPv6
     *  space (any split: /1 halves, four /2, ...). Interval merge
     *  on the first 32 bits for v6 (prefix <= 32 decides coverage
     *  of the top bits; longer prefixes never cover all). */
    static boolean cidrUnionCoversAll(java.util.Set<String> cidrs) {
        return cidrFamilyCoversAll(cidrs, false)
                || cidrFamilyCoversAll(cidrs, true);
    }
    private static boolean cidrFamilyCoversAll(
            java.util.Set<String> cidrs, boolean v6) {
        java.util.List<long[]> iv = new java.util.ArrayList<>();
        for (String c : cidrs) {
            String s = c.trim().toLowerCase(Locale.ROOT);
            int slash = s.lastIndexOf('/');
            if (slash < 0) continue;
            int prefix;
            try { prefix = Integer.parseInt(s.substring(slash + 1)); }
            catch (Exception e) { continue; }
            String addr = s.substring(0, slash);
            long base;
            if (v6) {
                if (!addr.contains(":")) continue;
                if (prefix > 32) continue;
                int[] g = Routing.expandIpv6(addr);
                if (g == null) continue;
                base = ((long) g[0] << 16) | g[1];
            } else {
                if (addr.contains(":")) continue;
                if (prefix > 32) continue;
                base = Routing.ipv4ToLong(addr);
                if (base < 0) continue;
            }
            if (prefix < 0) continue;
            long size = 1L << (32 - prefix);
            base = base & ~(size - 1);
            iv.add(new long[]{base, base + size});
        }
        if (iv.isEmpty()) return false;
        iv.sort(java.util.Comparator.comparingLong(a -> a[0]));
        long covered = 0;
        for (long[] a : iv) {
            if (a[0] > covered) return false;
            covered = Math.max(covered, a[1]);
            if (covered >= (1L << 32)) return true;
        }
        return covered >= (1L << 32);
    }

    /** True when a field rule can match (nearly) all TUN traffic. */
    static boolean isGlobalRule(java.util.Map<?, ?> rule) {
        return isGlobalRule(rule, "172.19.0.1");
    }
    static boolean isGlobalRule(java.util.Map<?, ?> rule, String tunV4) {
        // A universal domain/ip matcher rejects even beside scoped
        // matchers in the same OR-ed list (audit v2.26/v2.42).
        for (String d : strList(rule.get("domain")))
            if (domainMatcherUniversal(d)) return true;
        java.util.List<String> ips = strList(rule.get("ip"));
        for (String ip : ips)
            if (ipMatcherUniversal(ip)) return true;
        if (cidrUnionCoversAll(new java.util.HashSet<>(ips)))
            return true;
        // A matcher only scopes the rule when it can actually
        // exclude TUN traffic: source 0.0.0.0/0, source containing
        // the TUN address (every TUN packet carries it), or
        // sourcePort covering every port excludes nothing
        // (audits v2.29, v2.42). The same holds for localIP.
        // Matcher VALUES must actually exclude traffic (audit
        // v2.30): localPort 1-65535 and the web protocol set
        // http+tls+quic exclude nothing. Empty matcher lists
        // exclude nothing (audit v2.38).
        java.util.List<String> domains = strList(rule.get("domain"));
        java.util.List<String> sources = strList(rule.get("source"));
        java.util.List<String> localIps = strList(rule.get("localIP"));
        java.util.List<String> protos = strList(rule.get("protocol"));
        boolean protoScoped = !protos.isEmpty()
                && !(protos.contains("http") && protos.contains("tls")
                     && protos.contains("quic"));
        String vlessRoute = String.valueOf(rule.get("vlessRoute")).trim();
        boolean scoped = !domains.isEmpty() || !ips.isEmpty()
                || protoScoped
                || !strList(rule.get("user")).isEmpty()
                || (rule.get("attrs") instanceof java.util.Map
                    && !((java.util.Map<?, ?>) rule.get("attrs")).isEmpty())
                || (!localIps.isEmpty() && !addrListCoversTun(localIps, tunV4))
                || (rule.containsKey("localPort")
                    && !portSpecCoversAll(rule.get("localPort")))
                || (!vlessRoute.isEmpty() && !"null".equals(vlessRoute))
                || (!sources.isEmpty() && !addrListCoversTun(sources, tunV4))
                || (rule.containsKey("sourcePort")
                    && !portSpecCoversAll(rule.get("sourcePort")));
        String network = String.valueOf(rule.get("network")).trim()
                .toLowerCase(Locale.ROOT);
        boolean fullPort = portSpecCoversAll(rule.get("port"));
        boolean bothNet = network.isEmpty() || network.contains("tcp")
                && network.contains("udp");
        if (scoped) return false;
        // No scoping matcher: global when it covers all ports, or
        // when port is absent entirely (network-only, source-TUN
        // and inboundTag-only rules match everything on the TUN).
        return fullPort && bothNet || !rule.containsKey("port");
    }

    /** Host part of a DNS server entry in any common spelling. */
    static String dnsHostOf(String addr) {
        String a = addr == null ? "" : addr.trim().toLowerCase(Locale.ROOT);
        int scheme = a.indexOf("://");
        if (scheme >= 0) a = a.substring(scheme + 3);
        int slash = a.indexOf('/');
        if (slash >= 0) a = a.substring(0, slash);
        int at = a.lastIndexOf('@');
        if (at >= 0) a = a.substring(at + 1);
        if (a.startsWith("[")) {
            int close = a.indexOf(']');
            return close > 0 ? a.substring(1, close) : a;
        }
        int colon = a.lastIndexOf(':');
        if (colon > 0 && a.indexOf(':') == colon)
            a = a.substring(0, colon);
        return a;
    }

    static boolean isUnsafeDnsHost(String host) {
        String h = host == null ? "" : host.trim().toLowerCase(Locale.ROOT);
        while (h.endsWith(".")) h = h.substring(0, h.length() - 1);
        if (h.equals("localhost") || h.endsWith(".localhost")
                || h.equals("0.0.0.0") || h.equals("::")) return true;
        if (Routing.privateLiteralHost(h)) return true;
        // ULA/link-local forms isPrivateIp's prefix check can miss
        // (e.g. fe80::1%zone, fd00:ec2::253 covered, fc00::/7).
        String bare = h.split("%")[0];
        return bare.startsWith("fe8") || bare.startsWith("fe9")
                || bare.startsWith("fea") || bare.startsWith("feb")
                || Routing.isPrivateIp(bare);
    }

    /** Custom-config DNS pointing at localhost/plain local resolver
     *  leaks queries outside the tunnel; replace unsafe entries with
     *  the chosen tunnel DNS. DoH/remote entries stay (MITM/Serverless).
     *  Missing dns section gets the tunnel DNS injected so the core
     *  never falls back to the system resolver (audit v2.26). */
    @SuppressWarnings("unchecked")
    static void sanitizeCustomDns(java.util.Map<String, Object> cfg,
                                  Options o) {
        Object dns = cfg.get("dns");
        if (!(dns instanceof java.util.Map)) {
            java.util.Map<String, Object> dm = new java.util.LinkedHashMap<>();
            dm.put("servers", java.util.Collections.singletonList(
                    normalizeDns(o.dnsServer, o.dnsMode)));
            dm.put("tag", "dns-in");
            cfg.put("dns", dm);
            return;
        }
        java.util.Map<String, Object> dm =
                (java.util.Map<String, Object>) dns;
        // The upstream rule matches inboundTag dns-in; a custom
        // or missing dns tag made it never match (audit v2.31).
        dm.put("tag", "dns-in");
        Object servers = dm.get("servers");
        if (servers instanceof java.util.List) {
            java.util.List<Object> out = new java.util.ArrayList<>();
            for (Object srv : (java.util.List<Object>) servers) {
                String addr = srv instanceof java.util.Map
                        ? String.valueOf(((java.util.Map<?, ?>) srv)
                                .get("address")) : String.valueOf(srv);
                out.add(isUnsafeDnsHost(dnsHostOf(addr))
                        ? normalizeDns(o.dnsServer, o.dnsMode) : srv);
            }
            if (out.isEmpty()) out.add(
                    normalizeDns(o.dnsServer, o.dnsMode));
            dm.put("servers", out);
        } else {
            dm.put("servers", java.util.Collections.singletonList(
                    normalizeDns(o.dnsServer, o.dnsMode)));
        }
        Object hosts = dm.get("hosts");
        if (hosts instanceof java.util.Map) {
            java.util.Map<String, Object> hm =
                    (java.util.Map<String, Object>) hosts;
            for (java.util.Map.Entry<String, Object> e
                    : new java.util.ArrayList<>(hm.entrySet())) {
                Object v = e.getValue();
                // Type-safe (audit v2.45): only canonical IP
                // literal strings survive; numbers/maps/null and
                // private/numeric spellings are dropped.
                if (v instanceof java.util.List) {
                    java.util.List<Object> kept = new java.util.ArrayList<>();
                    for (Object x : (java.util.List<Object>) v)
                        if (x instanceof String
                                && Routing.isIpLiteral(((String) x).trim())
                                && !isUnsafeDnsHost(((String) x).trim()))
                            kept.add(((String) x).trim());
                    if (kept.isEmpty()) hm.remove(e.getKey());
                    else hm.put(e.getKey(), kept);
                } else if (!(v instanceof String)
                        || !Routing.isIpLiteral(((String) v).trim())
                        || isUnsafeDnsHost(((String) v).trim())) {
                    hm.remove(e.getKey());
                }
            }
        }
    }

    @SuppressWarnings("unchecked")
    static void injectDnsUpstreamRule(java.util.Map<String, Object> cfg) {
        Object obs = cfg.get("outbounds");
        if (!(obs instanceof java.util.List)
                || ((java.util.List<Object>) obs).isEmpty()) return;
        Object first = ((java.util.List<Object>) obs).get(0);
        if (!(first instanceof java.util.Map)) return;
        Object tag = ((java.util.Map<?, ?>) first).get("tag");
        if (tag == null || String.valueOf(tag).isEmpty()) {
            // Untagged default outbound: name it so the DNS rule
            // can target it instead of silently giving up.
            ((java.util.Map<String, Object>) first).put("tag", "proxy");
            tag = "proxy";
        }
        Object routing = cfg.get("routing");
        java.util.Map<String, Object> rt = routing instanceof java.util.Map
                ? (java.util.Map<String, Object>) routing
                : new java.util.LinkedHashMap<>();
        cfg.put("routing", rt);
        Object rulesObj = rt.get("rules");
        java.util.List<Object> rules = rulesObj instanceof java.util.List
                ? (java.util.List<Object>) rulesObj
                : new java.util.ArrayList<>();
        // An existing dns-in rule may scope upstream DNS to a
        // direct outbound; our proxy rule goes first regardless
        // (audit v2.31), later dns-in rules become unreachable.
        java.util.Map<String, Object> dnsRule =
                new java.util.LinkedHashMap<>();
        dnsRule.put("type", "field");
        dnsRule.put("inboundTag",
                java.util.Collections.singletonList("dns-in"));
        dnsRule.put("outboundTag", String.valueOf(tag));
        rules.add(0, dnsRule);
        rt.put("rules", rules);
    }

    /** LAN/loopback proxy clients of a custom MITM/Serverless
     *  config must not reach the home LAN (SSRF), same rule the
     *  normal build got in v2.32 (audit v2.33). TUN keeps the
     *  user's LAN-direct choice; dns-in is not a proxy inbound. */
    @SuppressWarnings("unchecked")
    static void injectCustomPrivateBlock(java.util.Map<String, Object> cfg,
            java.util.List<Object> inbounds) {
        java.util.List<Object> proxyTags = new java.util.ArrayList<>();
        for (Object in : inbounds) {
            if (!(in instanceof java.util.Map)) continue;
            String tag = String.valueOf(
                    ((java.util.Map<?, ?>) in).get("tag"));
            if (!tag.isEmpty() && !"null".equals(tag)
                    && !"tun-in".equals(tag) && !proxyTags.contains(tag))
                proxyTags.add(tag);
        }
        if (proxyTags.isEmpty()) return;
        Object obs = cfg.get("outbounds");
        if (obs instanceof java.util.List) {
            boolean hasBlock = false;
            for (Object ob : (java.util.List<Object>) obs) {
                if (ob instanceof java.util.Map
                        && "block".equals(String.valueOf(
                                ((java.util.Map<?, ?>) ob).get("tag")))
                        && "blackhole".equals(String.valueOf(
                                ((java.util.Map<?, ?>) ob)
                                        .get("protocol"))))
                    hasBlock = true;
            }
            if (!hasBlock) {
                java.util.Map<String, Object> block =
                        new java.util.LinkedHashMap<>();
                block.put("tag", "block");
                block.put("protocol", "blackhole");
                block.put("settings", new java.util.LinkedHashMap<>());
                ((java.util.List<Object>) obs).add(block);
            }
        }
        Object routing = cfg.get("routing");
        java.util.Map<String, Object> rt = routing instanceof java.util.Map
                ? (java.util.Map<String, Object>) routing
                : new java.util.LinkedHashMap<>();
        cfg.put("routing", rt);
        Object rulesObj = rt.get("rules");
        java.util.List<Object> rules = rulesObj instanceof java.util.List
                ? (java.util.List<Object>) rulesObj
                : new java.util.ArrayList<>();
        java.util.Map<String, Object> rule = new java.util.LinkedHashMap<>();
        rule.put("type", "field");
        rule.put("inboundTag", proxyTags);
        rule.put("ip", java.util.Collections.singletonList("geoip:private"));
        rule.put("domainStrategy", "IPIfNonMatch");
        rule.put("outboundTag", "block");
        // First here; injectDnsUpstreamRule then prepends dns-in,
        // so upstream DNS still rides the proxy ahead of this.
        rules.add(0, rule);
        rt.put("rules", rules);
    }

    @SuppressWarnings("unchecked")
    /** +18 block for custom configs too (owner toggle): prepend a
     *  geosite:category-porn -> blackhole rule so it wins over the
     *  config's own direct/proxy rules and Iran-direct. */
    static void injectAdultBlock(java.util.Map<String, Object> cfg) {
        Object obs = cfg.get("outbounds");
        String blockTag = null;
        if (obs instanceof java.util.List) {
            for (Object ob : (java.util.List<Object>) obs) {
                if (ob instanceof java.util.Map
                        && "blackhole".equals(String.valueOf(
                                ((java.util.Map<?, ?>) ob)
                                        .get("protocol")))) {
                    blockTag = String.valueOf(
                            ((java.util.Map<?, ?>) ob).get("tag"));
                    break;
                }
            }
            if (blockTag == null || blockTag.isEmpty()
                    || "null".equals(blockTag)) {
                blockTag = "block-adult";
                java.util.Map<String, Object> block =
                        new java.util.LinkedHashMap<>();
                block.put("tag", blockTag);
                block.put("protocol", "blackhole");
                block.put("settings", new java.util.LinkedHashMap<>());
                ((java.util.List<Object>) obs).add(block);
            }
        }
        if (blockTag == null) return;
        Object routing = cfg.get("routing");
        java.util.Map<String, Object> rt;
        if (routing instanceof java.util.Map) {
            rt = (java.util.Map<String, Object>) routing;
        } else {
            rt = new java.util.LinkedHashMap<>();
            cfg.put("routing", rt);
        }
        Object rulesObj = rt.get("rules");
        java.util.List<Object> rules = rulesObj instanceof java.util.List
                ? (java.util.List<Object>) rulesObj
                : new java.util.ArrayList<>();
        for (Object r : rules) {
            if (r instanceof java.util.Map
                    && strList(((java.util.Map<?, ?>) r).get("domain"))
                            .contains("geosite:category-porn")
                    && blockTag.equals(String.valueOf(
                            ((java.util.Map<?, ?>) r)
                                    .get("outboundTag")))) {
                rt.put("rules", rules);
                return; // already blocked, no duplicate
            }
        }
        java.util.Map<String, Object> rule =
                new java.util.LinkedHashMap<>();
        rule.put("type", "field");
        rule.put("domain", java.util.Collections
                .singletonList("geosite:category-porn"));
        rule.put("outboundTag", blockTag);
        rules.add(0, rule);
        rt.put("rules", rules);
    }

    static void injectIranDirect(java.util.Map<String, Object> cfg) {
        Object obs = cfg.get("outbounds");
        boolean hasDirect = false;
        if (obs instanceof java.util.List) {
            for (Object ob : (java.util.List<Object>) obs) {
                if (ob instanceof java.util.Map
                        && "direct".equals(String.valueOf(
                                ((java.util.Map<?, ?>) ob).get("tag")))
                        && "freedom".equals(String.valueOf(
                                ((java.util.Map<?, ?>) ob)
                                        .get("protocol")))) {
                    hasDirect = true;
                }
            }
            if (!hasDirect) {
                java.util.Map<String, Object> direct =
                        new java.util.LinkedHashMap<>();
                direct.put("tag", "direct");
                direct.put("protocol", "freedom");
                java.util.Map<String, Object> ds =
                        new java.util.LinkedHashMap<>();
                ds.put("domainStrategy", "UseIP");
                direct.put("settings", ds);
                ((java.util.List<Object>) obs).add(direct);
            }
        }
        Object routing = cfg.get("routing");
        java.util.Map<String, Object> rt;
        if (routing instanceof java.util.Map) {
            rt = (java.util.Map<String, Object>) routing;
        } else {
            rt = new java.util.LinkedHashMap<>();
            cfg.put("routing", rt);
        }
        Object rulesObj = rt.get("rules");
        java.util.List<Object> rules = rulesObj instanceof java.util.List
                ? (java.util.List<Object>) rulesObj
                : new java.util.ArrayList<>();
        // Only a real direct rule for both matchers counts; the
        // strings inside a block/proxy rule must not skip injection.
        boolean hasDom = false, hasIp = false;
        for (Object r : rules) {
            if (!(r instanceof java.util.Map)) continue;
            java.util.Map<?, ?> rm = (java.util.Map<?, ?>) r;
            if (!"direct".equals(String.valueOf(rm.get("outboundTag"))))
                continue;
            if (strList(rm.get("domain")).contains("geosite:category-ir"))
                hasDom = true;
            if (strList(rm.get("ip")).contains("geoip:ir")) hasIp = true;
        }
        if (hasDom && hasIp) {
            rt.put("rules", rules);
            return;
        }
        java.util.Map<String, Object> dom = new java.util.LinkedHashMap<>();
        dom.put("type", "field");
        dom.put("inboundTag", java.util.Collections
                .singletonList("tun-in"));
        dom.put("domain", java.util.Arrays.asList(
                "geosite:category-ir", "domain:.ir"));
        dom.put("outboundTag", "direct");
        java.util.Map<String, Object> ip = new java.util.LinkedHashMap<>();
        ip.put("type", "field");
        ip.put("inboundTag", java.util.Collections
                .singletonList("tun-in"));
        ip.put("ip", java.util.Arrays.asList("geoip:ir"));
        ip.put("domainStrategy", "IPIfNonMatch");
        ip.put("outboundTag", "direct");
        rules.add(0, ip);
        rules.add(0, dom);
        rt.put("rules", rules);
    }

    /** Clamp stored options into usable ranges instead of failing
     *  the connect (and retrying) on a value an old version saved.
     *  Mutates and returns the same Options for chaining in tests. */
    public static Options clampOptions(Options o) {
        if (o == null) return new Options();
        if (o.mtu < 576 || o.mtu > 9000) o.mtu = 1400;
        if (o.tunAddrV4 == null
                || !Routing.isValidTunAddrV4(o.tunAddrV4.trim()))
            o.tunAddrV4 = "172.19.0.1";
        else o.tunAddrV4 = o.tunAddrV4.trim();
        if (o.socksPort < 1024 || o.socksPort > 65535
                || o.socksPort == 1819 || o.socksPort == 1820
                || o.socksPort == 1821) o.socksPort = 10808;
        if (o.httpPort < 1024 || o.httpPort > 65535
                || o.httpPort == 1819 || o.httpPort == 1820
                || o.httpPort == 1821) o.httpPort = 10809;
        if (o.httpPort == o.socksPort) {
            o.httpPort = o.socksPort >= 65535 ? o.socksPort - 1 : o.socksPort + 1;
        }
        if (o.lanSocksPort < 1024 || o.lanSocksPort > 65535) o.lanSocksPort = 10810;
        if (o.lanHttpPort < 1024 || o.lanHttpPort > 65535) o.lanHttpPort = 10811;
        if (o.observatoryIntervalSec < 5 || o.observatoryIntervalSec > 3600) {
            o.observatoryIntervalSec = 180;
        }
        if (o.probeIntervalSec < 5 || o.probeIntervalSec > 3600) {
            o.probeIntervalSec = 30;
        }
        if (o.dnsServer == null || o.dnsServer.trim().isEmpty()) o.dnsServer = "1.1.1.1";
        if (o.dnsMode == null) o.dnsMode = "plain";
        String dm = o.dnsMode.trim().toLowerCase(Locale.ROOT);
        o.dnsMode = (dm.equals("doh") || dm.equals("tcp")) ? dm : "plain";
        if (o.directDns == null) o.directDns = "";
        if (o.dnsHosts == null) o.dnsHosts = "";
        if (o.balancerStrategy == null) o.balancerStrategy = "";
        if (!Arrays.asList("", "leastPing", "roundRobin", "random",
                "first", "sticky").contains(o.balancerStrategy)) {
            o.balancerStrategy = "";
        }
        if (o.customRules == null) o.customRules = new ArrayList<>();
        if (o.pool == null) o.pool = new ArrayList<>();
        if (o.splitDns == null) o.splitDns = new ArrayList<>();
        if (o.antiDpi == null) o.antiDpi = new AntiDpi();
        return o;
    }

    @SuppressWarnings("unchecked")
    static void stripInsecureKeys(Object node) {
        if (node instanceof java.util.Map) {
            java.util.Map<String, Object> m = (java.util.Map<String, Object>) node;
            java.util.Iterator<String> it = m.keySet().iterator();
            while (it.hasNext()) {
                String k = it.next();
                String lk = k.toLowerCase(Locale.ROOT)
                        .replace("-", "").replace("_", "");
                if (lk.equals("allowinsecure") || lk.equals("insecure")
                        || lk.equals("skipcertverify")
                        || lk.equals("insecureskipverify")
                        || lk.equals("tlsinsecure")
                        || lk.equals("userallowinsecure")) {
                    it.remove();
                }
            }
            for (Object v : m.values()) stripInsecureKeys(v);
        } else if (node instanceof java.util.List) {
            for (Object v : (java.util.List<Object>) node) stripInsecureKeys(v);
        }
    }

    static String build(Profile p, Options o, boolean withTun) {
        if (p == null) throw new IllegalArgumentException("no profile");
        // Every path (incl. buildSocksHop for Aether/Psiphon/sing-box)
        // validates ports + LAN credentials: LAN share without
        // credentials must never open a no-auth LAN proxy (audit v2.24).
        validatePorts(o);
        o = clampOptions(o);
        if (!Routing.validateAll(o.customRules).isEmpty())
            throw new IllegalArgumentException(
                    "routing rules route all traffic direct");
        if ("custom".equals(p.protocol)) return buildCustom(p, o, withTun);
        // User routing rules whose UNION is catch-all direct
        // (split ports, CIDR halves x tcp/udp, regexp:.* beside a
        // scoped matcher) must never reach the core, even when
        // each rule passed single-rule validation in the UI and
        // the backup decode disable has not run yet (audit v2.42).
        boolean useTun = withTun && !o.proxyOnly;
        List<Profile> pool = effectivePool(p, o);
        // "first" and "sticky" are single-exit modes: the selected
        // station stays the exit until it actually fails (health
        // monitor + failover), so the exit IP never rotates mid-session.
        boolean singleExit = "first".equals(o.balancerStrategy)
                || "sticky".equals(o.balancerStrategy);
        boolean balancer = pool.size() > 1 && !o.balancerStrategy.isEmpty()
                && !singleExit;
        if (balancer && !Arrays.asList("leastPing", "roundRobin", "random")
                .contains(o.balancerStrategy)) {
            throw new IllegalArgumentException("unknown balancer strategy: " + o.balancerStrategy);
        }

        StringBuilder sb = new StringBuilder();
        String lvl = Arrays.asList("debug","info","warning","error","none").contains(o.logLevel) ? o.logLevel : "warning";
        sb.append("{\"log\":{\"loglevel\":").append(q(lvl)).append("},");
        sb.append("\"stats\":{},");
        // No artificial speed limit anywhere (Ali): policy carries no
        // rate cap; bufferSize is raised from the core default so a
        // single connection is not buffer-bound on fast links.
        sb.append("\"policy\":{\"levels\":{\"0\":{\"bufferSize\":1024}},"
                + "\"system\":{\"statsOutboundUplink\":true,\"statsOutboundDownlink\":true}},");
        // DNS through tunnel: core DNS module, upstream routed via proxy.
        sb.append("\"dns\":{\"servers\":[");
        if (o.fakeDns) sb.append("\"fakedns\",");
        boolean firstDns = true;
        for (String entry : o.splitDns) {
            int eq = entry.lastIndexOf('=');
            if (eq <= 0) continue;
            if (!firstDns) sb.append(",");
            firstDns = false;
            sb.append("{\"address\":").append(q(normalizeDns(entry.substring(eq + 1).trim(), o.dnsMode)))
              .append(",\"domains\":").append(strArray(splitCsv(entry.substring(0, eq).trim())))
              .append(",\"skipFallback\":true}");
        }
        if (!firstDns) sb.append(",");
        sb.append(q(normalizeDns(o.dnsServer, o.dnsMode)));
        // Second DNS is DOMAIN-SCOPED, never a silent fallback for
        // every query: directDns only answers Iranian/direct domains
        // and localDns only local names. As a plain second list entry
        // either would receive (and leak) arbitrary tunnel DNS.
        String direct = scopedDnsEntry(o);
        if (!direct.isEmpty()) sb.append(",").append(direct);
        String local = localDnsEntry(o);
        if (!local.isEmpty()) sb.append(",").append(local);
        sb.append("],");
        sb.append("\"queryStrategy\":\"")
          .append(o.preferIpv6 ? "UseIPv6" : o.ipv6 ? "UseIP" : "UseIPv4")
          .append("\",\"enableParallelQuery\":").append(o.dnsParallel)
          .append(",\"serveStale\":").append(o.dnsServeStale);
        {
            // Validate stored pairs at emission (audit v2.45):
            // invalid IPs/hosts from old prefs/backup are dropped
            // and no empty "hosts":{} is emitted.
            StringBuilder hostsSb = new StringBuilder();
            java.util.Set<String> seenHosts = new java.util.HashSet<>();
            for (String pair : o.dnsHosts.split(",")) {
                int eq = pair.indexOf('=');
                if (eq <= 0) continue;
                String host = pair.substring(0, eq).trim()
                        .toLowerCase(Locale.ROOT);
                String ip = pair.substring(eq + 1).trim();
                if (!host.matches("[a-z0-9._-]+")
                        || !Routing.isIpLiteral(ip)
                        || !seenHosts.add(host)) continue;
                if (hostsSb.length() > 0) hostsSb.append(",");
                hostsSb.append(q(host)).append(":").append(q(ip));
            }
            if (hostsSb.length() > 0)
                sb.append(",\"hosts\":{").append(hostsSb).append("}");
        }
        sb.append(",\"tag\":\"dns-in\"},");
        if (o.fakeDns) {
            sb.append("\"fakedns\":[{\"ipPool\":\"198.18.0.0/15\",\"poolSize\":10000}],");
        }
        if (balancer) {
            sb.append("\"observatory\":{\"subjectSelector\":[\"proxy-\"],\"probeUrl\":")
              .append(q(o.probeUrl)).append(",\"probeInterval\":\"")
              .append(Math.max(5, o.observatoryIntervalSec)).append("s\",\"enableConcurrency\":true,\"type\":\"").append("leastLoad".equals(o.observatoryType)?"leastLoad":"leastPing").append("\"},");
        }
        // Inbounds
        List<String> inboundTags = new ArrayList<>();
        sb.append("\"inbounds\":[");
        boolean firstIn = true;
        if (useTun) {
            // FakeDNS answers are unusable without the fakedns
            // destOverride mapping (and sniffing): apps got
            // 198.18.x.x, connections failed, probe still claimed
            // Connected (audit v2.29).
            sb.append("{\"tag\":\"tun-in\",\"protocol\":\"tun\",\"settings\":{\"name\":\"icyng\",\"mtu\":")
              .append(o.mtu).append("},")
              .append("\"sniffing\":{\"enabled\":")
              .append(o.sniffingEnabled || o.fakeDns)
              .append(",\"destOverride\":[")
              .append(o.fakeDns ? "\"fakedns\"," : "")
              .append("\"http\",\"tls\",\"quic\"],\"routeOnly\":")
              .append(o.sniffingRouteOnly && !o.fakeDns).append("}}");
            inboundTags.add("tun-in");
            firstIn = false;
        }
        if (!o.noInbounds) {
            // Internal loopback SOCKS always: the service probes
            // through it before claiming Connected, so removing it
            // (localProxy=false) made every connect fail (audit
            // v2.23). localProxy=false now only drops the HTTP
            // inbound; SOCKS stays loopback-only.
            if (!firstIn) sb.append(",");
            sb.append(socksInbound("socks-in", "127.0.0.1", o.socksPort, o, false));
            inboundTags.add("socks-in");
            firstIn = false;
            if (o.localProxy) {
                sb.append(",").append(httpInbound("http-in", "127.0.0.1", o.httpPort, o, false));
                inboundTags.add("http-in");
            }
        }
        if (o.lanShare && !o.noInbounds) {
            if (!firstIn) sb.append(",");
            sb.append(socksInbound("socks-lan", "0.0.0.0", o.lanSocksPort, o, true));
            inboundTags.add("socks-lan");
            sb.append(",").append(httpInbound("http-lan", "0.0.0.0", o.lanHttpPort, o, true));
            inboundTags.add("http-lan");
            firstIn = false;
        }
        sb.append("],");
        // Outbounds
        sb.append("\"outbounds\":[");
        // Imported detour chain (row 36) applies when the user did not
        // pick an explicit first hop; explicit chain wins.
        // Detour applies in balancer mode too: every pool member
        // dials through the same hop instead of silently dialing
        // direct (audit v2.30).
        Profile detourHop = o.chainProfile == null
                ? p.detourProfile() : null;
        String dialerTag = o.chainProfile != null || detourHop != null
                ? "chain" : "";
        if (balancer) {
            for (int i = 0; i < pool.size(); i++) {
                if (i > 0) sb.append(",");
                sb.append(outbound(pool.get(i), "proxy-" + i, dialerTag, o));
            }
        } else {
            sb.append(outbound(p, "proxy", dialerTag, o));
        }
        if (o.chainProfile != null) {
            sb.append(",").append(chainOutbound(o));
        } else if (detourHop != null) {
            sb.append(",").append(outbound(detourHop, "chain", "", o));
        }
        sb.append(",{\"tag\":\"direct\",\"protocol\":\"freedom\",\"settings\":{\"domainStrategy\":\"UseIP\"}}");
        sb.append(",{\"tag\":\"block\",\"protocol\":\"blackhole\",\"settings\":{}}");
        sb.append(",{\"tag\":\"dns-out\",\"protocol\":\"dns\",\"settings\":{\"nonIPQuery\":\"skip\"}}");
        sb.append("],");
        // Routing
        String dstrat = Arrays.asList("AsIs","IPIfNonMatch","IPOnDemand").contains(o.domainStrategy)
                ? o.domainStrategy : "IPIfNonMatch";
        sb.append("\"routing\":{\"domainStrategy\":").append(q(dstrat)).append(",\"rules\":[");
        List<String> rules = new ArrayList<>();
        rules.add("{\"type\":\"field\",\"inboundTag\":" + strArray(inboundTags)
                + ",\"port\":\"53\",\"outboundTag\":\""
                + (o.dnsInsideTunnel ? "dns-out" : "direct") + "\"}");
        // Upstream DNS queries from the dns module must ride the
        // tunnel, never a later custom/preset direct rule (audit
        // v2.26). Scoped direct/local DNS entries are chosen by the
        // dns module itself; their upstream still goes via proxy
        // unless the user turned dns-inside-tunnel off.
        if (o.dnsInsideTunnel) {
            rules.add(balancer
                    ? "{\"type\":\"field\",\"inboundTag\":[\"dns-in\"],\"balancerTag\":\"pool\"}"
                    : "{\"type\":\"field\",\"inboundTag\":[\"dns-in\"],\"outboundTag\":\"proxy\"}");
        }
        // LAN guests and local apps on the loopback/LAN proxy
        // inbounds must never reach the home LAN through the
        // phone (SSRF to router/NAS, audit v2.32). TUN traffic
        // keeps the user's LAN-direct choice.
        java.util.List<String> proxyInbounds = new ArrayList<>();
        for (String t : inboundTags)
            if (!"tun-in".equals(t)) proxyInbounds.add(t);
        if (!proxyInbounds.isEmpty()) {
            rules.add("{\"type\":\"field\",\"inboundTag\":"
                    + strArray(proxyInbounds)
                    + ",\"ip\":[\"geoip:private\"],"
                    + "\"domainStrategy\":\"IPIfNonMatch\","
                    + "\"outboundTag\":\"block\"}");
        }
        if (o.blockQuic) rules.add(ruleJson(Routing.presetBlockQuic(), balancer));
        if (o.customRules != null) {
            for (Routing.Rule r : o.customRules) {
                if (r.enabled && !r.isEmpty()) {
                    // Direct custom rules are for the phone's TUN
                    // traffic; unscoped they also sent LAN/loopback
                    // proxy clients direct, bypassing the tunnel
                    // (audit v2.35). Proxy-only mode has no TUN
                    // inbound, so keep them unscoped there.
                    boolean scopeDirect = useTun
                            && Routing.ACTION_DIRECT.equals(r.action);
                    rules.add(scopeDirect
                            ? ruleJson(r, balancer, "tun-in")
                            : ruleJson(r, balancer));
                }
            }
        }
        if (o.blockAdult) rules.add(ruleJson(Routing.presetAdultBlock(), balancer));
        if (o.blockAds) rules.add(ruleJson(Routing.presetAdsBlock(), balancer));
        // Preset direct rules are for the phone's own TUN
        // traffic only; LAN/loopback proxy clients ride the
        // proxy (audit v2.32).
        if (o.iranBypass) {
            for (Routing.Rule r : Routing.presetIranDirectRules()) {
                rules.add(ruleJson(r, balancer, "tun-in"));
            }
        }
        if (o.lanBypass)
            rules.add(ruleJson(Routing.presetLanDirect(), balancer,
                    "tun-in"));
        String finalRule = balancer
                ? "{\"type\":\"field\",\"inboundTag\":" + strArray(inboundTags) + ",\"balancerTag\":\"pool\"}"
                : "{\"type\":\"field\",\"inboundTag\":" + strArray(inboundTags) + ",\"outboundTag\":\"proxy\"}";
        rules.add(finalRule);
        sb.append(joinCsv(",", rules));
        sb.append("]");
        if (balancer) {
            sb.append(",\"balancers\":[{\"tag\":\"pool\",\"selector\":[\"proxy-\"],")
              .append("\"strategy\":{\"type\":").append(q(o.balancerStrategy)).append("},")
              .append("\"fallbackTag\":\"proxy-0\"}]");
        }
        sb.append("}}");
        return sb.toString();
    }

    /** Policy-group pool (main first as fallback, then by ping). */
    static List<Profile> effectivePool(Profile main, Options o) {
        List<Profile> pool = new ArrayList<>();
        if (o.pool != null) {
            for (Profile p : o.pool) {
                // Custom full configs cannot be a pool outbound;
                // one MITM/Serverless in the list must not break
                // connecting the main profile (audit v2.30).
                if (p != null && p.isConnectable() && !needsAetherEngine(p)
                        && !SingBoxEngine.isSingBoxProtocol(p.protocol)
                        && !"custom".equals(p.protocol)
                        && !"psiphon".equals(p.protocol)
                        // A pool member's own detour cannot be dialed
                        // (one shared chain hop); including it would
                        // silently dial it direct (audit v2.35).
                        && (p == main
                            || p.param("detour_protocol").isEmpty()))
                    pool.add(p);
            }
        }
        if (pool.isEmpty() || o.balancerStrategy.isEmpty()
                || "first".equals(o.balancerStrategy)
                || "sticky".equals(o.balancerStrategy)) {
            pool = new ArrayList<>();
            pool.add(main);
            return pool;
        }
        // Dedupe by id, main first (fallback), then by ping.
        List<Profile> uniq = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        uniq.add(main); seen.add(main.id);
        List<Profile> rest = new ArrayList<>();
        for (Profile p : pool) if (seen.add(p.id)) rest.add(p);
        rest.sort(Comparator.comparingLong(p -> p.pingMs < 0 ? Long.MAX_VALUE : p.pingMs));
        // Cap the pool: 2000 observatory probes would drain
        // battery/data and bloat the config (v2.35).
        uniq.addAll(rest.subList(0, Math.min(rest.size(), 49)));
        return uniq;
    }

    static String ruleJson(Routing.Rule r, boolean balancer) {
        return ruleJson(r, balancer, null);
    }

    static String ruleJson(Routing.Rule r, boolean balancer,
                           String inboundTag) {
        StringBuilder sb = new StringBuilder("{\"type\":\"field\"");
        if (inboundTag != null)
            sb.append(",\"inboundTag\":[\"")
              .append(inboundTag).append("\"]");
        if (!r.domains.isEmpty()) sb.append(",\"domain\":").append(strArray(normalizeDomains(r.domains)));
        if (!r.ips.isEmpty()) {
            sb.append(",\"ip\":").append(strArray(r.ips));
            // geoip rules must match domain destinations too: with
            // routing domainStrategy AsIs a domain is never resolved,
            // so geoip:ir would only match literal IPs. Per-rule
            // IPIfNonMatch resolves only for this rule.
            for (String ip : r.ips) {
                if (ip.startsWith("geoip:")) {
                    sb.append(",\"domainStrategy\":\"IPIfNonMatch\"");
                    break;
                }
            }
        }
        if (!r.ports.isEmpty()) sb.append(",\"port\":").append(q(r.ports));
        if (!r.network.isEmpty()) sb.append(",\"network\":").append(q(r.network));
        if (Routing.ACTION_PROXY.equals(r.action)) {
            if (balancer) sb.append(",\"balancerTag\":\"pool\"");
            else sb.append(",\"outboundTag\":\"proxy\"");
        } else {
            sb.append(",\"outboundTag\":").append(q(r.action));
        }
        return sb.append("}").toString();
    }

    static List<String> normalizeDomains(List<String> domains) {
        List<String> out = new ArrayList<>();
        for (String d : domains) {
            String m = d.trim();
            if (m.startsWith("geosite:") || m.startsWith("full:") || m.startsWith("keyword:")
                    || m.startsWith("domain:") || m.startsWith("regexp:")) {
                out.add(m);
            } else {
                out.add("domain:" + m);
            }
        }
        return out;
    }



    static String socksInbound(String tag, String listen, int port, Options o,
                               boolean withAuth) {
        // LAN inbounds use the user proxy credentials; loopback
        // inbounds use the session loopback credentials (audit
        // v2.44A). Internal probe/health/exit-IP authenticate
        // with the same pair (Health.httpsGetViaSocks), so auth
        // no longer breaks them as it did in audit v2.25.
        String user = withAuth ? o.proxyUser : o.loopbackUser;
        String pass = withAuth ? o.proxyPass : o.loopbackPass;
        String auth = !Health.loopbackCredsUsable(user, pass)
                ? "\"auth\":\"noauth\""
                : "\"auth\":\"password\",\"accounts\":[{\"user\":" + q(user)
                + ",\"pass\":" + q(pass) + "}]";
        return "{\"tag\":" + q(tag) + ",\"protocol\":\"socks\",\"listen\":"
                + q(listen) + ",\"port\":" + port
                + ",\"settings\":{" + auth + ",\"udp\":" + o.socksUdp + "}"
                + ",\"sniffing\":{\"enabled\":"
                + (o.sniffingEnabled || o.fakeDns)
                + ",\"routeOnly\":" + (o.sniffingRouteOnly && !o.fakeDns)
                + ",\"destOverride\":["
                + (o.fakeDns ? "\"fakedns\"," : "")
                + "\"http\",\"tls\",\"quic\"]}}";
    }

    static String httpInbound(String tag, String listen, int port, Options o,
                              boolean withAuth) {
        String user = withAuth ? o.proxyUser : o.loopbackUser;
        String pass = withAuth ? o.proxyPass : o.loopbackPass;
        String accounts = !Health.loopbackCredsUsable(user, pass) ? "{}"
                : "{\"accounts\":[{\"user\":" + q(user)
                + ",\"pass\":" + q(pass) + "}]}";
        return "{\"tag\":" + q(tag) + ",\"protocol\":\"http\",\"listen\":"
                + q(listen) + ",\"port\":" + port
                + ",\"settings\":" + accounts
                + ",\"sniffing\":{\"enabled\":"
                + (o.sniffingEnabled || o.fakeDns)
                + ",\"routeOnly\":" + (o.sniffingRouteOnly && !o.fakeDns)
                + ",\"destOverride\":["
                + (o.fakeDns ? "\"fakedns\"," : "")
                + "\"http\",\"tls\",\"quic\"]}}";
    }

    /** Normalize a user DNS setting to a core DNS server string.
     *  DoT (tls://) is rejected: not in the core DNS docs. */
    public static String normalizeDns(String server, String mode) {
        String s = server == null ? "" : server.trim();
        if (s.isEmpty()) s = "1.1.1.1";
        String lower = s.toLowerCase(Locale.ROOT);
        if (lower.startsWith("tls://") || lower.startsWith("dot://")) {
            throw new IllegalArgumentException(
                    "DNS-over-TLS is not supported by the Xray core DNS module; use DoH (https://) instead");
        }
        if (lower.startsWith("https://") || lower.startsWith("udp://")
                || lower.startsWith("tcp://") || lower.startsWith("h2c://")) {
            return s;
        }
        String m = mode == null ? "plain" : mode.toLowerCase(Locale.ROOT);
        switch (m) {
            case "doh": return "https://" + s + "/dns-query";
            case "tcp": return "tcp://" + s;
            case "dot":
                throw new IllegalArgumentException(
                        "DNS-over-TLS is not supported by the Xray core DNS module; use DoH instead");
            default: return s;
        }
    }

    /** Direct DNS as a scoped server object (Iranian domains only,
     *  skipFallback so other domains never fall through to it), or
     *  "" when unset/same as the primary resolver. */
    static String scopedDnsEntry(Options o) {
        if (o.directDns == null || o.directDns.trim().isEmpty()) return "";
        String addr = normalizeDns(o.directDns, o.dnsMode);
        if (addr.equals(normalizeDns(o.dnsServer, o.dnsMode))) return "";
        return "{\"address\":" + q(addr)
                + ",\"domains\":[\"geosite:category-ir\",\"domain:.ir\"]"
                + ",\"skipFallback\":true}";
    }
    /** Local/system DNS scoped to local names only. */
    static String localDnsEntry(Options o) {
        if (!o.localDns) return "";
        return "{\"address\":\"localhost\""
                + ",\"domains\":[\"domain:local\",\"domain:lan\""
                + ",\"domain:home.arpa\"],\"skipFallback\":true}";
    }
    /** Back-compat: the effective second resolver address, or the
     *  primary when there is no distinct second resolver. */
    static String secondaryDns(Options o) {
        if (o.directDns != null && !o.directDns.trim().isEmpty()) {
            return normalizeDns(o.directDns, o.dnsMode);
        }
        if (o.localDns) return "localhost";
        return normalizeDns(o.dnsServer, o.dnsMode);
    }
    /** DNS address Android's TUN builder can take (IP literal only).
     *  A DoH/hostname primary cannot be a TUN DNS server, so the TUN
     *  falls back to 1.1.1.1 while the core still uses the chosen
     *  resolver for dns-out queries; callers must warn, not hide it. */
    public static String tunDnsServer(String dnsServer) {
        String s = dnsServer == null ? "" : dnsServer.trim();
        return Routing.isIpLiteral(s) ? s : "1.1.1.1";
    }
    public static boolean tunDnsFallback(String dnsServer) {
        String s = dnsServer == null ? "" : dnsServer.trim();
        return !Routing.isIpLiteral(s);
    }
    /** Settings-input validation: a DNS value the core would reject
     *  must be refused when typed, not saved and failed at connect. */
    public static boolean isValidDnsSetting(String server, String mode,
                                            boolean allowEmpty) {
        String s = server == null ? "" : server.trim();
        if (s.isEmpty()) return allowEmpty;
        if (s.contains(" ") || s.length() > 512) return false;
        // Real parse (audit v2.50): garbage, cleartext http://,
        // userinfo, fragments and bad ports were saved and only
        // failed at connect time.
        String lower = s.toLowerCase(Locale.ROOT);
        if (lower.startsWith("http://")) return false;
        try {
            String norm = normalizeDns(s, mode);
            String nlow = norm.toLowerCase(Locale.ROOT);
            if (nlow.startsWith("https://")
                    || nlow.startsWith("h2c://")) {
                java.net.URI u = new java.net.URI(norm);
                return u.getHost() != null
                        && u.getUserInfo() == null
                        && u.getFragment() == null
                        && (u.getPort() < 0
                            || (u.getPort() >= 1
                                && u.getPort() <= 65535));
            }
            String hostPort = norm;
            for (String pre : new String[]{"udp://", "tcp://"}) {
                if (nlow.startsWith(pre)) {
                    hostPort = norm.substring(pre.length());
                    break;
                }
            }
            if (hostPort.contains("/") || hostPort.contains("#")
                    || hostPort.contains("@")) return false;
            String host = hostPort;
            if (hostPort.startsWith("[")) {
                int close = hostPort.indexOf(']');
                if (close < 0) return false;
                host = hostPort.substring(1, close);
                String rest = hostPort.substring(close + 1);
                if (!rest.isEmpty()) {
                    if (!rest.startsWith(":")) return false;
                    int port = Integer.parseInt(rest.substring(1));
                    if (port < 1 || port > 65535) return false;
                }
                return Routing.expandIpv6(host) != null;
            }
            int colon = hostPort.lastIndexOf(':');
            if (colon > 0 && hostPort.indexOf(':') == colon) {
                host = hostPort.substring(0, colon);
                int port = Integer.parseInt(
                        hostPort.substring(colon + 1));
                if (port < 1 || port > 65535) return false;
            }
            if (host.matches("[0-9.]+")) {
                return Routing.ipv4ToLong(host) >= 0;
            }
            if (Routing.isIpLiteral(host)) return true;
            return host.matches(
                    "[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?");
        } catch (Exception e) {
            return false;
        }
    }
    /** dnsHosts "host=ip,host2=ip2" — every pair must be usable. */
    public static boolean isValidDnsHosts(String hosts) {
        if (hosts == null || hosts.trim().isEmpty()) return true;
        for (String pair : hosts.split(",")) {
            String p = pair.trim();
            if (p.isEmpty()) continue;
            int eq = p.indexOf('=');
            if (eq <= 0) return false;
            String host = p.substring(0, eq).trim();
            String ip = p.substring(eq + 1).trim();
            if (!host.matches("[A-Za-z0-9._-]+")
                    || !Routing.isIpLiteral(ip)) return false;
        }
        return true;
    }
    /** Delta bytes {up,down} for one outbound tag from core stats
     *  ("tag,uplink,bytes;..."). Used for the real direct speed in
     *  notification/widget instead of a permanent placeholder. */
    public static long[] statsDeltaForTag(String raw, String tag) {
        long[] out = new long[2];
        if (raw == null || tag == null) return out;
        for (String part : raw.split(";")) {
            String[] f = part.split(",");
            if (f.length != 3) continue;
            if (!tag.equalsIgnoreCase(f[0].trim())) continue;
            long v;
            try { v = Long.parseLong(f[2].trim()); }
            catch (NumberFormatException e) { continue; }
            if (v < 0) continue;
            if ("uplink".equalsIgnoreCase(f[1].trim())) out[0] += v;
            else if ("downlink".equalsIgnoreCase(f[1].trim())) out[1] += v;
        }
        return out;
    }
    /** Leak-relevant DNS/mode warnings as stable codes for UI/log. */
    public static List<String> dnsWarnings(Options o) {
        List<String> out = new ArrayList<>();
        if (o == null) return out;
        if (o.proxyOnly) out.add("proxy-only-no-tun");
        if (!o.dnsInsideTunnel) out.add("dns-outside-tunnel");
        if (o.localDns) out.add("local-dns-scoped");
        if (o.directDns != null && !o.directDns.trim().isEmpty()) {
            out.add("direct-dns-scoped");
        }
        if (tunDnsFallback(o.dnsServer)) out.add("tun-dns-fallback");
        return out;
    }

    // -------------------------------------------------------------- outbounds

    static String outbound(Profile p, String tag, String dialerTag, Options o) {
        switch (p.protocol) {
            case "hysteria2": return hysteriaOutbound(p, tag, dialerTag);
            case "wireguard": return wireguardOutbound(p, tag, o, dialerTag);
            case "masque": return masqueOutbound(p, tag, dialerTag, o);
            case "aether": return aetherOutbound(p, tag, dialerTag, o);
            case "vless": return vlessOutbound(p, tag, dialerTag, o);
            case "vmess": return vmessOutbound(p, tag, dialerTag, o);
            case "trojan": return trojanOutbound(p, tag, dialerTag, o);
            case "shadowsocks": return shadowsocksOutbound(p, tag, dialerTag, o);
            case "socks": return socksHttpOutbound(p, tag, dialerTag, "socks", o);
            case "http": return socksHttpOutbound(p, tag, dialerTag, "http", o);
            default:
                throw new IllegalArgumentException("unsupported protocol: " + p.protocol);
        }
    }

    /** Back-compat for tests/callers. */
    static String outbound(Profile p) { return outbound(p, "proxy", "", new Options()); }

    static String streamSettings(Profile p, String dialerTag, Options o) {
        String type = p.param("type", "tcp").toLowerCase(Locale.ROOT);
        if ("tcp".equals(type)) type = "raw";
        if ("websocket".equals(type)) type = "ws";
        if ("splithttp".equals(type)) type = "xhttp";
        String security = p.param("security",
                "trojan".equals(p.protocol) ? "tls" : "none").toLowerCase(Locale.ROOT);
        StringBuilder sb = new StringBuilder();
        sb.append(",\"streamSettings\":{\"network\":").append(q(type));
        sb.append(",\"security\":").append(q(security));
        AntiDpi anti = o.antiDpi.mergedOver(AntiDpi.fromProfile(p));
        java.util.List<String> antiIssues = anti.validate();
        if (!antiIssues.isEmpty()) {
            throw new IllegalArgumentException(
                    "anti-dpi: " + joinCsv(",", antiIssues));
        }
        if ("tls".equals(security)) sb.append(",\"tlsSettings\":").append(tlsSettings(p, anti));
        if ("reality".equals(security)) sb.append(",\"realitySettings\":").append(realitySettings(p));
        switch (type) {
            case "raw": break;
            case "ws": {
                sb.append(",\"wsSettings\":{\"path\":").append(q(p.param("path", "/")));
                String host = p.param("host");
                if (!host.isEmpty()) sb.append(",\"headers\":{\"Host\":").append(q(host)).append("}");
                sb.append("}");
                break;
            }
            case "xhttp": {
                sb.append(",\"xhttpSettings\":{\"path\":").append(q(p.param("path", "/")));
                String host = p.param("host");
                if (!host.isEmpty()) sb.append(",\"host\":").append(q(host));
                String mode = p.param("mode");
                if (!mode.isEmpty()) sb.append(",\"mode\":").append(q(mode));
                String extra = p.param("extra");
                if (!extra.isEmpty()) sb.append(",\"extra\":").append(validatedXhttpExtra(extra));
                sb.append("}");
                break;
            }
            case "grpc": {
                sb.append(",\"grpcSettings\":{\"serviceName\":")
                  .append(q(p.param("serviceName", p.param("path"))));
                String authority = p.paramAny("authority", "host");
                if (!authority.isEmpty()) sb.append(",\"authority\":").append(q(authority));
                sb.append("}");
                break;
            }
            case "httpupgrade": {
                sb.append(",\"httpupgradeSettings\":{\"path\":").append(q(p.param("path", "/")));
                String host = p.param("host");
                if (!host.isEmpty()) sb.append(",\"host\":").append(q(host));
                sb.append("}");
                break;
            }
            case "kcp": case "mkcp": {
                // Carry seed/headerType parsed at import; dropping
                // them silently breaks KCP servers that require them.
                sb.append(",\"kcpSettings\":{");
                boolean kFirst = true;
                String kSeed = p.param("seed");
                if (!kSeed.isEmpty()) {
                    sb.append("\"seed\":").append(q(kSeed));
                    kFirst = false;
                }
                String kHeader = p.paramAny("headerType", "header_type");
                if (!kHeader.isEmpty()) {
                    if (!kFirst) sb.append(",");
                    sb.append("\"header\":{\"type\":")
                      .append(q(kHeader)).append("}");
                }
                sb.append("}");
                break;
            }
            default:
                throw new IllegalArgumentException("unsupported transport type: " + type);
        }
        String dialMode = anti.buildDialMode();
        if (!dialMode.isEmpty() && anti.fragmentEnabled) {
            throw new IllegalArgumentException(
                    "dialMode (Decoy222/oob/ttl) cannot combine with fragment");
        }
        String exitFinalMask = validatedFinalMask(p.paramAny(
                "exit_finalmask", "exitFinalMask", "finalMask", "finalmask"));
        // The "empty" preset {} is no mask at all: it must not
        // block fragment or suppress it.
        if ("{}".equals(exitFinalMask)) exitFinalMask = "";
        if (!exitFinalMask.isEmpty() && anti.fragmentEnabled) {
            throw new IllegalArgumentException(
                    "exit-node finalMask cannot combine with fragment");
        }
        if (!exitFinalMask.isEmpty()) {
            sb.append(",\"finalmask\":").append(exitFinalMask);
        } else if (anti.fragmentEnabled && !"kcp".equals(type) && !"mkcp".equals(type)) {
            sb.append(",\"finalmask\":{\"tcp\":[{\"type\":\"fragment\",\"settings\":{");
            sb.append("\"packets\":").append(q(anti.fragmentPackets));
            sb.append(",\"lengths\":").append(strArray(splitCsv(anti.fragmentLengths)));
            sb.append(",\"delays\":").append(strArray(splitCsv(anti.fragmentDelays)));
            if (!anti.fragmentMaxSplit.isEmpty()) {
                sb.append(",\"maxSplit\":").append(q(anti.fragmentMaxSplit));
            }
            sb.append("}}]}");
        }
        String targetStrategy = p.param("targetStrategy");
        if (targetStrategy.isEmpty()) {
            targetStrategy = o.targetStrategy == null ? ""
                    : o.targetStrategy.trim();
        }
        int tcpUserTimeout = Profile.parseInt(p.param("tcpUserTimeout"));
        {
            // Happy Eyeballs: parallel IPv4/IPv6 dial, fastest wins.
            sb.append(",\"sockopt\":{\"happyEyeballs\":{\"tryDelayMs\":250,"
                    + "\"prioritizeIPv6\":").append(o.ipv6)
                    .append(",\"interleave\":2,\"maxConcurrentTry\":8}");
            boolean firstSock = false;
            if (!dialerTag.isEmpty()) {
                if (!firstSock) sb.append(",");
                sb.append("\"dialerProxy\":").append(q(dialerTag));
                firstSock = false;
            }
            if (!dialMode.isEmpty()) {
                if (!firstSock) sb.append(",");
                sb.append("\"dialMode\":").append(q(dialMode));
                firstSock = false;
            }
            if (!targetStrategy.isEmpty()) {
                if (!firstSock) sb.append(",");
                sb.append("\"targetStrategy\":").append(q(targetStrategy));
                firstSock = false;
            }
            if (tcpUserTimeout > 0) {
                if (!firstSock) sb.append(",");
                sb.append("\"tcpUserTimeout\":").append(tcpUserTimeout);
            }
            sb.append("}");
        }
        sb.append("}");
        return sb.toString();
    }

    private static final Set<String> XHTTP_EXTRA_KEYS = new HashSet<>(Arrays.asList(
            "headers", "xPaddingBytes", "xPaddingObfsMode", "xPaddingKey",
            "xPaddingHeader", "xPaddingPlacement", "xPaddingMethod",
            "uplinkHTTPMethod", "sessionPlacement", "sessionKey",
            "seqPlacement", "seqKey", "uplinkDataPlacement", "uplinkDataKey",
            "uplinkChunkSize", "noGRPCHeader", "noSSEHeader",
            "scMaxEachPostBytes", "scMinPostsIntervalMs", "scMaxBufferedPosts",
            "scStreamUpServerSecs", "xmux"));

    /**
     * Validate xhttp "extra" as a JSON object with an allowlist of keys
     * and primitive values (headers = string map, xmux = flat primitives).
     * Re-serialized from the parsed value — never raw-injected (audit fix).
     * downloadSettings is deliberately not allowlisted (nested outbound).
     */
    /**
     * Validate an exit-node FinalMaskObject: JSON object with only
     * tcp/udp mask arrays; re-serialized, never raw-injected.
     */
    public static String validatedFinalMask(String raw) {
        if (raw == null || raw.trim().isEmpty()) return "";
        java.util.Map<String, Object> m;
        try {
            m = MiniJson.parseObject(raw.trim());
        } catch (Exception e) {
            throw new IllegalArgumentException("exit-node finalMask is not a JSON object");
        }
        for (java.util.Map.Entry<String, Object> e : m.entrySet()) {
            if (!e.getKey().equals("tcp") && !e.getKey().equals("udp")) {
                throw new IllegalArgumentException(
                        "exit-node finalMask key not allowed: " + e.getKey());
            }
            if (!(e.getValue() instanceof java.util.List)) {
                throw new IllegalArgumentException(
                        "exit-node finalMask " + e.getKey() + " must be an array");
            }
        }
        return MiniJson.stringify(m);
    }

    public static String validatedXhttpExtra(String extra) {
        Map<String, Object> m;
        try {
            m = MiniJson.parseObject(extra.trim());
        } catch (Exception e) {
            throw new IllegalArgumentException("xhttp extra is not a JSON object");
        }
        for (Map.Entry<String, Object> e : m.entrySet()) {
            if (!XHTTP_EXTRA_KEYS.contains(e.getKey())) {
                throw new IllegalArgumentException("xhttp extra key not allowed: " + e.getKey());
            }
            Object v = e.getValue();
            if ("headers".equals(e.getKey())) {
                if (!(v instanceof Map)) throw new IllegalArgumentException("xhttp extra headers must be an object");
                for (Object hv : ((Map<?, ?>) v).values()) {
                    if (!(hv instanceof String)) throw new IllegalArgumentException("xhttp extra header values must be strings");
                }
            } else if ("xmux".equals(e.getKey())) {
                if (!(v instanceof Map)) throw new IllegalArgumentException("xhttp extra xmux must be an object");
                for (Object xv : ((Map<?, ?>) v).values()) {
                    if (!(xv instanceof String || xv instanceof Number || xv instanceof Boolean)) {
                        throw new IllegalArgumentException("xhttp extra xmux values must be primitives");
                    }
                }
            } else if (!(v instanceof String || v instanceof Number || v instanceof Boolean)) {
                throw new IllegalArgumentException("xhttp extra value must be primitive: " + e.getKey());
            }
        }
        return MiniJson.stringify(m);
    }

    /** Mux outbound block from the editor mux field (concurrency). */
    static String muxJson(Profile p) {
        String mux = p.param("mux").trim();
        if (mux.isEmpty() || mux.equals("0") || mux.equalsIgnoreCase("false")) return "";
        int conc = Profile.parseInt(mux);
        if (conc > 1024) conc = 1024; // audit v2.38: unbounded mux
        // Invalid mux value must not silently ENABLE mux (audit
        // v2.30); only a positive number or explicit true (8).
        if (conc <= 0) {
            if (!mux.equalsIgnoreCase("true")) return "";
            conc = 8;
        }
        return ",\"mux\":{\"enabled\":true,\"concurrency\":" + conc + "}";
    }

    static String vlessOutbound(Profile p, String tag, String dialerTag, Options o) {
        StringBuilder sb = new StringBuilder();
        sb.append("{\"tag\":").append(q(tag)).append(",\"protocol\":\"vless\",\"settings\":{");
        sb.append("\"address\":").append(q(p.address)).append(",\"port\":").append(p.port);
        sb.append(",\"id\":").append(q(p.credential));
        if (!p.param("flow").isEmpty()) sb.append(",\"flow\":").append(q(p.param("flow")));
        // Current Xray-core requires an explicit VLESS encryption value;
        // ordinary VLESS links omit it and mean "none" (ML-KEM links carry
        // their real value in the encryption parameter).
        String enc = p.param("encryption", "none");
        sb.append(",\"encryption\":").append(q(enc));
        sb.append("}");
        sb.append(streamSettings(p, dialerTag, o));
        sb.append(muxJson(p));
        sb.append("}");
        return sb.toString();
    }

    static String vmessOutbound(Profile p, String tag, String dialerTag, Options o) {
        StringBuilder sb = new StringBuilder();
        sb.append("{\"tag\":").append(q(tag)).append(",\"protocol\":\"vmess\",\"settings\":{");
        sb.append("\"address\":").append(q(p.address)).append(",\"port\":").append(p.port);
        sb.append(",\"id\":").append(q(p.credential));
        sb.append(",\"security\":").append(q(p.param("scy", "auto")));
        sb.append("}");
        sb.append(streamSettings(p, dialerTag, o));
        sb.append(muxJson(p));
        sb.append("}");
        return sb.toString();
    }

    static String trojanOutbound(Profile p, String tag, String dialerTag, Options o) {
        StringBuilder sb = new StringBuilder();
        sb.append("{\"tag\":").append(q(tag)).append(",\"protocol\":\"trojan\",\"settings\":{");
        sb.append("\"address\":").append(q(p.address)).append(",\"port\":").append(p.port);
        sb.append(",\"password\":").append(q(p.credential));
        sb.append("}");
        sb.append(streamSettings(p, dialerTag, o));
        sb.append(muxJson(p));
        sb.append("}");
        return sb.toString();
    }

    static String shadowsocksOutbound(Profile p, String tag, String dialerTag, Options o) {
        if (!p.param("plugin").isEmpty()) {
            throw new IllegalArgumentException(
                    "Shadowsocks plugin '" + p.param("plugin") + "' is not supported by the Xray core");
        }
        StringBuilder sb = new StringBuilder();
        sb.append("{\"tag\":").append(q(tag)).append(",\"protocol\":\"shadowsocks\",\"settings\":{");
        sb.append("\"address\":").append(q(p.address)).append(",\"port\":").append(p.port);
        sb.append(",\"method\":").append(q(p.param("method")));
        sb.append(",\"password\":").append(q(p.credential));
        String uot = p.paramAny("udp-over-tcp", "udpOverTcp", "uot");
        if ("true".equalsIgnoreCase(uot) || "1".equals(uot)) {
            sb.append(",\"udpOverTcp\":true");
            String ver = p.paramAny("udp-over-tcp-version", "udpOverTcpVersion");
            if (!ver.isEmpty()) sb.append(",\"udpOverTcpVersion\":").append(Profile.parseInt(ver));
        }
        sb.append("}");
        // Only emit streamSettings when transport/security/chain needs it;
        // plain SS UDP must not be wrapped in a stream transport.
        if (!dialerTag.isEmpty()
                || !"none".equalsIgnoreCase(p.param("security", "none").trim())
                || !"tcp".equalsIgnoreCase(p.param("type", "tcp").trim())
                || !p.dialMode().isEmpty()
                || !p.paramAny("finalMask", "finalmask").isEmpty()) {
            sb.append(streamSettings(p, dialerTag, o));
        }
        sb.append("}");
        return sb.toString();
    }

    static String socksHttpOutbound(Profile p, String tag, String dialerTag, String proto, Options o) {
        StringBuilder sb = new StringBuilder();
        sb.append("{\"tag\":").append(q(tag)).append(",\"protocol\":").append(q(proto))
          .append(",\"settings\":{");
        sb.append("\"address\":").append(q(p.address)).append(",\"port\":").append(p.port);
        if (!p.credential.isEmpty()) {
            sb.append(",\"user\":").append(q(p.credential));
            sb.append(",\"pass\":").append(q(p.param("pass")));
        }
        sb.append("}");
        if (!dialerTag.isEmpty()
                || "tls".equalsIgnoreCase(p.param("security").trim())
                || !"tcp".equalsIgnoreCase(p.param("type", "tcp").trim())
                || !p.dialMode().isEmpty()
                || !p.paramAny("exit_finalmask", "exitFinalMask",
                        "finalMask", "finalmask").isEmpty()) {
            sb.append(streamSettings(p, dialerTag, o));
        }
        sb.append("}");
        return sb.toString();
    }

    static String wireguardOutbound(Profile p, String tag, Options o, String dialerTag) {
        StringBuilder sb = new StringBuilder();
        sb.append("{\"tag\":").append(q(tag)).append(",\"protocol\":\"wireguard\",\"settings\":{");
        sb.append("\"secretKey\":").append(q(p.credential));
        List<String> addrs = splitCsv(p.param("address", "10.0.0.2/32"));
        sb.append(",\"address\":").append(strArray(addrs));
        String endpoint = p.address.contains(":") && !p.address.startsWith("[")
                ? "[" + p.address + "]:" + p.port
                : p.address + ":" + p.port;
        sb.append(",\"peers\":[{\"endpoint\":").append(q(endpoint));
        sb.append(",\"publicKey\":").append(q(p.param("publicKey")));
        if (!p.param("presharedKey").isEmpty()) {
            sb.append(",\"preSharedKey\":").append(q(p.param("presharedKey")));
        }
        int keepalive = Profile.parseInt(p.param("keepalive", "0"));
        if (keepalive > 0) sb.append(",\"keepAlive\":").append(keepalive);
        List<String> allowed = splitCsv(p.param("allowedIPs", "0.0.0.0/0,::/0"));
        sb.append(",\"allowedIPs\":").append(strArray(allowed));
        // Extra imported peers (wg_peerN_*) are emitted too; dropping
        // them silently changed routing (audit v2.24).
        // Second .conf peer is stored as wg_peer1_* (audit v2.30:
        // loop started at 2 and read camelCase keys, so the peer
        // never reached the config).
        for (int i = 1; i <= 8; i++) {
            String pk = p.param("wg_peer" + i + "_publicKey");
            if (pk.isEmpty()) pk = p.param("wg_peer" + i + "_publickey");
            if (pk.isEmpty()) continue;
            String ep = p.paramAny("wg_peer" + i + "_endpoint",
                    "wg_peer" + i + "_address");
            sb.append(",{");
            if (!ep.isEmpty()) {
                sb.append("\"endpoint\":").append(q(ep)).append(",");
            }
            sb.append("\"publicKey\":").append(q(pk));
            String psk = p.paramAny("wg_peer" + i + "_presharedKey",
                    "wg_peer" + i + "_preSharedKey",
                    "wg_peer" + i + "_presharedkey");
            if (!psk.isEmpty()) {
                sb.append(",\"preSharedKey\":").append(q(psk));
            }
            int pKeep = Profile.parseInt(p.paramAny(
                    "wg_peer" + i + "_persistentkeepalive",
                    "wg_peer" + i + "_persistentKeepalive",
                    "wg_peer" + i + "_keepalive"));
            if (pKeep > 0) sb.append(",\"keepAlive\":").append(pKeep);
            List<String> pAllowed = splitCsv(p.paramAny(
                    "wg_peer" + i + "_allowedIPs",
                    "wg_peer" + i + "_allowedips"));
            if (!pAllowed.isEmpty()) {
                sb.append(",\"allowedIPs\":").append(strArray(pAllowed));
            }
            sb.append("}");
        }
        sb.append("]");
        sb.append(",\"noKernelTun\":true");
        int mtu = Profile.parseInt(p.param("mtu", "1420"));
        if (mtu < 576 || mtu > 9000) mtu = 1420;
        sb.append(",\"mtu\":").append(mtu);
        int[] reserved = parseReserved(p.param("reserved"));
        if (reserved != null) {
            sb.append(",\"reserved\":[").append(reserved[0]).append(",")
              .append(reserved[1]).append(",").append(reserved[2]).append("]");
        }
        // remoteDNS entries must be IPs (core panics otherwise in some builds).
        List<String> dns = new ArrayList<>();
        for (String d : splitCsv(p.param("dns"))) {
            if (Routing.ipv4ToLong(d) >= 0
                    || Routing.expandIpv6(d) != null) dns.add(d);
        }
        if (dns.isEmpty()) {
            String plain = o.dnsServer == null ? "" : o.dnsServer.trim();
            if (Routing.ipv4ToLong(plain) >= 0) dns.add(plain);
        }
        if (!dns.isEmpty()) sb.append(",\"remoteDNS\":").append(strArray(dns));
        sb.append("}");
        if (!dialerTag.isEmpty()) {
            // WireGuard chain: streamSettings.sockopt.dialerProxy (core docs).
            sb.append(",\"streamSettings\":{\"sockopt\":{\"dialerProxy\":")
              .append(q(dialerTag)).append("}}");
        }
        sb.append("}");
        return sb.toString();
    }

    /**
     * MASQUE CONNECT-IP outbound (stock core >= 26.10.10; bundled core is
     * 26.12.22): protocol masque + streamSettings.method=masque + TLS.
     * WARP form: masqueSettings.warp{privateKey(P-256),publicKey,address[]},
     * which excludes user/pass. Plain form: host/path/user/pass.
     */
    static String masqueOutbound(Profile p, String tag, String dialerTag, Options o) {
        String warpPriv = p.paramAny("privateKey", "masquePrivateKey", "warpPrivateKey");
        String warpPub = p.paramAny("publicKey", "masquePublicKey", "warpPublicKey");
        String warpAddr = p.paramAny("address", "warpAddress", "tunnelAddress");
        boolean warp = !warpPriv.isEmpty();
        StringBuilder sb = new StringBuilder();
        sb.append("{\"tag\":").append(q(tag)).append(",\"protocol\":\"masque\",\"settings\":{");
        sb.append("\"address\":").append(q(p.address)).append(",\"port\":").append(p.port);
        List<String> dns = new ArrayList<>();
        for (String d : splitCsv(p.paramAny("dns", "remoteDNS"))) {
            if (Routing.ipv4ToLong(d) >= 0
                    || Routing.expandIpv6(d) != null) dns.add(d);
        }
        if (!dns.isEmpty()) sb.append(",\"remoteDNS\":").append(strArray(dns));
        sb.append("},\"streamSettings\":{\"method\":\"masque\",\"masqueSettings\":{");
        boolean first = true;
        String host = p.paramAny("host", "authority");
        if (!host.isEmpty()) { sb.append("\"host\":").append(q(host)); first = false; }
        String path = p.param("path");
        if (!path.isEmpty()) {
            if (!first) sb.append(",");
            sb.append("\"path\":").append(q(path)); first = false;
        }
        if (warp) {
            if (!first) sb.append(",");
            sb.append("\"warp\":{\"privateKey\":").append(q(warpPriv));
            if (!warpPub.isEmpty()) sb.append(",\"publicKey\":").append(q(warpPub));
            if (!warpAddr.isEmpty()) {
                sb.append(",\"address\":").append(strArray(splitCsv(warpAddr)));
            }
            sb.append("}");
        } else if (!p.credential.isEmpty() || !p.param("user").isEmpty()) {
            if (!first) sb.append(",");
            sb.append("\"user\":").append(q(p.param("user", p.credential)));
            sb.append(",\"pass\":").append(q(p.param("pass")));
        }
        sb.append("},\"security\":\"tls\",\"tlsSettings\":{");
        String sni = p.paramAny("sni", "serverName");
        if (sni.isEmpty() && warp) sni = "consumer-masque.cloudflareclient.com";
        if (sni.isEmpty()) sni = host;
        boolean tFirst = true;
        if (!sni.isEmpty()) { sb.append("\"serverName\":").append(q(sni)); tFirst = false; }
        String alpn = p.param("alpn");
        String httpVersion = p.paramAny("httpVersion", "http_version", "transport").toLowerCase(Locale.ROOT);
        if (alpn.isEmpty() && (httpVersion.equals("h2") || httpVersion.equals("http2"))) alpn = "h2";
        if (alpn.isEmpty() && (httpVersion.equals("h3") || httpVersion.equals("http3"))) alpn = "h3";
        if (!alpn.isEmpty()) {
            if (!tFirst) sb.append(",");
            sb.append("\"alpn\":").append(strArray(splitCsv(alpn))); tFirst = false;
        }
        String fp = p.param("fp");
        if (!fp.isEmpty()) {
            if (!tFirst) sb.append(",");
            sb.append("\"fingerprint\":").append(q(fp)); tFirst = false;
        }
        // Xray verifies the DER cert pin (hex) only; an SPKI pin
        // must never be emitted here, and its presence must not
        // silently turn into allowInsecure either.
        String pin = p.certPin();
        if (!pin.isEmpty()) {
            if (!tFirst) sb.append(",");
            sb.append("\"pinnedPeerCertSha256\":").append(q(pin));
        } else if (p.userAllowInsecure() && !p.hasValidPin()) {
            if (!tFirst) sb.append(",");
            sb.append("\"allowInsecure\":true");
        }
        sb.append("}");
        if (!dialerTag.isEmpty()) {
            sb.append(",\"sockopt\":{\"dialerProxy\":").append(q(dialerTag)).append("}");
        }
        sb.append("}}");
        return sb.toString();
    }

    /** Thrown when a profile must run through the Aether child process. */
    public static final String AETHER_ENGINE = "aether-engine-process";

    /**
     * Aether profile -> Xray outbound when enrolled keys are present
     * (wg/masque direct). Otherwise the service runs the bundled Aether
     * engine process and hops through its SOCKS (buildSocksHop); this
     * builder signals that with AETHER_ENGINE instead of faking it.
     */
    static String aetherOutbound(Profile p, String tag, String dialerTag, Options o) {
        String conn = p.connectability();
        if (!"ready".equals(conn)) throw new IllegalArgumentException(conn);
        if (needsAetherEngine(p)) throw new IllegalArgumentException(AETHER_ENGINE);
        String proto = p.param("protocol").toLowerCase(Locale.ROOT);
        Profile synth = new Profile();
        synth.address = p.address;
        synth.port = p.port;
        synth.name = p.name;
        synth.params.putAll(p.params);
        if (proto.equals("wg") || proto.equals("wireguard")) {
            synth.protocol = "wireguard";
            synth.credential = p.paramAny("privateKey", "secretKey");
            if (synth.param("address").isEmpty()) synth.params.put("address", "172.16.0.2/32");
            if (synth.param("allowedIPs").isEmpty()) synth.params.put("allowedIPs", "0.0.0.0/0,::/0");
            if (synth.param("mtu").isEmpty()) synth.params.put("mtu", "1280");
            return wireguardOutbound(synth, tag, o, dialerTag);
        }
        synth.protocol = "masque";
        return masqueOutbound(synth, tag, dialerTag, o);
    }

    /** True when the profile needs the Aether/Psiphon child process. */
    public static boolean needsAetherEngine(Profile p) {
        if (!"aether".equals(p.protocol)) return false;
        if (p.hasPsiphon()) return true;
        String proto = p.param("protocol").toLowerCase(Locale.ROOT);
        if (proto.equals("gool") || proto.equals("mim") || proto.isEmpty()) return true;
        // Empty port = scan: only the engine can scan, an
        // enrolled Xray outbound would dial port 0.
        if (p.port <= 0) return true;
        if (proto.equals("wg") || proto.equals("wireguard")) {
            return !(Profile.validWgKey(p.paramAny("privateKey", "secretKey"))
                    && Profile.validWgKey(p.param("publicKey")));
        }
        if (proto.equals("masque")) {
            return p.paramAny("privateKey", "masquePrivateKey").isEmpty()
                    || p.paramAny("publicKey", "masquePublicKey").isEmpty()
                    || p.paramAny("address", "warpAddress").isEmpty();
        }
        return true;
    }

    /** True when a profile must run in the Aether/Psiphon child process. */
    public static boolean needsEngine(Profile p) {
        return p != null && (needsAetherEngine(p) || "psiphon".equals(p.protocol));
    }

    /**
     * First-hop outbound. An engine first hop (Aether MASQUE/WARP or
     * plain Psiphon) runs in the child process, so the Xray side dials
     * the user config through the engine's local SOCKS — a real chain,
     * not a faked outbound. The service starts the engine before TUN.
     */
    static String chainOutbound(Options o) {
        Profile chain = o.chainProfile;
        if (needsEngine(chain)) {
            Profile hop = new Profile();
            hop.protocol = "socks";
            hop.address = "127.0.0.1";
            hop.port = AetherEngine.socksPortFor(chain);
            hop.name = "chain-hop";
            return outbound(hop, "chain", "", o);
        }
        return outbound(chain, "chain", "", o);
    }

    
    /** Full config whose proxy outbound is a local SOCKS hop (Aether engine). */
    public static String buildSocksHop(int socksPort, Options o) {
        return buildSocksHop(socksPort, o, null);
    }

    /**
     * Engine SOCKS hop. Exit-node dialMode/finalMask from the engine
     * profile (PattNG Aether editor) are carried onto the hop outbound
     * so they really apply in streamSettings, never silently dropped.
     */
    public static String buildSocksHop(int socksPort, Options o, Profile engine) {
        return buildSocksHop(socksPort, o, engine, null);
    }

    /**
     * Engine hop with an optional exit-node user config: traffic goes
     * TUN -> exit config outbound -> (dialerProxy) engine SOCKS hop,
     * so the exit IP is the user config's, reached through Aether.
     * exitProfile null = freedom (direct tunnel exit). The editor
     * fingerprint is applied to the exit outbound when it has none.
     */
    public static String buildSocksHop(int socksPort, Options o, Profile engine,
                                       Profile exitProfile) {
        Profile hop = new Profile();
        hop.protocol = "socks";
        hop.address = "127.0.0.1";
        hop.port = socksPort;
        hop.name = "Aether";
        // sing-box engine inbound requires these users (v2.44A);
        // empty for Aether, whose binary has no SOCKS auth option.
        if (Health.loopbackCredsUsable(
                o.engineSocksUser, o.engineSocksPass)) {
            hop.credential = o.engineSocksUser;
            hop.params.put("pass", o.engineSocksPass);
        }
        if (engine != null) {
            for (String k : new String[]{"exit_dialmode", "exitDialMode",
                    "dialMode", "exit_finalmask", "exitFinalMask",
                    "finalMask", "finalmask", "decoySni", "decoy_sni",
                    "decoyMethod", "decoyDrop", "decoyTtl", "decoyStrict"}) {
                String v = engine.param(k);
                if (!v.isEmpty()) hop.params.put(k, v);
            }
            // Normalize decoy SNI key for AntiDpi.fromProfile.
            String decoy = hop.paramAny("decoySni", "decoy_sni");
            if (!decoy.isEmpty()) hop.params.put("decoySni", decoy);
        }
        Options copy = shallowCopy(o);
        copy.pool = new ArrayList<>();
        copy.balancerStrategy = "";
        if (copy.socksPort == socksPort) copy.socksPort = 10808;
        if (copy.httpPort == socksPort) copy.httpPort = 10809;
        if (exitProfile == null) {
            copy.chainProfile = null;
            return build(hop, copy, true);
        }
        if ("custom".equals(exitProfile.protocol)
                || !exitProfile.param("detour_protocol").isEmpty()) {
            // A custom exit runs its raw config and ignores the
            // engine chain hop (traffic bypasses Aether entirely);
            // an exit detour is likewise dropped by the hop.
            // Fail closed instead (audit v2.35).
            throw new IllegalArgumentException("unsupported exit profile");
        }
        Profile exit = copyProfile(exitProfile);
        if (engine != null && exit.param("fp").isEmpty()) {
            String fp = AetherEditor.fingerprintCoreValue(
                    engine.param("fingerprint"));
            if (!fp.isEmpty()) exit.params.put("fp", fp);
        }
        copy.chainProfile = hop;
        return build(exit, copy, true);
    }

    /** Shallow profile copy (params copied) for config building. */
    public static Profile copyProfile(Profile p) {
        Profile c = new Profile();
        c.id = p.id; c.name = p.name; c.protocol = p.protocol;
        c.address = p.address; c.port = p.port;
        c.credential = p.credential; c.rawLink = p.rawLink;
        c.subscription = p.subscription;
        c.subscriptionId = p.subscriptionId; c.manual = p.manual;
        c.pingMs = p.pingMs; c.tcpPingMs = p.tcpPingMs;
        c.params.putAll(p.params);
        return c;
    }

    /** reserved: "1,2,3" or base64 of 3 bytes. Null when absent/invalid. */
    static int[] parseReserved(String s) {
        if (s == null || s.trim().isEmpty()) return null;
        String t = s.trim();
        if (t.contains(",")) {
            String[] parts = t.split(",");
            if (parts.length != 3) return null;
            int[] out = new int[3];
            for (int i = 0; i < 3; i++) {
                out[i] = Profile.parseInt(parts[i]);
                if (out[i] < 0 || out[i] > 255) return null;
            }
            return out;
        }
        try {
            byte[] b = B64.decode(t);
            if (b.length == 3) return new int[]{b[0] & 0xff, b[1] & 0xff, b[2] & 0xff};
        } catch (Exception ignored) {}
        return null;
    }

    static String tlsSettings(Profile p) { return tlsSettings(p, AntiDpi.fromProfile(p)); }

    static String tlsSettings(Profile p, AntiDpi anti) {
        StringBuilder sb = new StringBuilder("{");
        String sni = !anti.decoySni.isEmpty() ? anti.decoySni
                : p.paramAny("sni", "serverName", "peer");
        if (!sni.isEmpty()) sb.append("\"serverName\":").append(q(sni)).append(",");
        String fp = !anti.fingerprint.isEmpty() ? anti.fingerprint : p.param("fp");
        if (!fp.isEmpty()) sb.append("\"fingerprint\":").append(q(fp)).append(",");
        String alpn = !anti.alpn.isEmpty() ? anti.alpn : p.param("alpn");
        if (!alpn.isEmpty()) {
            sb.append("\"alpn\":").append(strArray(splitCsv(alpn))).append(",");
        }
        // Cert pin only (hex): an SPKI pin is a different hash
        // and emitting it as pinnedPeerCertSha256 never verifies.
        String pin = p.certPin();
        // User consent only, and never when a pin of either kind
        // was supplied (allowInsecure would defeat its intent).
        if (p.userAllowInsecure() && !p.hasValidPin()) {
            sb.append("\"allowInsecure\":true,");
        }
        if (!pin.isEmpty())
            sb.append("\"pinnedPeerCertSha256\":").append(q(pin)).append(",");
        String vcn = p.param("vcn");
        if (!vcn.isEmpty()) sb.append("\"verifyPeerCertByName\":").append(q(vcn)).append(",");
        String ech = anti.echConfig; // off/auto already cleared; no raw fallback
        if (!ech.isEmpty()) sb.append("\"echConfigList\":").append(q(ech)).append(",");
        if (!anti.cipherSuites.isEmpty()) {
            sb.append("\"cipherSuites\":").append(q(anti.cipherSuites)).append(",");
        }
        String curves = p.param("curvePreferences");
        if (!curves.isEmpty()) {
            sb.append("\"curvePreferences\":").append(strArray(splitCsv(curves))).append(",");
        }
        String session = p.paramAny("sessionResumption", "enableSessionResumption");
        if ("1".equals(session) || "true".equalsIgnoreCase(session)) {
            sb.append("\"enableSessionResumption\":true,");
        }
        // NOTE: allowInsecure is removed in current Xray; self-signed servers must use pinSHA256.
        if (sb.charAt(sb.length() - 1) == ',') sb.setLength(sb.length() - 1);
        sb.append("}");
        return sb.toString();
    }

    static String realitySettings(Profile p) {
        StringBuilder sb = new StringBuilder("{");
        sb.append("\"serverName\":").append(q(p.paramAny("sni", "serverName"))).append(",");
        sb.append("\"fingerprint\":").append(q(p.param("fp", "chrome"))).append(",");
        sb.append("\"password\":").append(q(p.param("pbk"))).append(",");
        sb.append("\"shortId\":").append(q(p.param("sid"))).append(",");
        sb.append("\"spiderX\":").append(q(p.param("spx", "/")));
        String pqv = p.param("pqv");
        if (!pqv.isEmpty()) sb.append(",\"mldsa65Verify\":").append(q(pqv));
        sb.append("}");
        return sb.toString();
    }

    static String hysteriaOutbound(Profile p, String tag, String dialerTag) {
        StringBuilder sb = new StringBuilder();
        sb.append("{\"tag\":").append(q(tag)).append(",\"protocol\":\"hysteria\",\"settings\":{");
        sb.append("\"version\":2,\"address\":").append(q(p.address)).append(",\"port\":").append(p.port);
        sb.append("},\"streamSettings\":{");
        sb.append("\"network\":\"hysteria\",\"security\":\"tls\"");
        sb.append(",\"hysteriaSettings\":{\"version\":2,\"auth\":").append(q(p.credential)).append("}");
        AntiDpi hyAnti = AntiDpi.fromProfile(p);
        java.util.List<String> hyIssues = hyAnti.validate();
        if (!hyIssues.isEmpty()) {
            throw new IllegalArgumentException(
                    "anti-dpi: " + joinCsv(",", hyIssues));
        }
        sb.append(",\"tlsSettings\":").append(tlsSettings(p, hyAnti));
        String obfs = p.param("obfs").toLowerCase(Locale.ROOT);
        String packetSize = geckoPacketSize(p, obfs);
        if (!obfs.isEmpty()) {
            if (!obfs.equals("salamander") && !obfs.equals("gecko")) {
                throw new IllegalArgumentException("unsupported Hysteria2 obfs: " + obfs);
            }
            String pw = p.param("obfs-password", p.param("obfsPassword"));
            sb.append(",\"finalmask\":{\"udp\":[{\"type\":\"salamander\",\"settings\":{\"password\":")
              .append(q(pw));
            if (!packetSize.isEmpty()) {
                // Gecko = salamander + packetSize fragmentation (core docs).
                sb.append(",\"packetSize\":").append(q(packetSize));
            }
            sb.append("}}]}");
        } else if (!packetSize.isEmpty()) {
            throw new IllegalArgumentException("gecko packetSize without obfs password");
        }
        // QUIC params: port hopping + brutal rates when the link carries them.
        String mport = p.paramAny("mport", "ports", "portHopping");
        String up = p.paramAny("upmbps", "upMbps", "brutalUp");
        String down = p.paramAny("downmbps", "downMbps", "brutalDown");
        String congestion = p.param("congestion");
        if (!mport.isEmpty() || !up.isEmpty() || !down.isEmpty() || !congestion.isEmpty()) {
            // quicParams lives inside finalmask; merge with salamander if present.
            String built = sb.toString();
            String quic = quicParamsJson(p, mport, up, down, congestion);
            if (built.contains("\"finalmask\":{")) {
                int idx = built.lastIndexOf("]}");
                built = built.substring(0, idx + 1) + "," + quic + "}";
                sb = new StringBuilder(built);
            } else {
                sb.append(",\"finalmask\":{").append(quic).append("}");
            }
        }
        if (!dialerTag.isEmpty()) {
            sb.append(",\"sockopt\":{\"dialerProxy\":").append(q(dialerTag)).append("}");
        }
        sb.append("}}");
        return sb.toString();
    }

    static String quicParamsJson(Profile p, String mport, String up, String down, String congestion) {
        StringBuilder sb = new StringBuilder("\"quicParams\":{");
        boolean first = true;
        if (!congestion.isEmpty()) {
            sb.append("\"congestion\":").append(q(congestion));
            first = false;
        }
        if (!up.isEmpty()) {
            if (!first) sb.append(",");
            sb.append("\"brutalUp\":").append(q(up + " mbps"));
            first = false;
        }
        if (!down.isEmpty()) {
            if (!first) sb.append(",");
            sb.append("\"brutalDown\":").append(q(down + " mbps"));
            first = false;
        }
        if (!mport.isEmpty()) {
            if (!first) sb.append(",");
            int interval = Profile.parseInt(p.paramAny("hopInterval", "hop-interval"));
            if (interval < 5) interval = 30;
            sb.append("\"udpHop\":{\"ports\":").append(q(mport))
              .append(",\"interval\":").append(interval).append("}");
        }
        return sb.append("}").toString();
    }

    /** Gecko packet-size range "min-max" (1<=min<=max<=2048) or "".
     *  obfs=gecko without sizes uses the documented-style default range. */
    static String geckoPacketSize(Profile p, String obfs) {
        String direct = p.paramAny("packetSize", "packet-size");
        String min = p.paramAny("minPacketSize", "min-packet-size");
        String max = p.paramAny("maxPacketSize", "max-packet-size");
        String range = "";
        if (!direct.isEmpty()) range = direct;
        else if (!min.isEmpty() || !max.isEmpty()) {
            range = (min.isEmpty() ? max : min) + "-" + (max.isEmpty() ? min : max);
        } else if ("gecko".equals(obfs)) {
            range = "512-1200";
        }
        if (range.isEmpty()) return "";
        String[] parts = range.split("-");
        int lo = parts.length >= 1 ? Profile.parseInt(parts[0]) : -1;
        int hi = parts.length >= 2 ? Profile.parseInt(parts[1]) : lo;
        if (lo < 1 || hi < lo || hi > 2048) {
            throw new IllegalArgumentException("invalid gecko packetSize: " + range);
        }
        return lo + "-" + hi;
    }
}
