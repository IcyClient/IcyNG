package com.ali.icyng;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Manual per-protocol editor model + link builder (pure, original).
 * The editor collects field-by-field values (remarks/address/port plus
 * protocol fields and shared transport/security fields); this class
 * validates them and builds a standard share link that Profile.parse
 * round-trips. No placeholder values are ever invented: required
 * fields must be supplied by the user.
 */
public final class ManualProfile {
    private ManualProfile() {}

    /** Editor fields; unused fields for a protocol stay empty. */
    public static final class Fields {
        public String protocol = "";
        public String name = "";
        public String address = "";
        public String port = "443";
        // VMess/VLESS
        public String uuid = "";
        public String flow = "";
        public String encryption = "";   // vless encryption / vmess scy
        // Trojan/Hysteria2/Shadowsocks password; HY2 extras
        public String password = "";
        public String obfs = "";         // hysteria2: salamander|gecko
        public String obfsPassword = "";
        public String pinSha256 = "";
        // Shadowsocks
        public String method = "";
        // SOCKS/HTTP
        public String username = "";
        // WireGuard
        public String privateKey = "";
        public String publicKey = "";
        public String localAddress = ""; // interface address, e.g. 10.0.0.2/32
        public String mtu = "";
        // Shared transport/security (where relevant)
        public String transport = "";    // tcp|ws|grpc|xhttp|httpupgrade
        public String security = "";     // none|tls|reality
        public String sni = "";
        public String host = "";
        public String path = "";
        public String fingerprint = "";  // fp
        public String publicKeyReality = ""; // pbk
        public String shortId = "";          // sid
        // Generic credential for tuic/naive/anytls/shadowtls/psiphon.
        public String credential = "";
        public String mux = "";
        public String finalMask = "";
        public String dialMode = "";
        public String decoySni = "";
        public String tcpUserTimeout = "";
        public String browserDialer = "";
        public String targetStrategy = "";
        public String allowInsecure = "";
        public String alpn = "";
        public String cipherSuites = "";
        public String curvePreferences = "";
        public String sessionResumption = "";
        public String ech = "";
        public String verifyName = "";
        public String certFingerprint = "";
        public String spiderX = "";
        public String pqv = "";
        public String mode = "";
        public String serviceName = "";
        public String headerType = "";
        public String alterId = "";
        /** Every other stored parameter, editable field-by-field and
         *  preserved verbatim on save (unknown params included). */
        public final LinkedHashMap<String, String> extraParams =
                new LinkedHashMap<>();
    }

    /** Validation error codes; empty = buildable. */
    public static final String[] TRANSPORTS =
            {"tcp", "ws", "grpc", "xhttp", "httpupgrade", "kcp", "quic"};
    public static final String[] SECURITIES = {"none", "tls", "reality"};

    public static boolean hasTransport(String proto) {
        return proto.equals("vmess") || proto.equals("vless")
                || proto.equals("trojan");
    }
    /**
     * Field matrix: which dependent fields a protocol/transport/
     * security combination shows (and applies). Keys match the
     * editor field names.
     */
    public static java.util.Set<String> visibleFields(String proto,
            String transport, String security) {
        java.util.Set<String> v = new java.util.HashSet<>();
        String t = transport == null ? "" : transport.toLowerCase(
                java.util.Locale.ROOT);
        String sec = security == null ? "" : security.toLowerCase(
                java.util.Locale.ROOT);
        if (hasTransport(proto)) {
            v.add("transport"); v.add("security");
            if (t.equals("ws") || t.equals("httpupgrade")
                    || t.equals("xhttp")) {
                v.add("host"); v.add("path");
            }
            if (t.equals("grpc")) v.add("serviceName");
            if (t.equals("xhttp")) v.add("mode");
            if (t.equals("tcp")) v.add("headerType");
            if (sec.equals("tls") || sec.equals("reality")) {
                v.add("sni"); v.add("fingerprint"); v.add("alpn");
                v.add("allowInsecure"); v.add("ech");
                v.add("cipherSuites"); v.add("curvePreferences");
                v.add("sessionResumption"); v.add("verifyName");
                v.add("certFingerprint");
            }
            if (sec.equals("reality")) {
                v.add("publicKeyReality"); v.add("shortId");
                v.add("spiderX"); v.add("pqv");
            }
            v.add("mux"); v.add("finalMask"); v.add("dialMode");
            v.add("decoySni"); v.add("tcpUserTimeout");
            v.add("browserDialer"); v.add("targetStrategy");
        }
        if (proto.equals("vmess")) v.add("alterId");
        if (proto.equals("hysteria2")) {
            v.add("sni"); v.add("alpn"); v.add("allowInsecure");
            v.add("certFingerprint"); v.add("finalMask");
            v.add("dialMode"); v.add("decoySni");
        }
        if (proto.equals("masque")) {
            v.add("sni"); v.add("allowInsecure");
            v.add("certFingerprint");
        }
        if (proto.equals("http")) {
            v.add("security");
            if (sec.equals("tls")) {
                v.add("sni"); v.add("alpn"); v.add("allowInsecure");
                v.add("certFingerprint");
            }
        }
        return v;
    }

    public static List<String> validate(Fields f) {
        List<String> e = new ArrayList<>();
        if (f == null) { e.add("empty"); return e; }
        String p = norm(f.protocol);
        if (!isSupported(p)) e.add("protocol");
        if (!p.equals("custom")) {
            if (trim(f.address).isEmpty()) e.add("address");
            int port = Profile.parseInt(trim(f.port));
            if (port < 1 || port > 65535) e.add("port");
        }
        switch (p) {
            case "vmess":
            case "vless":
                if (trim(f.uuid).isEmpty()) e.add("uuid");
                break;
            case "trojan":
            case "hysteria2":
                if (trim(f.password).isEmpty()) e.add("password");
                break;
            case "shadowsocks":
                if (!Profile.isSsMethod(trim(f.method))) e.add("method");
                if (trim(f.password).isEmpty()) e.add("password");
                break;
            case "wireguard":
                if (!Profile.validWgKey(trim(f.privateKey))) e.add("privateKey");
                if (!Profile.validWgKey(trim(f.publicKey))) e.add("publicKey");
                if (!trim(f.mtu).isEmpty()) {
                    int mtu = Profile.parseInt(trim(f.mtu));
                    if (mtu < 576 || mtu > 9000) e.add("mtu");
                }
                break;
            case "masque":
                // MASQUE manual: endpoint + SNI; keys come from the
                // Aether editor (WARP identity), never invented here.
                break;
            case "tuic": case "naive": case "anytls": case "shadowtls":
                if (trim(f.credential).isEmpty()) e.add("credential");
                break;
            case "custom":
                // Creation via editor (audit v2.53): the raw JSON
                // may come from the credential field when there is
                // no existing rawConfig extra param yet.
                // Credential field is the raw JSON and wins over
                // a stale extraParams copy (audit v2.54).
                String rawCustom = trim(f.credential);
                if (rawCustom.isEmpty()) rawCustom =
                        f.extraParams.getOrDefault("rawConfig", "");
                if (trim(rawCustom).isEmpty()) {
                    e.add("rawConfig");
                } else {
                    try {
                        java.util.Map<String, Object> cfg =
                                MiniJson.parseObject(trim(rawCustom));
                        Object in = cfg.get("inbounds");
                        Object out = cfg.get("outbounds");
                        boolean shape = trim(rawCustom).length() <= 1048576
                                && in instanceof java.util.List
                                && !((java.util.List<?>) in).isEmpty()
                                && out instanceof java.util.List
                                && !((java.util.List<?>) out).isEmpty();
                        if (shape) {
                            for (Object o : (java.util.List<?>) in)
                                if (!(o instanceof java.util.Map))
                                    shape = false;
                            for (Object o : (java.util.List<?>) out) {
                                if (!(o instanceof java.util.Map)
                                        || (trim(MiniJson.str(
                                            (java.util.Map<String, Object>) o,
                                            "protocol", "")).isEmpty()
                                            && trim(MiniJson.str(
                                            (java.util.Map<String, Object>) o,
                                            "type", "")).isEmpty()))
                                    shape = false;
                            }
                        }
                        if (!shape) e.add("rawConfig");
                    } catch (Exception ex) { e.add("rawConfig"); }
                }
                break;
            default:
                break; // socks/http: username/password optional
        }
        String transport = norm(f.transport);
        if (!transport.isEmpty() && !transport.equals("tcp") && !transport.equals("ws")
                && !transport.equals("grpc") && !transport.equals("xhttp")
                && !transport.equals("kcp") && !transport.equals("mkcp")
                && !transport.equals("httpupgrade")) e.add("transport");
        String security = norm(f.security);
        if (!security.isEmpty() && !security.equals("none")
                && !security.equals("tls") && !security.equals("reality")) {
            e.add("security");
        }
        if (security.equals("reality") && trim(f.publicKeyReality).isEmpty()) {
            e.add("reality-public-key");
        }
        return e;
    }

    public static boolean isSupported(String protocol) {
        switch (norm(protocol)) {
            case "vmess": case "vless": case "shadowsocks": case "socks":
            case "http": case "trojan": case "wireguard": case "hysteria2":
            case "masque": case "tuic": case "naive": case "anytls":
            case "shadowtls": case "psiphon": case "custom":
                return true;
            default:
                return false;
        }
    }

    /** Build the share link, or "" when validation fails. */
    public static String build(Fields f) {
        if (!validate(f).isEmpty()) return "";
        if (norm(f.protocol).equals("custom")) {
            String raw = trim(f.credential);
            if (raw.isEmpty())
                raw = f.extraParams.getOrDefault("rawConfig", "");
            // Rename inside the JSON so the edit really applies.
            try {
                java.util.Map<String, Object> cfg = MiniJson.parseObject(raw);
                if (!trim(f.name).isEmpty()) {
                    cfg.put("remarks", trim(f.name));
                    cfg.remove("name");
                } else {
                    cfg.remove("remarks"); cfg.remove("name");
                }
                return MiniJson.stringify(cfg);
            } catch (Exception e) {
                return "";
            }
        }
        String p = norm(f.protocol);
        String name = trim(f.name).isEmpty() ? p : trim(f.name);
        String addr = trim(f.address);
        int port = Profile.parseInt(trim(f.port));
        if (p.equals("vmess")) {
            String net = norm(f.transport).isEmpty() ? "tcp" : norm(f.transport);
            String tls = norm(f.security).equals("tls") ? "tls"
                    : norm(f.security).equals("reality") ? "reality" : "";
            String json = "{\"v\":\"2\",\"ps\":" + MiniJson.stringify(name)
                    + ",\"add\":" + MiniJson.stringify(addr)
                    + ",\"port\":\"" + port + "\",\"id\":" + MiniJson.stringify(trim(f.uuid))
                    + ",\"aid\":" + MiniJson.stringify(trim(f.alterId).isEmpty() ? "0" : trim(f.alterId)) + ",\"scy\":" + MiniJson.stringify(
                            trim(f.encryption).isEmpty() ? "auto" : trim(f.encryption))
                    + ",\"net\":" + MiniJson.stringify(net)
                    + ",\"type\":" + MiniJson.stringify(trim(f.headerType).isEmpty() ? "none" : trim(f.headerType)) + ",\"host\":" + MiniJson.stringify(trim(f.host))
                    + ",\"path\":" + MiniJson.stringify(trim(f.path))
                    + ",\"tls\":" + MiniJson.stringify(tls)
                    + ",\"sni\":" + MiniJson.stringify(trim(f.sni))
                    + ",\"fp\":" + MiniJson.stringify(trim(f.fingerprint));
            // Security/advanced fields the editor shows for VMess
            // must be written too: renaming alone silently dropped
            // allowInsecure/alpn/pin and broke self-signed servers
            // (audit v2.29).
            String[][] vmessExtra = {
                {"allowInsecure", trim(f.allowInsecure)},
                {"alpn", trim(f.alpn)},
                {"ech", trim(f.ech)},
                {"pcs", trim(f.certFingerprint)},
                {"finalMask", trim(f.finalMask)},
                {"mux", trim(f.mux)},
                {"dialMode", trim(f.dialMode)},
                {"cipherSuites", trim(f.cipherSuites)},
                {"curvePreferences", trim(f.curvePreferences)},
                {"sessionResumption", trim(f.sessionResumption)},
                {"vcn", trim(f.verifyName)},
                {"decoySni", trim(f.decoySni)},
                {"tcpUserTimeout", trim(f.tcpUserTimeout)},
                {"browserDialer", trim(f.browserDialer)},
                {"targetStrategy", trim(f.targetStrategy)},
                {"spx", trim(f.spiderX)},
                {"pqv", trim(f.pqv)},
                {"mode", trim(f.mode)},
                {"serviceName", trim(f.serviceName)},
                {"pbk", trim(f.publicKeyReality)},
                {"sid", trim(f.shortId)},
            };
            for (String[] kv : vmessExtra) {
                if (!kv[1].isEmpty()) {
                    json += "," + MiniJson.stringify(kv[0]) + ":"
                            + MiniJson.stringify(kv[1]);
                }
            }
            java.util.Set<String> core = new java.util.HashSet<>(
                    java.util.Arrays.asList("v","ps","add","port","id","aid",
                            "scy","net","type","host","path","tls","sni","fp",
                            "allowInsecure","alpn","ech","pcs","finalMask",
                            "mux","dialMode","cipherSuites",
                            "curvePreferences","sessionResumption","vcn",
                            "decoySni","tcpUserTimeout","browserDialer",
                            "targetStrategy","spx","pqv","mode",
                            "serviceName","pbk","sid"));
        for (Map.Entry<String, String> e : f.extraParams.entrySet()) {
                String key = e.getKey().startsWith("vmess_")
                        ? e.getKey().substring(6) : e.getKey();
                if (core.contains(key) || trim(e.getValue()).isEmpty()) continue;
                json += "," + MiniJson.stringify(key) + ":"
                        + MiniJson.stringify(trim(e.getValue()));
            }
            json += "}";
            return "vmess://" + B64.encode(json.getBytes(StandardCharsets.UTF_8));
        }
        Map<String, String> q = new LinkedHashMap<>();
        String scheme;
        String userinfo = "";
        switch (p) {
            case "vless":
                scheme = "vless";
                userinfo = trim(f.uuid);
                put(q, "encryption", trim(f.encryption).isEmpty() ? "none" : trim(f.encryption));
                put(q, "flow", trim(f.flow));
                addTransportSecurity(f, q);
                break;
            case "trojan":
                scheme = "trojan";
                userinfo = trim(f.password);
                addTransportSecurity(f, q);
                break;
            case "hysteria2":
                scheme = "hysteria2";
                userinfo = trim(f.password);
                put(q, "sni", trim(f.sni));
                put(q, "obfs", norm(f.obfs));
                put(q, "obfs-password", trim(f.obfsPassword));
                put(q, "pinSHA256", trim(f.pinSha256));
                break;
            case "shadowsocks": {
                scheme = "ss";
                String cred = trim(f.method).toLowerCase(Locale.ROOT)
                        + ":" + trim(f.password);
                userinfo = B64.encodeUrlNoPad(cred.getBytes(StandardCharsets.UTF_8));
                break;
            }
            case "socks":
            case "http":
                scheme = p;
                if (!trim(f.username).isEmpty()
                        || !trim(f.password).isEmpty()) {
                    userinfo = trim(f.username)
                            + (trim(f.password).isEmpty() ? "" : ":" + trim(f.password));
                }
                if (p.equals("http") && norm(f.security).equals("tls")) {
                    q.put("security", "tls");
                    put(q, "sni", trim(f.sni));
                }
                break;
            case "wireguard":
                scheme = "wireguard";
                userinfo = trim(f.privateKey);
                put(q, "publicKey", trim(f.publicKey));
                put(q, "address", trim(f.localAddress));
                put(q, "mtu", trim(f.mtu));
                break;
            case "masque":
                scheme = "masque";
                userinfo = trim(f.credential);
                put(q, "sni", trim(f.sni));
                break;
            case "tuic": case "anytls": case "shadowtls": case "psiphon": case "custom":
                scheme = p;
                userinfo = trim(f.credential);
                break;
            case "naive":
                scheme = "naive+https";
                userinfo = trim(f.credential);
                break;
            default:
                return "";
        }
        put(q, "mux", trim(f.mux));
        put(q, "finalMask", trim(f.finalMask));
        put(q, "dialMode", trim(f.dialMode));
        put(q, "decoySni", trim(f.decoySni));
        put(q, "tcpUserTimeout", trim(f.tcpUserTimeout));
        put(q, "browserDialer", trim(f.browserDialer));
        put(q, "targetStrategy", trim(f.targetStrategy));
        put(q, "allowInsecure", trim(f.allowInsecure));
        put(q, "alpn", trim(f.alpn));
        put(q, "cipherSuites", trim(f.cipherSuites));
        put(q, "curvePreferences", trim(f.curvePreferences));
        put(q, "sessionResumption", trim(f.sessionResumption));
        put(q, "ech", trim(f.ech));
        put(q, "vcn", trim(f.verifyName));
        put(q, "pcs", trim(f.certFingerprint));
        put(q, "spx", trim(f.spiderX));
        put(q, "pqv", trim(f.pqv));
        put(q, "mode", trim(f.mode));
        put(q, "serviceName", trim(f.serviceName));
        put(q, "headerType", trim(f.headerType));
        for (Map.Entry<String, String> e : f.extraParams.entrySet()) {
            String key = trim(e.getKey());
            String value = trim(e.getValue());
            if (!key.isEmpty() && !value.isEmpty() && !q.containsKey(key)) {
                q.put(key, value);
            }
        }
        StringBuilder sb = new StringBuilder(scheme).append("://");
        if (!userinfo.isEmpty()) {
            // SS userinfo is already base64url; others are pct-encoded
            // per component so ':' separators survive.
            if (p.equals("shadowsocks")) {
                sb.append(userinfo).append('@');
            } else {
                int colon = userinfo.indexOf(':');
                if (colon >= 0 && (p.equals("socks") || p.equals("http") || p.equals("naive") || p.equals("tuic") || p.equals("masque"))) {
                    sb.append(Profile.pctEncode(userinfo.substring(0, colon)))
                      .append(':')
                      .append(Profile.pctEncode(userinfo.substring(colon + 1)))
                      .append('@');
                } else {
                    sb.append(Profile.pctEncode(userinfo)).append('@');
                }
            }
        }
        if (addr.contains(":") && !addr.startsWith("[")) {
            sb.append('[').append(addr).append(']');
        } else sb.append(addr);
        sb.append(':').append(port);
        if (!q.isEmpty()) {
            sb.append('?');
            boolean first = true;
            for (Map.Entry<String, String> e : q.entrySet()) {
                if (!first) sb.append('&');
                first = false;
                sb.append(Profile.pctEncode(e.getKey())).append('=')
                  .append(Profile.pctEncode(e.getValue()));
            }
        }
        sb.append('#').append(Profile.pctEncode(name));
        return sb.toString();
    }

    private static void addTransportSecurity(Fields f, Map<String, String> q) {
        String transport = norm(f.transport);
        if (!transport.isEmpty()) q.put("type", transport);
        String security = norm(f.security);
        if (!security.isEmpty()) q.put("security", security);
        put(q, "sni", trim(f.sni));
        put(q, "host", trim(f.host));
        put(q, "path", trim(f.path));
        put(q, "fp", trim(f.fingerprint));
        if (security.equals("reality")) {
            put(q, "pbk", trim(f.publicKeyReality));
            put(q, "sid", trim(f.shortId));
        }
    }

    private static void put(Map<String, String> q, String key, String value) {
        if (value != null && !value.isEmpty()) q.put(key, value);
    }

    private static String norm(String s) {
        return s == null ? "" : s.trim().toLowerCase(Locale.ROOT);
    }

    private static String trim(String s) {
        return s == null ? "" : s.trim();
    }

    /**
     * Fill editor fields from any stored profile (manual, subscription
     * or imported). Structured fields are mapped per protocol; every
     * remaining parameter lands in extraParams so nothing is hidden or
     * dropped when the edited config is saved.
     */
    public static Fields fromProfile(Profile p) {
        Fields f = new Fields();
        if (p == null) return f;
        f.protocol = p.protocol;
        f.name = p.name;
        f.address = p.address;
        f.port = String.valueOf(p.port);
        f.extraParams.putAll(p.params);
        java.util.function.Consumer<String> used =
                k -> f.extraParams.remove(k);
        if ("custom".equals(norm(p.protocol))) {
            // Raw JSON lives in the credential field; kind/
            // variant/min-version are re-derived from it on
            // save, so showing them as editable extras beside
            // an empty credential field was dead UI (v2.54).
            f.credential = p.param("rawConfig");
            used.accept("rawConfig");
            // customKind/customVariant/coreMinVersion stay in
            // extraParams: hidden in the editor, preserved and
            // reapplied on save (not all are re-derivable).
        }
        switch (norm(p.protocol)) {
            case "vmess": case "vless":
                f.uuid = p.credential;
                f.flow = p.param("flow"); used.accept("flow");
                f.encryption = p.paramAny("encryption", "scy");
                used.accept("encryption"); used.accept("scy");
                break;
            case "trojan": case "hysteria2":
                f.password = p.credential;
                break;
            case "shadowsocks":
                f.method = p.param("method"); used.accept("method");
                f.password = p.credential;
                break;
            case "socks": case "http":
                f.username = p.credential;
                f.password = p.param("pass"); used.accept("pass");
                f.security = p.param("security"); used.accept("security");
                break;
            case "wireguard":
                f.privateKey = p.credential;
                f.publicKey = p.param("publicKey"); used.accept("publicKey");
                f.localAddress = p.param("address"); used.accept("address");
                f.mtu = p.param("mtu"); used.accept("mtu");
                break;
            case "masque":
                f.sni = p.param("sni"); used.accept("sni");
                f.credential = p.credential;
                break;
            case "custom":
                break; // credential already holds rawConfig
            default:
                f.credential = p.credential;
                break;
        }
        if ("hysteria2".equals(norm(p.protocol))) {
            f.sni = p.paramAny("sni", "peer"); used.accept("sni");
            f.obfs = p.param("obfs"); used.accept("obfs");
            f.obfsPassword = p.paramAny("obfs-password", "obfsPassword");
            used.accept("obfs-password"); used.accept("obfsPassword");
            // Hysteria2 pinSHA256 is the cert fingerprint; a pcs
            // value is the same cert pin under its Xray name.
            // Raw value kept so an invalid pin stays visible and
            // editable instead of silently vanishing.
            f.pinSha256 = !p.param("pinSHA256").isEmpty()
                    ? p.param("pinSHA256") : p.param("pcs");
            used.accept("pinSHA256"); used.accept("pcs");
        }
        String proto = norm(p.protocol);
        if (proto.equals("vmess") || proto.equals("vless")
                || proto.equals("trojan")) {
            f.transport = p.param("type"); used.accept("type");
            f.security = p.param("security"); used.accept("security");
            f.sni = p.param("sni"); used.accept("sni");
            f.host = p.param("host"); used.accept("host");
            f.path = p.param("path"); used.accept("path");
            f.fingerprint = p.param("fp"); used.accept("fp");
            f.publicKeyReality = p.param("pbk"); used.accept("pbk");
            f.shortId = p.param("sid"); used.accept("sid");
            // VMess legacy mirrors of structured fields.
            for (String k : new String[]{"vmess_ps","vmess_add","vmess_port",
                    "vmess_id","vmess_scy","vmess_net","vmess_tls",
                    "vmess_host","vmess_path","vmess_sni","vmess_fp",
                    "headerType","alterId"}) used.accept(k);
        }
        f.mux = p.param("mux"); used.accept("mux");
        f.finalMask = p.paramAny("finalMask", "finalmask");
        used.accept("finalMask"); used.accept("finalmask");
        f.dialMode = p.dialMode();
        used.accept("dialMode"); used.accept("dialmode");
        used.accept("dial_mode"); used.accept("exit_dialmode");
        used.accept("exitDialMode");
        f.decoySni = p.paramAny("decoySni", "decoy_sni");
        used.accept("decoySni"); used.accept("decoy_sni");
        f.tcpUserTimeout = p.param("tcpUserTimeout"); used.accept("tcpUserTimeout");
        f.browserDialer = p.paramAny("browserDialer", "browser_dialer");
        used.accept("browserDialer"); used.accept("browser_dialer");
        f.targetStrategy = p.param("targetStrategy"); used.accept("targetStrategy");
        f.allowInsecure = p.paramAny("allowInsecure", "insecure");
        used.accept("allowInsecure"); used.accept("insecure");
        f.alpn = p.param("alpn"); used.accept("alpn");
        f.cipherSuites = p.paramAny("cipherSuites", "cs");
        used.accept("cipherSuites"); used.accept("cs");
        f.curvePreferences = p.param("curvePreferences"); used.accept("curvePreferences");
        f.sessionResumption = p.paramAny("sessionResumption", "enableSessionResumption");
        used.accept("sessionResumption"); used.accept("enableSessionResumption");
        f.ech = p.param("ech"); used.accept("ech");
        f.verifyName = p.param("vcn"); used.accept("vcn");
        if (!"hysteria2".equals(norm(p.protocol))) {
            // Cert fingerprint field only: a base64 pinSHA256 is
            // an SPKI pin and stays in extraParams verbatim. Raw
            // cert value kept (even invalid) so it stays editable.
            if (!p.param("pcs").isEmpty()) {
                f.certFingerprint = p.param("pcs");
            } else if (p.param("pinSHA256")
                    .matches("[0-9a-fA-F:]+")) {
                f.certFingerprint = p.param("pinSHA256");
                used.accept("pinSHA256");
            }
            used.accept("pcs");
        }
        f.spiderX = p.param("spx"); used.accept("spx");
        f.pqv = p.param("pqv"); used.accept("pqv");
        f.mode = p.param("mode"); used.accept("mode");
        f.serviceName = p.param("serviceName"); used.accept("serviceName");
        f.headerType = p.param("headerType"); used.accept("headerType");
        f.alterId = p.param("alterId"); used.accept("alterId");
        return f;
    }

    /**
     * Build the edited profile from editor fields, or null when the
     * fields do not form a connectable config. The edited config
     * becomes a manual config (detached from its subscription) so a
     * subscription refresh can never silently overwrite the edit;
     * ping results are reset because the endpoint may have changed.
     */
    static int compareVersion(String a, String b) {
        String[] x = trim(a).split("\\."), y = trim(b).split("\\.");
        for (int i = 0; i < Math.max(x.length, y.length); i++) {
            int xi = i < x.length ? Profile.parseInt(x[i]) : 0;
            int yi = i < y.length ? Profile.parseInt(y[i]) : 0;
            if (xi != yi) return Integer.compare(xi, yi);
        }
        return 0;
    }

    public static Profile toEditedProfile(Fields f) {
        String link = build(f);
        if (link.isEmpty()) return null;
        List<Profile> found = Profile.parseImport(link);
        if (found.isEmpty() || !found.get(0).isConnectable()) return null;
        Profile p = found.get(0);
        if ("custom".equals(norm(f.protocol))) {
            for (String k : new String[]{"customKind",
                    "customVariant"}) {
                String old = trim(f.extraParams.getOrDefault(k, ""));
                if (!old.isEmpty() && p.param(k).isEmpty())
                    p.params.put(k, old);
            }
            String oldMin = trim(f.extraParams.getOrDefault(
                    "coreMinVersion", ""));
            if (!oldMin.isEmpty()
                    && compareVersion(oldMin,
                        p.param("coreMinVersion")) > 0)
                p.params.put("coreMinVersion", oldMin);
            p.refreshId();
        }
        // ShadowTLS has no share-link scheme the parser accepts; its
        // raw link is the editable shadowtls:// form built above.
        p.manual = true;
        p.subscriptionId = "";
        p.subscription = "";
        p.pingMs = -2;
        p.tcpPingMs = -2;
        p.lastPingKind = "";
        return p;
    }

    /**
     * Legacy simple builder kept for compatibility: credential is the
     * protocol credential and params a raw query string.
     */
    public static String buildLink(String proto, String name, String address,
                                   String port, String credential, String params) {
        Fields f = new Fields();
        f.protocol = proto == null ? "" : proto;
        f.name = name == null ? "" : name;
        f.address = address == null ? "" : address;
        f.port = port == null ? "" : port;
        String cred = trim(credential);
        switch (norm(f.protocol)) {
            case "vmess":
            case "vless":
                f.uuid = cred;
                break;
            case "wireguard":
                f.privateKey = cred;
                break;
            case "socks":
            case "http": {
                int colon = cred.indexOf(':');
                if (colon >= 0) {
                    f.username = cred.substring(0, colon);
                    f.password = cred.substring(colon + 1);
                } else {
                    f.username = cred;
                }
                break;
            }
            case "shadowsocks": {
                int colon = cred.indexOf(':');
                if (colon < 0) return "";
                f.method = cred.substring(0, colon);
                f.password = cred.substring(colon + 1);
                break;
            }
            default:
                f.password = cred;
                break;
        }
        String link = build(f);
        if (link.isEmpty()) return "";
        String extra = params == null ? "" : params.trim();
        if (extra.startsWith("?")) extra = extra.substring(1);
        if (extra.isEmpty() || norm(f.protocol).equals("vmess")) return link;
        int hash = link.indexOf('#');
        String head = hash >= 0 ? link.substring(0, hash) : link;
        String tail = hash >= 0 ? link.substring(hash) : "";
        return head + (head.contains("?") ? "&" : "?") + extra + tail;
    }
}
