package com.ali.icyng;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;

/**
 * Original profile model + share-link parsers for IcyNG (pure Java).
 *
 * Protocols: vless, vmess (legacy base64-JSON and AEAD URI), trojan,
 * shadowsocks (SIP002 + legacy, incl. 2022 methods), socks/socks5,
 * http/https proxy, hysteria2/hy2, wireguard (wireguard://, wg:// base64
 * .conf, and raw wg-quick .conf text via parseImport).
 *
 * Decoding rule (audit fix): only %XX escapes are decoded; a literal '+'
 * stays '+' everywhere (ML-KEM encryption values, WireGuard keys and
 * passwords may contain '+'). Unknown query params are preserved in
 * {@link #params} verbatim so nothing is silently dropped.
 *
 * Identity: {@link #id} is a stable SHA-256 over the canonical config
 * (protocol, address, port, credential, sorted params; name excluded),
 * so the same config keeps its id across renames/refreshes and two
 * different configs never collide on hashCode+port.
 */
public class Profile {
    public String id = "";
    public String name = "";
    public String protocol = "";      // vless|vmess|trojan|shadowsocks|socks|http|hysteria2|wireguard
    public String address = "";       // server / endpoint host
    public int port = 0;
    /** uuid (vless/vmess), password (trojan/ss/hy2), private key (wireguard),
     *  username (socks/http; password in params "pass"). May be empty for
     *  unauthenticated socks/http. */
    public String credential = "";
    public String rawLink = "";
    public String subscription = "";  // legacy: source subscription URL/label
    public String subscriptionId = ""; // v2: owning subscription id, "" = manual
    public boolean manual = true;      // added by hand (survives sub refresh)
    /** Real-delay result: -2 untested, -1 tested/no answer, >=0 ms. */
    public long pingMs = -2;
    /** TCPing result, kept separate from real delay. Same encoding. */
    public long tcpPingMs = -2;
    /** Which test ran last: "tcp", "real" or "" (none). Only that
     *  result is shown on the config card. */
    public String lastPingKind = "";
    /** Displayed ping value: last test kind only. */
    public long displayedPingMs() {
        if ("tcp".equals(lastPingKind)) return tcpPingMs;
        if ("real".equals(lastPingKind)) return pingMs;
        if (pingMs != -2) return pingMs;
        return tcpPingMs;
    }
    public String displayedPingKind() {
        if ("tcp".equals(lastPingKind) || "real".equals(lastPingKind)) {
            return lastPingKind;
        }
        return pingMs != -2 ? "real" : "tcp";
    }
    public final LinkedHashMap<String, String> params = new LinkedHashMap<>();
    /** Transient manual-scan permission (v2.57): set only by the
     *  in-app manual scan button on a throwaway profile copy.
     *  Never serialized, never imported: a scan_fresh=1 param in
     *  a shared link/backup must not enable auto-scan on connect. */
    public transient boolean manualScan = false;

    public String param(String key) { String v = params.get(key); return v == null ? "" : v; }
    public String param(String key, String def) {
        String v = params.get(key);
        return (v == null || v.isEmpty()) ? def : v;
    }
    /** First non-empty of several alias keys. */
    public String paramAny(String... keys) {
        for (String k : keys) { String v = param(k); if (!v.isEmpty()) return v; }
        return "";
    }

    public String badge() {
        switch (protocol) {
            case "hysteria2": {
                String obfs = param("obfs");
                return "HY2" + (obfs.isEmpty() ? "" : "+" + obfs)
                        + (hasValidPin() ? "+pin" : "");
            }
            case "wireguard": return "WireGuard";
            case "masque": return "MASQUE";
            case "aether": return "Aether " + param("protocol", "?");
            case "tuic": return "TUIC";
            case "naive": return "NaiveProxy";
            case "anytls": return "AnyTLS";
            case "shadowtls": return "ShadowTLS v" + param("version", "3");
            case "psiphon": return "Psiphon";
            case "custom": {
                String kind = param("customKind");
                String variant = param("customVariant");
                String base = "mitm".equals(kind) ? "MITM"
                        : "serverless".equals(kind) ? "Serverless" : "Custom";
                return variant.isEmpty() ? base : base + " " + variant;
            }
            case "shadowsocks": {
                String m = param("method");
                return "SS" + (m.startsWith("2022-") ? "2022" : "")
                        + (m.isEmpty() ? "" : " " + m);
            }
            case "socks": return "SOCKS5";
            case "http": return "tls".equals(param("security")) ? "HTTPS proxy" : "HTTP proxy";
            case "trojan": return "Trojan " + param("type", "tcp").toUpperCase(Locale.ROOT)
                    + ("none".equals(param("security", "tls")) ? "" : "+" + param("security", "tls").toUpperCase(Locale.ROOT));
            case "vmess": return "VMess " + param("type", "tcp").toUpperCase(Locale.ROOT)
                    + ("none".equals(param("security", "none")) ? "" : "+" + param("security").toUpperCase(Locale.ROOT));
            default: {
                String type = param("type", "tcp");
                String sec = param("security", "none");
                StringBuilder b = new StringBuilder("VLESS ").append(type.toUpperCase(Locale.ROOT));
                if (!"none".equals(sec)) b.append("+").append(sec.toUpperCase(Locale.ROOT));
                if (!param("flow").isEmpty()) b.append("+Vision");
                if (!param("encryption").isEmpty() && !"none".equals(param("encryption"))) b.append("+ML-KEM");
                return b.toString();
            }
        }
    }

    /** Pre-v2.37 identity formula, kept only to migrate stored
     *  selected/favorite/chain ids to the length-prefixed form. */
    public String computeLegacyId() {
        StringBuilder sb = new StringBuilder();
        sb.append(protocol).append('|')
          .append(address.toLowerCase(Locale.ROOT)).append('|')
          .append(port).append('|').append(credential);
        for (Map.Entry<String, String> e : new TreeMap<>(params).entrySet()) {
            if (e.getKey().equals("freeAlsoIn")) continue;
            sb.append('|').append(e.getKey()).append('=').append(e.getValue());
        }
        return "p" + sha256Hex(sb.toString()).substring(0, 24);
    }

    private static void idField(StringBuilder sb, String v) {
        if (v == null) v = "";
        sb.append(v.length()).append(':').append(v).append(';');
    }

    /** Canonical identity params: alias spellings and explicit
     *  defaults that the builders treat identically must not split
     *  one config into two identities (audit v2.36). */
    Map<String, String> identityParams() {
        Map<String, String> out = new TreeMap<>();
        for (Map.Entry<String, String> e : params.entrySet()) {
            String k = e.getKey(), v = e.getValue() == null ? "" : e.getValue();
            if (k.equals("freeAlsoIn") || k.equals("vmess_ps")
                    || k.equals("userName")) continue;
            if (v.isEmpty()) continue;
            switch (k) {
                case "allowInsecure": case "skipCertVerify":
                case "AllowInsecure": case "insecure":
                    k = "insecure";
                    v = ("1".equals(v) || "true".equalsIgnoreCase(v))
                            ? "1" : "0";
                    if ("0".equals(v)) continue;
                    break;
                case "pinSHA256":
                    // Hex = cert pin, base64 = SPKI pin: different
                    // hashes, different identities.
                    k = isHexPin(v) ? "pcs" : "spkiSHA256";
                    break;
                case "pin": case "pinnedPeerCertSha256": k = "pcs"; break;
                case "certificate_public_key_sha256":
                case "pinSPKI": k = "spkiSHA256"; break;
                case "fingerprint": case "utls": k = "fp"; break;
                case "serverName": k = "sni"; break;
                case "pubkey":
                    if (params.containsKey("publicKey")) continue;
                    k = "publicKey"; break;
                case "type":
                    v = v.toLowerCase(Locale.ROOT);
                    if (v.equals("tcp") || v.equals("raw")) continue;
                    if (v.equals("websocket")) v = "ws";
                    if (v.equals("splithttp")) v = "xhttp";
                    break;
                case "security":
                    v = v.toLowerCase(Locale.ROOT);
                    if (v.equals("none") && !"trojan".equals(protocol)
                            && !"hysteria2".equals(protocol)) continue;
                    if (v.equals("tls") && ("trojan".equals(protocol)
                            || "hysteria2".equals(protocol))) continue;
                    break;
                case "encryption":
                    if (v.equals("none")) continue;
                    break;
                case "sni": case "host":
                    v = v.toLowerCase(Locale.ROOT); break;
                default: break;
            }
            // Conflicting aliases keep the first canonical value;
            // the raw params still drive the builder unchanged.
            if (!out.containsKey(k)) out.put(k, v);
        }
        return out;
    }

    /** Stable canonical identity (see class doc). Length-prefixed
     *  fields: a '|' or '=' inside a decoded param value can no
     *  longer collide with a different param split (audit v2.36). */
    public String computeId() {
        StringBuilder sb = new StringBuilder("v2;");
        idField(sb, protocol);
        idField(sb, address.toLowerCase(Locale.ROOT));
        idField(sb, String.valueOf(port));
        String cred = credential == null ? "" : credential;
        if (cred.matches("[0-9a-fA-F-]{36}"))
            cred = cred.toLowerCase(Locale.ROOT);
        idField(sb, cred);
        for (Map.Entry<String, String> e : identityParams().entrySet()) {
            idField(sb, e.getKey());
            idField(sb, e.getValue());
        }
        return "p" + sha256Hex(sb.toString()).substring(0, 24);
    }
    public void refreshId() { id = computeId(); }

    static String sha256Hex(String s) {
        try {
            byte[] d = MessageDigest.getInstance("SHA-256")
                    .digest(s.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder();
            for (byte b : d) sb.append(String.format("%02x", b & 0xff));
            return sb.toString();
        } catch (Exception e) {
            return Integer.toHexString(s.hashCode());
        }
    }

    /**
     * Unsafe-config classifier (pure logic; stage-2 UI localizes codes):
     * no-security, hy2-no-pin, fp-unsafe, insecure-flag, ss-weak-method,
     * ss-plugin-unsupported, plain-proxy (socks/http without TLS),
     * http-subscription (added by caller when source sub is http://).
     */
    public List<String> unsafeReasons() {
        List<String> out = new ArrayList<>();
        String sec = param("security", "hysteria2".equals(protocol) ? "tls"
                : "trojan".equals(protocol) ? "tls" : "none").toLowerCase(Locale.ROOT);
        if (("vless".equals(protocol) || "trojan".equals(protocol))
                && "none".equals(sec)) out.add("no-security");
        // VMess with scy=none and no TLS is plaintext (audit v2.26).
        if ("vmess".equals(protocol) && "none".equals(sec)
                && "none".equalsIgnoreCase(param("scy", "auto").trim()))
            out.add("no-security");
        if ("hysteria2".equals(protocol) && !hasValidPin()
                && insecureFlag()) {
            out.add("hy2-no-pin");
        }
        if ("unsafe".equalsIgnoreCase(param("fp"))) out.add("fp-unsafe");
        if (insecureFlag() && !"hysteria2".equals(protocol)
                && (!hasValidPin() || pinDecorative()))
            out.add("insecure-flag");
        // Warning stays for any config ASKING for DNS outside,
        // even though an unprovenanced request is not honored
        // (effectiveDnsInside): the user sees what the config
        // wanted, while traffic stays inside the tunnel.
        if (dnsOutsideRequested()) out.add("dns-outside-tunnel");
        if ("shadowsocks".equals(protocol)) {
            String m = param("method").toLowerCase(Locale.ROOT);
            if (!m.contains("gcm") && !m.contains("poly1305")) out.add("ss-weak-method");
            if (!param("plugin").isEmpty()) out.add("ss-plugin-unsupported");
        }
        if ("aether".equals(protocol) && insecureFlag()
                && !out.contains("insecure-flag")) {
            out.add("insecure-flag");
        }
        if (("socks".equals(protocol) || "http".equals(protocol)) && !"tls".equals(sec)) {
            out.add("plain-proxy");
        }
        return out;
    }
    public boolean isUnsafe() { return !unsafeReasons().isEmpty(); }

    /** A pin only counts when it is a real SHA-256 pin (64 hex or
     *  base64 of 32 bytes). pinSHA256=x must not make insecure look
     *  pinned or block the user's allowInsecure toggle (audit v2.25). */
    public static boolean validPin(String pin) {
        if (pin == null) return false;
        String v = pin.trim().replace(":", "");
        if (v.matches("[0-9a-fA-F]{64}")) return true;
        byte[] raw = B64.decodeCanonical(v);
        return raw != null && raw.length == 32;
    }
    /** Certificate pin vs SPKI pin are DIFFERENT hashes and must
     *  never be conflated: Xray pinnedPeerCertSha256 / pcs /
     *  Hysteria2 pinSHA256 pin the DER certificate (hex), while
     *  sing-box certificate_public_key_sha256 pins the subject
     *  public key info (base64). A share-link pinSHA256 carries
     *  the cert pin in hex form and the SPKI pin in base64 form
     *  (panel convention), so encoding decides its kind; explicit
     *  pcs/pinnedPeerCertSha256 is always cert, explicit
     *  spkiSHA256/certificate_public_key_sha256 is always SPKI. */
    private String pinValueFor(String... keys) {
        for (String k : keys) {
            String v = param(k);
            if (validPin(v)) return v.trim();
        }
        for (java.util.Map.Entry<String, String> e : params.entrySet()) {
            if (e.getKey() == null) continue;
            String k = e.getKey().trim();
            for (String want : keys) {
                if (k.equalsIgnoreCase(want) && validPin(e.getValue())) {
                    return e.getValue().trim();
                }
            }
        }
        return "";
    }

    private static boolean isHexPin(String v) {
        return v != null && v.trim().replace(":", "")
                .matches("[0-9a-fA-F]{64}");
    }

    /** DER-certificate SHA-256 pin as lowercase hex, or "". */
    public String certPin() {
        String v = pinValueFor("pcs", "pinnedPeerCertSha256", "pin");
        if (v.isEmpty()) {
            String link = pinValueFor("pinSHA256");
            if (isHexPin(link)) v = link;
        }
        if (v.isEmpty()) return "";
        String bare = v.replace(":", "");
        if (isHexPin(bare)) return bare.toLowerCase(Locale.ROOT);
        byte[] raw = B64.decodeCanonical(bare);
        if (raw == null || raw.length != 32) return "";
        StringBuilder sb = new StringBuilder();
        for (byte b : raw) sb.append(String.format("%02x", b & 0xff));
        return sb.toString();
    }

    /** SPKI SHA-256 pin as base64, or "". */
    public String spkiPin() {
        String v = pinValueFor("spkiSHA256",
                "certificate_public_key_sha256", "pinSPKI");
        if (v.isEmpty()) {
            String link = pinValueFor("pinSHA256");
            if (!link.isEmpty() && !isHexPin(link)) v = link;
        }
        if (v.isEmpty()) return "";
        String bare = v.replace(":", "");
        if (isHexPin(bare)) {
            byte[] raw = new byte[32];
            for (int i = 0; i < 32; i++) {
                raw[i] = (byte) Integer.parseInt(
                        bare.substring(i * 2, i * 2 + 2), 16);
            }
            return B64.encode(raw);
        }
        byte[] raw = B64.decodeCanonical(bare);
        return raw != null && raw.length == 32 ? B64.encode(raw) : "";
    }

    public boolean hasValidCertPin() { return !certPin().isEmpty(); }
    public boolean hasValidSpkiPin() { return !spkiPin().isEmpty(); }

    /** First VALID pin of either kind (legacy callers that only
     *  ask "is anything pinned"); builders must use certPin() /
     *  spkiPin() for the kind their core actually verifies. */
    public String firstValidPin() {
        String cert = pinValueFor("pinSHA256", "pcs", "pin",
                "pinnedPeerCertSha256");
        if (!cert.isEmpty()) return cert;
        return pinValueFor("spkiSHA256",
                "certificate_public_key_sha256", "pinSPKI");
    }
    public boolean hasValidPin() {
        return hasValidCertPin() || hasValidSpkiPin();
    }
    /** Pin that the engine path for this profile cannot apply:
     *  Reality emits no pin; the Aether/Psiphon child receives no
     *  pin; sing-box verifies SPKI only (a cert pin there is
     *  decorative); Xray verifies the cert pin only (an SPKI pin
     *  there is decorative). Such a pin must not silence
     *  insecure or look verified. */
    public boolean pinDecorative() {
        if (!hasValidPin()) return false;
        if ("reality".equalsIgnoreCase(param("security").trim())) {
            return true;
        }
        // Enrolled aether-masque dials through Xray masqueOutbound,
        // which really emits the CERT pin.
        if ("aether".equals(protocol)
                && "masque".equalsIgnoreCase(param("protocol").trim())
                && !paramAny("privateKey", "private_key").trim().isEmpty()
                && !paramAny("publicKey", "public_key").trim().isEmpty()
                && XrayConfig.needsAetherEngine(this) == false) {
            return !hasValidCertPin();
        }
        if ("aether".equals(protocol) || "psiphon".equals(protocol)) {
            return true;
        }
        if (SingBoxEngine.isSingBoxProtocol(protocol)) {
            return !hasValidSpkiPin();
        }
        switch (protocol) {
            case "vless": case "vmess": case "trojan":
            case "hysteria2": case "masque": case "http":
                return !hasValidCertPin();
            default:
                return false;
        }
    }

    /** Every spelling that asks an engine to skip certificate
     *  verification. Checked as ANY-truthy: "insecure=0&allowInsecure=1"
     *  must not hide behind the first (false) alias. Note
     *  insecure_concurrency is a different Naive option, not TLS. */
    public static final String[] INSECURE_ALIASES = {
            "insecure", "allowInsecure", "allow_insecure", "allow-insecure",
            "skipCertVerify", "skip-cert-verify", "skip_cert_verify",
            "insecureSkipVerify", "tlsInsecure", "tls_insecure"};
    public boolean insecureFlag() {
        // Case-insensitive key match: AllowInsecure=1 / SKIPCERTVERIFY=1
        // must not evade the check by capitalization.
        for (java.util.Map.Entry<String, String> e : params.entrySet()) {
            if (e.getKey() == null) continue;
            for (String k : INSECURE_ALIASES) {
                if (k.equalsIgnoreCase(e.getKey().trim())
                        && AetherEngine.truthy(e.getValue())) return true;
            }
        }
        return false;
    }
    /** True for the transient user-consent key in any spelling,
     *  including a folded detour hop copy. This key is set ONLY by
     *  the service on a throwaway copy when the user's own
     *  allowInsecure toggle is on; an imported/stored/shared profile
     *  must never carry it (import must not turn insecure on). */
    public static boolean isUserAllowInsecureKey(String key) {
        if (key == null) return false;
        String k = key.trim().toLowerCase(Locale.ROOT);
        for (String prefix : new String[]{"detour_param_", "wg_iface_",
                "vmess_"}) {
            if (k.startsWith(prefix)) k = k.substring(prefix.length());
        }
        if (k.startsWith("wg_peer")) {
            int us = k.indexOf('_', 7);
            if (us > 0) k = k.substring(us + 1);
        }
        return k.equals("user_allow_insecure")
                || k.equals("userallowinsecure")
                || k.equals("user-allow-insecure");
    }
    /** Remove imported/stored user-consent keys. Returns true if any
     *  were present. Caller refreshes the id when identity matters. */
    public boolean stripUserAllowInsecure() {
        boolean removed = false;
        java.util.Iterator<String> it = params.keySet().iterator();
        while (it.hasNext()) {
            if (isUserAllowInsecureKey(it.next())) { it.remove(); removed = true; }
        }
        return removed;
    }
    /** scan_fresh is never a stored/imported permission (v2.57):
     *  manual scan uses the transient manualScan flag only. */
    public static boolean isScanFreshKey(String key) {
        return key != null && key.trim().toLowerCase(Locale.ROOT)
                .replace('-', '_').equals("scan_fresh");
    }
    public boolean stripScanFresh() {
        boolean removed = false;
        java.util.Iterator<String> it = params.keySet().iterator();
        while (it.hasNext()) {
            if (isScanFreshKey(it.next())) { it.remove(); removed = true; }
        }
        return removed;
    }
    public boolean userAllowInsecure() {
        return AetherEngine.truthy(param("user_allow_insecure"));
    }

    // -------------------------------------------------- dns_inside provenance
    // dns_inside=0 sends DNS outside the tunnel, so it is honored
    // ONLY as an explicit in-app UI choice. The editor stamps
    // USER_DNS_OUTSIDE_KEY when the user turns the switch off;
    // every import path (paste/QR/subscription/free/JSON/backup)
    // strips it, exactly like user_allow_insecure, so a supplied
    // config can never forge the choice. manual/subscriptionId
    // are NOT provenance: a pasted profile is manual=true and a
    // free profile can be adopted to manual, which is how an
    // imported dns_inside=0 used to take effect (audit v2.42).
    public static final String USER_DNS_OUTSIDE_KEY = "user_dns_outside";

    public static boolean isUserDnsOutsideKey(String key) {
        if (key == null) return false;
        String k = key.trim().toLowerCase(Locale.ROOT);
        for (String prefix : new String[]{"detour_param_", "wg_iface_",
                "vmess_"}) {
            if (k.startsWith(prefix)) k = k.substring(prefix.length());
        }
        if (k.startsWith("wg_peer")) {
            int us = k.indexOf('_', 7);
            if (us > 0) k = k.substring(us + 1);
        }
        return k.equals("user_dns_outside")
                || k.equals("userdnsoutside")
                || k.equals("user-dns-outside");
    }

    /** Remove imported/forged explicit-choice markers. */
    public boolean stripUserDnsOutside() {
        boolean removed = false;
        java.util.Iterator<String> it = params.keySet().iterator();
        while (it.hasNext()) {
            if (isUserDnsOutsideKey(it.next())) { it.remove(); removed = true; }
        }
        return removed;
    }

    /** Config asks for DNS outside the tunnel (any alias spelling,
     *  checked ANY-false so dns_inside=1 cannot hide dnsInside=0). */
    public boolean dnsOutsideRequested() {
        for (Map.Entry<String, String> e : params.entrySet()) {
            if (e.getKey() == null || e.getValue() == null) continue;
            String k = e.getKey().trim().toLowerCase(Locale.ROOT)
                    .replace("-", "_");
            if (!k.equals("dns_inside") && !k.equals("dnsinside")) continue;
            String v = e.getValue().trim();
            if (v.equals("0") || v.equalsIgnoreCase("false")
                    || v.equalsIgnoreCase("off")
                    || v.equalsIgnoreCase("no")) return true;
        }
        return false;
    }

    /** The user explicitly chose DNS outside in the editor UI. */
    public boolean userChoseDnsOutside() {
        if (!dnsOutsideRequested()) return false;
        for (Map.Entry<String, String> e : params.entrySet()) {
            if (isUserDnsOutsideKey(e.getKey())
                    && AetherEngine.truthy(e.getValue())) return true;
        }
        return false;
    }

    /** Effective DNS placement: inside unless the user chose out. */
    public boolean effectiveDnsInside() {
        return !userChoseDnsOutside();
    }

    /** Effective TUN MTU: IPv6 needs >=1280 (a smaller TUN MTU
     *  blackholes v6 PMTU and stalls heavy transfers), and a TUN
     *  MTU above the 1500 underlying link fragments/blackholes
     *  under load. Proxy-only has no TUN: value passes through.
     *  No rate limit is involved; this only avoids PMTU stalls. */
    public static int clampTunMtu(int mtu, boolean proxyOnly) {
        if (proxyOnly) return mtu;
        if (mtu < 1280) return 1280;
        if (mtu > 1500) return 1500;
        return mtu;
    }
    /** Remove user-consent query params from a share link so the
     *  rawLink itself cannot persist/share the consent either. */
    public static String scrubUserAllowFromLink(String link) {
        if (link == null) return "";
        int q = link.indexOf('?');
        if (q < 0) return link;
        int hash = link.indexOf('#', q);
        String query = hash >= 0 ? link.substring(q + 1, hash)
                : link.substring(q + 1);
        StringBuilder kept = new StringBuilder();
        for (String pair : query.split("&")) {
            if (pair.isEmpty()) continue;
            int eq = pair.indexOf('=');
            String k = pctDecode(eq < 0 ? pair : pair.substring(0, eq));
            if (isUserAllowInsecureKey(k) || isUserDnsOutsideKey(k)) continue;
            if (kept.length() > 0) kept.append('&');
            kept.append(pair);
        }
        StringBuilder out = new StringBuilder(link.substring(0, q));
        if (kept.length() > 0) out.append('?').append(kept);
        if (hash >= 0) out.append(link.substring(hash));
        return out.toString();
    }
    /** Deep copy (params included): the service/UI must never mutate
     *  a profile that is also in the shared store cache. */
    public Profile copy() {
        Profile c = new Profile();
        c.id = id; c.name = name; c.protocol = protocol;
        c.address = address; c.port = port; c.credential = credential;
        c.rawLink = rawLink; c.subscription = subscription;
        c.subscriptionId = subscriptionId; c.manual = manual;
        c.pingMs = pingMs; c.tcpPingMs = tcpPingMs;
        c.lastPingKind = lastPingKind;
        c.params.putAll(params);
        return c;
    }

    // ---------------------------------------------------------------- parse

    public static Profile parse(String link) {
        if (link == null) return null;
        String s = link.trim();
        if (s.isEmpty()) return null;
        String lower = s.toLowerCase(Locale.ROOT);
        Profile result = null;
        try {
            if (lower.startsWith("vless://")) result = parseUri(s, "vless");
            else if (lower.startsWith("trojan://") || lower.startsWith("trojan-go://"))
                result = parseUri(s, "trojan");
            else if (lower.startsWith("hysteria2://") || lower.startsWith("hy2://"))
                result = parseUri(s, "hysteria2");
            else if (lower.startsWith("vmess://")) result = parseVmess(s);
            else if (lower.startsWith("ss://")) result = parseShadowsocks(s);
            else if (lower.startsWith("socks://") || lower.startsWith("socks5://")
                    || lower.startsWith("socks5h://")) result = parseSocksHttp(s, "socks");
            else if (lower.startsWith("httpproxy://") || lower.startsWith("httpsproxy://"))
                result = parseSocksHttp(s, "http");
            else if (lower.startsWith("http://") || lower.startsWith("https://")) {
                // Only an explicit host:port (proxy convention) counts;
                // a bare web URL is not a config.
                Profile p = parseSocksHttp(s, "http");
                result = (p != null && hasExplicitPort(s)) ? p : null;
            }
            else if (lower.startsWith("wireguard://")) result = parseWireGuardUri(s);
            else if (lower.startsWith("wg://")) result = parseWireGuardB64(s);
            else if (lower.startsWith("masque://")) result = parseMasque(s);
            else if (lower.startsWith("aether://")) result = parseAether(s);
            else if (lower.startsWith("psiphon://")) result = parsePsiphon(s);
            else if (lower.startsWith("shadowtls://")) result = parseUri(s, "shadowtls");
            else if (lower.startsWith("tuic://")) result = parseUri(s, "tuic");
            else if (lower.startsWith("anytls://")) result = parseUri(s, "anytls");
            else if (lower.startsWith("naive+https://") || lower.startsWith("naive://"))
                result = parseUri(s, "naive");
        } catch (Exception e) {
            return null;
        }
        if (result != null) {
            // Import caps must match StoreData decode caps, else a
            // profile imports fine and silently loses params (or
            // its identity changes) after restart (audit v2.35).
            if (result.params.size() > 128) return null;
            for (Map.Entry<String, String> e : result.params.entrySet()) {
                int cap = "rawConfig".equals(e.getKey()) ? 1048576 : 65536;
                if (e.getKey().length() > 128
                        || e.getValue().length() > cap) return null;
            }
        }
        if (result != null) {
            boolean stripped = result.stripUserAllowInsecure();
            stripped |= result.stripUserDnsOutside();
            stripped |= result.stripScanFresh();
            if (stripped) {
                result.rawLink = scrubUserAllowFromLink(result.rawLink);
                result.refreshId();
            }
        }
        return result;
    }

    private static boolean hasExplicitPort(String s) {
        String rest = s.substring(s.indexOf("://") + 3);
        int hash = rest.indexOf('#'); if (hash >= 0) rest = rest.substring(0, hash);
        int q = rest.indexOf('?'); if (q >= 0) rest = rest.substring(0, q);
        int slash = rest.indexOf('/'); if (slash >= 0) rest = rest.substring(0, slash);
        int at = rest.lastIndexOf('@');
        String hp = at >= 0 ? rest.substring(at + 1) : rest;
        if (hp.startsWith("[")) return hp.contains("]:");
        return hp.lastIndexOf(':') > 0;
    }

    /** Split "scheme://userinfo@host:port/path?query#fragment". */
    static final class UriParts {
        String userinfo = "", host = "", fragment = "", query = "", path = "";
        int port = -1;
        boolean portPresent = false;
    }

    /** Cap + strip bidi/control chars from imported display names. */
    public static String sanitizeName(String name) {
        if (name == null) return "";
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < name.length() && sb.length() < 128; i++) {
            char c = name.charAt(i);
            if (c < 0x20 || c == 0x7f) continue;
            if (c >= 0x202a && c <= 0x202e) continue;
            if (c >= 0x2066 && c <= 0x2069) continue;
            sb.append(c);
        }
        return sb.toString().trim();
    }

    static UriParts splitUri(String s) {
        UriParts u = new UriParts();
        String rest = s.substring(s.indexOf("://") + 3);
        int hash = rest.indexOf('#');
        if (hash >= 0) { u.fragment = sanitizeName(pctDecode(rest.substring(hash + 1))); rest = rest.substring(0, hash); }
        int q = rest.indexOf('?');
        if (q >= 0) { u.query = rest.substring(q + 1); rest = rest.substring(0, q); }
        // '@' inside the path must not split userinfo/host
        // (audit v2.51): authority ends at the first '/'.
        int slash0 = rest.indexOf('/');
        String authority = slash0 >= 0 ? rest.substring(0, slash0) : rest;
        int at = authority.lastIndexOf('@');
        String hostPort;
        if (at >= 0) { u.userinfo = rest.substring(0, at); hostPort = rest.substring(at + 1); }
        else hostPort = rest;
        int slash = hostPort.indexOf('/');
        if (slash >= 0) { u.path = hostPort.substring(slash); hostPort = hostPort.substring(0, slash); }
        if (hostPort.startsWith("[")) {
            int close = hostPort.indexOf(']');
            if (close < 0) return null;
            u.host = hostPort.substring(1, close);
            String tail = hostPort.substring(close + 1);
            if (tail.startsWith(":")) {
                u.portPresent = true;
                u.port = parseInt(tail.substring(1));
            }
            else if (!tail.isEmpty()) return null;
        } else {
            int colon = hostPort.lastIndexOf(':');
            if (colon >= 0) {
                u.host = pctDecode(hostPort.substring(0, colon));
                u.portPresent = true;
                u.port = parseInt(hostPort.substring(colon + 1));
            } else {
                u.host = pctDecode(hostPort);
            }
        }
        return u;
    }

    /** Known query keys are case-insensitive in the wild
     *  (Security=tls): canonicalize so builders never silently
     *  drop TLS/transport (audit v2.38). Unknown keys keep case. */
    static String canonicalKey(String k) {
        switch (k.toLowerCase(Locale.ROOT)) {
            case "security": return "security";
            case "type": return "type";
            case "path": return "path";
            case "host": return "host";
            case "sni": return "sni";
            case "servername": return "serverName";
            case "fp": return "fp";
            case "fingerprint": return "fingerprint";
            case "alpn": return "alpn";
            case "flow": return "flow";
            case "encryption": return "encryption";
            case "servicename": return "serviceName";
            case "headertype": return "headerType";
            case "mode": return "mode";
            case "extra": return "extra";
            case "pbk": return "pbk";
            case "sid": return "sid";
            case "spx": return "spx";
            case "pqv": return "pqv";
            case "insecure": return "insecure";
            case "allowinsecure": return "allowInsecure";
            case "skipcertverify": return "skipCertVerify";
            case "pinsha256": return "pinSHA256";
            case "pcs": return "pcs";
            case "vcn": return "vcn";
            case "ech": return "ech";
            case "plugin": return "plugin";
            case "plugin-opts": return "plugin-opts";
            case "method": return "method";
            case "seed": return "seed";
            case "key": return "key";
            case "mtu": return "mtu";
            case "reserved": return "reserved";
            case "congestion": return "congestion";
            case "udp": return "udp";
            case "obfs": return "obfs";
            case "obfs-password": return "obfs-password";
            case "ports": return "ports";
            case "up": return "up";
            case "down": return "down";
            default: return k;
        }
    }

    static void fillParams(Profile p, String query) {
        if (query == null || query.isEmpty()) return;
        for (String pair : query.split("&")) {
            if (pair.isEmpty()) continue;
            int eq = pair.indexOf('=');
            String k = canonicalKey(pctDecode(eq < 0 ? pair : pair.substring(0, eq)));
            String v = eq < 0 ? "" : pctDecode(pair.substring(eq + 1));
            if (p.params.containsKey(k)
                    && !p.params.get(k).equals(v)) {
                // Conflicting duplicate: first wins, never silent.
                p.params.put("_dup_param", k);
            } else {
                p.params.put(k, v);
            }
        }
    }

    private static Profile base(String proto, String raw, UriParts u) {
        if (u == null || u.host.isEmpty() || u.port <= 0 || u.port > 65535) return null;
        for (int i = 0; i < u.host.length(); i++) {
            char c = u.host.charAt(i);
            if (c <= 0x20 || c == 0x7f) return null;
        }
        Profile p = new Profile();
        p.protocol = proto;
        p.rawLink = raw;
        p.address = u.host;
        p.port = u.port;
        fillParams(p, u.query);
        // URI path carries the ws/httpupgrade path in many links
        // (vless://..@host:443/ws-path?type=ws): keep it when the
        // query has no explicit path (audit v2.38).
        if (u.path != null && u.path.length() > 1
                && p.param("path").isEmpty()) {
            p.params.put("path", pctDecode(u.path));
        }
        p.name = u.fragment.isEmpty() ? (proto + " " + p.address + ":" + p.port) : u.fragment;
        return p;
    }

    private static Profile parseUri(String s, String proto) {
        UriParts u = splitUri(s);
        Profile p = base(proto, s, u);
        if (p == null) return null;
        p.credential = pctDecode(u.userinfo);
        if (p.credential.isEmpty()) return null;
        p.refreshId();
        return p;
    }

    private static Profile parseVmess(String s) {
        String body = s.substring("vmess://".length());
        // AEAD URI form has '@'; legacy form is base64 JSON (may have #name).
        String noFrag = body;
        int hash = noFrag.indexOf('#');
        if (hash >= 0) noFrag = noFrag.substring(0, hash);
        if (noFrag.contains("@")) {
            Profile p = parseUri(s, "vmess");
            if (p != null && p.param("scy").isEmpty() && !p.param("encryption").isEmpty()) {
                p.params.put("scy", p.param("encryption"));
            }
            if (p != null) p.refreshId();
            return p;
        }
        String json = b64DecodeToString(noFrag.trim());
        if (json == null) return null;
        Map<String, Object> m = MiniJson.parseObject(json);
        Profile p = new Profile();
        p.protocol = "vmess";
        p.rawLink = s;
        p.address = MiniJson.str(m, "add", "");
        long vmessPort = MiniJson.lng(m, "port", -1);
        p.port = vmessPort > 65535 ? -1 : (int) vmessPort;
        p.credential = MiniJson.str(m, "id", "");
        if (p.address.isEmpty() || p.port <= 0 || p.port > 65535 || p.credential.isEmpty()) return null;
        String name = MiniJson.str(m, "ps", "");
        if (hash >= 0 && name.isEmpty()) name = pctDecode(body.substring(hash + 1));
        name = sanitizeName(name);
        p.name = name.isEmpty() ? ("vmess " + p.address + ":" + p.port) : name;
        // Map legacy fields onto the same param names the URI form uses;
        // keep every other legacy field too (unknown params preserved).
        for (Map.Entry<String, Object> e : m.entrySet()) {
            if (e.getValue() != null) p.params.put("vmess_" + e.getKey(), String.valueOf(e.getValue()));
        }
        putIf(p, "type", MiniJson.str(m, "net", "tcp"));
        String tls = MiniJson.str(m, "tls", "");
        putIf(p, "security", "tls".equalsIgnoreCase(tls) ? "tls"
                : "reality".equalsIgnoreCase(tls) ? "reality" : "none");
        putIf(p, "scy", MiniJson.str(m, "scy", "auto"));
        putIf(p, "host", MiniJson.str(m, "host", ""));
        putIf(p, "path", MiniJson.str(m, "path", ""));
        putIf(p, "sni", MiniJson.str(m, "sni", ""));
        putIf(p, "alpn", MiniJson.str(m, "alpn", ""));
        // Security fields written by the manual editor (and other
        // clients) must survive as canonical params, not only as
        // vmess_* mirrors the builders never read (audit v2.29).
        putIf(p, "pcs", MiniJson.str(m, "pcs", ""));
        putIf(p, "pinSHA256", MiniJson.str(m, "pinSHA256", ""));
        putIf(p, "ech", MiniJson.str(m, "ech", ""));
        putIf(p, "finalMask", MiniJson.str(m, "finalMask", ""));
        putIf(p, "mux", MiniJson.str(m, "mux", ""));
        putIf(p, "dialMode", MiniJson.str(m, "dialMode", ""));
        putIf(p, "fp", MiniJson.str(m, "fp", ""));
        putIf(p, "headerType", MiniJson.str(m, "type", ""));
        for (String k : new String[]{"cipherSuites", "curvePreferences",
                "sessionResumption", "vcn", "decoySni", "tcpUserTimeout",
                "browserDialer", "targetStrategy", "spx", "pqv", "mode",
                "serviceName", "pbk", "sid"}) {
            putIf(p, k, MiniJson.str(m, k, ""));
        }
        String aid = MiniJson.str(m, "aid", "0");
        if (!"0".equals(aid)) p.params.put("alterId", aid); // AEAD core ignores >0; kept for identity
        // Legacy insecure spellings unified so insecureFlag() sees
        // them (vmess_allowInsecure alone evaded the check).
        for (String k : new String[]{"allowInsecure", "insecure",
                "skipCertVerify", "allow_insecure"}) {
            if (MiniJson.bool(m, k, false)) p.params.put("insecure", "1");
        }
        p.stripUserAllowInsecure();
        p.refreshId();
        return p;
    }

    private static void putIf(Profile p, String k, String v) {
        if (v != null && !v.isEmpty()) p.params.put(k, v);
    }

    private static Profile parseShadowsocks(String s) {
        String body = s.substring("ss://".length());
        String fragment = "";
        int hash = body.indexOf('#');
        if (hash >= 0) { fragment = pctDecode(body.substring(hash + 1)); body = body.substring(0, hash); }
        String query = "";
        int q = body.indexOf('?');
        if (q >= 0) { query = body.substring(q + 1); body = body.substring(0, q); }
        // Strip trailing path (SIP002 uses "/?plugin=...")
        if (body.endsWith("/")) body = body.substring(0, body.length() - 1);

        String method = "", password = "", hostPort = "";
        int at = body.lastIndexOf('@');
        if (at >= 0) {
            String userinfo = body.substring(0, at);
            hostPort = body.substring(at + 1);
            String decoded = pctDecode(userinfo);
            int colon = decoded.indexOf(':');
            if (colon >= 0 && isSsMethod(decoded.substring(0, colon))) {
                method = decoded.substring(0, colon);
                password = decoded.substring(colon + 1);
            } else {
                // SIP002: userinfo = base64url(method:password)
                String b64 = b64DecodeToString(userinfo);
                if (b64 == null) return null;
                int c2 = b64.indexOf(':');
                if (c2 < 0) return null;
                method = b64.substring(0, c2);
                password = b64.substring(c2 + 1);
            }
        } else {
            // Legacy: whole body is base64(method:password@host:port)
            String decoded = b64DecodeToString(body);
            if (decoded == null) return null;
            int at2 = decoded.lastIndexOf('@');
            if (at2 < 0) return null;
            String cred = decoded.substring(0, at2);
            hostPort = decoded.substring(at2 + 1);
            int colon = cred.indexOf(':');
            if (colon < 0) return null;
            method = cred.substring(0, colon);
            password = cred.substring(colon + 1);
        }
        if (!isSsMethod(method) || password.isEmpty()) return null;
        UriParts u = splitUri("ss://x@" + hostPort);
        if (u == null || u.host.isEmpty() || u.port <= 0 || u.port > 65535) return null;
        for (int i = 0; i < u.host.length(); i++) {
            char c = u.host.charAt(i);
            if (c <= 0x20 || c == 0x7f) return null;
        }
        Profile p = new Profile();
        p.protocol = "shadowsocks";
        p.rawLink = s;
        p.address = u.host;
        p.port = u.port;
        p.credential = password;
        p.params.put("method", method.toLowerCase(Locale.ROOT));
        fillParams(p, query); // plugin, plugin-opts, udp-over-tcp, etc. preserved
        // ?method=none must not rewrite the real cipher (v2.38).
        p.params.put("method", method.toLowerCase(Locale.ROOT));
        p.name = fragment.isEmpty() ? ("ss " + p.address + ":" + p.port) : fragment;
        p.refreshId();
        return p;
    }

    static boolean isSsMethod(String m) {
        if (m == null) return false;
        String x = m.toLowerCase(Locale.ROOT);
        return x.startsWith("2022-blake3-") || x.equals("aes-128-gcm") || x.equals("aes-192-gcm")
                || x.equals("aes-256-gcm") || x.equals("chacha20-poly1305")
                || x.equals("chacha20-ietf-poly1305") || x.equals("xchacha20-poly1305")
                || x.equals("xchacha20-ietf-poly1305") || x.equals("none")
                || x.contains("-cfb") || x.contains("-ctr") || x.startsWith("rc4");
    }

    private static Profile parseSocksHttp(String s, String proto) {
        UriParts u = splitUri(s);
        if (u == null) return null;
        if (u.portPresent && (u.port <= 0 || u.port > 65535)) return null;
        if (u.port <= 0) u.port = "http".equals(proto)
                ? (s.toLowerCase(Locale.ROOT).startsWith("https") ? 443 : 80) : 1080;
        Profile p = base(proto, s, u);
        if (p == null) return null;
        String userinfo = pctDecode(u.userinfo);
        if (!userinfo.isEmpty()) {
            int colon = userinfo.indexOf(':');
            if (colon >= 0) {
                p.credential = userinfo.substring(0, colon);
                p.params.put("pass", userinfo.substring(colon + 1));
            } else {
                // v2rayN-style base64(user:pass) userinfo
                String b64 = b64DecodeToString(u.userinfo);
                if (b64 != null && b64.contains(":")) {
                    int c2 = b64.indexOf(':');
                    p.credential = b64.substring(0, c2);
                    p.params.put("pass", b64.substring(c2 + 1));
                } else {
                    p.credential = userinfo;
                }
            }
        }
        if ("http".equals(proto)
                && (s.toLowerCase(Locale.ROOT).startsWith("https://")
                    || s.toLowerCase(Locale.ROOT).startsWith("httpsproxy://"))
                && p.param("security").isEmpty()) {
            p.params.put("security", "tls");
        }
        p.refreshId();
        return p;
    }

    // ------------------------------------------------------------- WireGuard

    private static Profile parseWireGuardUri(String s) {
        UriParts u = splitUri(s);
        Profile p = base("wireguard", s, u);
        if (p == null) return null;
        p.credential = pctDecode(u.userinfo);
        if (p.credential.isEmpty()) p.credential = p.paramAny("privateKey", "privatekey", "secretKey");
        normalizeWgParams(p);
        if (!validWgKey(p.credential) || !validWgKey(p.param("publicKey"))) return null;
        p.refreshId();
        return p;
    }

    private static Profile parseWireGuardB64(String s) {
        String body = s.substring("wg://".length());
        String fragment = "";
        int hash = body.indexOf('#');
        if (hash >= 0) { fragment = pctDecode(body.substring(hash + 1)); body = body.substring(0, hash); }
        String conf = b64DecodeToString(body.trim());
        if (conf == null) return null;
        Profile p = parseWireGuardConf(conf, fragment);
        if (p != null) { p.rawLink = s; p.refreshId(); }
        return p;
    }

    /** Parse a wg-quick .conf ([Interface]/[Peer]); first peer wins for
     *  endpoint, extra peers are preserved as wg_peerN_* params. */
    public static Profile parseWireGuardConf(String conf, String nameHint) {
        if (conf == null) return null;
        LinkedHashMap<String, String> iface = new LinkedHashMap<>();
        List<LinkedHashMap<String, String>> peers = new ArrayList<>();
        LinkedHashMap<String, String> cur = null;
        for (String rawLine : conf.split("\\r?\\n")) {
            String line = rawLine.trim();
            if (line.isEmpty() || line.startsWith("#") || line.startsWith(";")) continue;
            if (line.equalsIgnoreCase("[Interface]")) { cur = iface; continue; }
            if (line.equalsIgnoreCase("[Peer]")) {
                cur = new LinkedHashMap<>();
                peers.add(cur);
                continue;
            }
            int eq = line.indexOf('=');
            if (eq < 0 || cur == null) continue;
            cur.put(line.substring(0, eq).trim().toLowerCase(Locale.ROOT),
                    line.substring(eq + 1).trim());
        }
        if (peers.isEmpty()) return null;
        String priv = iface.getOrDefault("privatekey", "");
        LinkedHashMap<String, String> peer = peers.get(0);
        String endpoint = peer.getOrDefault("endpoint", "");
        UriParts u = endpoint.isEmpty() ? null : splitUri("wg://x@" + endpoint);
        if (u == null || u.host.isEmpty() || u.port <= 0 || u.port > 65535) return null;
        for (int i = 0; i < u.host.length(); i++) {
            char c = u.host.charAt(i);
            if (c <= 0x20 || c == 0x7f) return null;
        }
        Profile p = new Profile();
        p.protocol = "wireguard";
        p.rawLink = conf.trim();
        p.address = u.host;
        p.port = u.port;
        p.credential = priv;
        putIf(p, "publicKey", peer.getOrDefault("publickey", ""));
        putIf(p, "presharedKey", peer.getOrDefault("presharedkey", ""));
        putIf(p, "allowedIPs", peer.getOrDefault("allowedips", ""));
        putIf(p, "keepalive", peer.getOrDefault("persistentkeepalive", ""));
        putIf(p, "reserved", peer.getOrDefault("reserved", iface.getOrDefault("reserved", "")));
        putIf(p, "address", iface.getOrDefault("address", ""));
        putIf(p, "dns", iface.getOrDefault("dns", ""));
        putIf(p, "mtu", iface.getOrDefault("mtu", ""));
        // Preserve anything else verbatim (Table/PostUp are NOT executed).
        for (Map.Entry<String, String> e : iface.entrySet()) {
            if (!p.params.containsKey("wg_iface_" + e.getKey())
                    && !"privatekey".equals(e.getKey())
                    && !isUserAllowInsecureKey("wg_iface_" + e.getKey())) {
                p.params.put("wg_iface_" + e.getKey(), e.getValue());
            }
        }
        for (int i = 1; i < peers.size(); i++) {
            for (Map.Entry<String, String> e : peers.get(i).entrySet()) {
                if (isUserAllowInsecureKey("wg_peer" + i + "_" + e.getKey()))
                    continue;
                p.params.put("wg_peer" + i + "_" + e.getKey(), e.getValue());
            }
        }
        normalizeWgParams(p);
        if (!validWgKey(p.credential) || !validWgKey(p.param("publicKey"))) return null;
        p.name = (nameHint == null || nameHint.isEmpty())
                ? ("WireGuard " + p.address + ":" + p.port) : nameHint;
        p.refreshId();
        return p;
    }

    /** Canonicalize WG param aliases into publicKey/presharedKey/address/
     *  allowedIPs/dns/mtu/reserved/keepalive. */
    static void normalizeWgParams(Profile p) {
        alias(p, "publicKey", "publickey", "pubkey", "peerPublicKey");
        alias(p, "presharedKey", "presharedkey", "preSharedKey", "psk");
        alias(p, "address", "ip", "localAddress", "interfaceAddress");
        alias(p, "allowedIPs", "allowedips", "allowedIps");
        alias(p, "keepalive", "persistentKeepalive", "persistentkeepalive");
        alias(p, "dns", "remoteDNS", "remoteDns");
        if (p.param("address").isEmpty()) p.params.put("address", "10.0.0.2/32");
        if (p.param("allowedIPs").isEmpty()) p.params.put("allowedIPs", "0.0.0.0/0,::/0");
    }

    private static void alias(Profile p, String canonical, String... aliases) {
        if (!p.param(canonical).isEmpty()) return;
        for (String a : aliases) {
            if (!p.param(a).isEmpty()) { p.params.put(canonical, p.param(a)); return; }
        }
    }

    static boolean validWgKey(String k) {
        if (k == null || k.isEmpty()) return false;
        try {
            byte[] b = B64.decodeCanonical(k.trim());
            return b != null && b.length == 32;
        } catch (Exception e) {
            return false;
        }
    }


    // ------------------------------------------------------ Aether / MASQUE

    /**
     * Honest connectability for the UI (never show a dead connect):
     * "ready", or "unsupported:<reason>" (e.g. ss-plugin).
     * Aether profiles connect through the bundled Aether child-process
     * engine (AGPL) + Psiphon (GPL); on x86 (no upstream build) the
     * service reports unavailable at runtime. dialMode/Decoy222 applies
     * on the bundled patterniha Xray core.
     */
    public String connectability() {
        // Conflicting duplicate query params (insecure=0&insecure=1,
        // security=tls&security=none): first-wins silently is unsafe;
        // the marker recorded at parse must actually gate connect.
        if (!param("_dup_param").isEmpty())
            return "unsupported:duplicate-param";
        if (!param("detour_broken").isEmpty())
            return "unsupported:detour";
        if (java.util.Arrays.asList("socks", "http").contains(protocol)) {
            String sec = param("security", "none").trim()
                    .toLowerCase(Locale.ROOT);
            if (!java.util.Arrays.asList("none", "tls").contains(sec))
                return "unsupported:security-" + sec;
        }
        // Transport/security the Xray builder cannot emit must not
        // show ready then throw at connect (audit v2.24).
        if (java.util.Arrays.asList("vless", "vmess", "trojan",
                "shadowsocks").contains(protocol)) {
            String type = param("type", "tcp").toLowerCase(Locale.ROOT);
            if (!java.util.Arrays.asList("tcp", "raw", "ws", "websocket",
                    "xhttp", "splithttp", "grpc", "httpupgrade", "kcp",
                    "mkcp").contains(type))
                return "unsupported:transport-" + type;
            String sec = param("security",
                    "trojan".equals(protocol) ? "tls" : "none")
                    .toLowerCase(Locale.ROOT);
            if (!java.util.Arrays.asList("none", "tls", "reality")
                    .contains(sec))
                return "unsupported:security-" + sec;
            if ("reality".equals(sec) && param("pbk").trim().isEmpty())
                return "unsupported:reality-pbk-required";
        }
        // sing-box detour hop protocols detourOutbound cannot emit
        // must fail clearly, never silently dial direct.
        if (SingBoxEngine.isSingBoxProtocol(protocol)
                && !"shadowtls".equals(protocol)) {
            String dp = param("detour_protocol").toLowerCase(Locale.ROOT);
            if (!dp.isEmpty() && !java.util.Arrays.asList("socks", "http",
                    "shadowsocks", "trojan", "vless", "vmess").contains(dp))
                return "unsupported:detour";
        }
        // Imported detour hop that cannot be rebuilt/applied must
        // fail clearly, never silently dial direct (audit v2.23).
        if (!param("detour_protocol").isEmpty() && detourProfile() == null)
            return "unsupported:detour";
        // TUIC/Naive/AnyTLS hop under an Xray main showed ready
        // then threw at build (audit v2.38): Xray cannot dial them.
        {
            String dp = param("detour_protocol").toLowerCase(Locale.ROOT);
            if (!dp.isEmpty() && !SingBoxEngine.isSingBoxProtocol(protocol)
                    && java.util.Arrays.asList("tuic", "naive", "anytls")
                            .contains(dp))
                return "unsupported:detour";
            // sing-box hop transport detourOutbound cannot emit
            // (xhttp/kcp) likewise must not show ready.
            if (!dp.isEmpty() && SingBoxEngine.isSingBoxProtocol(protocol)) {
                String ht = paramAny("detour_param_type").toLowerCase(
                        Locale.ROOT);
                if (!ht.isEmpty() && !java.util.Arrays.asList("tcp", "raw",
                        "ws", "websocket", "grpc", "httpupgrade")
                        .contains(ht))
                    return "unsupported:detour";
            }
        }
        // A pin or insecure flag with security=none is decorative:
        // no tlsSettings is emitted, the dial is plaintext while
        // the user believes it is pinned (audit v2.32).
        String secNone = param("security", "none").trim()
                .toLowerCase(Locale.ROOT);
        if (("none".equals(secNone) || secNone.isEmpty())
                && (hasValidPin() || insecureFlag())
                && !SingBoxEngine.isSingBoxProtocol(protocol)
                && !"hysteria2".equals(protocol)
                && !"aether".equals(protocol)
                && !"psiphon".equals(protocol)
                && !"custom".equals(protocol)) {
            return "unsupported:pin-without-tls";
        }
        if (pinDecorative()) return "unsupported:pin-unsupported";
        // Insecure without a valid pin never connects silently.
        if (insecureFlag() && !AetherEngine.truthy(param("user_allow_insecure"))
                && !hasValidPin()) {
            return "hysteria2".equals(protocol)
                    ? "unsupported:hy2-pin-required"
                    : "unsupported:insecure";
        }
        switch (protocol) {
            case "shadowtls":
                return paramAny("ss_password", "ssPassword").isEmpty()
                        ? "unsupported:shadowtls-detour" : "ready";
            case "shadowsocks":
                return param("plugin").isEmpty() ? "ready" : "unsupported:ss-plugin";
            case "psiphon": {
                // Same rule as Aether (audit v2.23): an imported
                // upstream must never silently route Psiphon through
                // an attacker-chosen hop; flag-like values rejected.
                if (!param("upstream").trim().isEmpty())
                    return "unsupported:psiphon-upstream";
                String pt = paramAny("psiphon_tactics", "psiphonTactics",
                        "psiphon_config");
                if (tacticsSmugglesProxy(pt))
                    return "unsupported:psiphon-tactics";
                for (String k : new String[]{"region", "psiphon_region",
                        "mode", "psiphon_mode", "cdnIps", "cdnSni",
                        "cdnSets", "psiphon_cdn_ips", "psiphon_cdn_sni",
                        "psiphon_cdn_sets", "dns"}) {
                    if (param(k).trim().startsWith("-"))
                        return "unsupported:psiphon-param";
                }
                // Imported private DNS/CDN endpoints leak DNS to
                // the LAN resolver / probe loopback (audit v2.38).
                if (privateEndpointList(param("dns")))
                    return "unsupported:psiphon-endpoint";
                for (String k : new String[]{"cdnIps", "psiphon_cdn_ips",
                        "cdnSni", "psiphon_cdn_sni"})
                    if (privateEndpointList(param(k)))
                        return "unsupported:psiphon-endpoint";
                return "ready";
            }
            case "aether": {
                String proto = param("protocol").toLowerCase(Locale.ROOT);
                if (!proto.isEmpty() && !proto.equals("masque") && !proto.equals("wg")
                        && !proto.equals("wireguard") && !proto.equals("gool")
                        && !proto.equals("gool-classic") && !proto.equals("wiw")
                        && !proto.equals("mim")) return "unsupported:aether-protocol";
                // Flag-injection / unsafe imported params (audit v2.18):
                // values starting with '-' could be parsed as engine
                // flags; upstream/insecure from an imported link are
                // never applied silently.
                for (String k : new String[]{"scan","dns","upstream","team",
                        "exit_loc","exitLoc","keepalive","opener","masque_sni",
                        "masqueSni","sni","api_address","apiAddress","api_sni",
                        "apiSni","api_host","apiHost","obfuscation","noize",
                        "handshake_via","handshakeVia","region","psiphon_region",
                        "cdnIps","cdnSni","cdnSets","nat64","ip","ipFamily",
                        "scanMode","ipVersion","ip_version","noise",
                        "httpVersion","http_version","transport",
                        "psiphon_mode","psiphonMode","handshake_region",
                        "handshakeRegion","outer_hop","outerHop",
                        "inner_hop","innerHop","peer","endpoint",
                        "tls_ciphers","cipherSuites","ech","echConfigList"}) {
                    String v = param(k).trim();
                    if (v.startsWith("-")) return "unsupported:aether-param";
                }
                if (!param("upstream").trim().isEmpty())
                    return "unsupported:aether-upstream";
                if (insecureFlag() && !userAllowInsecure()
                        && !hasValidPin())
                    return "unsupported:aether-insecure";
                if (!AntiDpi.isValidDialMode(dialMode())) return "unsupported:dialmode";
                String shapeIssue = psiphonShapeIssue(proto, psiphonShape());
                if (!shapeIssue.isEmpty()) return "unsupported:" + shapeIssue;
                // Imported handshake combos enforced here too, not
                // only in the editor (audit): engine refuses these.
                boolean hs = AetherEngine.handshakePsiphon(this)
                        || !paramAny("handshake_via", "handshakeVia",
                                "handshake-via").trim().isEmpty();
                if (hs) {
                    boolean masqueLike = proto.isEmpty() || proto.equals("masque")
                            || proto.equals("gool") || proto.equals("mim");
                    String transport = paramAny("transport", "httpVersion")
                            .toLowerCase(Locale.ROOT);
                    String psi = psiphonShape();
                    if (!masqueLike) return "unsupported:handshake-protocol";
                    if (transport.equals("h2") || transport.equals("http2")
                            || AetherEngine.truthy(param("h2")))
                        return "unsupported:handshake-h2";
                    if (psi.equals("reverse")) return "unsupported:handshake-psiphon-reverse";
                    if (psi.equals("only")) return "unsupported:handshake-psiphon-only";
                    if (paramAny("ip", "ipVersion", "ipFamily")
                            .equalsIgnoreCase("v6"))
                        return "unsupported:handshake-ipv6";
                    String region = paramAny("handshake_region", "handshakeRegion",
                            "handshake_via", "handshakeVia", "handshake-via",
                            "psiphon_region", "psiphonRegion", "region");
                    int bar = region.indexOf('|');
                    if (bar > 0) {
                        // CC|url form: the URL part reaches the
                        // engine unchecked otherwise (audit v2.39).
                        if (privateEndpointHost(
                                region.substring(bar + 1).trim()))
                            return "unsupported:handshake-via";
                        region = region.substring(0, bar);
                    }
                    if (region.trim().isEmpty())
                        return "unsupported:handshake-country-required";
                    if (!AetherEditor.validCountry(region))
                        return "unsupported:handshake-region";
                }
                // Imported enum values bypass the editor; unknown
                // values must error here, never reach the engine
                // verbatim or be silently dropped.
                String[][] enumChecks = {
                    {"scan", paramAny("scan", "scanMode")},
                    {"obfuscation", paramAny("obfuscation", "noize", "noise")},
                    {"opener", param("opener")},
                    {"ip", paramAny("ip", "ipVersion", "ipFamily")},
                    {"transport", paramAny("transport", "httpVersion",
                            "http_version")},
                    {"psiphon-mode", paramAny("psiphon_mode", "psiphonMode",
                            "psiphon-mode")},
                };
                String[][] enumAllowed = {
                    AetherEditor.SCAN_MODES, AetherEditor.OBFUSCATIONS,
                    AetherEditor.OPENERS, AetherEditor.IP_VERSIONS,
                    {"h3", "h2", "http3", "http2"},
                    AetherEditor.PSIPHON_MODES,
                };
                for (int i = 0; i < enumChecks.length; i++) {
                    String v = enumChecks[i][1].trim()
                            .toLowerCase(Locale.ROOT);
                    if (v.isEmpty()) continue;
                    boolean ok = false;
                    for (String allowed : enumAllowed[i]) {
                        if (allowed.equals(v)) { ok = true; break; }
                    }
                    if (!ok) return "unsupported:aether-" + enumChecks[i][0];
                }
                String ech = paramAny("ech", "echConfigList").trim();
                if (!ech.isEmpty() && !ech.equalsIgnoreCase("off")
                        && !ech.equalsIgnoreCase("auto")
                        && B64.decodeCanonical(ech) == null) {
                    return "unsupported:aether-ech";
                }
                // Imported tactics must not smuggle an upstream proxy
                // past the upstream rejection; api/dns must not point
                // at localhost/private endpoints (audit v2.25).
                String tactics = paramAny("psiphon_tactics",
                        "psiphonTactics", "psiphon_config");
                if (tacticsSmugglesProxy(tactics))
                    return "unsupported:psiphon-tactics";
                if (privateEndpointList(param("dns")))
                    return "unsupported:aether-endpoint";
                for (String k : new String[]{"api_address",
                        "apiAddress", "api-address", "api_sni", "apiSni",
                        "api_host", "apiHost"}) {
                    if (privateEndpointHost(param(k)))
                        return "unsupported:aether-endpoint";
                }
                for (String k : new String[]{"cdnIps", "psiphon_cdn_ips",
                        "cdnSni", "psiphon_cdn_sni"})
                    if (privateEndpointList(param(k)))
                        return "unsupported:aether-endpoint";
                String nat64 = param("nat64");
                if (!nat64.trim().isEmpty()) {
                    if (!proto.equals("gool")) return "unsupported:nat64-protocol";
                    if (!AetherEditor.validNat64(nat64))
                        return "unsupported:nat64";
                }
                return "ready";
            }
            case "custom": {
                String min = param("coreMinVersion");
                if (!min.isEmpty() && compareVersion(min, "26.12.27") > 0)
                    return "unsupported:core-version";
                return "ready";
            }
            case "vless": case "vmess": case "trojan":
            case "socks": case "http":
            case "hysteria2": case "wireguard":
            case "tuic": case "naive": case "anytls": case "masque":
                return "ready";
            default: return "unsupported:protocol";
        }
    }
    /** Tactics JSON with unicode-escaped keys ("\\u0075pstream")
     *  evaded the raw substring check while the engine's JSON
     *  parser saw the real key (audit v2.29). Parse and inspect
     *  decoded keys recursively; raw check stays as fallback. */
    static boolean tacticsSmugglesProxy(String tactics) {
        if (tactics == null || tactics.trim().isEmpty()) return false;
        String raw = tactics.toLowerCase(Locale.ROOT);
        if (raw.contains("upstream") || raw.contains("proxy")) return true;
        try {
            Object parsed = MiniJson.parse(tactics.trim());
            return jsonKeyContains(parsed, "upstream")
                    || jsonKeyContains(parsed, "proxy");
        } catch (Exception ignored) {
            return false;
        }
    }
    private static boolean jsonKeyContains(Object node, String needle) {
        if (node instanceof java.util.Map) {
            for (java.util.Map.Entry<?, ?> e
                    : ((java.util.Map<?, ?>) node).entrySet()) {
                if (String.valueOf(e.getKey()).toLowerCase(Locale.ROOT)
                        .contains(needle)) return true;
                if (jsonKeyContains(e.getValue(), needle)) return true;
            }
        } else if (node instanceof java.util.List) {
            for (Object v : (java.util.List<?>) node)
                if (jsonKeyContains(v, needle)) return true;
        }
        return false;
    }

    /** True when an Aether dns/api value points at a private,
     *  loopback or link-local host in any spelling (incl.
     *  172.16/12 and IPv4-mapped IPv6, audit v2.29). */
    static boolean privateEndpointHost(String value) {
        if (value == null || value.trim().isEmpty()) return false;
        String host = XrayConfig.dnsHostOf(value.trim());
        while (host.endsWith(".")) host = host.substring(0, host.length() - 1);
        if (host.equals("localhost") || host.endsWith(".localhost")
                || host.equals("0.0.0.0") || host.equals("::")) return true;
        return Routing.privateLiteralHost(host);
    }
    /** Comma/semicolon list of CDN ips/hosts: any private member
     *  (port/brackets stripped by dnsHostOf) fails closed. */
    static boolean privateEndpointList(String value) {
        if (value == null || value.trim().isEmpty()) return false;
        for (String part : value.split("[,;]"))
            if (privateEndpointHost(part.trim())) return true;
        return false;
    }

    static int compareVersion(String a, String b) {
        String[] pa = a.split("[^0-9]+"), pb = b.split("[^0-9]+");
        for (int i = 0; i < Math.max(pa.length, pb.length); i++) {
            int va = i < pa.length && !pa[i].isEmpty() ? Integer.parseInt(pa[i]) : 0;
            int vb = i < pb.length && !pb[i].isEmpty() ? Integer.parseInt(pb[i]) : 0;
            if (va != vb) return Integer.compare(va, vb);
        }
        return 0;
    }
    public boolean isConnectable() { return "ready".equals(connectability()); }

    public boolean isCustomKind(String kind) {
        return "custom".equals(protocol) && kind.equals(param("customKind"));
    }
    /** Ping tests are meaningless for MITM/Serverless full configs
     *  (upstream: "do not test these configs"); they are skipped,
     *  never shown as -1. */
    public boolean pingApplicable() {
        return !isCustomKind("mitm") && !isCustomKind("serverless");
    }

    // ------------------------------------------------ MITM personal CA
    // The MITM CA is generated on this device only; its private
    // key never leaves the app-private folder. Existence of the
    // two files is not proof: a corrupt/expired/mismatched pair
    // must fail clearly at connect time instead of breaking
    // traffic inside the core (audit v2.42).

    private static byte[] pemDer(String pem, String label) {
        if (pem == null) return null;
        String begin = "-----BEGIN " + label + "-----";
        String end = "-----END " + label + "-----";
        int i = pem.indexOf(begin), j = pem.indexOf(end);
        if (i < 0 || j < 0 || j <= i) return null;
        String b64 = pem.substring(i + begin.length(), j)
                .replaceAll("[\\s]+", "");
        return B64.decodeCanonical(b64);
    }

    private static java.security.cert.X509Certificate parseCert(
            String certPem) {
        byte[] der = pemDer(certPem, "CERTIFICATE");
        if (der == null) return null;
        try {
            return (java.security.cert.X509Certificate)
                    java.security.cert.CertificateFactory
                            .getInstance("X.509").generateCertificate(
                                    new java.io.ByteArrayInputStream(der));
        } catch (Exception e) {
            return null;
        }
    }

    /** SHA-256 fingerprint, colon-hex (what the user compares
     *  against the system trust store entry), or "" if unparsable. */
    public static String certFingerprintSha256(String certPem) {
        java.security.cert.X509Certificate c = parseCert(certPem);
        if (c == null) return "";
        try {
            byte[] d = MessageDigest.getInstance("SHA-256")
                    .digest(c.getEncoded());
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < d.length; i++) {
                if (i > 0) sb.append(':');
                sb.append(String.format("%02X", d[i] & 0xff));
            }
            return sb.toString();
        } catch (Exception e) {
            return "";
        }
    }

    /** MITM CA pair status at nowMs: "ok", "missing",
     *  "cert-parse", "key-parse", "expired", "not-yet-valid",
     *  "not-ca", "key-mismatch", "bad-signature". Pure/JVM-tested;
     *  the service enforces it on every connect path. */
    public static String mitmCertStatus(String certPem, String keyPem,
                                        long nowMs) {
        if (certPem == null || certPem.trim().isEmpty()
                || keyPem == null || keyPem.trim().isEmpty()) {
            return "missing";
        }
        java.security.cert.X509Certificate c = parseCert(certPem);
        if (c == null) return "cert-parse";
        byte[] keyDer = pemDer(keyPem, "PRIVATE KEY");
        if (keyDer == null) return "key-parse";
        java.security.PrivateKey key;
        try {
            key = java.security.KeyFactory.getInstance("RSA")
                    .generatePrivate(
                            new java.security.spec.PKCS8EncodedKeySpec(
                                    keyDer));
        } catch (Exception e) {
            return "key-parse";
        }
        if (nowMs > c.getNotAfter().getTime()) return "expired";
        if (nowMs < c.getNotBefore().getTime()) return "not-yet-valid";
        if (c.getBasicConstraints() < 0) return "not-ca";
        try {
            c.verify(c.getPublicKey());
        } catch (Exception e) {
            return "bad-signature";
        }
        // Pair match: RSA modulus of key == modulus of cert.
        if (key instanceof java.security.interfaces.RSAPrivateCrtKey
                && c.getPublicKey()
                        instanceof java.security.interfaces.RSAPublicKey) {
            java.math.BigInteger km =
                    ((java.security.interfaces.RSAPrivateCrtKey) key)
                            .getModulus();
            java.math.BigInteger cm =
                    ((java.security.interfaces.RSAPublicKey)
                            c.getPublicKey()).getModulus();
            if (!km.equals(cm)) return "key-mismatch";
        } else {
            return "key-mismatch";
        }
        return "ok";
    }

    /**
     * Honest validation of an Aether protocol + Psiphon shape pair
     * (off/inside/outside/only). Returns "" when the engine can really
     * run it, else a reason code. Reverse (tunnel dialed through
     * Psiphon) refuses plain WireGuard upstream because it needs UDP;
     * MASQUE/gool/mim are carried.
     */
    public static String psiphonShapeIssue(String protocol, String psiphonShape) {
        String proto = protocol == null ? "" : protocol.toLowerCase(Locale.ROOT);
        String shape = psiphonShape == null ? "" : psiphonShape.toLowerCase(Locale.ROOT);
        if (!shape.isEmpty() && !shape.equals("chain") && !shape.equals("reverse")
                && !shape.equals("only") && !shape.equals("inside")
                && !shape.equals("true") && !shape.equals("1")) {
            return "unknown-psiphon-shape";
        }
        if (shape.equals("reverse")
                && (proto.equals("wg") || proto.equals("wireguard")
                    || proto.equals("gool-classic"))) {
            return "psiphon-reverse-needs-masque";
        }
        // "only" is valid with any editor protocol selected: the
        // engine runs Psiphon alone and ignores the tunnel protocol.
        return "";
    }

    /** True only when a Psiphon chain shape is set (chain/reverse/only).
     *  A lone psiphon_mode/region must not silently turn the profile
     *  into an engine profile with no Psiphon shape. */
    public boolean hasPsiphon() {
        String v = paramAny("psiphon", "psiphon_shape").toLowerCase(java.util.Locale.ROOT);
        return v.equals("chain") || v.equals("inside") || v.equals("reverse")
                || v.equals("only") || v.equals("true") || v.equals("1");
    }

    public String psiphonShape() {
        String v = paramAny("psiphon", "psiphon_shape").toLowerCase(java.util.Locale.ROOT);
        if (v.equals("inside") || v.equals("true") || v.equals("1")) return "chain";
        return v;
    }

    /** dialMode as written in the link (oob/ttl/decoy/Decoy222/...), "" if absent.
     *  Preserved + validated, but the stock core has no such sockopt, so it
     *  is never passed to the core or silently ignored at connect time. */
    public String dialMode() { return paramAny("dialMode", "dialmode", "dial_mode",
                "exit_dialmode", "exitDialMode"); }

    public static boolean isKnownDialMode(String v) {
        if (v == null || v.isEmpty()) return true;
        switch (v.toLowerCase(Locale.ROOT)) {
            case "none": case "normal": case "oob": case "ttl":
            case "decoy": case "decoy222": case "mirage": case "snimirage":
                return true;
            default: return false;
        }
    }

    /** Validation codes for an aether profile (empty = well-formed). */
    public List<String> aetherIssues() {
        List<String> out = new ArrayList<>();
        if (!"aether".equals(protocol)) return out;
        String proto = param("protocol").toLowerCase(Locale.ROOT);
        if (proto.isEmpty() && !"only".equals(psiphonShape())) out.add("missing-protocol");
        else if (!proto.isEmpty() && !proto.equals("masque") && !proto.equals("wg") && !proto.equals("wireguard")
                && !proto.equals("gool") && !proto.equals("mim")
                && !proto.equals("gool-classic") && !proto.equals("wiw")) out.add("unknown-protocol");
        if (!AntiDpi.isValidDialMode(dialMode())) out.add("unknown-dialmode");
        String shapeIssue = psiphonShapeIssue(proto, psiphonShape());
        if (!shapeIssue.isEmpty()) out.add(shapeIssue);
        String opener = param("opener").toLowerCase(Locale.ROOT);
        if (!opener.isEmpty() && !opener.equals("auto") && !opener.equals("stun")
                && !opener.equals("quic-v2") && !opener.equals("off")
                && !opener.equals("none")) out.add("unknown-opener");
        return out;
    }

    private static Profile parsePsiphon(String s) {
        UriParts u = splitUri(s);
        if (u == null) return null;
        Profile p = new Profile();
        p.protocol = "psiphon";
        p.rawLink = s;
        p.credential = pctDecode(u.userinfo);
        fillParams(p, u.query);
        if (u.portPresent && (u.port <= 0 || u.port > 65535)) return null;
        p.address = u.host;
        p.port = u.port > 0 ? u.port : 443;
        p.name = u.fragment.isEmpty() ? "Psiphon" : u.fragment;
        p.refreshId();
        return p;
    }

    private static Profile parseAether(String s) {
        UriParts u = splitUri(s);
        if (u == null) return null;
        Profile p = new Profile();
        p.protocol = "aether";
        p.rawLink = s;
        fillParams(p, u.query); // ALL params preserved verbatim
        p.credential = pctDecode(u.userinfo);
        if (u.portPresent && (u.port <= 0 || u.port > 65535)) return null;
        p.address = u.host;
        // No port in the link = scan, not 443 (editor rule).
        p.port = u.port > 0 ? u.port : 0;
        if (p.address.isEmpty()) {
            String endpoint = p.paramAny("endpoint", "server", "host");
            if (!endpoint.isEmpty()) {
                UriParts e = splitUri("aether://x@" + endpoint);
                if (e != null) {
                    p.address = e.host;
                    if (e.port > 0) p.port = e.port;
                }
            }
        }
        p.name = u.fragment.isEmpty()
                ? ("Aether " + p.param("protocol", "?")
                        + (p.address.isEmpty() ? "" : " " + p.address + ":" + p.port))
                : u.fragment;
        p.refreshId();
        return p;
    }

    private static Profile parseMasque(String s) {
        UriParts u = splitUri(s);
        if (u == null || u.host.isEmpty()) return null;
        Profile p = new Profile();
        p.protocol = "masque";
        p.rawLink = s;
        if (u.portPresent && (u.port <= 0 || u.port > 65535)) return null;
        p.address = u.host;
        p.port = u.port > 0 ? u.port : 443;
        fillParams(p, u.query);
        String userinfo = pctDecode(u.userinfo);
        int colon = userinfo.indexOf(':');
        if (colon >= 0) {
            p.credential = userinfo.substring(0, colon); // user
            p.params.put("pass", userinfo.substring(colon + 1));
        } else {
            p.credential = userinfo;
        }
        p.name = u.fragment.isEmpty() ? ("MASQUE " + p.address + ":" + p.port) : u.fragment;
        p.refreshId();
        return p;
    }

    /** Round-trip exporter for aether/psiphon (params preserved, pct-encoded). */
    public String toLink() {
        if (!"aether".equals(protocol) && !"psiphon".equals(protocol)) {
            if (!rawLink.isEmpty()) return rawLink;
            return synthesizeLink();
        }
        StringBuilder sb = new StringBuilder(protocol).append("://");
        if (!credential.isEmpty()) sb.append(pctEncode(credential)).append('@');
        if (!address.isEmpty()) {
            if (address.contains(":") && !address.startsWith("[")) {
                sb.append('[').append(address).append(']');
            } else sb.append(address);
            // Port 0 = scan: omit it, "host:0" would not re-parse.
            if (port > 0) sb.append(':').append(port);
        }
        if (!params.isEmpty()) {
            sb.append('?');
            boolean first = true;
            for (Map.Entry<String, String> e : params.entrySet()) {
                if (isUserAllowInsecureKey(e.getKey())
                        || isUserDnsOutsideKey(e.getKey())
                        || isScanFreshKey(e.getKey())) continue;
                if (!first) sb.append('&');
                first = false;
                sb.append(pctEncode(e.getKey())).append('=').append(pctEncode(e.getValue()));
            }
        }
        if (!name.isEmpty()) sb.append('#').append(pctEncode(name));
        return sb.toString();
    }

    /** Rebuild a shareable URI from fields (manual/JSON profiles
     *  have no rawLink; share/QR must not be empty, v2.35). */
    String synthesizeLink() {
        String scheme;
        switch (protocol) {
            case "vless": case "trojan": case "hysteria2":
            case "tuic": case "anytls": case "shadowtls":
            case "masque": case "wireguard":
                scheme = protocol; break;
            case "shadowsocks": scheme = "ss"; break;
            case "socks": scheme = "socks5"; break;
            case "http":
                scheme = "tls".equals(param("security"))
                        ? "https" : "http"; break;
            case "naive": scheme = "naive+https"; break;
            case "vmess": {
                // Legacy base64-JSON form (re-importable).
                Map<String, Object> m = new LinkedHashMap<>();
                m.put("v", "2"); m.put("ps", name);
                m.put("add", address); m.put("port", String.valueOf(port));
                m.put("id", credential);
                m.put("aid", param("alterId", "0"));
                m.put("scy", param("scy", "auto"));
                m.put("net", param("type", "tcp"));
                m.put("type", param("headerType", "none"));
                m.put("host", param("host"));
                m.put("path", param("path"));
                m.put("tls", "tls".equals(param("security")) ? "tls"
                        : "reality".equals(param("security")) ? "reality" : "");
                m.put("sni", param("sni"));
                m.put("alpn", param("alpn"));
                m.put("fp", param("fp"));
                for (String k : new String[]{"pcs", "ech", "serviceName",
                        "mode", "decoySni", "pbk", "sid", "spx", "pqv",
                        "cipherSuites", "curvePreferences",
                        "sessionResumption", "vcn", "finalMask", "mux",
                        "dialMode", "tcpUserTimeout", "browserDialer",
                        "targetStrategy"}) {
                    if (!param(k).isEmpty()) m.put(k, param(k));
                }
                return "vmess://" + B64.encode(
                        MiniJson.stringify(m).getBytes(StandardCharsets.UTF_8));
            }
            default: return "";
        }
        if (address.isEmpty() || port <= 0) return "";
        StringBuilder sb = new StringBuilder(scheme).append("://");
        if ("shadowsocks".equals(protocol)) {
            String userinfo = param("method") + ":" + credential;
            sb.append(B64.encode(userinfo.getBytes(StandardCharsets.UTF_8))
                    .replace("=", ""));
        } else if (!credential.isEmpty()) {
            sb.append(pctEncode(credential));
            String pass = param("pass");
            if (!pass.isEmpty()) sb.append(':').append(pctEncode(pass));
        }
        if (sb.charAt(sb.length() - 1) != '/') sb.append('@');
        if (address.contains(":") && !address.startsWith("[")) {
            sb.append('[').append(address).append(']');
        } else sb.append(address);
        sb.append(':').append(port);
        StringBuilder q = new StringBuilder();
        for (Map.Entry<String, String> e : params.entrySet()) {
            String k = e.getKey();
            if (isUserAllowInsecureKey(k) || isUserDnsOutsideKey(k)
                    || "pass".equals(k)
                    || "rawConfig".equals(k) || "customKind".equals(k)
                    || "customVariant".equals(k)
                    || "coreMinVersion".equals(k)
                    || ("shadowsocks".equals(protocol)
                        && "method".equals(k))
                    || k.startsWith("detour_")
                    || "detour".equals(k)) continue;
            if (q.length() > 0) q.append('&');
            q.append(pctEncode(k)).append('=').append(pctEncode(e.getValue()));
        }
        if (q.length() > 0) sb.append('?').append(q);
        if (!name.isEmpty()) sb.append('#').append(pctEncode(name));
        return sb.toString();
    }

    /** Link with secrets masked, safe for logs/sharing previews. */
    public String redactedLink() {
        if ("aether".equals(protocol) || "psiphon".equals(protocol)) {
            Profile copy = new Profile();
            copy.protocol = protocol;
            copy.address = address;
            copy.port = port;
            copy.name = name;
            copy.credential = credential.isEmpty() ? "" : "[redacted]";
            for (Map.Entry<String, String> e : params.entrySet()) {
                copy.params.put(e.getKey(), isSecretKey(e.getKey()) ? "[redacted]" : e.getValue());
            }
            return copy.toLink().replace("%5Bredacted%5D", "[redacted]");
        }
        return Health.redact(rawLink);
    }

    static boolean isSecretKey(String k) {
        String x = k.toLowerCase(Locale.ROOT);
        return x.contains("key") || x.contains("pass") || x.contains("secret")
                || x.contains("token") || x.contains("auth")
                || x.contains("credential") || x.equals("psk");
    }

    static String pctEncode(String s) {
        StringBuilder sb = new StringBuilder();
        for (byte b : s.getBytes(StandardCharsets.UTF_8)) {
            int c = b & 0xff;
            if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
                    || c == '-' || c == '.' || c == '_' || c == '~') {
                sb.append((char) c);
            } else {
                sb.append(String.format("%%%02X", c));
            }
        }
        return sb.toString();
    }

    // ---------------------------------------------------------------- import

    /**
     * Import arbitrary pasted text: a WireGuard .conf, or whitespace/newline
     * separated share links. Unknown lines are skipped, never guessed.
     */
    /** Hard parse caps: a hostile/huge paste or subscription
     *  body must not OOM the UI thread before Store caps apply
     *  (audit v2.33). Store MAX_PROFILES is 2000. */
    public static final int MAX_PARSE_PROFILES = 2000;
    public static final int MAX_IMPORT_CHARS = 4 * 1024 * 1024;

    public static final class ImportResult {
        public final List<Profile> profiles = new ArrayList<>();
        /** Parse caps cut the input: absent profiles may exist
         *  beyond the cut, so a merge must not delete them. */
        public boolean truncated = false;
    }

    public static List<Profile> parseImport(String text) {
        return parseImportResult(text).profiles;
    }

    public static ImportResult parseImportResult(String text) {
        ImportResult res = new ImportResult();
        List<Profile> out = res.profiles;
        if (text == null) return res;
        if (text.length() > MAX_IMPORT_CHARS) {
            res.truncated = true;
            return res;
        }
        String t = text.replace("\uFEFF", "").trim();
        if (t.startsWith("{") || t.startsWith("[")) {
            List<Profile> json = parseJsonImport(t);
            if (!json.isEmpty()) { out.addAll(json); return res; }
        }
        if (t.toLowerCase(Locale.ROOT).contains("[interface]")
                && t.toLowerCase(Locale.ROOT).contains("[peer]")) {
            Profile p = parseWireGuardConf(t, "");
            if (p != null) {
                if (p.stripUserDnsOutside()) p.refreshId();
                out.add(p);
            }
            // Mixed paste: share links alongside the WG conf
            // are parsed too, not discarded (audit v2.51).
            ImportResult manyWg = parseManyResult(t);
            for (Profile q : manyWg.profiles) {
                boolean dup = false;
                for (Profile have : out) {
                    if (have.id.equals(q.id)) { dup = true; break; }
                }
                if (!dup) out.add(q);
            }
            if (manyWg.truncated) res.truncated = true;
            return res;
        }
        ImportResult many = parseManyResult(t);
        if (!many.profiles.isEmpty()) return many;
        // Pasted/QR/clipboard base64 subscription body decodes the
        // same way a fetched one does (audit v2.30).
        String decoded = decodeSubscription(t);
        if (!decoded.equals(t)) return parseManyResult(decoded);
        return many;
    }

    // ---------------------------------------------------------- JSON import

    /**
     * Result of a JSON import (row 36): imported profiles plus an
     * honest count of what was rejected and why, so the UI can tell
     * the user instead of silently dropping outbounds.
     */
    public static final class ImportReport {
        public final List<Profile> profiles = new ArrayList<>();
        /** direct/block/dns/freedom/blackhole/loopback/selector/urltest. */
        public int rejectedDangerous = 0;
        /** Unknown or fork-only types the bundled cores cannot run. */
        public int rejectedUnsupported = 0;
        /** Known type but missing/invalid connection fields. */
        public int rejectedInvalid = 0;
        public final List<String> rejectedTypes = new ArrayList<>();
    }

    private static boolean isDangerousOutbound(String type) {
        switch (type) {
            case "direct": case "block": case "dns": case "freedom":
            case "blackhole": case "loopback": case "selector":
            case "urltest":
                return true;
            default:
                return false;
        }
    }

    private static boolean isKnownOutbound(String type) {
        switch (type) {
            case "vless": case "vmess": case "trojan": case "shadowsocks":
            case "socks": case "http": case "hysteria2": case "hysteria":
            case "wireguard": case "tuic": case "naive": case "anytls": case "masque":
            case "shadowtls":
                return true;
            default:
                return false;
        }
    }

    /**
     * Import a sing-box or Xray JSON config (row 36). Only real proxy
     * outbounds become profiles; structural/dangerous outbounds
     * (direct/block/dns/freedom/blackhole/loopback/selector/urltest)
     * are rejected and counted, never turned into connectable
     * profiles. Unknown/fork-only types are rejected as unsupported,
     * never guessed. Accepts a full config ({outbounds:[...]}), a
     * sing-box config with wireguard endpoints, a bare outbound
     * object, or a JSON array of outbounds.
     */
    @SuppressWarnings("unchecked")
    public static ImportReport parseJsonImportReport(String text) {
        ImportReport report = new ImportReport();
        if (text != null && text.length() > MAX_IMPORT_CHARS) return report;
        if (text != null) text = text.replace("\uFEFF", "");
        Object parsed;
        try { parsed = MiniJson.parse(text); }
        catch (Exception e) { return report; }
        // Full Xray configs (Serverless / MITM-DomainFronting style:
        // inbounds+outbounds+routing, freedom/dns outbounds) become
        // custom profiles run as-is with our TUN inbound added.
        List<Map<String, Object>> fullConfigs = new ArrayList<>();
        if (parsed instanceof Map
                && ((Map<?, ?>) parsed).containsKey("inbounds")
                && ((Map<?, ?>) parsed).containsKey("outbounds")) {
            fullConfigs.add((Map<String, Object>) parsed);
        } else if (parsed instanceof List) {
            for (Object o : (List<Object>) parsed) {
                if (o instanceof Map
                        && ((Map<?, ?>) o).containsKey("inbounds")
                        && ((Map<?, ?>) o).containsKey("outbounds")) {
                    if (fullConfigs.size() >= MAX_PARSE_PROFILES) {
                        report.rejectedInvalid++;
                        continue;
                    }
                    fullConfigs.add((Map<String, Object>) o);
                }
            }
        }
        if (!fullConfigs.isEmpty()) {
            for (Map<String, Object> cfg : fullConfigs) {
                if (report.profiles.size() >= MAX_PARSE_PROFILES) {
                    report.rejectedInvalid++;
                    continue;
                }
                Profile cp = new Profile();
                cp.protocol = "custom";
                String nm = MiniJson.str(cfg, "remarks", "");
                if (nm.isEmpty()) nm = MiniJson.str(cfg, "name", "");
                cp.name = nm.isEmpty() ? "Custom config" : nm;
                cp.address = "";
                cp.port = 0;
                // No donation content in the app: strip credit blocks
                // shipped inside upstream full configs.
                cfg.remove("__Credits__");
                String raw = MiniJson.stringify(cfg);
                if (raw.length() > 1048576) {
                    // Decode cap: importing it would lose rawConfig
                    // after restart (audit v2.35).
                    report.rejectedInvalid++;
                    continue;
                }
                cp.params.put("rawConfig", raw);
                // MITM-DomainFronting / Serverless-for-Iran detection
                // (official patterniha subscriptions): drives the
                // certificate check, port/IPv6/DNS guidance and the
                // "ping is not a criterion" rule.
                String lowerName = cp.name.toLowerCase(Locale.ROOT);
                if (raw.contains("mycert.crt") && raw.contains("mycert.key")) {
                    cp.params.put("customKind", "mitm");
                } else if (lowerName.contains("serverless") && raw.contains("10808")) {
                    cp.params.put("customKind", "serverless");
                }
                for (String variant : new String[]{"fragA", "fragB", "oob"}) {
                    if (cp.name.contains(variant)) {
                        cp.params.put("customVariant", variant);
                    }
                }
                Object ver = cfg.get("version");
                if (ver instanceof Map) {
                    String min = MiniJson.str((Map<String, Object>) ver, "min", "");
                    if (!min.isEmpty()) cp.params.put("coreMinVersion", min);
                }
                cp.rawLink = "";
                cp.stripUserAllowInsecure();
                cp.stripUserDnsOutside();
                cp.refreshId();
                report.profiles.add(cp);
            }
            return report;
        }
        List<Map<String, Object>> outbounds = new ArrayList<>();
        if (parsed instanceof List) {
            for (Object o : (List<Object>) parsed) {
                if (o instanceof Map) outbounds.add((Map<String, Object>) o);
            }
        } else if (parsed instanceof Map) {
            Map<String, Object> root = (Map<String, Object>) parsed;
            Object obs = root.get("outbounds");
            if (obs instanceof List) {
                for (Object o : (List<Object>) obs) {
                    if (o instanceof Map) outbounds.add((Map<String, Object>) o);
                }
            }
            Object endpoints = root.get("endpoints");
            if (endpoints instanceof List) {
                for (Object o : (List<Object>) endpoints) {
                    if (o instanceof Map) outbounds.add((Map<String, Object>) o);
                }
            }
            if (outbounds.isEmpty()
                    && (root.containsKey("type") || root.containsKey("protocol"))) {
                outbounds.add(root);
            }
        }
        if (outbounds.size() > 10000) {
            report.rejectedInvalid += outbounds.size() - 10000;
            outbounds = new ArrayList<>(outbounds.subList(0, 10000));
        }
        Map<String, Map<String, Object>> byTag = new LinkedHashMap<>();
        for (Map<String, Object> m : outbounds) {
            String tag = MiniJson.str(m, "tag", "");
            if (!tag.isEmpty()) byTag.put(tag, m);
        }
        // Tags referenced as detour/dialerProxy are chain hops, not
        // standalone stations (ShadowTLS detour already behaved so);
        // they are folded into their main profile instead of being
        // listed twice.
        java.util.Set<String> detourTags = new java.util.HashSet<>();
        for (Map<String, Object> m : outbounds) {
            String detour = MiniJson.str(m, "detour", "");
            if (!detour.isEmpty()) detourTags.add(detour);
            Map<String, Object> stream = asMap(m.get("streamSettings"));
            if (stream != null) {
                Map<String, Object> sockopt = asMap(stream.get("sockopt"));
                if (sockopt != null) {
                    String dialer = MiniJson.str(sockopt, "dialerProxy", "");
                    if (!dialer.isEmpty()) detourTags.add(dialer);
                }
            }
        }
        for (Map<String, Object> m : outbounds) {
            if (report.profiles.size() >= MAX_PARSE_PROFILES) {
                report.rejectedInvalid++;
                continue;
            }
            String type = m.containsKey("type")
                    ? MiniJson.str(m, "type", "").toLowerCase(Locale.ROOT)
                    : MiniJson.str(m, "protocol", "").toLowerCase(Locale.ROOT);
            String tag = MiniJson.str(m, "tag", "");
            if (detourTags.contains(tag) && !tag.isEmpty()) continue;
            if (isDangerousOutbound(type)) {
                report.rejectedDangerous++;
                if (report.rejectedTypes.size() < 100) report.rejectedTypes.add(type);
                continue;
            }
            if (!isKnownOutbound(type)
                    || ("hysteria".equals(type) && m.containsKey("type"))) {
                // sing-box "hysteria" is v1, which no bundled core runs;
                // Xray "hysteria" with version 2 is Hysteria2.
                report.rejectedUnsupported++;
                if (report.rejectedTypes.size() < 100) report.rejectedTypes.add(type.isEmpty() ? "?" : type);
                continue;
            }
            Profile p = m.containsKey("type")
                    ? fromSingBoxOutbound(m, byTag)
                    : fromXrayOutbound(m, byTag);
            if (p == null) {
                report.rejectedInvalid++;
                if (report.rejectedTypes.size() < 100) report.rejectedTypes.add(type);
            } else {
                boolean stripped = p.stripUserAllowInsecure();
                stripped |= p.stripUserDnsOutside();
                if (stripped) p.refreshId();
                report.profiles.add(p);
            }
        }
        return report;
    }

    public static List<Profile> parseJsonImport(String text) {
        return parseJsonImportReport(text).profiles;
    }

    /**
     * Fold a detour/dialerProxy hop into the main profile as
     * detour_* params (consumed by XrayConfig/SingBoxEngine chain
     * generation). Only hops this app can really dial are folded;
     * anything else leaves the profile without a chain rather than
     * inventing one.
     */
    private static final ThreadLocal<Integer> DETOUR_DEPTH =
            ThreadLocal.withInitial(() -> 0);
    private static void putDetourParams(Profile p, Map<String, Object> hop,
                                        Map<String, Map<String, Object>> byTag) {
        if (p == null) return;
        // Missing hop tag / too-deep chain must never silently
        // dial direct (audit v2.31): mark broken explicitly.
        if (hop == null || DETOUR_DEPTH.get() >= 4) {
            p.params.put("detour_broken", "1");
            p.refreshId();
            return;
        }
        DETOUR_DEPTH.set(DETOUR_DEPTH.get() + 1);
        try {
            putDetourParamsInner(p, hop, byTag);
        } finally {
            DETOUR_DEPTH.set(DETOUR_DEPTH.get() - 1);
        }
    }
    private static void putDetourParamsInner(Profile p, Map<String, Object> hop,
                                        Map<String, Map<String, Object>> byTag) {
        Profile hp = hop.containsKey("type")
                ? fromSingBoxOutbound(hop, byTag)
                : fromXrayOutbound(hop, byTag);
        // A hop that is only insecure-without-consent is folded
        // anyway: consent is a connect-time user decision, not an
        // import-time permanent break (audit v2.30). detourProfile()
        // re-checks connectability with the consent applied.
        boolean hopOk = hp != null && (hp.isConnectable()
                || "unsupported:insecure".equals(hp.connectability())
                || "unsupported:hy2-pin-required"
                        .equals(hp.connectability()));
        // A broken/unsafe hop must never silently dial direct
        // (audit v2.26): mark the profile unsupported instead.
        if (!hopOk
                || !hp.param("detour_protocol").isEmpty()
                || !hp.param("detour_broken").isEmpty()) {
            p.params.put("detour_broken", "1");
            p.refreshId();
            return;
        }
        // A hop that itself needs a sing-box/Aether engine cannot be a
        // dialerProxy inside Xray; keep only Xray-dialable hops here.
        switch (hp.protocol) {
            case "vless": case "vmess": case "trojan": case "shadowsocks":
            case "socks": case "http": case "hysteria2": case "wireguard":
            case "masque":
                break;
            default:
                p.params.put("detour_broken", "1");
                p.refreshId();
                return;
        }
        p.params.put("detour_protocol", hp.protocol);
        p.params.put("detour_address", hp.address);
        p.params.put("detour_port", String.valueOf(hp.port));
        p.params.put("detour_credential", hp.credential);
        for (Map.Entry<String, String> e : hp.params.entrySet()) {
            p.params.put("detour_param_" + e.getKey(), e.getValue());
        }
        p.refreshId();
    }

    /** Rebuild the detour hop profile stored by putDetourParams, or null. */
    public Profile detourProfile() {
        String proto = param("detour_protocol");
        if (proto.isEmpty()) return null;
        Profile hp = new Profile();
        hp.protocol = proto;
        hp.address = param("detour_address");
        hp.port = parseInt(param("detour_port"));
        hp.credential = param("detour_credential");
        hp.name = "detour";
        for (Map.Entry<String, String> e : params.entrySet()) {
            if (e.getKey().startsWith("detour_param_")) {
                hp.params.put(e.getKey().substring("detour_param_".length()),
                        e.getValue());
            }
        }
        hp.stripUserAllowInsecure();
        // Global user consent covers the hop too (audit v2.27);
        // a valid pin on the hop still wins.
        if (userAllowInsecure() && !hp.hasValidPin())
            hp.params.put("user_allow_insecure", "1");
        hp.refreshId();
        // A hop with no usable endpoint is not connectable, whatever
        // its protocol branch says (audit v2.23).
        boolean endpointOk = "custom".equals(hp.protocol)
                || "aether".equals(hp.protocol)
                || "psiphon".equals(hp.protocol)
                || (!hp.address.trim().isEmpty()
                    && hp.port >= 1 && hp.port <= 65535);
        return endpointOk && hp.isConnectable() ? hp : null;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> asMap(Object o) {
        return o instanceof Map ? (Map<String, Object>) o : null;
    }

    @SuppressWarnings("unchecked")
    private static List<Object> asList(Object o) {
        return o instanceof List ? (List<Object>) o : null;
    }

    private static Profile jsonBase(String proto, Map<String, Object> m,
                                    String server, long port, String name) {
        if (server == null || server.isEmpty() || port <= 0 || port > 65535) return null;
        Profile p = new Profile();
        p.protocol = proto;
        p.address = server;
        p.port = (int) port;
        p.name = name == null || name.isEmpty() ? (proto + " " + server + ":" + port) : name;
        p.rawLink = "";
        return p;
    }

    private static void putTlsParams(Profile p, Map<String, Object> tls) {
        if (tls == null) return;
        if (!MiniJson.bool(tls, "enabled", true)) return;
        putIf(p, "security", "tls");
        putIf(p, "sni", MiniJson.str(tls, "server_name", ""));
        List<Object> alpn = asList(tls.get("alpn"));
        if (alpn != null && !alpn.isEmpty()) {
            StringBuilder sb = new StringBuilder();
            for (Object a : alpn) {
                if (sb.length() > 0) sb.append(',');
                sb.append(String.valueOf(a));
            }
            p.params.put("alpn", sb.toString());
        }
        if (MiniJson.bool(tls, "insecure", false)
                || MiniJson.bool(tls, "allowInsecure", false)
                || MiniJson.bool(tls, "allow_insecure", false)
                || MiniJson.bool(tls, "skipCertVerify", false)
                || MiniJson.bool(tls, "skip_cert_verify", false))
            p.params.put("insecure", "1");
        if (MiniJson.bool(tls, "disable_sni", false))
            p.params.put("disable_sni", "1");
        Map<String, Object> ech = asMap(tls.get("ech"));
        if (ech != null && MiniJson.bool(ech, "enabled", false)) {
            List<Object> echCfg = asList(ech.get("config"));
            if (echCfg != null && !echCfg.isEmpty()) {
                putIf(p, "ech", String.valueOf(echCfg.get(0)));
            }
        }
        Map<String, Object> reality = asMap(tls.get("reality"));
        if (reality != null && MiniJson.bool(reality, "enabled", false)) {
            p.params.put("security", "reality");
            putIf(p, "pbk", MiniJson.str(reality, "public_key", ""));
            putIf(p, "sid", MiniJson.str(reality, "short_id", ""));
        }
        // sing-box pin must survive import (audit v2.30): dropping
        // it left insecure to win with user consent.
        Object pinList = tls.get("certificate_public_key_sha256");
        if (pinList instanceof List && !((List<Object>) pinList).isEmpty()) {
            String pin = String.valueOf(((List<Object>) pinList).get(0));
            if (validPin(pin)) putIf(p, "spkiSHA256", pin.trim());
        } else if (pinList instanceof String
                && validPin((String) pinList)) {
            putIf(p, "spkiSHA256", ((String) pinList).trim());
        }
        Map<String, Object> utls = asMap(tls.get("utls"));
        if (utls != null) putIf(p, "fp", MiniJson.str(utls, "fingerprint", ""));
    }

    private static String joinList(List<Object> items) {
        StringBuilder sb = new StringBuilder();
        for (Object a : items) {
            if (sb.length() > 0) sb.append(',');
            sb.append(String.valueOf(a));
        }
        return sb.toString();
    }

    private static Profile fromSingBoxOutbound(Map<String, Object> m,
                                               Map<String, Map<String, Object>> byTag) {
        String type = MiniJson.str(m, "type", "").toLowerCase(Locale.ROOT);
        String tag = MiniJson.str(m, "tag", "");
        switch (type) {
            case "direct": case "block": case "dns":
            case "selector": case "urltest": case "ssh":
                return null; // structural / not a user proxy profile here
            default: break;
        }
        Profile p;
        if ("wireguard".equals(type) && MiniJson.str(m, "server", "").isEmpty()) {
            // sing-box endpoint shape: peers[0] carries address/port/key.
            List<Object> peers = asList(m.get("peers"));
            Map<String, Object> peer = peers == null || peers.isEmpty()
                    ? null : asMap(peers.get(0));
            if (peer == null) return null;
            p = jsonBase(type, m, MiniJson.str(peer, "address", ""),
                    MiniJson.lng(peer, "port", -1), tag);
            if (p == null) return null;
            putIf(p, "publicKey", MiniJson.str(peer, "public_key", ""));
            putIf(p, "presharedKey", MiniJson.str(peer, "pre_shared_key", ""));
            List<Object> allowed = asList(peer.get("allowed_ips"));
            if (allowed != null && !allowed.isEmpty()) {
                p.params.put("allowedIPs", joinList(allowed));
            }
            List<Object> reserved = asList(peer.get("reserved"));
            if (reserved != null && reserved.size() == 3) {
                p.params.put("reserved", joinList(reserved));
            }
            List<Object> addr = asList(m.get("address"));
            if (addr != null && !addr.isEmpty()) {
                p.params.put("address", joinList(addr));
            }
            long mtu = MiniJson.lng(m, "mtu", 0);
            if (mtu > 0) p.params.put("mtu", String.valueOf(mtu));
        } else {
            p = jsonBase(type, m, MiniJson.str(m, "server", ""),
                    MiniJson.lng(m, "server_port", -1), tag);
            if (p == null) return null;
        }
        switch (type) {
            case "tuic":
                p.credential = MiniJson.str(m, "uuid", "");
                putIf(p, "password", MiniJson.str(m, "password", ""));
                putIf(p, "congestion_control", MiniJson.str(m, "congestion_control", ""));
                putIf(p, "udp_relay_mode", MiniJson.str(m, "udp_relay_mode", ""));
                if (MiniJson.bool(m, "zero_rtt_handshake", false))
                    p.params.put("zero_rtt_handshake", "1");
                if (MiniJson.bool(m, "udp_over_stream", false))
                    p.params.put("udp_over_stream", "1");
                putIf(p, "heartbeat", MiniJson.str(m, "heartbeat", ""));
                break;
            case "naive": {
                String user = MiniJson.str(m, "username", "");
                String pass = MiniJson.str(m, "password", "");
                p.credential = user.isEmpty() ? pass : user + ":" + pass;
                putIf(p, "username", user);
                putIf(p, "password", pass);
                if (MiniJson.bool(m, "quic", false)) p.params.put("quic", "1");
                putIf(p, "quic_congestion_control",
                        MiniJson.str(m, "quic_congestion_control", ""));
                if (MiniJson.bool(m, "insecure_concurrency", false))
                    p.params.put("insecure_concurrency", "1");
                break;
            }
            case "anytls":
                p.credential = MiniJson.str(m, "password", "");
                putIf(p, "idle_session_check_interval",
                        MiniJson.str(m, "idle_session_check_interval", ""));
                putIf(p, "idle_session_timeout",
                        MiniJson.str(m, "idle_session_timeout", ""));
                long minIdle = MiniJson.lng(m, "min_idle_session", 0);
                if (minIdle > 0) p.params.put("min_idle_session", String.valueOf(minIdle));
                break;
            case "shadowtls": {
                p.credential = MiniJson.str(m, "password", "");
                long version = MiniJson.lng(m, "version", 3);
                p.params.put("version", String.valueOf(version));
                String detour = MiniJson.str(m, "detour", "");
                Map<String, Object> ss = byTag.get(detour);
                if (ss != null && "shadowsocks".equals(
                        MiniJson.str(ss, "type", "").toLowerCase(Locale.ROOT))) {
                    putIf(p, "ss_method", MiniJson.str(ss, "method", ""));
                    putIf(p, "ss_password", MiniJson.str(ss, "password", ""));
                    putIf(p, "ss_server", MiniJson.str(ss, "server", ""));
                    long ssPort = MiniJson.lng(ss, "server_port", 0);
                    if (ssPort > 0) p.params.put("ss_port", String.valueOf(ssPort));
                }
                break;
            }
            case "vless": case "vmess":
                p.credential = MiniJson.str(m, "uuid", "");
                putIf(p, "flow", MiniJson.str(m, "flow", ""));
                putIf(p, "encryption", MiniJson.str(m, "encryption", ""));
                break;
            case "trojan": case "hysteria2":
                p.credential = MiniJson.str(m, "password", "");
                if ("hysteria2".equals(type)) {
                    Map<String, Object> obfs = asMap(m.get("obfs"));
                    if (obfs != null) {
                        putIf(p, "obfs", MiniJson.str(obfs, "type", ""));
                        putIf(p, "obfs-password", MiniJson.str(obfs, "password", ""));
                    }
                    List<Object> serverPorts = asList(m.get("server_ports"));
                    if (serverPorts != null && !serverPorts.isEmpty()) {
                        p.params.put("mport", joinList(serverPorts));
                    }
                    putIf(p, "hopInterval", MiniJson.str(m, "hop_interval", ""));
                    long up = MiniJson.lng(m, "up_mbps", 0);
                    if (up > 0) p.params.put("upmbps", String.valueOf(up));
                    long down = MiniJson.lng(m, "down_mbps", 0);
                    if (down > 0) p.params.put("downmbps", String.valueOf(down));
                    putIf(p, "network", MiniJson.str(m, "network", ""));
                }
                break;
            case "shadowsocks":
                p.credential = MiniJson.str(m, "password", "");
                putIf(p, "method", MiniJson.str(m, "method", ""));
                putIf(p, "plugin", MiniJson.str(m, "plugin", ""));
                putIf(p, "plugin-opts", MiniJson.str(m, "plugin_opts", ""));
                if (MiniJson.bool(m, "udp_over_tcp", false))
                    p.params.put("udp-over-tcp", "1");
                break;
            case "socks": case "http": {
                String user = MiniJson.str(m, "username", "");
                String pass = MiniJson.str(m, "password", "");
                p.credential = user;
                putIf(p, "pass", pass);
                if ("http".equals(type) && asMap(m.get("tls")) != null) {
                    p.params.put("security", "tls");
                }
                break;
            }
            case "wireguard":
                p.credential = MiniJson.str(m, "private_key", "");
                putIf(p, "publicKey", MiniJson.str(m, "peer_public_key", ""));
                List<Object> local = asList(m.get("local_address"));
                if (local != null && !local.isEmpty()) {
                    StringBuilder sb = new StringBuilder();
                    for (Object a : local) {
                        if (sb.length() > 0) sb.append(',');
                        sb.append(String.valueOf(a));
                    }
                    p.params.put("address", sb.toString());
                }
                break;
            default:
                return null; // unknown / fork-only type: never guessed
        }
        putTlsParams(p, asMap(m.get("tls")));
        Map<String, Object> transport = asMap(m.get("transport"));
        if (transport != null) {
            putIf(p, "type", MiniJson.str(transport, "type", ""));
            putIf(p, "path", MiniJson.str(transport, "path", ""));
            Object hostObj = transport.get("host");
            if (hostObj instanceof List) {
                List<Object> hosts = asList(hostObj);
                if (hosts != null && !hosts.isEmpty()) {
                    p.params.put("host", String.valueOf(hosts.get(0)));
                }
            } else {
                putIf(p, "host", MiniJson.str(transport, "host", ""));
            }
            putIf(p, "serviceName", MiniJson.str(transport, "service_name", ""));
            Map<String, Object> headers = asMap(transport.get("headers"));
            if (headers != null && p.param("host").isEmpty()) {
                Object h = headers.get("Host");
                if (h instanceof List) {
                    List<Object> hl = asList(h);
                    if (hl != null && !hl.isEmpty()) {
                        p.params.put("host", String.valueOf(hl.get(0)));
                    }
                } else if (h != null) {
                    p.params.put("host", String.valueOf(h));
                }
            }
        }
        if (p.credential.isEmpty() && !"socks".equals(type) && !"http".equals(type)
                && !"naive".equals(type)) return null;
        p.refreshId();
        // Generic detour chain (ShadowTLS keeps its ss_* detour above).
        if (!"shadowtls".equals(type)) {
            String detour = MiniJson.str(m, "detour", "");
            if (!detour.isEmpty()) putDetourParams(p, byTag.get(detour), byTag);
        }
        return p;
    }

    private static Profile fromXrayOutbound(Map<String, Object> m,
                                            Map<String, Map<String, Object>> byTag) {
        String proto = MiniJson.str(m, "protocol", "").toLowerCase(Locale.ROOT);
        switch (proto) {
            case "freedom": case "blackhole": case "dns": case "loopback":
                return null; // dangerous/structural, never a profile
            default: break;
        }
        Map<String, Object> settings = asMap(m.get("settings"));
        if (settings == null) return null;
        String tag = MiniJson.str(m, "tag", "");
        Profile p = null;
        List<Object> vnext = asList(settings.get("vnext"));
        List<Object> servers = asList(settings.get("servers"));
        if ("hysteria".equals(proto)) {
            // Xray hysteria outbound, version 2 only (v1 not offered).
            long version = MiniJson.lng(settings, "version", 2);
            if (version != 2) return null;
            p = jsonBase("hysteria2", m, MiniJson.str(settings, "address", ""),
                    MiniJson.lng(settings, "port", -1), tag);
            if (p == null) return null;
            Map<String, Object> stream0 = asMap(m.get("streamSettings"));
            Map<String, Object> hy = stream0 == null ? null
                    : asMap(stream0.get("hysteriaSettings"));
            if (hy != null) p.credential = MiniJson.str(hy, "auth", "");
            if (p.credential.isEmpty()) {
                p.credential = MiniJson.str(settings, "auth", "");
            }
        } else if (("vless".equals(proto) || "vmess".equals(proto))
                && vnext != null && !vnext.isEmpty()) {
            Map<String, Object> v = asMap(vnext.get(0));
            if (v == null) return null;
            p = jsonBase(proto, m, MiniJson.str(v, "address", ""),
                    MiniJson.lng(v, "port", -1), tag);
            if (p == null) return null;
            List<Object> users = asList(v.get("users"));
            if (users != null && !users.isEmpty()) {
                Map<String, Object> u = asMap(users.get(0));
                if (u != null) {
                    p.credential = MiniJson.str(u, "id", "");
                    putIf(p, "flow", MiniJson.str(u, "flow", ""));
                    putIf(p, "encryption", MiniJson.str(u, "encryption", ""));
                    putIf(p, "scy", MiniJson.str(u, "security", ""));
                    long alterId = MiniJson.lng(u, "alterId", 0);
                    if (alterId > 0) p.params.put("aid", String.valueOf(alterId));
                }
            }
        } else if (servers != null && !servers.isEmpty()) {
            Map<String, Object> sv = asMap(servers.get(0));
            if (sv == null) return null;
            p = jsonBase(proto, m, MiniJson.str(sv, "address", ""),
                    MiniJson.lng(sv, "port", -1), tag);
            if (p == null) return null;
            p.credential = MiniJson.str(sv, "password", "");
            putIf(p, "method", MiniJson.str(sv, "method", ""));
            if (MiniJson.bool(sv, "uot", false)) {
                p.params.put("udp-over-tcp", "1");
            }
            List<Object> users = asList(sv.get("users"));
            if (users != null && !users.isEmpty()) {
                Map<String, Object> u = asMap(users.get(0));
                if (u != null) {
                    p.credential = MiniJson.str(u, "user", p.credential);
                    putIf(p, "pass", MiniJson.str(u, "pass", ""));
                }
            }
        } else if ("wireguard".equals(proto)) {
            List<Object> peers = asList(settings.get("peers"));
            if (peers == null || peers.isEmpty()) return null;
            Map<String, Object> peer = asMap(peers.get(0));
            if (peer == null) return null;
            String endpoint = MiniJson.str(peer, "endpoint", "");
            String host = endpoint;
            int port = -1;
            int colon = endpoint.lastIndexOf(':');
            if (colon > 0 && !endpoint.endsWith("]")) {
                host = endpoint.substring(0, colon);
                port = parseInt(endpoint.substring(colon + 1));
                if (port <= 0) port = -1;
            }
            if (host.startsWith("[") && host.endsWith("]")) {
                host = host.substring(1, host.length() - 1);
            }
            p = jsonBase(proto, m, host, port, tag);
            if (p == null) return null;
            putIf(p, "publicKey", MiniJson.str(peer, "publicKey", ""));
            putIf(p, "presharedKey", MiniJson.str(peer, "preSharedKey", ""));
            long keepalive = MiniJson.lng(peer, "keepAlive", 0);
            if (keepalive > 0) p.params.put("keepalive", String.valueOf(keepalive));
            List<Object> allowed = asList(peer.get("allowedIPs"));
            if (allowed != null && !allowed.isEmpty()) {
                p.params.put("allowedIPs", joinList(allowed));
            }
            p.credential = MiniJson.str(settings, "secretKey", "");
            List<Object> addr = asList(settings.get("address"));
            if (addr != null && !addr.isEmpty()) {
                p.params.put("address", joinList(addr));
            }
            long mtu = MiniJson.lng(settings, "mtu", 0);
            if (mtu > 0) p.params.put("mtu", String.valueOf(mtu));
            List<Object> reserved = asList(settings.get("reserved"));
            if (reserved != null && reserved.size() == 3) {
                p.params.put("reserved", joinList(reserved));
            }
            List<Object> remoteDns = asList(settings.get("remoteDNS"));
            if (remoteDns != null && !remoteDns.isEmpty()) {
                p.params.put("dns", joinList(remoteDns));
            }
        } else if (!MiniJson.str(settings, "address", "").isEmpty()) {
            // Flat settings shape of the current core line:
            // address/port beside id/password/method/user/pass.
            p = jsonBase(proto, m, MiniJson.str(settings, "address", ""),
                    MiniJson.lng(settings, "port", -1), tag);
            if (p == null) return null;
            switch (proto) {
                case "vless": case "vmess":
                    p.credential = MiniJson.str(settings, "id", "");
                    putIf(p, "flow", MiniJson.str(settings, "flow", ""));
                    putIf(p, "encryption", MiniJson.str(settings, "encryption", ""));
                    putIf(p, "scy", MiniJson.str(settings, "security", ""));
                    break;
                case "trojan": case "shadowsocks":
                    p.credential = MiniJson.str(settings, "password", "");
                    putIf(p, "method", MiniJson.str(settings, "method", ""));
                    if (MiniJson.bool(settings, "uot", false)) {
                        p.params.put("udp-over-tcp", "1");
                    }
                    break;
                case "socks": case "http":
                    p.credential = MiniJson.str(settings, "user", "");
                    putIf(p, "pass", MiniJson.str(settings, "pass", ""));
                    break;
                default:
                    return null;
            }
        }
        if (p == null) return null;
        Map<String, Object> stream = asMap(m.get("streamSettings"));
        if (stream != null) {
            String network = MiniJson.str(stream, "network", "");
            if (!network.isEmpty() && !"hysteria".equals(network)) {
                p.params.put("type", network);
            }
            String security = MiniJson.str(stream, "security", "");
            if (!security.isEmpty() && !"none".equals(security)) {
                p.params.put("security", security);
            }
            Map<String, Object> tls = asMap(stream.get("tlsSettings"));
            if (tls != null) {
                putIf(p, "sni", MiniJson.str(tls, "serverName", ""));
                List<Object> alpn = asList(tls.get("alpn"));
                if (alpn != null && !alpn.isEmpty()) {
                    p.params.put("alpn", joinList(alpn));
                }
                if (MiniJson.bool(tls, "allowInsecure", false)
                        || MiniJson.bool(tls, "insecure", false)
                        || MiniJson.bool(tls, "skipCertVerify", false)
                        || MiniJson.bool(tls, "skip-cert-verify", false)) {
                    p.params.put("insecure", "1");
                }
                putIf(p, "fp", MiniJson.str(tls, "fingerprint", ""));
                putIf(p, "pcs", MiniJson.str(tls, "pinnedPeerCertSha256", ""));
                putIf(p, "vcn", MiniJson.str(tls, "verifyPeerCertByName", ""));
                putIf(p, "ech", MiniJson.str(tls, "echConfigList", ""));
            }
            Map<String, Object> reality = asMap(stream.get("realitySettings"));
            if (reality != null) {
                // Own builder writes "password"; accept both so a
                // re-imported config keeps its Reality key (v2.30).
                putIf(p, "pbk", MiniJson.str(reality, "publicKey", ""));
                if (p.param("pbk").isEmpty())
                    putIf(p, "pbk", MiniJson.str(reality, "password", ""));
                putIf(p, "sid", MiniJson.str(reality, "shortId", ""));
                putIf(p, "sni", MiniJson.str(reality, "serverName", ""));
                putIf(p, "fp", MiniJson.str(reality, "fingerprint", ""));
                putIf(p, "spx", MiniJson.str(reality, "spiderX", ""));
                putIf(p, "pqv", MiniJson.str(reality, "mldsa65Verify", ""));
            }
            Map<String, Object> ws = asMap(stream.get("wsSettings"));
            if (ws != null) {
                putIf(p, "path", MiniJson.str(ws, "path", ""));
                Map<String, Object> headers = asMap(ws.get("headers"));
                if (headers != null) putIf(p, "host", MiniJson.str(headers, "Host", ""));
            }
            Map<String, Object> xhttp = asMap(stream.get("xhttpSettings"));
            if (xhttp != null) {
                putIf(p, "path", MiniJson.str(xhttp, "path", ""));
                putIf(p, "host", MiniJson.str(xhttp, "host", ""));
                putIf(p, "mode", MiniJson.str(xhttp, "mode", ""));
            }
            Map<String, Object> grpc = asMap(stream.get("grpcSettings"));
            if (grpc != null) {
                putIf(p, "serviceName", MiniJson.str(grpc, "serviceName", ""));
                putIf(p, "authority", MiniJson.str(grpc, "authority", ""));
            }
            Map<String, Object> http = asMap(stream.get("httpSettings"));
            if (http != null) {
                putIf(p, "path", MiniJson.str(http, "path", ""));
                List<Object> hosts = asList(http.get("host"));
                if (hosts != null && !hosts.isEmpty()) {
                    p.params.put("host", String.valueOf(hosts.get(0)));
                }
            }
            Map<String, Object> upgrade = asMap(stream.get("httpupgradeSettings"));
            if (upgrade != null) {
                putIf(p, "path", MiniJson.str(upgrade, "path", ""));
                putIf(p, "host", MiniJson.str(upgrade, "host", ""));
            }
            Map<String, Object> kcp = asMap(stream.get("kcpSettings"));
            if (kcp != null) {
                putIf(p, "seed", MiniJson.str(kcp, "seed", ""));
                Map<String, Object> header = asMap(kcp.get("header"));
                if (header != null) {
                    putIf(p, "headerType", MiniJson.str(header, "type", ""));
                }
            }
            // Hysteria2 obfs / port hopping from finalmask.
            Map<String, Object> finalmask = asMap(stream.get("finalmask"));
            if (finalmask != null) {
                List<Object> udp = asList(finalmask.get("udp"));
                if (udp != null) {
                    for (Object o : udp) {
                        Map<String, Object> mask = asMap(o);
                        if (mask == null) continue;
                        if ("salamander".equals(MiniJson.str(mask, "type", ""))) {
                            Map<String, Object> ms = asMap(mask.get("settings"));
                            p.params.put("obfs", "salamander");
                            if (ms != null) {
                                putIf(p, "obfs-password",
                                        MiniJson.str(ms, "password", ""));
                                putIf(p, "packetSize",
                                        MiniJson.str(ms, "packetSize", ""));
                            }
                        }
                    }
                }
                Map<String, Object> quic = asMap(finalmask.get("quicParams"));
                if (quic != null) {
                    putIf(p, "congestion", MiniJson.str(quic, "congestion", ""));
                    String up = MiniJson.str(quic, "brutalUp", "");
                    if (!up.isEmpty()) {
                        p.params.put("upmbps", up.replaceAll("[^0-9]", ""));
                    }
                    String down = MiniJson.str(quic, "brutalDown", "");
                    if (!down.isEmpty()) {
                        p.params.put("downmbps", down.replaceAll("[^0-9]", ""));
                    }
                    Map<String, Object> hop = asMap(quic.get("udpHop"));
                    if (hop != null) {
                        putIf(p, "mport", MiniJson.str(hop, "ports", ""));
                        long interval = MiniJson.lng(hop, "interval", 0);
                        if (interval > 0) {
                            p.params.put("hopInterval", String.valueOf(interval));
                        }
                    }
                }
            }
        }
        if (p.credential.isEmpty() && !"socks".equals(p.protocol)
                && !"http".equals(p.protocol)) return null;
        p.refreshId();
        // dialerProxy chain folded in as detour_* params.
        if (stream != null) {
            Map<String, Object> sockopt = asMap(stream.get("sockopt"));
            if (sockopt != null) {
                String dialer = MiniJson.str(sockopt, "dialerProxy", "");
                if (!dialer.isEmpty()) {
                    putDetourParams(p, byTag.get(dialer), byTag);
                }
            }
        }
        return p;
    }

    public static List<Profile> parseMany(String text) {
        return parseManyResult(text).profiles;
    }

    public static ImportResult parseManyResult(String text) {
        ImportResult res = new ImportResult();
        List<Profile> out = res.profiles;
        if (text == null) return res;
        if (text.length() > MAX_IMPORT_CHARS) {
            res.truncated = true;
            return res;
        }
        // Scan tokens without split(): a 4M-char paste of "x x x..."
        // allocated ~2M strings before any cap applied, and only
        // successful profiles were capped (audit v2.35).
        int scanned = 0, i = 0, n = text.length();
        while (i < n && scanned < 10000
                && out.size() < MAX_PARSE_PROFILES) {
            while (i < n && Character.isWhitespace(text.charAt(i))) i++;
            if (i >= n) break;
            int j = i;
            while (j < n && !Character.isWhitespace(text.charAt(j))) j++;
            scanned++;
            Profile p = parse(text.substring(i, j));
            if (p != null) out.add(p);
            i = j;
        }
        // Token/profile cap reached with input left over: profiles
        // beyond the cut are unknown, not deleted (audit v2.38).
        if (scanned >= 10000 || out.size() >= MAX_PARSE_PROFILES) {
            int k = i;
            while (k < n && Character.isWhitespace(text.charAt(k))) k++;
            if (k < n) res.truncated = true;
        }
        return res;
    }

    /** Decode subscription body: plain lines or base64 (standard/urlsafe, padded or not). */
    public static String decodeSubscription(String body) {
        if (body == null) return "";
        String t = body.replace("\uFEFF", "").trim();
        if (t.contains("://") || t.toLowerCase(Locale.ROOT).contains("[interface]")) return t;
        String decoded = b64DecodeToString(t.replaceAll("\\s+", ""));
        return decoded == null ? t : decoded;
    }

    static String b64DecodeToString(String s) {
        if (s == null || s.isEmpty()) return null;
        String b64 = s.trim().replace('-', '+').replace('_', '/');
        while (b64.length() % 4 != 0) b64 += "=";
        try {
            return new String(B64.decode(b64), StandardCharsets.UTF_8);
        } catch (Exception e) {
            return null;
        }
    }

    static int parseInt(String s) {
        try { return Integer.parseInt(s.trim()); } catch (Exception e) { return -1; }
    }

    /**
     * Percent-decode only: %XX -> UTF-8 bytes; '+' is a literal plus
     * (audit fix — URLDecoder corrupted '+' in ML-KEM/WG values).
     * Invalid % sequences are kept verbatim.
     */
    static String pctDecode(String s) {
        if (s == null) return "";
        if (s.indexOf('%') < 0) return s;
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '%' && i + 2 < s.length()) {
                int hi = Character.digit(s.charAt(i + 1), 16);
                int lo = Character.digit(s.charAt(i + 2), 16);
                if (hi >= 0 && lo >= 0) {
                    bytes.write((hi << 4) + lo);
                    i += 2;
                    continue;
                }
            }
            byte[] b = String.valueOf(c).getBytes(StandardCharsets.UTF_8);
            bytes.write(b, 0, b.length);
        }
        return new String(bytes.toByteArray(), StandardCharsets.UTF_8);
    }

    /** Back-compat alias (old name); semantics are pctDecode now. */
    static String decode(String s) { return pctDecode(s); }
}
