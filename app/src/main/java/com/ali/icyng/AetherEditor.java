package com.ali.icyng;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Manual Aether editor model (pure Java, original code).
 * Field set follows the PattNG/PattN AETHER editor pattern the user
 * asked to mirror (remarks, protocol, transport, MASQUE SNI, ECH,
 * scan mode, obfuscation, fingerprint, opener, exit node, Psiphon,
 * address/port, IP version, other settings, endpoint scan,
 * command preview) with original IcyNG identity and explanations.
 * No code/layout/assets copied. Values are the official Aether
 * engine's own CLI values (verified from the pinned binary's help
 * strings): scan turbo|balanced|thorough|verified|ironclad,
 * noize off|light|firewall|balanced|gfw|aggressive,
 * ip v4|v6|both, ech auto|base64, fragment only on HTTP/2.
 * "Obfuscation = Automatic" maps to omitting --noize (engine
 * default); it is stored explicitly so the editor round-trips.
 * Fingerprint has no Aether CLI flag; it is preserved in the link
 * and consumed by the Xray exit path (AntiDpi), never faked into
 * the engine command.
 */
public final class AetherEditor {
    private AetherEditor() {}

    public static final String[] PROTOCOLS = {"masque", "wg", "gool", "mim", "gool-classic"};
    public static final String[] PSIPHON_MODES = {"auto", "cdn", "direct"};
    public static final String[] CDN_SETS = {"cloudflare", "fastly", "cloudfront",
            "psiphon-akamai", "psiphon-bunny", "vercel", "github",
            "curated-fronting", "legacy-android-overrides"};
    public static final String[] TRANSPORTS = {"h3", "h2"};
    public static final String[] SCAN_MODES =
            {"off", "turbo", "balanced", "thorough", "verified", "ironclad"};
    public static final String[] OBFUSCATIONS =
            {"automatic", "off", "light", "firewall", "balanced", "gfw", "aggressive"};
    /** PattNG fingerprint list (labels in the editor UI). Values are
     *  stored verbatim for round-trip; fingerprintCoreValue() maps to
     *  the stock Xray uTLS names the bundled core accepts. */
    public static final String[] FINGERPRINTS =
            {"chrome", "chrome120", "firefox", "semi-python", "go",
             "chrome-shuffle", "firefox-shuffle", "safari", "edge",
             "random", "unsafe", "none"};
    public static final String[] OPENERS = {"auto", "stun", "quic-v2", "off"};
    /** Country pickers (handshake/Psiphon/exit): owner list only --
     *  Off (empty, first entry in UI) + these 28 countries, in this
     *  order. Supersedes the earlier all-ISO list (2026-12-27).
     *  Selection is independent per field. */
    public static final String[] COUNTRIES = {
            "AU", "AT", "BE", "BR", "CA", "CZ", "DK", "FI", "FR", "DE",
            "IN", "ID", "IE", "IT", "JP", "LT", "NL", "NO", "PL", "RO",
            "RS", "SG", "KR", "ES", "SE", "CH", "GB", "US"};
    /** Psiphon tactics: automatic (engine), off, on (JSON overlay). */
    public static final String[] TACTICS_MODES = {"automatic", "off", "on"};
    /** Exit-node finalMask presets (screenshot order); raw JSON
     *  stays editable. default = no finalMask, empty = {}. */
    public static final String[] FINALMASK_PRESETS =
            {"default", "tlshello-0-len", "tlshello", "udp-noise",
             "merge", "empty"};
    /** Exit-node dialMode presets (PattNG); raw grammar stays editable. */
    public static final String[] DIALMODE_PRESETS =
            {"default", "oob.0", "oob.0,0", "ttl.10", "Decoy222"};
    /** Other settings targetStrategy (sockopt on the exit hop). */
    public static final String[] TARGET_STRATEGIES =
            {"", "ForceIPv4", "ForceIPv6", "ForceIPv4v6", "ForceIPv6v4"};
    /** WARP API defaults from the official engine help: host default
     *  api.devices.cloudflare.com, fallback api.cloudflareclient.com;
     *  SNI defaults to the host, address to the SNI name on 443. */
    public static final String API_HOST_DEFAULT = "api.devices.cloudflare.com";
    public static final String API_HOST_FALLBACK = "api.cloudflareclient.com";
    /** Default Decoy222 decoy (PattNG reference grammar). */
    public static final String DEFAULT_DECOY_SNI = "chatgpt.com";
    public static final String DEFAULT_DIALMODE =
            "Decoy222.auto." + DEFAULT_DECOY_SNI;
    /** Selectable SNI presets; every field also stays manually editable. */
    public static final String[] MASQUE_SNI_PRESETS =
            {"auto", "chatgpt.com", "Grok.com", "Chess.com"};
    public static final String[] DECOY_SNI_PRESETS =
            {"chatgpt.com", "www.google.com", "www.microsoft.com",
             "www.cloudflare.com", "www.apple.com", "discord.com"};
    public static final String[] API_SNI_PRESETS =
            {API_HOST_DEFAULT, API_HOST_FALLBACK, "www.cloudflare.com"};
    public static final String[] CDN_SNI_PRESETS =
            {"www.cloudflare.com", "www.google.com", "www.microsoft.com",
             "chatgpt.com"};
    public static final String[] MANUAL_SNI_PRESETS = DECOY_SNI_PRESETS;

    /**
     * Normalize a bare Decoy222/decoy/mirage dialMode: fill the decoy
     * SNI with the valid default when empty and expand to the full
     * grammar, so picking the preset can never dead-end on save.
     * A user-chosen decoy SNI is always kept.
     */
    public static void normalizeDialMode(Fields f) {
        String dm = f.dialMode == null ? "" : f.dialMode.trim();
        String low = dm.toLowerCase(Locale.ROOT);
        if (low.equals("decoy222") || low.equals("decoy")
                || low.equals("mirage") || low.equals("snimirage")) {
            if (f.decoySni == null || f.decoySni.trim().isEmpty()) {
                f.decoySni = DEFAULT_DECOY_SNI;
            }
            f.dialMode = "Decoy222.auto." + f.decoySni.trim();
        }
    }

    /** Handshake-via-Psiphon needs MASQUE over HTTP/3 and cannot
     *  combine with reverse/only Psiphon or IPv6-only (engine rule).
     *  Instead of saving an invalid combo and showing a truncated
     *  error (owner screenshot), correct the dependent fields when
     *  the handshake switch is on. Returns true if anything changed. */
    public static boolean normalizeHandshakeCombo(Fields f) {
        if (f == null || !f.handshakePsiphon) return false;
        boolean changed = false;
        if (!overMasque(f.protocol)) { f.protocol = "masque"; changed = true; }
        if ("h2".equals(f.transport)) { f.transport = "h3"; changed = true; }
        if ("reverse".equals(f.psiphon) || "only".equals(f.psiphon)) {
            f.psiphon = "chain"; changed = true;
        }
        if ("v6".equals(f.ipVersion)) { f.ipVersion = "both"; changed = true; }
        return changed;
    }

    /** Reverse carrier (Psiphon carries the tunnel) runs MASQUE
     *  over HTTP/2 only; the engine forces --h2 there. Normalize
     *  the visible/saved transport to h2 so the editor never shows
     *  HTTP/3 while the engine runs HTTP/2 (audit v2.47).
     *  Returns true if anything changed. */
    public static boolean normalizeReverseCombo(Fields f) {
        if (f == null || !"reverse".equals(norm(f.psiphon))
                || !overMasque(f.protocol)) {
            return false;
        }
        boolean changed = false;
        if (!"h2".equals(f.transport)) { f.transport = "h2"; changed = true; }
        if (!"off".equals(f.opener)) { f.opener = "off"; changed = true; }
        if (f.handshakePsiphon) { f.handshakePsiphon = false; changed = true; }
        return changed;
    }

    /** Apply a dialMode preset to fields (Decoy222 fills the decoy). */
    public static void applyDialModePreset(Fields f, String preset) {
        if (preset == null || preset.equals("default")) {
            f.dialMode = "";
            return;
        }
        f.dialMode = preset;
        normalizeDialMode(f);
    }

    /** Stored PattNG fingerprint -> stock Xray uTLS fingerprint name.
     *  chrome120/shuffle variants have no distinct stock name, so they
     *  map to their browser family; semi-python/go mean no browser
     *  mimicry (unsafe = plain TLS stack). "" = do not set. */
    public static String fingerprintCoreValue(String fp) {
        switch (norm(fp)) {
            case "chrome": case "chrome120": case "chrome-shuffle":
                return "chrome";
            case "firefox": case "firefox-shuffle": return "firefox";
            case "safari": return "safari";
            case "edge": return "edge";
            case "random": return "random";
            case "semi-python": case "go": case "unsafe": return "unsafe";
            default: return "";
        }
    }

    /** Preset name -> FinalMaskObject JSON ("" for default/none).
     *  Exact screenshot values: tlshello-0-len lengths 0/104/1,
     *  tlshello lengths 6/98/1, both then delays 0, maxSplit 0 and
     *  a second 1-1 fragment lengths 114/1, delays 1, maxSplit 11;
     *  udp-noise = 24 noise packets rand 1200-1230, delay 10,
     *  reset 28. */
    public static String finalMaskPresetJson(String preset) {
        switch (norm(preset)) {
            case "empty":
                return "{}";
            case "tlshello-0-len":
                return tlsHelloMask("0", "104", "1");
            case "tlshello":
                return tlsHelloMask("6", "98", "1");
            case "udp-noise": {
                StringBuilder sb = new StringBuilder(
                        "{\"udp\":[{\"type\":\"noise\",\"settings\":"
                        + "{\"reset\":\"28\",\"noise\":[");
                for (int i = 0; i < 24; i++) {
                    if (i > 0) sb.append(',');
                    sb.append("{\"rand\":\"1200-1230\","
                            + "\"delay\":\"10\"}");
                }
                return sb.append("]}}]}").toString();
            }
            case "merge":
                return "{\"tcp\":[{\"type\":\"merge\",\"settings\":{}}]}";
            default:
                return "";
        }
    }

    private static String tlsHelloMask(String a, String b, String c) {
        return "{\"tcp\":["
                + "{\"type\":\"fragment\",\"settings\":"
                + "{\"packets\":\"tlshello\",\"lengths\":[\""
                + a + "\",\"" + b + "\",\"" + c + "\"],"
                + "\"delays\":[\"0\"],\"maxSplit\":\"0\"}},"
                + "{\"type\":\"fragment\",\"settings\":"
                + "{\"packets\":\"1-1\",\"lengths\":[\"114\",\"1\"],"
                + "\"delays\":[\"1\"],\"maxSplit\":\"11\"}}]}";
    }

    /** Exit-node choices for the editor: "freedom" first (the
     *  default), then usable user configs by id, then the current
     *  value when it is missing/unusable so it stays visible and
     *  changeable instead of silently failing at connect. */
    public static List<String> exitNodeOptions(List<Profile> profiles,
            String selfId, String current) {
        List<String> out = new ArrayList<>();
        out.add("freedom");
        if (profiles != null) {
            for (Profile p : profiles) {
                if (p == null || p.id == null || p.id.isEmpty()
                        || p.id.equals(selfId)) continue;
                if ("custom".equals(p.protocol)
                        || "aether".equals(p.protocol)
                        || "psiphon".equals(p.protocol)
                        || SingBoxEngine.isSingBoxProtocol(p.protocol)
                        || !p.param("detour_protocol").isEmpty()
                        || !p.isConnectable()) continue;
                if (!out.contains(p.id)) out.add(p.id);
            }
        }
        String cur = current == null ? "" : current.trim();
        if (!cur.isEmpty() && !cur.equalsIgnoreCase("freedom")
                && !out.contains(cur)) out.add(cur);
        return out;
    }

    /** Which preset a stored finalMask JSON matches ("custom" if none). */
    public static String finalMaskPresetOf(String json) {
        String v = json == null ? "" : json.trim();
        if (v.isEmpty()) return "default";
        // Compare parsed JSON, not spelling: reordered keys or
        // whitespace in a stored preset is still that preset.
        String canon = canonJson(v);
        for (String preset : FINALMASK_PRESETS) {
            String pj = finalMaskPresetJson(preset);
            if (pj.equals(v) || (!canon.isEmpty()
                    && canon.equals(canonJson(pj)))) return preset;
        }
        return "custom";
    }

    private static String canonJson(String json) {
        try {
            Object parsed = MiniJson.parse(json);
            return parsed == null ? "" : MiniJson.stringify(sortJson(parsed));
        } catch (Exception e) {
            return "";
        }
    }

    private static Object sortJson(Object node) {
        if (node instanceof Map) {
            Map<String, Object> out = new java.util.TreeMap<>();
            for (Map.Entry<?, ?> e : ((Map<?, ?>) node).entrySet()) {
                out.put(String.valueOf(e.getKey()), sortJson(e.getValue()));
            }
            return out;
        }
        if (node instanceof List) {
            List<Object> out = new ArrayList<>();
            for (Object v : (List<?>) node) out.add(sortJson(v));
            return out;
        }
        return node;
    }
    public static final String[] IP_VERSIONS = {"both", "v4", "v6"};
    public static final String[] SHAPES = {"off", "chain", "reverse", "only"};

    /** MASQUE carries the tunnel (transport/SNI/ECH/opener apply). */
    public static boolean overMasque(String protocol) {
        String p = norm(protocol);
        return p.equals("masque") || p.equals("mim") || p.equals("gool");
    }
    /** Two hops (outer/inner) instead of one address/port. */
    public static boolean twoHops(String protocol) {
        String p = norm(protocol);
        return p.equals("mim") || p.equals("gool") || p.equals("gool-classic");
    }
    /**
     * Field-visibility matrix (PattNG pattern): which editor groups a
     * protocol/transport/psiphon/handshake combination shows. Groups:
     * transport, masqueSni, ech, fragment, fingerprint, opener,
     * handshake, psiphonDetails, addressPort, hops.
     */
    public static java.util.Set<String> visibleGroups(String protocol,
            String transport, String psiphon, boolean handshakePsiphon) {
        java.util.Set<String> v = new java.util.HashSet<>();
        boolean om = overMasque(protocol);
        // Reverse is HTTP/2 on the wire whatever was stored: show
        // fragment, hide opener/handshake (audit v2.47).
        boolean h2 = "h2".equals(norm(transport))
                || "reverse".equals(norm(psiphon));
        if (om) {
            v.add("transport"); v.add("masqueSni"); v.add("ech");
            v.add("fingerprint");
            if (h2) v.add("fragment"); else v.add("opener");
            if (!h2) v.add("handshake");
        }
        if (!"off".equals(norm(psiphon)) || handshakePsiphon) {
            v.add("psiphonDetails");
        }
        if (twoHops(protocol)) v.add("hops"); else v.add("addressPort");
        if ("gool".equals(norm(protocol))) v.add("nat64");
        return v;
    }

    public static final class Fields {
        public String remarks = "";
        public String address = "";
        public int port = 443;
        public String protocol = "masque";
        public String transport = "h3";
        public String sni = "auto";
        public boolean ech = false; // off by default; user opt-in only
        public boolean fragment = false;
        public String scan = "off"; // audit: never default-scan
        public String obfuscation = "automatic";
        public String fingerprint = "firefox";
        public String opener = "auto";
        public String handshake = "";        // handshake-via CC|url
        public String exitCountry = "";      // MASQUE/WARP --exit-loc CC, "" = auto
        public String psiphonRegion = "";    // --psiphon-region CC, "" = auto
        public String dialMode = "";         // exit-node dialMode
        public String exitNode = "freedom";
        public String exitFinalMask = "";    // raw FinalMaskObject JSON
        public String psiphon = "off";       // off|chain|reverse|only
        public boolean handshakePsiphon = false;
        public String handshakeRegion = "";  // handshake country, independent
        public String nat64 = "";            // gool only: --nat64 spec
        public String outerHop = "";         // two-hop outer ip:port
        public String innerHop = "";         // two-hop inner ip:port
        public String ipVersion = "both";
        public String apiAddress = "";       // --api-address
        public String apiSni = "";           // --api-sni
        public String apiHost = "";          // --api-host
        public String psiphonMode = "auto";  // --psiphon-mode auto|cdn|direct
        public String psiphonTacticsMode = "automatic"; // automatic|off|on
        public boolean dnsInside = true;     // DNS inside tunnel (Other)
        public String targetStrategy = "";   // sockopt targetStrategy
        public String decoySni = "";         // Decoy222 decoy host
        public String psiphonTactics = "";   // JSON overlay -> --psiphon-config
        public String psiphonCdnIps = "";    // --psiphon-cdn-ips
        public String psiphonCdnSni = "";    // --psiphon-cdn-sni
        public String psiphonCdnSets = "";   // --psiphon-cdn-sets
        public boolean psiphonBundled = true; // built-in server list (engine default)
        public String privateKey = "";
        public String publicKey = "";
        /** Unknown params preserved verbatim for round-trip. */
        public final Map<String, String> extra = new LinkedHashMap<>();
    }

    /** Owner rule: a scanned endpoint belongs to its protocol.
     *  Changing protocol clears address/port and both hops so the
     *  endpoint is re-scanned for the new protocol. Returns true
     *  when something was cleared. */
    public static boolean clearEndpointOnProtocolChange(Fields f,
            String newProtocol) {
        if (f == null) return false;
        String np = norm(newProtocol);
        if (np.equals("wireguard")) np = "wg";
        if (np.isEmpty() || np.equals(norm(f.protocol))) return false;
        boolean had = !f.address.isEmpty() || f.port != 0
                || !f.outerHop.isEmpty() || !f.innerHop.isEmpty();
        f.protocol = np;
        f.address = ""; f.port = 0; f.outerHop = ""; f.innerHop = "";
        for (String k : new String[]{"endpoint","outer_hop","inner_hop",
                "outerHop","innerHop","peer"}) f.extra.remove(k);
        return had;
    }

    /** Split a scanned "host:port" / "[ipv6]:port" endpoint into
     *  {host (no brackets), port}, or null when it is not a valid
     *  endpoint. A scanned value is only ever written to the
     *  editor through this check, never as raw log text. */
    public static String[] splitScannedEndpoint(String endpoint) {
        if (endpoint == null) return null;
        String v = endpoint.trim();
        java.util.regex.Matcher m = java.util.regex.Pattern
                .compile("^(\\[[0-9a-fA-F:]+\\]|\\d{1,3}(?:\\.\\d{1,3}){3})"
                        + ":(\\d{1,5})$").matcher(v);
        if (!m.matches()) return null;
        int port = Integer.parseInt(m.group(2));
        if (port < 1 || port > 65535) return null;
        String host = m.group(1);
        if (host.startsWith("[")) {
            host = host.substring(1, host.length() - 1);
        } else {
            for (String oct : host.split("\\.")) {
                if (Integer.parseInt(oct) > 255) return null;
            }
        }
        return new String[]{host, String.valueOf(port)};
    }

    /** Two-hop protocols dial the scanned endpoint as the outer
     *  hop; single-peer protocols take it as Address/Port. */
    public static boolean scannedEndpointIsOuterHop(String protocol) {
        return twoHops(protocol) || "wiw".equals(norm(protocol));
    }

    /**
     * Write a scan result into the editor fields — only when the
     * engine really connected through it, proven by a measured
     * ping > 0 from real traffic. A failed probe (-1), an
     * unmeasured candidate, or a malformed endpoint changes
     * nothing and returns false.
     */
    public static boolean applyScannedEndpoint(Fields f, String endpoint,
                                               long measuredPingMs) {
        return applyScannedEndpoint(f, endpoint, measuredPingMs, null);
    }
    /** Protocol captured at scan start must still match: a
     *  MASQUE endpoint must never land in a WG/mim profile the
     *  user switched to mid-scan (audit v2.59). Two-hop shapes
     *  get BOTH hops from the scan (inner kept if already set)
     *  or connect deadlocks on NO_ENDPOINT_SAVED forever. */
    public static boolean applyScannedEndpoint(Fields f, String endpoint,
                                               long measuredPingMs,
                                               String scanProtocol) {
        if (f == null || measuredPingMs <= 0) return false;
        if (scanProtocol != null && !norm(scanProtocol).equals(norm(f.protocol)))
            return false;
        String[] hp = splitScannedEndpoint(endpoint);
        if (hp == null) return false;
        if (scannedEndpointIsOuterHop(f.protocol)) {
            f.outerHop = endpoint.trim();
            if (f.innerHop == null || f.innerHop.trim().isEmpty())
                f.innerHop = endpoint.trim();
        } else {
            f.address = hp[0];
            f.port = Integer.parseInt(hp[1]);
        }
        // Scan ran with both families; save that choice with the
        // endpoint or a v6 winner in a v4-only profile (or reverse)
        // may not connect (audit v2.26).
        boolean v6 = hp[0].contains(":");
        if (v6 && "v4".equals(f.ipVersion)) f.ipVersion = "both";
        if (!v6 && "v6".equals(f.ipVersion)) f.ipVersion = "both";
        return true;
    }

    private static boolean in(String[] xs, String v) {
        for (String x : xs) if (x.equals(v)) return true;
        return false;
    }
    private static String norm(String v) {
        return v == null ? "" : v.trim().toLowerCase(Locale.ROOT);
    }

    public static Fields fromProfile(Profile p) {
        Fields f = new Fields();
        if (p == null) return f;
        f.remarks = p.name == null ? "" : p.name;
        f.address = p.address == null ? "" : p.address;
        // Empty port = scan (owner): never resurrect 443, or a
        // scan profile silently becomes a fixed endpoint.
        f.port = p.port > 0 ? p.port : 0;
        Map<String, String> q = new LinkedHashMap<>(p.params);
        f.protocol = norm(q.remove("protocol"));
        if (f.protocol.equals("wireguard")) f.protocol = "wg";
        if (f.protocol.isEmpty()) f.protocol = "masque";
        String tr = norm(first(q, "transport", "httpVersion", "http_version"));
        f.transport = (tr.equals("h2") || tr.equals("http2") || tr.equals("http/2"))
                ? "h2" : "h3";
        String sni = first(q, "masque_sni", "masqueSni", "masque-sni", "sni");
        f.sni = sni.isEmpty() ? "auto" : sni;
        String ech = norm(q.remove("ech"));
        // Missing ech = off (never auto-enabled); only an explicit
        // stored auto/value turns it on.
        f.ech = ech.equals("auto") || B64.decodeCanonical(ech) != null;
        String frag = norm(first(q, "fragment", "frag"));
        f.fragment = frag.equals("1") || frag.equals("true") || frag.equals("yes");
        String scan = norm(q.remove("scan"));
        f.scan = scan.isEmpty() ? "off" : scan;
        String obf = norm(first(q, "obfuscation", "noize", "noise"));
        f.obfuscation = obf.isEmpty() ? "automatic" : obf;
        String fp = norm(q.remove("fingerprint"));
        f.fingerprint = fp.isEmpty() ? "firefox" : fp;
        String op = norm(q.remove("opener"));
        f.opener = op.isEmpty() ? "auto" : op;
        f.handshake = first(q, "handshake_via", "handshake-via", "handshakeVia");
        // One handshake section only (owner): a manual CC|url value
        // migrates to switch+country; the duplicate manual field is gone.
        if (!f.handshake.trim().isEmpty()) {
            String cc = f.handshake.trim().split("\\|")[0].trim()
                    .toUpperCase(Locale.ROOT);
            if (validCountry(cc) && !cc.isEmpty()) {
                f.handshakePsiphon = true;
                if (f.handshakeRegion == null || f.handshakeRegion.isEmpty())
                    f.handshakeRegion = cc;
            }
            f.handshake = "";
        }
        f.exitCountry = first(q, "exit_loc", "exitLoc", "exit-loc", "exit_country").toUpperCase(Locale.ROOT);
        f.psiphonRegion = first(q, "psiphon_region", "psiphonRegion", "psiphon-region", "region").toUpperCase(Locale.ROOT);
        f.dialMode = first(q, "exit_dialmode", "exitDialMode", "dialMode", "dial_mode");
        String exit = norm(first(q, "exit_node", "exitNode", "exit"));
        f.exitNode = exit.isEmpty() ? "freedom" : exit;
        f.exitFinalMask = first(q, "exit_finalmask", "exitFinalMask", "finalmask", "finalMask");
        f.psiphon = shape(q.remove("psiphon"));
        String hp = norm(first(q, "handshake_psiphon", "handshakePsiphon"));
        f.handshakePsiphon = f.handshakePsiphon
                || hp.equals("1") || hp.equals("true") || hp.equals("yes");
        String hsRegion = first(q, "handshake_region", "handshakeRegion")
                .toUpperCase(Locale.ROOT);
        if (!hsRegion.isEmpty()) f.handshakeRegion = hsRegion;
        // Legacy links shared one region for handshake + Psiphon:
        // give it to the handshake, and keep it for Psiphon too when
        // a Psiphon shape is on, so nothing silently changes.
        if (f.handshakePsiphon && f.handshakeRegion.isEmpty()
                && !f.psiphonRegion.isEmpty()) {
            f.handshakeRegion = f.psiphonRegion;
            if (f.psiphon.equals("off")) f.psiphonRegion = "";
        }
        f.nat64 = first(q, "nat64");
        f.outerHop = first(q, "outer_hop", "outerHop", "wiw_outer",
                "mim_outer", "gool_outer");
        f.innerHop = first(q, "inner_hop", "innerHop", "wiw_inner",
                "mim_inner", "gool_peer", "gool_inner");
        q.remove("tor"); // Tor removed: drop legacy param, never apply
        String ip = norm(first(q, "ip", "ipFamily", "ip_version", "ipVersion"));
        f.ipVersion = ip.equals("v4") || ip.equals("ipv4") ? "v4"
                : ip.equals("v6") || ip.equals("ipv6") ? "v6" : "both";
        f.apiAddress = first(q, "api_address", "apiAddress", "api-address");
        f.apiSni = first(q, "api_sni", "apiSni", "api-sni");
        f.apiHost = first(q, "api_host", "apiHost", "api-host");
        String pm = norm(first(q, "psiphon_mode", "psiphonMode", "psiphon-mode", "mode"));
        f.psiphonMode = pm.isEmpty() ? "auto" : pm;
        String tm = norm(first(q, "psiphon_tactics_mode", "tactics_mode"));
        f.psiphonTacticsMode = tm.isEmpty() ? "automatic" : tm;
        first(q, "dns_inside", "dnsInside");
        // Imported dns_inside=0 is not a user choice: the switch
        // shows the EFFECTIVE value (inside), so saving without
        // touching it can never launder an import into an explicit
        // opt-out. Only turning it off here stamps provenance in
        // toProfile (audit v2.42).
        f.dnsInside = p.effectiveDnsInside();
        f.targetStrategy = first(q, "target_strategy", "targetStrategy");
        f.decoySni = first(q, "decoy_sni", "decoySni");
        if (f.decoySni.isEmpty() && f.dialMode.startsWith("Decoy222.auto."))
            f.decoySni = f.dialMode.substring("Decoy222.auto.".length());
        f.psiphonTactics = first(q, "psiphon_tactics", "psiphonTactics", "psiphon_config");
        f.psiphonCdnIps = first(q, "psiphon_cdn_ips", "cdnIps", "psiphon-cdn-ips");
        f.psiphonCdnSni = first(q, "psiphon_cdn_sni", "cdnSni", "psiphon-cdn-sni");
        f.psiphonCdnSets = first(q, "psiphon_cdn_sets", "cdnSets", "psiphon-cdn-sets");
        String pb = norm(first(q, "psiphon_bundled", "psiphonBundled"));
        f.psiphonBundled = !(pb.equals("0") || pb.equals("false") || pb.equals("off"));
        f.privateKey = first(q, "privateKey", "private_key");
        f.publicKey = first(q, "publicKey", "public_key");
        if (!p.credential.isEmpty() && f.privateKey.isEmpty()) {
            f.privateKey = p.credential;
        }
        // Consumed aliases must not duplicate into extra.
        for (String k : new String[]{"transport", "httpVersion", "http_version",
                "masque_sni", "masqueSni", "masque-sni", "sni", "fragment", "frag",
                "obfuscation", "noize", "noise", "handshake_via", "handshake-via",
                "handshakeVia", "exit_loc", "exitLoc", "exit-loc", "exit_country",
                "psiphon_region", "psiphonRegion", "psiphon-region", "region", "exit_dialmode", "exitDialMode", "dialMode",
                "dial_mode", "exit_node", "exitNode", "exit", "exit_finalmask",
                "exitFinalMask", "finalmask", "finalMask", "handshake_psiphon",
                "handshakePsiphon", "ip", "ipFamily", "ip_version", "ipVersion",
                "privateKey", "private_key", "publicKey", "public_key",
                "api_address", "apiAddress", "api-address", "api_sni", "apiSni",
                "api-sni", "api_host", "apiHost", "api-host", "psiphon_mode",
                "psiphonMode", "psiphon-mode", "mode", "psiphon_tactics",
                "psiphonTactics", "psiphon_config", "psiphon_cdn_ips", "cdnIps",
                "psiphon-cdn-ips", "psiphon_cdn_sni", "cdnSni", "psiphon-cdn-sni",
                "psiphon_cdn_sets", "cdnSets", "psiphon-cdn-sets",
                "psiphon_bundled", "psiphonBundled", "psiphon_tactics_mode",
                "tactics_mode", "dns_inside", "dnsInside", "target_strategy",
                "targetStrategy", "decoy_sni", "decoySni",
                "handshake_region", "handshakeRegion", "nat64", "outer_hop",
                "outerHop", "wiw_outer", "mim_outer", "gool_outer",
                "inner_hop", "innerHop", "wiw_inner", "mim_inner",
                "gool_peer", "gool_inner",
                "endpoint", "server", "host", "peer",
                "scan_fresh", "scan-fresh"}) {
            q.remove(k);
        }
        f.extra.putAll(q);
        normalizeDialMode(f);
        normalizeReverseCombo(f);
        return f;
    }

    private static String first(Map<String, String> q, String... keys) {
        for (String k : keys) {
            String v = q.get(k);
            if (v != null && !v.trim().isEmpty()) return v.trim();
        }
        return "";
    }
    private static String shape(String v) {
        String s = norm(v);
        if (s.isEmpty() || s.equals("off") || s.equals("0") || s.equals("false")) return "off";
        if (s.equals("true") || s.equals("1") || s.equals("inside")) return "chain";
        return s;
    }

    /** Validation error codes; empty = valid combination. */
    public static List<String> validate(Fields f) {
        List<String> e = new ArrayList<>();
        if (!in(PROTOCOLS, f.protocol)) e.add("protocol");
        if (!in(TRANSPORTS, f.transport)) e.add("transport");
        boolean masqueLike = overMasque(f.protocol);
        // Hidden MASQUE-only fields (SNI/ECH/transport/fragment)
        // must not block WireGuard/WARP-in-WARP save (owner v2.17:
        // sni-protocol error for a field that does not exist there).
        // They are simply not applied for those protocols.
        if (masqueLike && !validSni(f.sni)) e.add("sni");
        // fragment+transport mismatch auto-corrects in toProfile;
        // it must not block setting HTTP/3.
        if (!in(SCAN_MODES, f.scan)) e.add("scan");
        if (!in(OBFUSCATIONS, f.obfuscation)) e.add("obfuscation");
        if (!in(FINGERPRINTS, f.fingerprint)) e.add("fingerprint");
        if (!in(OPENERS, f.opener)) e.add("opener");
        // opener+transport mismatch auto-corrects in toProfile.
        if (!in(IP_VERSIONS, f.ipVersion)) e.add("ip");
        if (!in(SHAPES, f.psiphon)) e.add("psiphon");
        String shapeIssue = Profile.psiphonShapeIssue(f.protocol,
                f.psiphon.equals("off") ? "" : f.psiphon);
        if (!shapeIssue.isEmpty()) e.add("psiphon-shape:" + shapeIssue);
        // Handshake through Psiphon is independent of the Psiphon
        // shape: it is the engine --handshake-via <CC> HTTP/3 path.
        // It can combine with chain (Psiphon inside WARP) but the
        // engine refuses it with reverse/only and with HTTP/2.
        if (f.handshakePsiphon && !masqueLike) e.add("handshake-protocol");
        if (f.handshakePsiphon && f.transport.equals("h2")) {
            e.add("handshake-h2");
        }
        if (f.handshakePsiphon && f.psiphon.equals("reverse")) {
            e.add("handshake-psiphon-reverse");
        }
        if (f.handshakePsiphon && f.psiphon.equals("only")) {
            e.add("handshake-psiphon-only");
        }
        if (f.handshakePsiphon && f.ipVersion.equals("v6")) {
            e.add("handshake-ipv6");
        }
        if (!validCountry(f.handshakeRegion)) e.add("handshake-region");
        if (f.handshakePsiphon && f.handshakeRegion.trim().isEmpty()) {
            e.add("handshake-country-required");
        }
        if (!validNat64(f.nat64)) e.add("nat64");
        if (twoHops(f.protocol)) {
            if (!f.outerHop.trim().isEmpty()
                    && !validHostPort(f.outerHop)) e.add("outer-hop");
            if (!f.innerHop.trim().isEmpty()
                    && !validHostPort(f.innerHop)) e.add("inner-hop");
            if (!f.outerHop.trim().isEmpty()
                    && f.outerHop.trim().equals(f.innerHop.trim())
                    && (f.protocol.equals("mim")
                        || f.protocol.equals("gool-classic"))) {
                e.add("hops-distinct");
            }
        }
        // Exit node: "freedom" (direct tunnel exit) or a user config
        // id; the service resolves the id and errors explicitly when
        // it is missing or itself an engine/sing-box profile.
        // Empty exit node = freedom (the default), not an error.
        if (f.exitNode == null) e.add("exit-node");
        if (!in(TACTICS_MODES, f.psiphonTacticsMode)) e.add("psiphon-tactics-mode");
        if (!in(TARGET_STRATEGIES, f.targetStrategy)) e.add("target-strategy");
        if (!f.decoySni.trim().isEmpty() && !validSni(f.decoySni)) {
            e.add("decoy-sni");
        }
        if (!f.exitFinalMask.trim().isEmpty() && !isJsonObject(f.exitFinalMask)) {
            e.add("exit-finalmask-json");
        }
        if (!f.dialMode.trim().isEmpty()
                && !AntiDpi.isValidDialMode(f.dialMode.trim())) {
            e.add("dialmode");
        }
        if (f.fragment && !f.dialMode.trim().isEmpty()) {
            e.add("dialmode-fragment");
        }
        // Bare Decoy222/decoy/mirage is valid: normalizeDialMode()
        // fills DEFAULT_DECOY_SNI and expands the grammar on save,
        // so the preset never dead-ends with an incomplete error.
        if (f.address.trim().isEmpty() && f.psiphon.equals("off")) {
            // Endpoint may be found by scan; empty address is allowed
            // only when scan will run (engine default). Keep allowed.
        }
        // Port 0 = empty field = scan for an endpoint; only a
        // negative (unparsable) or out-of-range port is an error.
        if (f.port < 0 || f.port > 65535) e.add("port");
        if (!f.exitCountry.trim().isEmpty() && !f.exitCountry.trim().matches("[A-Za-z]{2}")) e.add("exit-country");
        if (!validCountry(f.psiphonRegion)) e.add("psiphon-region");
        if (!f.psiphonRegion.isEmpty() && f.psiphon.equals("off")) {
            e.add("psiphon-region-off");
        }
        if (!validHostPort(f.apiAddress)) e.add("api-address");
        if (!f.apiSni.trim().isEmpty() && !validSni(f.apiSni)) e.add("api-sni");
        if (!f.apiHost.trim().isEmpty() && !validSni(f.apiHost)) e.add("api-host");
        if (!in(PSIPHON_MODES, f.psiphonMode)) e.add("psiphon-mode");
        if (!f.psiphonTactics.trim().isEmpty()
                && !isJsonObject(f.psiphonTactics)) e.add("psiphon-tactics-json");
        if (!validCdnSets(f.psiphonCdnSets)) e.add("psiphon-cdn-sets");
        if (!validHostList(f.psiphonCdnSni)) e.add("psiphon-cdn-sni");
        if (!validIpList(f.psiphonCdnIps)) e.add("psiphon-cdn-ips");
        // The official engine always starts from its built-in Psiphon
        // list; there is no flag to skip it, so off is an explicit
        // error instead of a fake promise.
        if (!f.psiphonBundled) e.add("psiphon-bundled-off-unsupported");
        // Editor WARP keys are wired to the engine identity, so a
        // malformed/mismatched key is a clear save error here,
        // never silently stored and ignored (audit v2.47).
        String keyErr = AetherEngine.warpKeyError(f.privateKey, f.publicKey);
        if (!keyErr.isEmpty()) e.add(keyErr);
        return e;
    }

    /** Non-empty endpoint value the engine will really receive:
     *  addOpt drops values starting with '-', so such a value is
     *  NOT a fixed endpoint (audit v2.62 auto-scan hole). */
    public static boolean validEndpointValue(String s) {
        return s != null && !s.trim().isEmpty()
                && !s.trim().startsWith("-") && validHostPort(s);
    }
    static boolean validHostPort(String s) {
        if (s == null || s.trim().isEmpty()) return true;
        String v = s.trim();
        if (v.startsWith("[")) { // [ipv6] or [ipv6]:port
            int close = v.indexOf(']');
            if (close < 2) return false;
            String rest = v.substring(close + 1);
            return rest.isEmpty() || rest.matches(":[0-9]{1,5}");
        }
        String host = v;
        int colon = v.lastIndexOf(':');
        if (colon > 0 && v.indexOf(':') == colon) {
            String port = v.substring(colon + 1);
            if (!port.matches("[0-9]{1,5}")) return false;
            int pn = Integer.parseInt(port);
            if (pn < 1 || pn > 65535) return false;
            host = v.substring(0, colon);
        }
        return host.matches("[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?");
    }
    static boolean validCdnSets(String s) {
        if (s == null || s.trim().isEmpty()) return true;
        for (String part : s.split("[,\\s]+")) {
            if (!part.isEmpty() && !in(CDN_SETS, part.trim().toLowerCase(Locale.ROOT))) {
                return false;
            }
        }
        return true;
    }
    static boolean validHostList(String s) {
        if (s == null || s.trim().isEmpty()) return true;
        for (String part : s.split("[,\\s]+")) {
            if (!part.isEmpty() && !validSni(part)) return false;
        }
        return true;
    }
    static boolean validIpList(String s) {
        if (s == null || s.trim().isEmpty()) return true;
        for (String part : s.split("[,\\s]+")) {
            if (part.isEmpty()) continue;
            if (!part.matches("[0-9]{1,3}(\\.[0-9]{1,3}){3}(:[0-9]{1,5})?")
                    && !part.matches("[0-9A-Fa-f:]*:[0-9A-Fa-f:]+")) return false;
        }
        return true;
    }
    /** NAT64 spec: empty/auto, off, country list, or /96 prefixes. */
    public static boolean validNat64(String spec) {
        if (spec == null || spec.trim().isEmpty()) return true;
        String v = spec.trim();
        if (v.equalsIgnoreCase("off") || v.equalsIgnoreCase("auto")) {
            return true;
        }
        for (String part : v.split("[,\\s]+")) {
            if (part.isEmpty()) continue;
            if (part.matches("[A-Za-z]{2}")) {
                if (!validCountry(part)) return false;
                continue;
            }
            if (part.endsWith("/96") && validIpv6Prefix(part)) continue;
            return false;
        }
        return true;
    }
    public static final String[] NAT64_PRESETS =
            {"", "off", "NL", "GB", "FI", "US"};

    public static boolean validCountry(String cc) {
        if (cc == null || cc.trim().isEmpty()) return true;
        String v = cc.trim().toUpperCase(Locale.ROOT);
        if (!v.matches("[A-Z]{2}")) return false;
        for (String iso : COUNTRIES) if (iso.equals(v)) return true;
        return false;
    }
    static boolean validIpv6Prefix(String spec) {
        String addr = spec.substring(0, spec.length() - 3);
        if (!addr.contains(":")) return false;
        String[] halves = addr.split("::", -1);
        if (halves.length > 2) return false;
        int groups = 0;
        for (String half : halves) {
            if (half.isEmpty()) continue;
            for (String g : half.split(":")) {
                if (!g.matches("[0-9A-Fa-f]{1,4}")) return false;
                groups++;
            }
        }
        return halves.length == 2 ? groups <= 7 : groups == 8;
    }

    static boolean isJsonObject(String s) {
        try { return MiniJson.parseObject(s.trim()) != null; }
        catch (Exception e) { return false; }
    }

    static boolean validSni(String sni) {
        if (sni == null) return false;
        String s = sni.trim();
        if (s.isEmpty() || s.equals("auto")) return true;
        for (String part : s.split(",")) {
            String h = part.trim().toLowerCase(Locale.ROOT);
            if (!h.matches("[a-z0-9]([a-z0-9-]*[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+")) {
                return false;
            }
        }
        return true;
    }

    public static Profile toProfile(Fields f, Profile base) {
        normalizeDialMode(f);
        normalizeReverseCombo(f);
        // Transport choice must always be settable/saveable
        // (owner: HTTP/3 could not be set): fragment is h2-only
        // and opener is h3-only, so the dependent field clears
        // instead of validation blocking the transport change.
        if ("h3".equals(f.transport)) f.fragment = false;
        if ("h2".equals(f.transport)) f.opener = "off";
        Profile p = new Profile();
        if (base != null) { p.id = base.id; }
        p.protocol = "aether";
        p.name = f.remarks.trim().isEmpty() ? "Aether" : f.remarks.trim();
        p.address = f.address.trim();
        p.port = f.port;
        Map<String, String> q = new LinkedHashMap<>(f.extra);
        // PattNG-only Aether params (owner): extras deleted from
        // config, never re-emitted from extra/import.
        q.keySet().removeIf(k -> {
            String lk = k.trim().toLowerCase(Locale.ROOT)
                    .replace("-", "_");
            return lk.equals("masque_sni") || lk.equals("masquesni")
                || lk.equals("sni") || lk.equals("ech")
                || lk.equals("obfuscation") || lk.equals("noize")
                || lk.equals("noise") || lk.equals("exit_dialmode")
                || lk.equals("exitdialmode") || lk.equals("exit_node")
                || lk.equals("exitnode") || lk.equals("exit")
                || lk.equals("handshake_psiphon")
                || lk.equals("handshakepsiphon")
                || lk.equals("handshake_region")
                || lk.equals("handshakeregion")
                || lk.equals("psiphon_bundled")
                || lk.equals("psiphonbundled")
                || lk.equals("psiphon_tactics_mode")
                || lk.equals("tactics_mode")
                || lk.equals("dns_inside") || lk.equals("dnsinside")
                || lk.equals("decoy_sni") || lk.equals("decoysni")
                || lk.equals("exit_finalmask")
                || lk.equals("exitfinalmask");
        });
        // Hidden peer/scan_fresh must not override the visible
        // address/port or re-enable auto-scan (audit v2.56).
        q.keySet().removeIf(k -> k.trim().equalsIgnoreCase("peer")
                || Profile.isScanFreshKey(k));
        q.put("protocol", f.protocol);
        // Only fields relevant to the chosen protocol are written, so
        // a hidden MASQUE field can never affect a WireGuard save.
        if (overMasque(f.protocol)) {
            q.put("transport", f.transport);
            if (f.fragment && f.transport.equals("h2")) {
                q.put("fragment", "1");
            }
        }
        q.put("scan", f.scan);
        if (overMasque(f.protocol)) {
            q.put("fingerprint", f.fingerprint);
            if (f.transport.equals("h3")) q.put("opener", f.opener);
            if (!f.handshake.trim().isEmpty()
                    && f.transport.equals("h3")) {
                q.put("handshake_via", f.handshake.trim());
            }
        }
        if (!f.exitCountry.trim().isEmpty()) {
            q.put("exit_loc", f.exitCountry.trim().toUpperCase(Locale.ROOT));
        }
        if (!f.psiphonRegion.trim().isEmpty()
                && !f.psiphon.equals("off")) {
            q.put("psiphon_region", f.psiphonRegion.trim().toUpperCase(Locale.ROOT));
        }
        if (!f.dialMode.trim().isEmpty()) q.put("dialMode", f.dialMode.trim());
        if (!f.exitFinalMask.trim().isEmpty()) {
            q.put("finalMask", f.exitFinalMask.trim());
        }
        if (!f.psiphon.equals("off")) q.put("psiphon", f.psiphon);
        if (f.handshakePsiphon && overMasque(f.protocol)
                && !f.handshakeRegion.trim().isEmpty()) {
            q.put("handshake_via",
                    f.handshakeRegion.trim().toUpperCase(Locale.ROOT));
        }
        if (f.protocol.equals("gool") && !f.nat64.trim().isEmpty()) {
            q.put("nat64", f.nat64.trim());
        }
        if (twoHops(f.protocol)) {
            if (!f.outerHop.trim().isEmpty()) {
                q.put("outer_hop", f.outerHop.trim());
            }
            if (!f.innerHop.trim().isEmpty()) {
                q.put("inner_hop", f.innerHop.trim());
            }
        }
        q.put("ip", f.ipVersion);
        if (!f.apiAddress.trim().isEmpty()) q.put("api_address", f.apiAddress.trim());
        if (!f.apiSni.trim().isEmpty()) q.put("api_sni", f.apiSni.trim());
        if (!f.apiHost.trim().isEmpty()) q.put("api_host", f.apiHost.trim());
        if (!"auto".equals(f.psiphonMode)) q.put("psiphon_mode", f.psiphonMode);
        if (!f.psiphonTactics.trim().isEmpty()) q.put("psiphon_tactics", f.psiphonTactics.trim());
        if (!f.psiphonCdnIps.trim().isEmpty()) q.put("psiphon_cdn_ips", f.psiphonCdnIps.trim());
        if (!f.psiphonCdnSni.trim().isEmpty()) q.put("psiphon_cdn_sni", f.psiphonCdnSni.trim());
        if (!f.psiphonCdnSets.trim().isEmpty()) q.put("psiphon_cdn_sets", f.psiphonCdnSets.trim());
        // Provenance: extra must never carry a forged marker or a
        // second dns alias; the switch state here is the explicit
        // UI choice and the only source of the marker.
        q.keySet().removeIf(k -> Profile.isUserDnsOutsideKey(k)
                || k.trim().equalsIgnoreCase("dnsInside")
                || k.trim().equalsIgnoreCase("dns-inside"));
        if (!f.targetStrategy.trim().isEmpty()) {
            q.put("target_strategy", f.targetStrategy.trim());
        }
        if (!f.privateKey.trim().isEmpty()) q.put("privateKey", f.privateKey.trim());
        if (!f.publicKey.trim().isEmpty()) q.put("publicKey", f.publicKey.trim());
        p.params.clear();
        p.params.putAll(q);
        p.credential = f.privateKey.trim();
        p.rawLink = p.toLink();
        p.refreshId();
        return p;
    }

    /** Redacted Aether command preview (no key material). */
    public static String previewCommand(Fields f) {
        Profile p = toProfile(f, null);
        // Preview must not show the dead fixed defaults: live
        // session ports when running, else 0 = random at start.
        List<String> args = AetherEngine.buildArgs(p, "<native>",
                "<data>/aether", AetherEngine.sessionSocksPort(),
                AetherEngine.sessionPsiphonPort());
        StringBuilder sb = new StringBuilder();
        for (String a : args) {
            if (sb.length() > 0) sb.append(' ');
            sb.append(a.contains(" ") ? "'" + a + "'" : a);
        }
        return sb.toString();
    }
}
