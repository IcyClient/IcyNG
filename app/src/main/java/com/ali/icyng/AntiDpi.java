package com.ali.icyng;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * SNI-spoofing / anti-DPI settings model (pure Java).
 *
 * Applied on the STOCK Xray core (verified finalmask/tlsSettings docs):
 *  - fragment finalmask (tcp: packets/lengths/delays/maxSplit)
 *  - TLS fingerprint (fp, incl. "unsafe"), ALPN, ECH config list,
 *    cipherSuites, decoy SNI (tlsSettings.serverName != address)
 * dialMode oob/ttl/Decoy222 (SNI spoofing) IS applied via
 * streamSettings.sockopt.dialMode on the bundled patterniha
 * AndroidLibXrayLite v26.12.27 core (LGPL/MPL). Default OFF, strict
 * default ON, never combined with fragment. Grammar:
 *   oob[.4|.6].<bytes> | ttl[.4|.6].<ttls> |
 *   Decoy222.[strict.][transmitfile.][cut3|cut4.]
 *           [hello|swap|hex|get|post|embed.][1..255|ipopt|md5.]<decoy>
 */
public class AntiDpi {
    // Stock-core-applied
    public boolean fragmentEnabled = false;
    public String fragmentPackets = "tlshello";   // or "1-3"
    public String fragmentLengths = "10-20";      // csv of ranges
    public String fragmentDelays = "10-20";
    public String fragmentMaxSplit = "";          // "" = core default
    public String fingerprint = "";               // chrome/firefox/safari/unsafe/...
    public String alpn = "";                      // csv
    public String echConfig = "";                 // ECH config list (base64)
    public String cipherSuites = "";              // tlsSettings.cipherSuites
    public String decoySni = "";                  // serverName override (SNI spoof)
    // Patched-core only (Decoy222/SniMirage + PattNG dial modes)
    public String dialMode = "";                  // ""|oob|ttl|decoy|Decoy222
    public String decoyMethod = "";               // hello|swap|get|post|embed|hex
    public String decoyDrop = "";                 // auto|ttl|ipopt|md5
    public int decoyTtl = 0;                      // 1..255 when drop=ttl
    public boolean decoyStrict = true;            // fail closed if decoy fails
    public String decoyStrictRaw = "";            // as imported, for validation
    public String decoyFingerprint = "";

    public boolean hasStockSettings() {
        return fragmentEnabled || !fingerprint.isEmpty() || !alpn.isEmpty()
                || !echConfig.isEmpty() || !cipherSuites.isEmpty() || !decoySni.isEmpty();
    }
    public boolean hasPatchedOnlySettings() {
        String d = dialMode.trim().toLowerCase(Locale.ROOT);
        return !d.isEmpty() && !d.equals("none") && !d.equals("normal");
    }
    /** Notes for UI (dialMode applies on the bundled patched core). */
    public List<String> unsupportedNotes() {
        List<String> out = new ArrayList<>();
        if (hasPatchedOnlySettings() && fragmentEnabled) {
            out.add("dialmode-not-combinable-with-fragment");
        }
        if (hasPatchedOnlySettings() && buildDialMode().isEmpty()) {
            out.add("dialmode-incomplete:" + dialMode);
        }
        return out;
    }

    /** Canonical sockopt.dialMode string, "" when off/incomplete. */
    public String buildDialMode() {
        String d = dialMode.trim();
        if (d.isEmpty() || d.equalsIgnoreCase("none") || d.equalsIgnoreCase("normal")) return "";
        // Full grammar already in the value (contains a dot after the mode).
        if (d.contains(".")) return isValidDialMode(d) ? d : "";
        switch (d.toLowerCase(Locale.ROOT)) {
            case "oob": return "oob.1";
            case "ttl": return "ttl." + (decoyTtl > 0 ? decoyTtl : 64);
            case "decoy": case "decoy222": case "mirage": case "snimirage": {
                // Bare mode with no decoy uses the valid default decoy
                // instead of silently producing no dialMode.
                if (decoySni.trim().isEmpty()) {
                    return AetherEditor.DEFAULT_DIALMODE;
                }
                StringBuilder sb = new StringBuilder("Decoy222.");
                if (decoyStrict) sb.append("strict.");
                String method = decoyMethod.isEmpty() ? "swap" : decoyMethod.toLowerCase(Locale.ROOT);
                sb.append(method).append(".");
                String drop = decoyDrop.toLowerCase(Locale.ROOT);
                if (drop.equals("ipopt") || drop.equals("md5")) sb.append(drop).append(".");
                else if (decoyTtl > 0) sb.append(decoyTtl).append(".");
                sb.append(decoySni);
                return sb.toString();
            }
            default: return "";
        }
    }

    /** Validate a full dialMode grammar string. */
    public static boolean isValidDialMode(String v) {
        if (v == null || v.trim().isEmpty()) return true;
        String d = v.trim();
        String low = d.toLowerCase(Locale.ROOT);
        if (low.equals("none") || low.equals("normal")) return true;
        if (low.startsWith("oob")) {
            return low.matches("oob(\\.[46])?\\.\\d+(-\\d+)?(,\\d+(-\\d+)?)*")
                    || low.equals("oob");
        }
        if (low.startsWith("ttl")) {
            if (low.equals("ttl")) return true;
            if (!low.matches("ttl(\\.[46])?\\.\\d+(-\\d+)?(,\\d+)*")) return false;
            for (String n : low.replaceAll("^ttl(\\.[46])?\\.", "").split("[-,]")) {
                int t = Profile.parseInt(n);
                if (t < 1 || t > 255) return false;
            }
            return true;
        }
        if (low.startsWith("decoy222") || low.startsWith("decoy")
                || low.startsWith("mirage") || low.startsWith("snimirage")) {
            if (!d.contains(".")) return true; // bare mode, decoy from settings
            String rest = d.substring(d.indexOf('.') + 1);
            // Optional tokens, then the decoy hostname (rest, may contain dots)
            boolean changed = true;
            while (changed) {
                changed = false;
                String rlow = rest.toLowerCase(Locale.ROOT);
                for (String tok : new String[]{"strict.", "transmitfile.", "cut3.", "cut4.",
                        "hello.", "swap.", "hex.", "get.", "post.", "embed.", "auto.",
                        "ipopt.", "md5."}) {
                    if (rlow.startsWith(tok)) { rest = rest.substring(tok.length()); changed = true; break; }
                }
                if (!changed) {
                    java.util.regex.Matcher m = java.util.regex.Pattern
                            .compile("^(\\d{1,3})\\.(.+)$").matcher(rest);
                    if (m.matches()) {
                        int t = Profile.parseInt(m.group(1));
                        if (t >= 1 && t <= 255) { rest = m.group(2); changed = true; }
                    }
                }
            }
            return rest.matches("[A-Za-z0-9.-]+") && rest.contains(".");
        }
        return false;
    }

    public List<String> validate() {
        List<String> out = new ArrayList<>();
        if (!isValidDialMode(dialMode)) out.add("unknown-dialmode");
        if (hasPatchedOnlySettings() && fragmentEnabled) out.add("dialmode+fragment");
        if (!decoyMethod.isEmpty() && !decoyMethod.matches("(?i)hello|swap|get|post|embed|hex")) {
            out.add("unknown-decoy-method");
        }
        if (!decoyDrop.isEmpty() && !decoyDrop.matches("(?i)auto|ttl|ipopt|md5")) {
            out.add("unknown-decoy-drop");
        }
        if (decoyTtl < 0 || decoyTtl > 255) out.add("bad-decoy-ttl");
        if (fragmentEnabled) {
            if (!fragmentPackets.equals("tlshello") && !fragmentPackets.matches("\\d+-\\d+")) {
                out.add("bad-fragment-packets");
            }
            if (!isRangeCsv(fragmentLengths)) out.add("bad-fragment-lengths");
            if (!isRangeCsv(fragmentDelays)) out.add("bad-fragment-delays");
            if (!fragmentMaxSplit.isEmpty() && !isRangeCsv(fragmentMaxSplit)) {
                out.add("bad-fragment-maxsplit");
            }
        }
        if (!fingerprint.isEmpty() && !fingerprint.matches(
                "(?i)chrome|firefox|safari|ios|android|edge|360|qq|random|randomized|unsafe|none")) {
            out.add("unknown-fingerprint");
        }
        if (!alpn.isEmpty() && !alpn.matches("[A-Za-z0-9._/-]+(\\s*,\\s*[A-Za-z0-9._/-]+)*")) {
            out.add("bad-alpn");
        }
        if (!echConfig.isEmpty() && !echConfig.equalsIgnoreCase("off")
                && !echConfig.equalsIgnoreCase("auto")
                && B64.decodeCanonical(echConfig.trim()) == null
                && !echConfig.trim().matches("[A-Za-z0-9+/_=-]+")) {
            out.add("bad-ech");
        }
        if (!cipherSuites.isEmpty()
                && !cipherSuites.matches("[A-Za-z0-9_:\\-]+(\\s*,\\s*[A-Za-z0-9_:\\-]+)*")) {
            out.add("bad-ciphersuites");
        }
        if (!decoySni.isEmpty()
                && !decoySni.matches("[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?")) {
            out.add("bad-decoy-sni");
        }
        if (!decoyStrictRaw.isEmpty() && !decoyStrictRaw.matches(
                "(?i)0|1|true|false|yes|no|on|off")) {
            out.add("unknown-decoy-strict");
        }
        return out;
    }

    static boolean isRangeCsv(String s) {
        if (s == null || s.trim().isEmpty()) return false;
        for (String part : s.split(",")) {
            String p = part.trim();
            if (!p.matches("\\d+") && !p.matches("\\d+-\\d+")) return false;
        }
        return true;
    }

    /** Read from profile params (link-carried anti-DPI fields). */
    public static AntiDpi fromProfile(Profile p) {
        AntiDpi a = new AntiDpi();
        a.fingerprint = p.paramAny("fp", "fingerprint", "utls");
        a.alpn = p.param("alpn");
        a.echConfig = p.paramAny("ech", "echConfigList", "ech_config");
        if (a.echConfig.equalsIgnoreCase("off")
                || a.echConfig.equalsIgnoreCase("auto")) a.echConfig = "";
        a.cipherSuites = p.paramAny("cipherSuites", "ciphersuites", "cs");
        a.decoySni = p.paramAny("decoySni", "decoy_sni", "sniSpoof", "spoofSni");
        a.dialMode = p.dialMode();
        a.decoyMethod = p.paramAny("decoyMethod", "mirageMethod");
        a.decoyDrop = p.paramAny("decoyDrop", "dropStrategy");
        a.decoyTtl = Math.max(0, Profile.parseInt(p.paramAny("decoyTtl", "ttl")));
        a.decoyStrictRaw = p.paramAny("decoyStrict", "strict");
        a.decoyStrict = !"0".equals(a.decoyStrictRaw)
                && !"false".equalsIgnoreCase(a.decoyStrictRaw)
                && !"no".equalsIgnoreCase(a.decoyStrictRaw)
                && !"off".equalsIgnoreCase(a.decoyStrictRaw);
        a.fragmentMaxSplit = p.paramAny("fragmentMaxSplit", "maxSplit");
        a.decoyFingerprint = p.paramAny("decoyFingerprint", "mirageFingerprint");
        String frag = p.paramAny("fragment", "frag");
        // fragment=0/false/off means OFF, not a broken fragment
        // spec that fails the connect (audit v2.30).
        if (frag.equals("0") || frag.equalsIgnoreCase("false")
                || frag.equalsIgnoreCase("off")
                || frag.equalsIgnoreCase("none")) frag = "";
        if (!frag.isEmpty()) {
            // "packets,lengths,delays" e.g. "tlshello,10-20,10-20"
            String[] parts = frag.split(",");
            a.fragmentEnabled = true;
            if (parts.length > 0 && !parts[0].trim().isEmpty()) a.fragmentPackets = parts[0].trim();
            if (parts.length > 1 && !parts[1].trim().isEmpty()) a.fragmentLengths = parts[1].trim();
            if (parts.length > 2 && !parts[2].trim().isEmpty()) a.fragmentDelays = parts[2].trim();
        }
        return a;
    }

    /** Global settings override profile values only when explicitly set. */
    public AntiDpi mergedOver(AntiDpi profileLevel) {
        AntiDpi out = new AntiDpi();
        out.fragmentEnabled = fragmentEnabled || profileLevel.fragmentEnabled;
        out.fragmentPackets = fragmentEnabled ? fragmentPackets : profileLevel.fragmentPackets;
        out.fragmentLengths = fragmentEnabled ? fragmentLengths : profileLevel.fragmentLengths;
        out.fragmentDelays = fragmentEnabled ? fragmentDelays : profileLevel.fragmentDelays;
        out.fragmentMaxSplit = fragmentMaxSplit.isEmpty()
                ? profileLevel.fragmentMaxSplit : fragmentMaxSplit;
        out.fingerprint = fingerprint.isEmpty() ? profileLevel.fingerprint : fingerprint;
        out.alpn = alpn.isEmpty() ? profileLevel.alpn : alpn;
        out.echConfig = echConfig.isEmpty() ? profileLevel.echConfig
                : (echConfig.equalsIgnoreCase("off") ? "" : echConfig);
        out.cipherSuites = cipherSuites.isEmpty() ? profileLevel.cipherSuites : cipherSuites;
        out.decoySni = decoySni.isEmpty() ? profileLevel.decoySni : decoySni;
        out.dialMode = dialMode.isEmpty() ? profileLevel.dialMode : dialMode;
        out.decoyMethod = decoyMethod.isEmpty() ? profileLevel.decoyMethod : decoyMethod;
        out.decoyDrop = decoyDrop.isEmpty() ? profileLevel.decoyDrop : decoyDrop;
        out.decoyTtl = decoyTtl == 0 ? profileLevel.decoyTtl : decoyTtl;
        out.decoyStrict = decoyStrict;
        out.decoyStrictRaw = decoyStrictRaw.isEmpty()
                ? profileLevel.decoyStrictRaw : decoyStrictRaw;
        out.decoyFingerprint = decoyFingerprint.isEmpty()
                ? profileLevel.decoyFingerprint : decoyFingerprint;
        return out;
    }
}
