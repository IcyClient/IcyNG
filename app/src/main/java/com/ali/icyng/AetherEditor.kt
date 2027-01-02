package com.ali.icyng

import java.util.ArrayList
import java.util.LinkedHashMap
import java.util.Locale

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
class AetherEditor {
    private constructor() {
    }
    /** Usable sample with no secret: the engine registers its
         *  own WARP identity and scans/selects an endpoint itself. */
    /** PattNG fingerprint list (labels in the editor UI). Values are
         *  stored verbatim for round-trip; fingerprintCoreValue() maps to
         *  the stock Xray uTLS names the bundled core accepts. */
    /** Country pickers (handshake/Psiphon/exit): owner list only --
         *  Off (empty, first entry in UI) + these 28 countries, in this
         *  order. Supersedes the earlier all-ISO list (2026-12-27).
         *  Selection is independent per field. */
    /** Psiphon tactics: automatic (engine), off, on (JSON overlay). */
    /** Exit-node finalMask presets (screenshot order); raw JSON
         *  stays editable. default = no finalMask, empty = {}. */
    /** Exit-node dialMode presets (PattNG); raw grammar stays editable. */
    /** Other settings targetStrategy (sockopt on the exit hop). */
    /** WARP API defaults from the official engine help: host default
         *  api.devices.cloudflare.com, fallback api.cloudflareclient.com;
         *  SNI defaults to the host, address to the SNI name on 443. */
    /** Default Decoy222 decoy (PattNG reference grammar). */
    /** Selectable SNI presets; every field also stays manually editable. */
    /**
         * Normalize a bare Decoy222/decoy/mirage dialMode: fill the decoy
         * SNI with the valid default when empty and expand to the full
         * grammar, so picking the preset can never dead-end on save.
         * A user-chosen decoy SNI is always kept.
         */
    /** Handshake-via-Psiphon needs MASQUE over HTTP/3 and cannot
         *  combine with reverse/only Psiphon or IPv6-only (engine rule).
         *  Instead of saving an invalid combo and showing a truncated
         *  error (owner screenshot), correct the dependent fields when
         *  the handshake switch is on. Returns true if anything changed. */
    /** Reverse carrier (Psiphon carries the tunnel) runs MASQUE
         *  over HTTP/2 only; the engine forces --h2 there. Normalize
         *  the visible/saved transport to h2 so the editor never shows
         *  HTTP/3 while the engine runs HTTP/2 (audit v2.47).
         *  Returns true if anything changed. */
    /** Apply a dialMode preset to fields (Decoy222 fills the decoy). */
    /** Stored PattNG fingerprint -> stock Xray uTLS fingerprint name.
         *  chrome120/shuffle variants have no distinct stock name, so they
         *  map to their browser family; semi-python/go mean no browser
         *  mimicry (unsafe = plain TLS stack). "" = do not set. */
    /** Preset name -> FinalMaskObject JSON ("" for default/none).
         *  Exact screenshot values: tlshello-0-len lengths 0/104/1,
         *  tlshello lengths 6/98/1, both then delays 0, maxSplit 0 and
         *  a second 1-1 fragment lengths 114/1, delays 1, maxSplit 11;
         *  udp-noise = 24 noise packets rand 1200-1230, delay 10,
         *  reset 28. */
    /** Exit-node choices for the editor: "freedom" first (the
         *  default), then usable user configs by id, then the current
         *  value when it is missing/unusable so it stays visible and
         *  changeable instead of silently failing at connect. */
    /** Which preset a stored finalMask JSON matches ("custom" if none). */
    // Compare parsed JSON, not spelling: reordered keys or
    // whitespace in a stored preset is still that preset.
    /** MASQUE carries the tunnel (transport/SNI/ECH/opener apply). */
    /** Two hops (outer/inner) instead of one address/port. */
    /**
         * Field-visibility matrix (PattNG pattern): which editor groups a
         * protocol/transport/psiphon/handshake combination shows. Groups:
         * transport, masqueSni, ech, fragment, fingerprint, opener,
         * handshake, psiphonDetails, addressPort, hops.
         */
    // Reverse is HTTP/2 on the wire whatever was stored: show
    // fragment, hide opener/handshake (audit v2.47).
    class Fields {
        @JvmField var remarks: String? = ""
        @JvmField var address: String? = ""
        @JvmField var port: Int = 443
        @JvmField var protocol: String? = "wg"
        @JvmField var transport: String? = "h3"
        @JvmField var sni: String? = "auto"
        @JvmField var ech: Boolean = false
        /** Exact stored ECH value ("auto" or base64 config list);
         *  Base64 ECH is case-sensitive, preserved verbatim so
         *  saving never destroys it. */
        @JvmField var echValue: String? = ""
        // off by default; user opt-in only
        @JvmField var fragment: Boolean = false
        // Engine/PattNG defaults (row 27): new profiles only;
        // a stored scan value is never rewritten by this default.
        @JvmField var scan: String? = "balanced"
        // log default (v2.78)
        @JvmField var obfuscation: String? = "automatic"
        @JvmField var fingerprint: String? = "chrome"
        @JvmField var opener: String? = "auto"
        @JvmField var handshake: String? = ""
        // handshake-via CC|url
        @JvmField var exitCountry: String? = ""
        // MASQUE/WARP --exit-loc CC, "" = auto
        @JvmField var psiphonRegion: String? = ""
        // --psiphon-region CC, "" = auto
        @JvmField var dialMode: String? = ""
        // exit-node dialMode
        @JvmField var exitNode: String? = "freedom"
        @JvmField var exitFinalMask: String? = ""
        // raw FinalMaskObject JSON
        @JvmField var psiphon: String? = "off"
        // off|chain|reverse|only
        @JvmField var handshakePsiphon: Boolean = false
        @JvmField var handshakeRegion: String? = ""
        // handshake country, independent
        @JvmField var nat64: String? = ""
        // gool only: --nat64 spec
        @JvmField var outerHop: String? = ""
        // two-hop outer ip:port
        @JvmField var innerHop: String? = ""
        // two-hop inner ip:port
        @JvmField var innerSeenOnly: Boolean = false
        // scanned inner shown but not pinned (outer-only)
        @JvmField var ipVersion: String? = "v4"
        @JvmField var apiAddress: String? = ""
        // --api-address
        @JvmField var apiSni: String? = ""
        // --api-sni
        @JvmField var apiHost: String? = ""
        // --api-host
        @JvmField var psiphonMode: String? = "auto"
        // --psiphon-mode auto|cdn|direct
        @JvmField var psiphonTacticsMode: String? = "automatic"
        // automatic|off|on
        @JvmField var dnsInside: Boolean = true
        // DNS inside tunnel (Other)
        @JvmField var targetStrategy: String? = "ForceIPv4v6"
        // sockopt targetStrategy
        @JvmField var decoySni: String? = ""
        // Decoy222 decoy host
        @JvmField var psiphonTactics: String? = ""
        // JSON overlay -> --psiphon-config
        @JvmField var psiphonCdnIps: String? = ""
        // --psiphon-cdn-ips
        @JvmField var psiphonCdnSni: String? = ""
        // --psiphon-cdn-sni
        @JvmField var psiphonCdnSets: String? = ""
        // --psiphon-cdn-sets
        @JvmField var psiphonBundled: Boolean = true
        // Stored legacy Tor PT choice: preserved verbatim,
        // fail-closed at connect; no selector remains.
        @JvmField var torPt: String? = ""
        // built-in server list (engine default)
        @JvmField var privateKey: String? = ""
        @JvmField var publicKey: String? = ""
        /** Unknown params preserved verbatim for round-trip. */
        @JvmField val extra: MutableMap<String?, String?>? = LinkedHashMap<String?, String?>()
    }
    companion object {
        @JvmField val PROTOCOLS: Array<String?>? = arrayOf("masque", "wg", "gool", "mim", "gool-classic")
        @JvmField val PSIPHON_MODES: Array<String?>? = arrayOf("auto", "cdn", "direct")
        @JvmField val CDN_SETS: Array<String?>? = arrayOf("cloudflare", "fastly", "cloudfront", "psiphon-akamai", "psiphon-bunny", "vercel", "github", "curated-fronting", "legacy-android-overrides")
        @JvmField val TRANSPORTS: Array<String?>? = arrayOf("h3", "h2")
        const val SAMPLE_LINK: String = "aether://?protocol=masque&scan=turbo#Aether sample"
        @JvmField val SCAN_MODES: Array<String?>? = arrayOf("turbo", "balanced", "thorough", "verified", "ironclad")
        @JvmField val OBFUSCATIONS: Array<String?>? = arrayOf("automatic", "off", "light", "firewall", "balanced", "gfw", "aggressive")
        @JvmField val FINGERPRINTS: Array<String?>? = arrayOf("chrome", "chrome120", "firefox", "semi-python", "go", "chrome-shuffle", "firefox-shuffle", "safari", "edge", "random", "unsafe", "none")
        @JvmField val OPENERS: Array<String?>? = arrayOf("auto", "stun", "quic-v2", "off")
        @JvmField val COUNTRIES: Array<String?>? = arrayOf("AU", "AT", "BE", "BR", "CA", "CZ", "DK", "FI", "FR", "DE", "IN", "ID", "IE", "IT", "JP", "LT", "NL", "NO", "PL", "RO", "RS", "SG", "KR", "ES", "SE", "CH", "GB", "US")
        @JvmField val TACTICS_MODES: Array<String?>? = arrayOf("automatic", "off", "on")
        @JvmField val FINALMASK_PRESETS: Array<String?>? = arrayOf("default", "tlshello-0-len", "tlshello", "udp-noise", "merge", "empty")
        @JvmField val DIALMODE_PRESETS: Array<String?>? = arrayOf("default", "oob.0", "oob.0,0", "ttl.10", "Decoy222", "Decoy222.auto.chatgpt.com", "Decoy222.1.chatgpt.com", "Decoy222.2.chatgpt.com", "Decoy222.3.chatgpt.com", "Decoy222.4.chatgpt.com", "Decoy222.5.chatgpt.com", "Decoy222.6.chatgpt.com", "Decoy222.7.chatgpt.com", "Decoy222.8.chatgpt.com", "Decoy222.9.chatgpt.com", "Decoy222.10.chatgpt.com", "Decoy222.11.chatgpt.com", "Decoy222.12.chatgpt.com", "Decoy222.13.chatgpt.com", "Decoy222.14.chatgpt.com", "Decoy222.15.chatgpt.com", "Decoy222.16.chatgpt.com")
        @JvmField val TARGET_STRATEGIES: Array<String?>? = arrayOf("", "ForceIPv4", "ForceIPv6", "ForceIPv4v6", "ForceIPv6v4")
        const val API_HOST_DEFAULT: String = "api.devices.cloudflare.com"
        const val API_HOST_FALLBACK: String = "api.cloudflareclient.com"
        const val DEFAULT_DECOY_SNI: String = "chatgpt.com"
        const val DEFAULT_DIALMODE: String = ("Decoy222.auto." + DEFAULT_DECOY_SNI)
        @JvmField val MASQUE_SNI_PRESETS: Array<String?>? = arrayOf("auto", "chatgpt.com", "Grok.com", "Chess.com")
        @JvmField val DECOY_SNI_PRESETS: Array<String?>? = arrayOf("chatgpt.com", "www.google.com", "www.microsoft.com", "www.cloudflare.com", "www.apple.com", "discord.com")
        @JvmField val API_SNI_PRESETS: Array<String?>? = arrayOf(API_HOST_DEFAULT, API_HOST_FALLBACK, "www.cloudflare.com")
        @JvmField val CDN_SNI_PRESETS: Array<String?>? = arrayOf("www.cloudflare.com", "www.google.com", "www.microsoft.com", "chatgpt.com")
        @JvmField val MANUAL_SNI_PRESETS: Array<String?>? = DECOY_SNI_PRESETS
        @JvmStatic fun normalizeDialMode(f: AetherEditor.Fields?) {
            var dm: String = (if (((f)!!.dialMode == null)) "" else ((f)!!.dialMode)!!.trim { it <= ' ' })
            var low: String? = (dm)!!.lowercase(Locale.ROOT)
            if (((((low)!!.equals("decoy222") || (low)!!.equals("decoy")) || (low)!!.equals("mirage")) || (low)!!.equals("snimirage"))) {
                if ((((f)!!.decoySni == null) || (((f)!!.decoySni)!!.trim { it <= ' ' })!!.isEmpty())) {
                    (f)!!.decoySni = DEFAULT_DECOY_SNI
                }
                (f)!!.dialMode = ("Decoy222.auto." + ((f)!!.decoySni)!!.trim { it <= ' ' })
            }
        }
        @JvmStatic fun normalizeHandshakeCombo(f: AetherEditor.Fields?): Boolean {
            if (((f == null) || !((f)!!.handshakePsiphon))) {
                return false
            }
            var changed: Boolean = false
            if (!(overMasque((f)!!.protocol))) {
                (f)!!.protocol = "masque"
                changed = true
            }
            if ("h2".equals((f)!!.transport)) {
                (f)!!.transport = "h3"
                changed = true
            }
            if (("reverse".equals((f)!!.psiphon) || "only".equals((f)!!.psiphon))) {
                (f)!!.psiphon = "chain"
                changed = true
            }
            if ("v6".equals((f)!!.ipVersion)) {
                (f)!!.ipVersion = "both"
                changed = true
            }
            return changed
        }
        @JvmStatic fun normalizeReverseCombo(f: AetherEditor.Fields?): Boolean {
            if ((((f == null) || !("reverse".equals(norm((f)!!.psiphon)))) || !(overMasque((f)!!.protocol)))) {
                return false
            }
            var changed: Boolean = false
            if (!("h2".equals((f)!!.transport))) {
                (f)!!.transport = "h2"
                changed = true
            }
            if (!("off".equals((f)!!.opener))) {
                (f)!!.opener = "off"
                changed = true
            }
            if ((f)!!.handshakePsiphon) {
                (f)!!.handshakePsiphon = false
                changed = true
            }
            return changed
        }
        @JvmStatic fun applyDialModePreset(f: AetherEditor.Fields?, preset: String?) {
            if (((preset == null) || (preset)!!.equals("default"))) {
                (f)!!.dialMode = ""
                return
            }
            (f)!!.dialMode = preset
            normalizeDialMode(f)
        }
        @JvmStatic fun fingerprintCoreValue(fp: String?): String? {
            when (normalizeFingerprint(fp)) {
                "chrome", "chrome120", "chrome-shuffle" -> {
                    return "chrome"
                }
                "firefox", "firefox-shuffle" -> {
                    return "firefox"
                }
                "safari" -> {
                    return "safari"
                }
                "edge" -> {
                    return "edge"
                }
                "random" -> {
                    return "random"
                }
                "semi-python", "go", "unsafe" -> {
                    return "unsafe"
                }
                else -> {
                    return ""
                }
            }
        }
        @JvmStatic fun finalMaskPresetJson(preset: String?): String? {
            when (norm(preset)) {
                "empty" -> {
                    return "{}"
                }
                "tlshello-0-len" -> {
                    return tlsHelloMask("0", "104", "1")
                }
                "tlshello" -> {
                    return tlsHelloMask("6", "98", "1")
                }
                "udp-noise" -> {
                    var sb: StringBuilder? = StringBuilder(("{\"udp\":[{\"type\":\"noise\",\"settings\":" + "{\"reset\":\"28\",\"noise\":["))
                    var i____loop1: Int = 0
                    __loop1@ while ((i____loop1 < 24)) {
                        if ((i____loop1 > 0)) {
                            (sb)!!.append(',')
                        }
                        (sb)!!.append(("{\"rand\":\"1200-1230\"," + "\"delay\":\"10\"}"))
                        i____loop1++
                    }
                    return ((sb)!!.append("]}}]}"))!!.toString()
                }
                "merge" -> {
                    return "{\"tcp\":[{\"type\":\"merge\",\"settings\":{}}]}"
                }
                else -> {
                    return ""
                }
            }
        }
        private @JvmStatic fun tlsHelloMask(a: String?, b: String?, c: String?): String? {
            return (((((((((((("{\"tcp\":[" + "{\"type\":\"fragment\",\"settings\":") + "{\"packets\":\"tlshello\",\"lengths\":[\"") + a) + "\",\"") + b) + "\",\"") + c) + "\"],") + "\"delays\":[\"0\"],\"maxSplit\":\"0\"}},") + "{\"type\":\"fragment\",\"settings\":") + "{\"packets\":\"1-1\",\"lengths\":[\"114\",\"1\"],") + "\"delays\":[\"1\"],\"maxSplit\":\"11\"}}]}")
        }
        @JvmStatic fun exitNodeOptions(profiles: MutableList<Profile?>?, selfId: String?, current: String?): MutableList<String?>? {
            var `out`: MutableList<String?>? = ArrayList<String?>()
            (`out`)!!.add("freedom")
            if ((profiles != null)) {
                __loop2@ for (p in (profiles)!!) {
                    if (((((p == null) || ((p)!!.id == null)) || ((p)!!.id)!!.isEmpty()) || ((p)!!.id)!!.equals(selfId))) {
                        continue@__loop2
                    }
                    if (("custom".equals((p)!!.protocol) || "aether".equals((p)!!.protocol) || Profile.isRemovedProtocol((p)!!.protocol) || !(((p)!!.`param`("detour_protocol"))!!.isEmpty()) || !(p)!!.isConnectable())) {
                        continue@__loop2
                    }
                    if (!((`out`)!!.contains(((p)!!.id)!!))) {
                        (`out`)!!.add((p)!!.id)
                    }
                }
            }
            var cur: String = (if ((current == null)) "" else (current)!!.trim { it <= ' ' })
            if (((!((cur)!!.isEmpty()) && !((cur)!!.equals("freedom", true))) && !((`out`)!!.contains((cur)!!)))) {
                (`out`)!!.add(cur)
            }
            return `out`
        }
        @JvmStatic fun finalMaskPresetOf(json: String?): String? {
            var v: String = (if ((json == null)) "" else (json)!!.trim { it <= ' ' })
            if ((v)!!.isEmpty()) {
                return "default"
            }
            var canon: String? = canonJson(v)
            __loop3@ for (preset in (FINALMASK_PRESETS)!!) {
                var pj: String? = finalMaskPresetJson(preset)
                if (((pj)!!.equals(v) || (!((canon)!!.isEmpty()) && (canon)!!.equals(canonJson(pj))))) {
                    return preset
                }
            }
            return "custom"
        }
        private @JvmStatic fun canonJson(json: String?): String? {
            try {
                var parsed: Any? = MiniJson.parse(json)
                return (if ((parsed == null)) "" else MiniJson.stringify(sortJson(parsed)))
            } catch (e: Exception) {
                return ""
            }
        }
        private @JvmStatic fun sortJson(node: Any?): Any? {
            if ((node is MutableMap<*, *>)) {
                var `out`: MutableMap<String?, Any?>? = java.util.TreeMap<String?, Any?>()
                __loop4@ for (e in ((((node) as MutableMap<*, *>?))!!.entries)!!) {
                    (`out`)!!.put(java.lang.String.valueOf((e)!!.key), sortJson((e)!!.value))
                }
                return `out`
            }
            if ((node is MutableList<*>)) {
                var `out`: MutableList<Any?>? = ArrayList<Any?>()
                __loop5@ for (v in (((node) as MutableList<*>?))!!) {
                    (`out`)!!.add(sortJson(v))
                }
                return `out`
            }
            return node
        }
        @JvmField val IP_VERSIONS: Array<String?>? = arrayOf("both", "v4", "v6")
        @JvmField val SHAPES: Array<String?>? = arrayOf("off", "chain", "reverse", "only")
        /** PattNG link protocol names -> internal names.
             *  PattNG meaning: gool = WARP-in-WARP, wg-over-masque
             *  is separate. Internal stored names are unchanged
             *  (gool = WG-over-MASQUE engine word, gool-classic =
             *  WARP-in-WARP), so stored profiles keep their
             *  meaning; only link import/export translates.
             *  Unknown names pass through for explicit validation. */
        @JvmStatic fun protocolFromLink(protocol: String?): String? {
            return when (norm(protocol)) {
                "gool" -> "gool-classic"
                else -> normalizeProtocol(protocol)
            }
        }
        /** Internal name -> PattNG link protocol name. */
        @JvmStatic fun protocolToLink(protocol: String?): String? {
            return when (normalizeProtocol(protocol)) {
                "gool" -> "wg-over-masque"
                "gool-classic", "wiw" -> "gool"
                else -> normalizeProtocol(protocol)
            }
        }
        @JvmStatic fun normalizeProtocol(protocol: String?): String? {
            return when (norm(protocol)) {
                "wg-over-masque", "wireguard-over-masque" -> "gool"
                "masque-in-masque" -> "mim"
                "warp", "wireguard" -> "wg"
                "warp-in-warp", "wiw" -> "gool-classic"
                else -> norm(protocol)
            }
        }
        /** Card/badge label matching the editor chooser
         *  (table 17): legacy stored shapes show their real
         *  meaning, unknown values stay visible verbatim. */
        @JvmStatic fun protocolDisplayLabel(protocol: String?): String {
            return when (normalizeProtocol(protocol)) {
                "masque" -> "MASQUE"
                "wg" -> "WireGuard"
                "gool" -> "WireGuard over MASQUE (wg-over-masque)"
                "mim" -> "MASQUE-in-MASQUE (mim)"
                "gool-classic" -> "WARP-in-WARP (gool)"
                else -> (protocol ?: "?").trim { it <= ' ' }
                    .ifEmpty { "?" }
            }
        }
        /** PattNG fingerprint spellings -> stored editor values
         *  (row 22): chrome-120 imported from a link must not
         *  fail validation or round-trip as an unknown value. */
        @JvmStatic fun normalizeFingerprint(fp: String?): String? {
            return when (norm(fp)) {
                "chrome-120", "chrome_120" -> "chrome120"
                "chrome_shuffle" -> "chrome-shuffle"
                "firefox_shuffle" -> "firefox-shuffle"
                "semi_python" -> "semi-python"
                else -> norm(fp)
            }
        }
        @JvmStatic fun overMasque(protocol: String?): Boolean {
            var p: String? = normalizeProtocol(protocol)
            return (((p)!!.equals("masque") || (p)!!.equals("mim")) || (p)!!.equals("gool"))
        }
        /** Editor shows outer/inner fields for these shapes. */
        @JvmStatic fun twoHops(protocol: String?): Boolean {
            var p: String? = normalizeProtocol(protocol)
            return (((p)!!.equals("mim") || (p)!!.equals("gool")) || (p)!!.equals("gool-classic") || (p)!!.equals("wiw"))
        }
        /** Only wiw/gool-classic scan BOTH hops (v2.95 root fix):
             *  gool scans the MASQUE gateway only (inner WG comes
             *  from the gool key, --gool-peer optional) and mim's
             *  inner is chosen by the engine. Requiring a distinct
             *  inner made WG-over-MASQUE scan never record. */
        @JvmStatic fun scanRequiresPair(protocol: String?): Boolean {
            var p: String? = normalizeProtocol(protocol)
            return ((p)!!.equals("wiw") || (p)!!.equals("gool-classic"))
        }
        @JvmStatic fun scanOuterOnly(protocol: String?): Boolean {
            var p: String? = normalizeProtocol(protocol)
            return ((p)!!.equals("gool") || (p)!!.equals("mim"))
        }
        /** Only wiw/gool-classic requires a distinct scanned pair;
         *  gool/mim connect with a proven outer alone (inner is
         *  identity-derived / engine-chosen). Root diagnosis A1. */
        @JvmStatic fun pairRequired(protocol: String?): Boolean {
            var p: String? = normalizeProtocol(protocol)
            return ((p)!!.equals("gool-classic") || (p)!!.equals("wiw"))
        }
        @JvmStatic fun visibleGroups(protocol: String?, transport: String?, psiphon: String?, handshakePsiphon: Boolean): MutableSet<String?>? {
            var v: MutableSet<String?>? = java.util.HashSet<String?>()
            var om: Boolean = overMasque(protocol)
            var h2: Boolean = ("h2".equals(norm(transport)) || "reverse".equals(norm(psiphon)))
            if (om) {
                (v)!!.add("transport")
                (v)!!.add("masqueSni")
                (v)!!.add("ech")
                (v)!!.add("fingerprint")
                if (h2) {
                    (v)!!.add("fragment")
                } else {
                    (v)!!.add("opener")
                }
                if (!(h2)) {
                    (v)!!.add("handshake")
                }
            }
            if ((!("off".equals(norm(psiphon))) || handshakePsiphon)) {
                (v)!!.add("psiphonDetails")
            }
            if (twoHops(protocol)) {
                (v)!!.add("hops")
            } else {
                (v)!!.add("addressPort")
            }
            if ("gool".equals(norm(protocol))) {
                (v)!!.add("nat64")
            }
            return v
        }
        /** Owner rule: a scanned endpoint belongs to its protocol.
             *  Changing protocol clears address/port and both hops so the
             *  endpoint is re-scanned for the new protocol. Returns true
             *  when something was cleared. */
        @JvmStatic fun clearEndpointOnProtocolChange(f: AetherEditor.Fields?, newProtocol: String?): Boolean {
            if ((f == null)) {
                return false
            }
            var np: String? = normalizeProtocol(newProtocol)
            if (((np)!!.isEmpty() || (np)!!.equals(normalizeProtocol((f)!!.protocol)))) {
                return false
            }
            var had: Boolean = (((!(((f)!!.address)!!.isEmpty()) || ((f)!!.port != 0)) || !(((f)!!.outerHop)!!.isEmpty())) || !(((f)!!.innerHop)!!.isEmpty()))
            (f)!!.protocol = np
            (f)!!.address = ""
            (f)!!.port = 0
            (f)!!.outerHop = ""
            (f)!!.innerHop = ""
            __loop6@ for (k in arrayOf("endpoint", "outer_hop", "inner_hop", "outerHop", "innerHop", "peer")) {
                ((f)!!.extra)!!.remove(k)
            }
            return had
        }
        /** Split a scanned "host:port" / "[ipv6]:port" endpoint into
             *  {host (no brackets), port}, or null when it is not a valid
             *  endpoint. A scanned value is only ever written to the
             *  editor through this check, never as raw log text. */
        @JvmStatic fun splitScannedEndpoint(endpoint: String?): Array<String?>? {
            if ((endpoint == null)) {
                return null
            }
            var v: String = ((endpoint)!!.trim { it <= ' ' })!!.replace(Regex("%[A-Za-z0-9_.-]+(?=\\]:)"), "")
            var m: java.util.regex.Matcher? = (java.util.regex.Pattern.compile(("^(\\[[0-9a-fA-F:]+\\]|\\d{1,3}(?:\\.\\d{1,3}){3})" + ":(\\d{1,5})\$")))!!.matcher(v)
            if (!((m)!!.matches())) {
                return null
            }
            var port: Int = java.lang.Integer.parseInt((m)!!.group(2))
            if (((port < 1) || (port > 65535))) {
                return null
            }
            var host: String? = (m)!!.group(1)
            if ((host)!!.startsWith("[")) {
                host = (host)!!.substring(1, ((host)!!.length - 1))
                if (Routing.expandIpv6(host) == null) return null
            } else {
                __loop7@ for (oct in (java.util.regex.Pattern.compile("\\.").split((host)!!))!!) {
                    if ((java.lang.Integer.parseInt(oct) > 255)) {
                        return null
                    }
                }
            }
            return arrayOf(host, java.lang.String.valueOf(port))
        }
        /** Two-hop protocols dial the scanned endpoint as the outer
             *  hop; single-peer protocols take it as Address/Port. */
        @JvmStatic fun scannedEndpointIsOuterHop(protocol: String?): Boolean {
            return twoHops(protocol)
        }
        /**
             * Write a scan result into the editor fields — only when the
             * engine really connected through it, proven by a measured
             * ping > 0 from real traffic. A failed probe (-1), an
             * unmeasured candidate, or a malformed endpoint changes
             * nothing and returns false.
             */
        @JvmStatic fun applyScannedEndpoint(f: AetherEditor.Fields?, endpoint: String?, measuredPingMs: Long): Boolean {
            return applyScannedEndpoint(f, endpoint, measuredPingMs, null)
        }
        /** Protocol captured at scan start must still match: a
             *  MASQUE endpoint must never land in a WG/mim profile the
             *  user switched to mid-scan (audit v2.59). Two-hop shapes
             *  get BOTH hops from the scan (inner kept if already set)
             *  or connect deadlocks on NO_ENDPOINT_SAVED forever. */
        @JvmStatic fun applyScannedEndpoint(f: AetherEditor.Fields?, endpoint: String?, measuredPingMs: Long, scanProtocol: String?): Boolean {
            if (((f == null) || (measuredPingMs <= (0).toLong()))) {
                return false
            }
            if (((scanProtocol != null) && !((normalizeProtocol(scanProtocol))!!.equals(normalizeProtocol((f)!!.protocol))))) {
                return false
            }
            // Two-hop pair "outer\ninner" from scan (v2.89).
            if (((endpoint != null) && (endpoint)!!.contains("\n"))) {
                var pair: Array<String?>? = java.util.regex.Pattern.compile("\n").split((endpoint)!!, 2)
                if (((((pair)!!.size == 2) && (splitScannedEndpoint(((pair)!![0])!!.trim { it <= ' ' }) != null)) && (splitScannedEndpoint(((pair)!![1])!!.trim { it <= ' ' }) != null))) {
                    var outer295: String = ((pair)!![0])!!.trim { it <= ' ' }
                    var inner295: String = ((pair)!![1])!!.trim { it <= ' ' }
                    if (((outer295)!!.equals(inner295) && scanRequiresPair((f)!!.protocol))) {
                        return false
                    }
                    (f)!!.outerHop = outer295
                    // Owner v3.02/v3.03: inner hop must be
                    // displayed/pinned too ("scan works, inner
                    // hop not shown"). Outer-only scan still
                    // records outer first; a proven inner from
                    // the grace window is stored for display.
                    (f)!!.innerHop = (if ((outer295)!!.equals(inner295)
                        || ("mim".equals(normalizeProtocol((f)!!.protocol)))) "" else inner295)
                    // Outer-only (gool): scanned inner is shown
                    // and saved as inner_hop_seen only, never
                    // pinned as an engine arg (qa v3.03 F7).
                    (f)!!.innerSeenOnly = scanOuterOnly((f)!!.protocol)
                        && !((f)!!.innerHop)!!.isEmpty()
                    // Pair branch ipVersion fix (v3.04 audit): same
                    // rule as the single-endpoint branch below.
                    var pairV6: Boolean = (outer295)!!.contains("[") ||
                        (inner295)!!.contains("[") ||
                        ((splitScannedEndpoint(outer295))!![0])!!.contains(":") ||
                        ((splitScannedEndpoint(inner295))!![0])!!.contains(":")
                    var pairV4: Boolean = !(((splitScannedEndpoint(outer295))!![0])!!.contains(":")) ||
                        !(((splitScannedEndpoint(inner295))!![0])!!.contains(":"))
                    if ((pairV6 && "v4".equals((f)!!.ipVersion))) {
                        (f)!!.ipVersion = "both"
                    }
                    if ((pairV4 && "v6".equals((f)!!.ipVersion))) {
                        (f)!!.ipVersion = "both"
                    }
                    return true
                }
                return false
            }
            var hp: Array<String?>? = splitScannedEndpoint(endpoint)
            if ((hp == null)) {
                return false
            }
            if (scannedEndpointIsOuterHop((f)!!.protocol)) {
                // Never fabricate the second hop from the same
                // endpoint (v2.78): mim/gool-classic require distinct
                // hops, so an empty/equal inner stays for the user to
                // scan/set instead of a save-blocking fake pair.
                (f)!!.outerHop = (endpoint)!!.trim { it <= ' ' }
                // Outer-only result clears the previous inner
                // hop (audit v3.04): a stale inner from an
                // earlier scan/profile must not pair with the
                // new outer. Manual inner entry stays available
                // afterwards in the editor. A fresh outer-only
                // scan also clears any stale inner_hop_seen
                // (qa v3.03 F7; v303-16: stale seen inner does
                // not follow new outer).
                (f)!!.innerHop = ""
                (f)!!.innerSeenOnly = false
            } else {
                (f)!!.address = (hp)!![0]
                (f)!!.port = java.lang.Integer.parseInt((hp)!![1])
            }
            // Scan ran with both families; save that choice with the
            // endpoint or a v6 winner in a v4-only profile (or reverse)
            // may not connect (audit v2.26).
            var v6: Boolean = ((hp)!![0])!!.contains(":")
            if ((v6 && "v4".equals((f)!!.ipVersion))) {
                (f)!!.ipVersion = "both"
            }
            if ((!(v6) && "v6".equals((f)!!.ipVersion))) {
                (f)!!.ipVersion = "both"
            }
            return true
        }
        private @JvmStatic fun `in`(xs: Array<String?>?, v: String?): Boolean {
            __loop8@ for (x in (xs)!!) {
                if ((x)!!.equals(v)) {
                    return true
                }
            }
            return false
        }
        private @JvmStatic fun norm(v: String?): String? {
            return (if ((v == null)) "" else ((v)!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT))
        }
        @JvmStatic fun fromProfile(p: Profile?): AetherEditor.Fields? {
            var f: AetherEditor.Fields? = AetherEditor.Fields()
            if ((p == null)) {
                return f
            }
            (f)!!.remarks = (if (((p)!!.name == null)) "" else (p)!!.name)
            (f)!!.address = (if (((p)!!.address == null)) "" else (p)!!.address)
            // Empty port = scan (owner): never resurrect 443, or a
            // scan profile silently becomes a fixed endpoint.
            (f)!!.port = (if (((p)!!.port > 0)) (p)!!.port else 0)
            var q: MutableMap<String?, String?>? = LinkedHashMap<String?, String?>((p)!!.params)
            // Legacy shapes normalize to their real editor
            // value (table 17); unknown values are kept
            // verbatim so the editor shows them instead of
            // silently rewriting the profile to MASQUE.
            (f)!!.protocol = normalizeProtocol(
                (q)!!.remove("protocol"))
            if (((f)!!.protocol)!!.isEmpty()) {
                // Engine treats empty protocol as wg; editor
                // must show the same, not silently MASQUE.
                (f)!!.protocol = "wg"
            }
            var tr: String? = norm(first(q, "transport", "httpVersion", "http_version"))
            (f)!!.transport = (if ((((tr)!!.equals("h2") || (tr)!!.equals("http2")) || (tr)!!.equals("http/2"))) "h2" else "h3")
            var sni: String? = first(q, "masque_sni", "masqueSni", "masque-sni", "sni")
            (f)!!.sni = (if ((sni)!!.isEmpty()) "auto" else sni)
            var echRaw: String? = (q)!!.remove("ech")
            var ech: String? = norm(echRaw)
            // Missing ech = off (never auto-enabled); only an explicit
            // stored auto/value turns it on. The exact base64 value
            // is preserved (norm() lowercasing destroyed it).
            (f)!!.ech = ((ech)!!.equals("auto") || (ech)!!.equals("1")
                || (ech)!!.equals("true") || (ech)!!.equals("yes")
                || (ech)!!.equals("on")
                || (B64.decodeCanonical((echRaw ?: "").trim { it <= ' ' }) != null))
            (f)!!.echValue = (if (((ech)!!.equals("auto") || (ech)!!.equals("1")
                || (ech)!!.equals("true") || (ech)!!.equals("yes")
                || (ech)!!.equals("on"))) "auto"
                else if ((f)!!.ech) (echRaw ?: "").trim { it <= ' ' } else "")
            var frag: String? = norm(first(q, "fragment", "frag"))
            (f)!!.fragment = (((frag)!!.equals("1") || (frag)!!.equals("true")) || (frag)!!.equals("yes"))
            var scan: String? = norm((q)!!.remove("scan"))
            if ("stealth".equals(scan)) scan = "verified"
            (f)!!.scan = (if (`in`(SCAN_MODES, scan)) scan else "balanced")
            var obf: String? = norm(first(q, "obfuscation", "noize", "noise"))
            (f)!!.obfuscation = (if ((obf)!!.isEmpty()) "automatic" else obf)
            var fp: String? = normalizeFingerprint((q)!!.remove("fingerprint"))
            (f)!!.fingerprint = (if ((fp)!!.isEmpty()) "chrome" else fp)
            var op: String? = norm((q)!!.remove("opener"))
            (f)!!.opener = (if ((op)!!.isEmpty()) "auto" else op)
            (f)!!.handshake = first(q, "handshake_via", "handshake-via", "handshakeVia")
            // One handshake section only (owner): a manual CC|url value
            // migrates to switch+country; the duplicate manual field is gone.
            if (!((((f)!!.handshake)!!.trim { it <= ' ' })!!.isEmpty())) {
                var cc: String = (((java.util.regex.Pattern.compile("\\|").split((((f)!!.handshake)!!.trim { it <= ' ' })!!))!![0])!!.trim { it <= ' ' })!!.uppercase(Locale.ROOT)
                if (((cc)!!.equals("AUTO") || (cc)!!.equals("ANY"))) {
                    (f)!!.handshakePsiphon = true
                    (f)!!.handshakeRegion = ""
                } else if ((validCountry(cc) && !((cc)!!.isEmpty()))) {
                    (f)!!.handshakePsiphon = true
                    if ((((f)!!.handshakeRegion == null) || ((f)!!.handshakeRegion)!!.isEmpty())) {
                        (f)!!.handshakeRegion = cc
                    }
                }
                // v2.92 audit: CC|url URL part was silently lost.
                var hsParts: Array<String?>? = java.util.regex.Pattern.compile("\\|").split((((f)!!.handshake)!!.trim { it <= ' ' })!!, 2)
                // Row 24: url-only handshake value is preserved,
                // not dropped as an unrecognised country.
                (f)!!.handshake = (if (((hsParts)!!.size > 1)) ((hsParts)!![1])!!.trim { it <= ' ' } else if ((((f)!!.handshake)!!.trim { it <= ' ' })!!.contains("://")) ((f)!!.handshake)!!.trim { it <= ' ' } else "")
            }
            (f)!!.exitCountry = AetherEngine.normalizeRegion(first(q, "exit_loc", "exitLoc", "exit-loc", "exit_country"))
            (f)!!.psiphonRegion = AetherEngine.normalizeRegion(first(q, "psiphon_region", "psiphonRegion", "psiphon-region", "region"))
            (f)!!.dialMode = first(q, "exit_dialmode", "exitDialMode", "dialMode", "dial_mode")
            var exit: String? = first(q, "exit_node", "exitNode", "exit-node", "exit")
            (f)!!.exitNode = (if ((exit)!!.isEmpty()) "freedom" else exit)
            (f)!!.exitFinalMask = first(q, "exit_finalmask", "exitFinalMask", "finalmask", "finalMask")
            (f)!!.psiphon = shape((q)!!.remove("psiphon"))
            var shapeAlias: String? = shape((q)!!.remove("psiphon_shape"))
            if ((((f)!!.psiphon)!!.equals("off") && !((shapeAlias)!!.equals("off")))) {
                (f)!!.psiphon = shapeAlias
            }
            // Pinned peer/endpoint survives editor round-trip (v2.78).
            var peerVal: String? = first(q, "peer", "endpoint")
            if (((!((peerVal)!!.isEmpty()) && (((f)!!.address)!!.trim { it <= ' ' })!!.isEmpty()) && ((f)!!.outerHop == null))) {
            }
            /* hops read below */
            var hp: String? = norm(first(q, "handshake_psiphon", "handshakePsiphon"))
            (f)!!.handshakePsiphon = ((((f)!!.handshakePsiphon || (hp)!!.equals("1")) || (hp)!!.equals("true")) || (hp)!!.equals("yes"))
            var hsRegion: String? = (first(q, "handshake_region", "handshakeRegion"))!!.uppercase(Locale.ROOT)
            if (!((hsRegion)!!.isEmpty())) {
                (f)!!.handshakeRegion = hsRegion
            }
            // Legacy links shared one region for handshake + Psiphon:
            // give it to the handshake, and keep it for Psiphon too when
            // a Psiphon shape is on, so nothing silently changes.
            if ((((f)!!.handshakePsiphon && ((f)!!.handshakeRegion)!!.isEmpty()) && !(((f)!!.psiphonRegion)!!.isEmpty()))) {
                (f)!!.handshakeRegion = (f)!!.psiphonRegion
                if (((f)!!.psiphon)!!.equals("off")) {
                    (f)!!.psiphonRegion = ""
                }
            }
            (f)!!.nat64 = first(q, "nat64")
            (f)!!.outerHop = first(q, "outer_hop", "outerHop", "wiw_outer", "mim_outer", "gool_outer")
            (f)!!.innerHop = first(q, "inner_hop", "innerHop", "wiw_inner", "mim_inner", "gool_peer", "gool_inner")
            if ((((f)!!.innerHop)!!.isEmpty())) {
                (f)!!.innerHop = first(q, "inner_hop_seen")
                (f)!!.innerSeenOnly = !(((f)!!.innerHop)!!.isEmpty())
            }
            if (((!((peerVal)!!.isEmpty()) && (((f)!!.address)!!.trim { it <= ' ' })!!.isEmpty()) && (((f)!!.outerHop)!!.trim { it <= ' ' })!!.isEmpty())) {
                var peerHp: Array<String?>? = splitScannedEndpoint(peerVal)
                if ((peerHp != null)) {
                    (f)!!.address = (peerHp)!![0]
                    (f)!!.port = java.lang.Integer.parseInt((peerHp)!![1])
                } else if (validHostPort(peerVal)) {
                    (f)!!.address = peerVal
                }
            }
            (q)!!.remove("tor")
            var ip: String? = norm(first(q, "ip", "ipFamily", "ip_version", "ipVersion"))
            (f)!!.ipVersion = (if (((ip)!!.equals("v4") || (ip)!!.equals("ipv4"))) "v4" else (if (((ip)!!.equals("v6") || (ip)!!.equals("ipv6"))) "v6" else (if ((ip)!!.equals("both")) "both" else "v4")))
            (f)!!.apiAddress = first(q, "api_address", "apiAddress", "api-address")
            (f)!!.apiSni = first(q, "api_sni", "apiSni", "api-sni")
            (f)!!.apiHost = first(q, "api_host", "apiHost", "api-host")
            var pm: String? = norm(first(q, "psiphon_mode", "psiphonMode", "psiphon-mode", "mode"))
            (f)!!.psiphonMode = (if ((pm)!!.isEmpty()) "auto" else pm)
            var tm: String? = norm(first(q, "psiphon_tactics_mode", "tactics_mode"))
            (f)!!.psiphonTacticsMode = (if ((tm)!!.isEmpty()) "automatic" else tm)
            first(q, "dns_inside", "dnsInside")
            // Imported dns_inside=0 is not a user choice: the switch
            // shows the EFFECTIVE value (inside), so saving without
            // touching it can never launder an import into an explicit
            // opt-out. Only turning it off here stamps provenance in
            // toProfile (audit v2.42).
            (f)!!.dnsInside = (p)!!.effectiveDnsInside()
            var ts: String? = first(q, "target_strategy", "targetStrategy")
            if (!((ts)!!.isEmpty())) {
                (f)!!.targetStrategy = ts
            }
            (f)!!.decoySni = first(q, "decoy_sni", "decoySni")
            if ((((f)!!.decoySni)!!.isEmpty() && ((f)!!.dialMode)!!.startsWith("Decoy222.auto."))) {
                (f)!!.decoySni = ((f)!!.dialMode)!!.substring("Decoy222.auto.".length)
            }
            (f)!!.psiphonTactics = first(q, "psiphon_tactics", "psiphonTactics", "psiphon_config")
            (f)!!.psiphonCdnIps = first(q, "psiphon_cdn_ips", "cdnIps", "psiphon-cdn-ips")
            (f)!!.psiphonCdnSni = first(q, "psiphon_cdn_sni", "cdnSni", "psiphon-cdn-sni")
            (f)!!.psiphonCdnSets = first(q, "psiphon_cdn_sets", "cdnSets", "psiphon-cdn-sets")
            var pb: String? = norm(first(q, "psiphon_bundled", "psiphonBundled"))
            (f)!!.psiphonBundled = !((((pb)!!.equals("0") || (pb)!!.equals("false")) || (pb)!!.equals("off")))
            (f)!!.torPt = first(q, "tor_pt", "torPt") ?: ""
            (f)!!.privateKey = first(q, "privateKey", "private_key")
            (f)!!.publicKey = first(q, "publicKey", "public_key")
            if ((!(((p)!!.credential)!!.isEmpty()) && ((f)!!.privateKey)!!.isEmpty())) {
                (f)!!.privateKey = (p)!!.credential
            }
            // Consumed aliases must not duplicate into extra.
            __loop9@ for (k in arrayOf("transport", "httpVersion", "http_version", "masque_sni", "masqueSni", "masque-sni", "sni", "fragment", "frag", "obfuscation", "noize", "noise", "handshake_via", "handshake-via", "handshakeVia", "exit_loc", "exitLoc", "exit-loc", "exit_country", "psiphon_region", "psiphonRegion", "psiphon-region", "region", "exit_dialmode", "exitDialMode", "dialMode", "dial_mode", "exit_node", "exitNode", "exit-node", "exit", "exit_finalmask", "exitFinalMask", "finalmask", "finalMask", "handshake_psiphon", "handshakePsiphon", "ip", "ipFamily", "ip_version", "ipVersion", "privateKey", "private_key", "publicKey", "public_key", "api_address", "apiAddress", "api-address", "api_sni", "apiSni", "api-sni", "api_host", "apiHost", "api-host", "psiphon_mode", "psiphonMode", "psiphon-mode", "mode", "psiphon_tactics", "psiphonTactics", "psiphon_config", "psiphon_cdn_ips", "cdnIps", "psiphon-cdn-ips", "psiphon_cdn_sni", "cdnSni", "psiphon-cdn-sni", "psiphon_cdn_sets", "cdnSets", "psiphon-cdn-sets", "psiphon_bundled", "psiphonBundled", "psiphon_tactics_mode", "tactics_mode", "dns_inside", "dnsInside", "target_strategy", "targetStrategy", "decoy_sni", "decoySni", "handshake_region", "handshakeRegion", "nat64", "outer_hop", "outerHop", "wiw_outer", "mim_outer", "gool_outer", "inner_hop", "innerHop", "wiw_inner", "mim_inner", "gool_peer", "gool_inner", "inner_hop_seen", "endpoint", "server", "host", "peer", "psiphon_shape", "scan_fresh", "scan-fresh")) {
                (q)!!.remove(k)
            }
            ((f)!!.extra)!!.putAll((q)!!)
            normalizeDialMode(f)
            normalizeReverseCombo(f)
            return f
        }
        private @JvmStatic fun first(q: MutableMap<String?, String?>?, vararg keys: String?): String? {
            __loop10@ for (k in (keys)!!) {
                var v: String? = (q)!!.`get`(k)
                if (((v != null) && !(((v)!!.trim { it <= ' ' })!!.isEmpty()))) {
                    return (v)!!.trim { it <= ' ' }
                }
            }
            return ""
        }
        private @JvmStatic fun shape(v: String?): String? {
            return Profile.canonicalPsiphonShape(v)
        }
        /** Validation error codes; empty = valid combination. */
        @JvmStatic fun validate(f: AetherEditor.Fields?): MutableList<String?>? {
            (f)!!.psiphon = Profile.canonicalPsiphonShape((f)!!.psiphon)
            var e: MutableList<String?>? = ArrayList<String?>()
            if (!(`in`(PROTOCOLS, (f)!!.protocol))) {
                (e)!!.add("protocol")
            }
            if (!(`in`(TRANSPORTS, (f)!!.transport))) {
                (e)!!.add("transport")
            }
            var masqueLike: Boolean = overMasque((f)!!.protocol)
            // Hidden MASQUE-only fields (SNI/ECH/transport/fragment)
            // must not block WireGuard/WARP-in-WARP save (owner v2.17:
            // sni-protocol error for a field that does not exist there).
            // They are simply not applied for those protocols.
            if ((masqueLike && !(validSni((f)!!.sni)))) {
                (e)!!.add("sni")
            }
            // Row 28: invalid/missing ECH key caught at save with a
            // friendly message, not a raw connect-time code. The
            // auto synonyms validatedEch/toProfile accept stay valid.
            if ((masqueLike && (f)!!.ech)) {
                var ev: String = ((f)!!.echValue ?: "")!!.trim { it <= ' ' }
                if (!((ev)!!.isEmpty()) && !(ev)!!.equals("auto", true) && !(ev)!!.equals("1") && !(ev)!!.equals("true", true) && !(ev)!!.equals("yes", true) && !(ev)!!.equals("on", true) && !(AntiDpi.validEchBase64(ev))) {
                    (e)!!.add("ech")
                }
            }
            // fragment+transport mismatch auto-corrects in toProfile;
            // it must not block setting HTTP/3.
            if (!(`in`(SCAN_MODES, (f)!!.scan))) {
                (e)!!.add("scan")
            }
            if (!(`in`(OBFUSCATIONS, (f)!!.obfuscation))) {
                (e)!!.add("obfuscation")
            }
            if (!(`in`(FINGERPRINTS, normalizeFingerprint((f)!!.fingerprint)))) {
                (e)!!.add("fingerprint")
            }
            if (!(`in`(OPENERS, (f)!!.opener))) {
                (e)!!.add("opener")
            }
            // opener+transport mismatch auto-corrects in toProfile.
            if (!(`in`(IP_VERSIONS, (f)!!.ipVersion))) {
                (e)!!.add("ip")
            }
            if (!(`in`(SHAPES, (f)!!.psiphon))) {
                (e)!!.add("psiphon")
            }
            var shapeIssue: String? = Profile.psiphonShapeIssue((f)!!.protocol, (if (((f)!!.psiphon)!!.equals("off")) "" else (f)!!.psiphon))
            if (!((shapeIssue)!!.isEmpty())) {
                (e)!!.add(("psiphon-shape:" + shapeIssue))
            }
            // Handshake through Psiphon is independent of the Psiphon
            // shape: it is the engine --handshake-via <CC> HTTP/3 path.
            // It can combine with chain (Psiphon inside WARP) but the
            // engine refuses it with reverse/only and with HTTP/2.
            if (((f)!!.handshakePsiphon && !(masqueLike))) {
                (e)!!.add("handshake-protocol")
            }
            if (((f)!!.handshakePsiphon && ((f)!!.transport)!!.equals("h2"))) {
                (e)!!.add("handshake-h2")
            }
            if (((f)!!.handshakePsiphon && ((f)!!.psiphon)!!.equals("reverse"))) {
                (e)!!.add("handshake-psiphon-reverse")
            }
            if (((f)!!.handshakePsiphon && ((f)!!.psiphon)!!.equals("only"))) {
                (e)!!.add("handshake-psiphon-only")
            }
            if (((f)!!.handshakePsiphon && ((f)!!.ipVersion)!!.equals("v6"))) {
                (e)!!.add("handshake-ipv6")
            }
            if (!(validCountry((f)!!.handshakeRegion))) {
                (e)!!.add("handshake-region")
            }
            // Handshake Any country = auto (v2.91): switch on with
            // no forced country is valid; specific CC stays exact.
            if (!(validNat64((f)!!.nat64))) {
                (e)!!.add("nat64")
            }
            if (twoHops((f)!!.protocol)) {
                if ((!((((f)!!.outerHop)!!.trim { it <= ' ' })!!.isEmpty()) && !(validHostPort((f)!!.outerHop)))) {
                    (e)!!.add("outer-hop")
                }
                if ((!((((f)!!.innerHop)!!.trim { it <= ' ' })!!.isEmpty()) && !(validHostPort((f)!!.innerHop)))) {
                    (e)!!.add("inner-hop")
                }
                if (((!((((f)!!.outerHop)!!.trim { it <= ' ' })!!.isEmpty()) && (((f)!!.outerHop)!!.trim { it <= ' ' })!!.equals(((f)!!.innerHop)!!.trim { it <= ' ' })) && pairRequired((f)!!.protocol))) {
                    (e)!!.add("hops-distinct")
                }
            }
            // Exit node: "freedom" (direct tunnel exit) or a user config
            // id; the service resolves the id and errors explicitly when
            // it is missing or itself an engine profile.
            // Empty exit node = freedom (the default), not an error.
            if (((f)!!.exitNode == null)) {
                (e)!!.add("exit-node")
            }
            if (!(`in`(TACTICS_MODES, (f)!!.psiphonTacticsMode))) {
                (e)!!.add("psiphon-tactics-mode")
            }
            if (!(`in`(TARGET_STRATEGIES, (f)!!.targetStrategy))) {
                (e)!!.add("target-strategy")
            }
            if ((!((((f)!!.decoySni)!!.trim { it <= ' ' })!!.isEmpty()) && !(validSni((f)!!.decoySni)))) {
                (e)!!.add("decoy-sni")
            }
            if ((!((((f)!!.exitFinalMask)!!.trim { it <= ' ' })!!.isEmpty()) && !(isJsonObject((f)!!.exitFinalMask)))) {
                (e)!!.add("exit-finalmask-json")
            }
            if ((!((((f)!!.dialMode)!!.trim { it <= ' ' })!!.isEmpty()) && !(AntiDpi.isValidDialMode(((f)!!.dialMode)!!.trim { it <= ' ' })))) {
                (e)!!.add("dialmode")
            }
            if (((f)!!.fragment && !((((f)!!.dialMode)!!.trim { it <= ' ' })!!.isEmpty()))) {
                (e)!!.add("dialmode-fragment")
            }
            // Bare Decoy222/decoy/mirage is valid: normalizeDialMode()
            // fills DEFAULT_DECOY_SNI and expands the grammar on save,
            // so the preset never dead-ends with an incomplete error.
            if (((((f)!!.address)!!.trim { it <= ' ' })!!.isEmpty() && ((f)!!.psiphon)!!.equals("off"))) {
            }
            // Endpoint may be found by scan; empty address is allowed
            // only when scan will run (engine default). Keep allowed.
            // A set address must be a real host/IP (audit v2.73):
            // "-evil host/path" was silently dropped by addOpt and
            // the fixed endpoint turned into a scan.
            if ((!((((f)!!.address)!!.trim { it <= ' ' })!!.isEmpty()) && !(ManualProfile.validAddress(((f)!!.address)!!.trim { it <= ' ' })))) {
                (e)!!.add("address")
            }
            // Port 0 = empty field = scan for an endpoint; only a
            // negative (unparsable) or out-of-range port is an error.
            if ((((f)!!.port < 0) || ((f)!!.port > 65535))) {
                (e)!!.add("port")
            }
            if ((!((((f)!!.exitCountry)!!.trim { it <= ' ' })!!.isEmpty()) && ((!((((f)!!.exitCountry)!!.trim { it <= ' ' })!!.matches(Regex("[A-Za-z]{2}"))) || (((f)!!.exitCountry)!!.trim { it <= ' ' })!!.equals("XX", true))))) {
                (e)!!.add("exit-country")
            }
            if (!(validCountry((f)!!.psiphonRegion))) {
                (e)!!.add("psiphon-region")
            }
            if ((!(((f)!!.psiphonRegion)!!.isEmpty()) && ((f)!!.psiphon)!!.equals("off"))) {
                (e)!!.add("psiphon-region-off")
            }
            if (!(validHostPort((f)!!.apiAddress))) {
                (e)!!.add("api-address")
            }
            if ((!((((f)!!.apiSni)!!.trim { it <= ' ' })!!.isEmpty()) && !(validSni((f)!!.apiSni)))) {
                (e)!!.add("api-sni")
            }
            if ((!((((f)!!.apiHost)!!.trim { it <= ' ' })!!.isEmpty()) && !(validSni((f)!!.apiHost)))) {
                (e)!!.add("api-host")
            }
            if (!(`in`(PSIPHON_MODES, (f)!!.psiphonMode))) {
                (e)!!.add("psiphon-mode")
            }
            if ((!((((f)!!.psiphonTactics)!!.trim { it <= ' ' })!!.isEmpty()) && !(isJsonObject((f)!!.psiphonTactics)))) {
                (e)!!.add("psiphon-tactics-json")
            }
            if (("on".equals((f)!!.psiphonTacticsMode) && (((f)!!.psiphonTactics)!!.trim { it <= ' ' })!!.isEmpty())) {
                (e)!!.add("psiphon-tactics-required")
            }
            if (!(validCdnSets((f)!!.psiphonCdnSets))) {
                (e)!!.add("psiphon-cdn-sets")
            }
            if (!(validHostList((f)!!.psiphonCdnSni))) {
                (e)!!.add("psiphon-cdn-sni")
            }
            if (!(validIpList((f)!!.psiphonCdnIps))) {
                (e)!!.add("psiphon-cdn-ips")
            }
            // The official engine always starts from its built-in Psiphon
            // list; there is no flag to skip it, so off is an explicit
            // error instead of a fake promise.
            if (!((f)!!.psiphonBundled)) {
                (e)!!.add("psiphon-bundled-off-unsupported")
            }
            // Editor WARP keys are wired to the engine identity, so a
            // malformed/mismatched key is a clear save error here,
            // never silently stored and ignored (audit v2.47).
            for ((ek57, ev57) in ((f)!!.extra)!!.entries) {
                if ((ek57 ?: "") in setOf("upstream", "dns", "team",
                        "keepalive", "opener", "nat64", "peer", "endpoint",
                        "api_address", "apiAddress", "api_sni", "apiSni",
                        "api_host", "apiHost", "cdnIps", "cdnSni",
                        "psiphon_cdn_ips", "psiphon_cdn_sni", "outer_hop",
                        "outerHop", "inner_hop", "innerHop", "ech_dns",
                        "echDns", "ech_domain", "echDomain")
                        && ((ev57 ?: "").trim { it <= ' ' }).startsWith("-")) {
                    (e)!!.add("leading-dash:" + (ek57 ?: ""))
                }
            }
            for (fv57 in listOf((f)!!.apiAddress, (f)!!.apiSni,
                    (f)!!.apiHost, (f)!!.psiphonCdnIps,
                    (f)!!.psiphonCdnSni, (f)!!.outerHop, (f)!!.innerHop)) {
                if (((fv57 ?: "").trim { it <= ' ' }).startsWith("-")) {
                    (e)!!.add("leading-dash")
                    break
                }
            }
            var keyErr: String? = AetherEngine.warpKeyError((f)!!.privateKey, (f)!!.publicKey)
            if (!((keyErr)!!.isEmpty())) {
                (e)!!.add(keyErr)
            }
            return e
        }
        /** Non-empty endpoint value the engine will really receive:
             *  addOpt drops values starting with '-', so such a value is
             *  NOT a fixed endpoint (audit v2.62 auto-scan hole). */
        @JvmStatic fun validEndpointValue(s: String?): Boolean {
            if (((((s == null) || ((s)!!.trim { it <= ' ' })!!.isEmpty()) || ((s)!!.trim { it <= ' ' })!!.startsWith("-")) || !(validHostPort(s)))) {
                return false
            }
            // A fixed endpoint must carry its port (v2.78): a bare
            // host/IP is not pinned and must trigger manual scan.
            var v: String = (s)!!.trim { it <= ' ' }
            if ((v)!!.startsWith("[")) {
                return (v)!!.contains("]:")
            }
            var colon: Int = (v)!!.lastIndexOf(':')
            return (((colon > 0) && ((v)!!.indexOf(':') == colon)) && ((v)!!.substring((colon + 1)))!!.matches(Regex("[0-9]{1,5}")))
        }
        internal @JvmStatic fun validHostPort(s: String?): Boolean {
            if (((s == null) || ((s)!!.trim { it <= ' ' })!!.isEmpty())) {
                return true
            }
            var v: String = (s)!!.trim { it <= ' ' }
            if ((v)!!.startsWith("[")) {
                // [ipv6] or [ipv6]:port
                var close: Int = (v)!!.indexOf(']')
                if ((close < 2)) {
                    return false
                }
                // Real IPv6 inside brackets and port 1..65535
                // (audit v2.73: "[:::]:99999" passed).
                var inside: String? = (v)!!.substring(1, close)
                var zoneParts: Array<String?>? = java.util.regex.Pattern.compile("%").split((inside)!!, -(1))
                if (((zoneParts)!!.size > 2)
                        || (((zoneParts)!!.size == 2)
                            && !(((zoneParts)!![1])!!.matches(Regex("[A-Za-z0-9_.-]+"))))) {
                    return false
                }
                var bare: String? = (zoneParts)!![0]
                if ((Routing.expandIpv6(bare) == null)) {
                    return false
                }
                var rest: String? = (v)!!.substring((close + 1))
                if ((rest)!!.isEmpty()) {
                    return true
                }
                if (!((rest)!!.matches(Regex(":[0-9]{1,5}")))) {
                    return false
                }
                var pn: Int = java.lang.Integer.parseInt((rest)!!.substring(1))
                return ((pn >= 1) && (pn <= 65535))
            }
            var host: String? = v
            var colon: Int = (v)!!.lastIndexOf(':')
            if (((colon > 0) && ((v)!!.indexOf(':') == colon))) {
                var port: String? = (v)!!.substring((colon + 1))
                if (!((port)!!.matches(Regex("[0-9]{1,5}")))) {
                    return false
                }
                var pn: Int = java.lang.Integer.parseInt(port)
                if (((pn < 1) || (pn > 65535))) {
                    return false
                }
                host = (v)!!.substring(0, colon)
            }
            if ((host)!!.matches(Regex("[0-9.]+"))) {
                // IPv4-looking host: real octets only (v2.78).
                var oct: Array<String?>? = java.util.regex.Pattern.compile("\\.").split((host)!!, -(1))
                if (((oct)!!.size != 4)) {
                    return false
                }
                __loop11@ for (o in (oct)!!) {
                    if ((((o)!!.isEmpty() || ((o)!!.length > 3)) || (java.lang.Integer.parseInt(o) > 255))) {
                        return false
                    }
                }
                return true
            }
            // Trailing root dot is a valid FQDN spelling
            // (v3.03 audit): example.com.:443 was rejected.
            if (((host)!!.endsWith(".")) && ((host)!!.length > 1)) {
                host = (host)!!.substring(0, ((host)!!.length - 1))
            }
            if (((((((host)!!.length > 253) || (host)!!.contains("..")) || (host)!!.startsWith(".")) || (host)!!.startsWith("-")) || (host)!!.endsWith("-"))) {
                return false
            }
            __loop12@ for (label in (java.util.regex.Pattern.compile("\\.").split((host)!!, -(1)))!!) {
                if ((((((label)!!.isEmpty() || ((label)!!.length > 63)) || (label)!!.startsWith("-")) || (label)!!.endsWith("-")) || !((label)!!.matches(Regex("[A-Za-z0-9-]+"))))) {
                    return false
                }
            }
            return true
        }
        internal @JvmStatic fun validCdnSets(s: String?): Boolean {
            if (((s == null) || ((s)!!.trim { it <= ' ' })!!.isEmpty())) {
                return true
            }
            __loop13@ for (part in (java.util.regex.Pattern.compile("[,\\s]+").split((s)!!))!!) {
                if ((!((part)!!.isEmpty()) && !(`in`(CDN_SETS, ((part)!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT))))) {
                    return false
                }
            }
            return true
        }
        internal @JvmStatic fun validHostList(s: String?): Boolean {
            if (((s == null) || ((s)!!.trim { it <= ' ' })!!.isEmpty())) {
                return true
            }
            __loop14@ for (part in (java.util.regex.Pattern.compile("[,\\s]+").split((s)!!))!!) {
                if ((!((part)!!.isEmpty()) && !(validSni(part)))) {
                    return false
                }
            }
            return true
        }
        internal @JvmStatic fun validIpList(s: String?): Boolean {
            if (((s == null) || ((s)!!.trim { it <= ' ' })!!.isEmpty())) {
                return true
            }
            __loop15@ for (part in (java.util.regex.Pattern.compile("[,\\s]+").split((s)!!))!!) {
                if ((part)!!.isEmpty()) {
                    continue@__loop15
                }
                if (!(validIpOrHostPort(part))) {
                    return false
                }
            }
            return true
        }
        internal @JvmStatic fun validIpOrHostPort(part: String?): Boolean {
            if ((part)!!.startsWith("[")) {
                return (validHostPort(part) && (part)!!.contains("]"))
            }
            var colon: Int = (part)!!.lastIndexOf(':')
            var host: String? = part
            if ((((colon > 0) && ((part)!!.indexOf(':') == colon)) && ((part)!!.substring((colon + 1)))!!.matches(Regex("[0-9]{1,5}")))) {
                var pn: Int = java.lang.Integer.parseInt((part)!!.substring((colon + 1)))
                if (((pn < 1) || (pn > 65535))) {
                    return false
                }
                host = (part)!!.substring(0, colon)
            }
            if ((host)!!.contains(":")) {
                // bare IPv6, no port; zone must be a real name
                var zp: Array<String?>? = java.util.regex.Pattern.compile("%").split((host)!!, -(1))
                if (((zp)!!.size > 2)
                        || (((zp)!!.size == 2)
                            && !(((zp)!![1])!!.matches(Regex("[A-Za-z0-9_.-]+"))))) {
                    return false
                }
                return (Routing.expandIpv6((zp)!![0]) != null)
            }
            if ((host)!!.matches(Regex("[0-9.]+"))) {
                var o: Array<String?>? = java.util.regex.Pattern.compile("\\.").split((host)!!, -(1))
                if (((o)!!.size != 4)) {
                    return false
                }
                __loop16@ for (x in (o)!!) {
                    if ((!((x)!!.matches(Regex("[0-9]{1,3}"))) || (java.lang.Integer.parseInt(x) > 255))) {
                        return false
                    }
                }
                return true
            }
            return validHostPort(host)
        }
        /** NAT64 spec: empty/auto, off, country list, or /96 prefixes. */
        @JvmStatic fun validNat64(spec: String?): Boolean {
            if (((spec == null) || ((spec)!!.trim { it <= ' ' })!!.isEmpty())) {
                return true
            }
            var v: String = (spec)!!.trim { it <= ' ' }
            if (((v)!!.equals("off", true) || (v)!!.equals("auto", true))) {
                return true
            }
            __loop17@ for (part in (java.util.regex.Pattern.compile("[,\\s]+").split((v)!!))!!) {
                if ((part)!!.isEmpty()) {
                    continue@__loop17
                }
                if ((part)!!.matches(Regex("[A-Za-z]{2}"))) {
                    if (!(validCountry(part))) {
                        return false
                    }
                    continue@__loop17
                }
                if (((part)!!.endsWith("/96") && validIpv6Prefix(part))) {
                    continue@__loop17
                }
                return false
            }
            return true
        }
        @JvmField val NAT64_PRESETS: Array<String?>? = arrayOf("", "off", "NL", "GB", "FI", "US")
        @JvmStatic fun validCountry(cc: String?): Boolean {
            if (((cc == null) || ((cc)!!.trim { it <= ' ' })!!.isEmpty())) {
                return true
            }
            // Any country = auto (v2.91), stored as empty.
            var auto: String = ((cc)!!.trim { it <= ' ' })!!.uppercase(Locale.ROOT)
            if ((((auto)!!.equals("AUTO") || (auto)!!.equals("ANY")) || (auto)!!.equals("*"))) {
                return true
            }
            var v: String = ((cc)!!.trim { it <= ' ' })!!.uppercase(Locale.ROOT)
            if (!((v)!!.matches(Regex("[A-Z]{2}")))) {
                return false
            }
            __loop18@ for (iso in (COUNTRIES)!!) {
                if ((iso)!!.equals(v)) {
                    return true
                }
            }
            return false
        }
        internal @JvmStatic fun validIpv6Prefix(spec: String?): Boolean {
            var addr: String? = (spec)!!.substring(0, ((spec)!!.length - 3))
            if (!((addr)!!.contains(":"))) {
                return false
            }
            var halves: Array<String?>? = java.util.regex.Pattern.compile("::").split((addr)!!, -(1))
            if (((halves)!!.size > 2)) {
                return false
            }
            var groups: Int = 0
            __loop19@ for (half in (halves)!!) {
                if ((half)!!.isEmpty()) {
                    continue@__loop19
                }
                __loop20@ for (g in (java.util.regex.Pattern.compile(":").split((half)!!))!!) {
                    if (!((g)!!.matches(Regex("[0-9A-Fa-f]{1,4}")))) {
                        return false
                    }
                    groups++
                }
            }
            return (if (((halves)!!.size == 2)) (groups <= 7) else (groups == 8))
        }
        internal @JvmStatic fun isJsonObject(s: String?): Boolean {
            try {
                return (MiniJson.parseObject((s)!!.trim { it <= ' ' }) != null)
            } catch (e: Exception) {
                return false
            }
        }
        internal @JvmStatic fun validSni(sni: String?): Boolean {
            if ((sni == null)) {
                return false
            }
            var s: String = (sni)!!.trim { it <= ' ' }
            if (((s)!!.isEmpty() || (s)!!.equals("auto"))) {
                return true
            }
            __loop21@ for (part in (java.util.regex.Pattern.compile(",").split((s)!!))!!) {
                var h: String = ((part)!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT)
                if (!((h)!!.matches(Regex("[a-z0-9]([a-z0-9-]*[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+")))) {
                    return false
                }
            }
            return true
        }
        @JvmStatic fun toProfile(f: AetherEditor.Fields?, base: Profile?): Profile? {
            (f)!!.psiphon = Profile.canonicalPsiphonShape((f)!!.psiphon)
            if ("unknown-psiphon-shape".equals((f)!!.psiphon)) {
                throw IllegalArgumentException("unknown-psiphon-shape")
            }
            normalizeDialMode(f)
            normalizeReverseCombo(f)
            // Transport choice must always be settable/saveable
            // (owner: HTTP/3 could not be set): fragment is h2-only
            // and opener is h3-only, so the dependent field clears
            // instead of validation blocking the transport change.
            if ("h3".equals((f)!!.transport)) {
                (f)!!.fragment = false
            }
            if ("h2".equals((f)!!.transport)) {
                (f)!!.opener = "off"
            }
            var p: Profile? = Profile()
            if ((base != null)) {
                (p)!!.id = (base)!!.id
            }
            (p)!!.protocol = "aether"
            (p)!!.name = (if ((((f)!!.remarks)!!.trim { it <= ' ' })!!.isEmpty()) "Aether" else ((f)!!.remarks)!!.trim { it <= ' ' })
            (p)!!.address = ((f)!!.address)!!.trim { it <= ' ' }
            (p)!!.port = (f)!!.port
            var q: MutableMap<String?, String?>? = LinkedHashMap<String?, String?>((f)!!.extra)
            // PattNG-only Aether params (owner): extras deleted from
            // config, never re-emitted from extra/import.
            ((q)!!.keys)!!.removeIf({ k -> run __lam22@{
                var lk: String = (((k)!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT))!!.replace("-", "_")
                return@__lam22 ((((((((((((((((((((((((((lk)!!.equals("masque_sni") || (lk)!!.equals("masquesni")) || (lk)!!.equals("sni")) || (lk)!!.equals("ech")) || (lk)!!.equals("obfuscation")) || (lk)!!.equals("noize")) || (lk)!!.equals("noise")) || (lk)!!.equals("exit_dialmode")) || (lk)!!.equals("exitdialmode")) || (lk)!!.equals("exit_node")) || (lk)!!.equals("exitnode")) || (lk)!!.equals("exit")) || (lk)!!.equals("handshake_psiphon")) || (lk)!!.equals("handshakepsiphon")) || (lk)!!.equals("handshake_region")) || (lk)!!.equals("handshakeregion")) || (lk)!!.equals("psiphon_bundled")) || (lk)!!.equals("psiphonbundled")) || (lk)!!.equals("psiphon_tactics_mode")) || (lk)!!.equals("tactics_mode")) || (lk)!!.equals("dns_inside")) || (lk)!!.equals("dnsinside")) || (lk)!!.equals("decoy_sni")) || (lk)!!.equals("decoysni")) || (lk)!!.equals("exit_finalmask")) || (lk)!!.equals("exitfinalmask"))
            } })
            // Hidden peer/scan_fresh must not override the visible
            // address/port or re-enable auto-scan (audit v2.56).
            ((q)!!.keys)!!.removeIf({ k -> (((k)!!.trim { it <= ' ' })!!.equals("peer", true) || Profile.isScanFreshKey(k)) })
            (q)!!.put("protocol", (f)!!.protocol)
            // Only fields relevant to the chosen protocol are written, so
            // a hidden MASQUE field can never affect a WireGuard save.
            if (overMasque((f)!!.protocol)) {
                (q)!!.put("transport", (f)!!.transport)
                if (((f)!!.fragment && ((f)!!.transport)!!.equals("h2"))) {
                    (q)!!.put("fragment", "1")
                }
            }
            (q)!!.put("scan", (f)!!.scan)
            if (overMasque((f)!!.protocol)) {
                (q)!!.put("fingerprint", normalizeFingerprint((f)!!.fingerprint))
                // ECH switch must persist (row 21): write the exact
                // preserved value, or auto for a fresh switch-on.
                if ((f)!!.ech) {
                    var ev: String = (if (((f)!!.echValue == null)) ""
                        else (((f)!!.echValue)!!).trim { it <= ' ' })
                    (q)!!.put("ech", (if ((ev)!!.isEmpty()
                        || (ev)!!.equals("1") || (ev)!!.equals("true", true)
                        || (ev)!!.equals("yes", true)
                        || (ev)!!.equals("on", true)) "auto" else ev))
                }
                if (((f)!!.transport)!!.equals("h3")) {
                    (q)!!.put("opener", (f)!!.opener)
                }
                if ((!((((f)!!.handshake)!!.trim { it <= ' ' })!!.isEmpty()) && ((f)!!.transport)!!.equals("h3"))) {
                    (q)!!.put("handshake_via", ((f)!!.handshake)!!.trim { it <= ' ' })
                }
            }
            if (!((AetherEngine.normalizeRegion((f)!!.exitCountry))!!.isEmpty())) {
                (q)!!.put("exit_loc", AetherEngine.normalizeRegion((f)!!.exitCountry))
            }
            if ((!((AetherEngine.normalizeRegion((f)!!.psiphonRegion))!!.isEmpty()) && !(((f)!!.psiphon)!!.equals("off")))) {
                (q)!!.put("psiphon_region", AetherEngine.normalizeRegion((f)!!.psiphonRegion))
            }
            if (!((((f)!!.dialMode)!!.trim { it <= ' ' })!!.isEmpty())) {
                (q)!!.put("dialMode", ((f)!!.dialMode)!!.trim { it <= ' ' })
            }
            if (!((((f)!!.exitFinalMask)!!.trim { it <= ' ' })!!.isEmpty())) {
                (q)!!.put("finalMask", ((f)!!.exitFinalMask)!!.trim { it <= ' ' })
            }
            if (!(((f)!!.psiphon)!!.equals("off"))) {
                (q)!!.put("psiphon", (f)!!.psiphon)
                if (!(((f)!!.torPt ?: "").isEmpty())) {
                    (q)!!.put("tor_pt", (f)!!.torPt)
                }
            }
            if (((f)!!.handshakePsiphon && overMasque((f)!!.protocol))) {
                // Any country = auto marker, preserved on round-trip;
                // engine omits --handshake-via for it (v2.91).
                var hsCc: String? = AetherEngine.normalizeRegion((f)!!.handshakeRegion)
                var hsVal: String = (if ((hsCc)!!.isEmpty()) "auto" else hsCc)
                if ((((f)!!.handshake)!!.trim { it <= ' ' })!!.contains("://")) {
                    hsVal = ((hsVal + "|") + ((f)!!.handshake)!!.trim { it <= ' ' })
                }
                (q)!!.put("handshake_via", hsVal)
            }
            if (((normalizeProtocol((f)!!.protocol))!!.equals("gool") && !((((f)!!.nat64)!!.trim { it <= ' ' })!!.isEmpty()))) {
                (q)!!.put("nat64", ((f)!!.nat64)!!.trim { it <= ' ' })
            }
            if (twoHops((f)!!.protocol)) {
                if (!((((f)!!.outerHop)!!.trim { it <= ' ' })!!.isEmpty())) {
                    (q)!!.put("outer_hop", ((f)!!.outerHop)!!.trim { it <= ' ' })
                }
                if (!((((f)!!.innerHop)!!.trim { it <= ' ' })!!.isEmpty())) {
                    // Outer-only shapes: display-only record,
                    // engine still chooses the inner itself
                    // (qa v3.03 F7).
                    (q)!!.put((if ((scanOuterOnly((f)!!.protocol) && (f)!!.innerSeenOnly)) "inner_hop_seen" else "inner_hop"), ((f)!!.innerHop)!!.trim { it <= ' ' })
                }
            }
            (q)!!.put("ip", (f)!!.ipVersion)
            if (!((((f)!!.apiAddress)!!.trim { it <= ' ' })!!.isEmpty())) {
                (q)!!.put("api_address", ((f)!!.apiAddress)!!.trim { it <= ' ' })
            }
            if (!((((f)!!.apiSni)!!.trim { it <= ' ' })!!.isEmpty())) {
                (q)!!.put("api_sni", ((f)!!.apiSni)!!.trim { it <= ' ' })
            }
            if (!((((f)!!.apiHost)!!.trim { it <= ' ' })!!.isEmpty())) {
                (q)!!.put("api_host", ((f)!!.apiHost)!!.trim { it <= ' ' })
            }
            if (!("auto".equals((f)!!.psiphonMode))) {
                (q)!!.put("psiphon_mode", (f)!!.psiphonMode)
            }
            // Tactics mode is real (v2.77): saved, and off drops the
            // JSON overlay instead of silently applying it.
            if (!("automatic".equals((f)!!.psiphonTacticsMode))) {
                (q)!!.put("psiphon_tactics_mode", (f)!!.psiphonTacticsMode)
            }
            if ((!("off".equals((f)!!.psiphonTacticsMode)) && !((((f)!!.psiphonTactics)!!.trim { it <= ' ' })!!.isEmpty()))) {
                (q)!!.put("psiphon_tactics", ((f)!!.psiphonTactics)!!.trim { it <= ' ' })
            }
            if (!((((f)!!.psiphonCdnIps)!!.trim { it <= ' ' })!!.isEmpty())) {
                (q)!!.put("psiphon_cdn_ips", ((f)!!.psiphonCdnIps)!!.trim { it <= ' ' })
            }
            if (!((((f)!!.psiphonCdnSni)!!.trim { it <= ' ' })!!.isEmpty())) {
                (q)!!.put("psiphon_cdn_sni", ((f)!!.psiphonCdnSni)!!.trim { it <= ' ' })
            }
            if (!((((f)!!.psiphonCdnSets)!!.trim { it <= ' ' })!!.isEmpty())) {
                (q)!!.put("psiphon_cdn_sets", ((f)!!.psiphonCdnSets)!!.trim { it <= ' ' })
            }
            // Provenance: extra must never carry a forged marker or a
            // second dns alias; the switch state here is the explicit
            // UI choice and the only source of the marker.
            ((q)!!.keys)!!.removeIf({ k -> ((Profile.isUserDnsOutsideKey(k) || ((k)!!.trim { it <= ' ' })!!.equals("dnsInside", true)) || ((k)!!.trim { it <= ' ' })!!.equals("dns-inside", true)) })
            if (!((((f)!!.targetStrategy)!!.trim { it <= ' ' })!!.isEmpty())) {
                (q)!!.put("target_strategy", ((f)!!.targetStrategy)!!.trim { it <= ' ' })
            }
            if (!((((f)!!.privateKey)!!.trim { it <= ' ' })!!.isEmpty())) {
                (q)!!.put("privateKey", ((f)!!.privateKey)!!.trim { it <= ' ' })
            }
            if (!((((f)!!.publicKey)!!.trim { it <= ' ' })!!.isEmpty())) {
                (q)!!.put("publicKey", ((f)!!.publicKey)!!.trim { it <= ' ' })
            }
            // Six editor fields are written explicitly (v3.04
            // audit): they were read/validated but silently dropped
            // here by the earlier owner removal of PattNG-only
            // params. Explicit values always win over extra/import.
            var exitNodeVal: String = ((f)!!.exitNode ?: "").trim { it <= ' ' }
            (q)!!.put("exit_node", (if ((exitNodeVal)!!.isEmpty()) "freedom" else exitNodeVal))
            var masqueSniVal: String = ((f)!!.sni ?: "").trim { it <= ' ' }
            (q)!!.put("masque_sni", (if ((masqueSniVal)!!.isEmpty()) "auto" else masqueSniVal))
            var echVal: String = ((f)!!.echValue ?: "").trim { it <= ' ' }
            (q)!!.put("ech", (if (!((f)!!.ech)) "off"
                else if ((echVal)!!.isEmpty() || (echVal)!!.equals("auto", true)) "auto"
                else echVal))
            var obfVal: String = ((f)!!.obfuscation ?: "").trim { it <= ' ' }.lowercase(Locale.ROOT)
            (q)!!.put("obfuscation", (if ((obfVal)!!.isEmpty()) "automatic" else obfVal))
            // Editor field is saved, but runtime DNS-inside is
            // forced true in the service (leak prevention), so
            // no provenance marker is stamped: effective DNS
            // stays inside until the owner re-enables choice.
            (q)!!.put("dns_inside", (if ((f)!!.dnsInside) "1" else "0"))
            (q)!!.put("decoy_sni", ((f)!!.decoySni ?: "").trim { it <= ' ' })
            ((p)!!.params)!!.clear()
            ((p)!!.params)!!.putAll((q)!!)
            (p)!!.credential = ((f)!!.privateKey)!!.trim { it <= ' ' }
            (p)!!.rawLink = (p)!!.toLink()
            (p)!!.refreshId()
            return p
        }
        /**
         * Redacted Aether command preview (no key material).
         * Item 12: this is explicitly a PLACEHOLDER preview, not
         * the executed command. The real start (AetherEngine)
         * resolves <native>/<data> to real paths, allocates fresh
         * random session bind port(s) (never a fixed port, and
         * the live ports are never disclosed here),
         * sets the env shown below plus cwd=<data>/aether, and
         * materializes + hash-checks the bundled Psiphon server
         * entries at <data>/aether/psiphon/server-entries.txt
         * fail-closed. No fake entries value is shown.
         */
        @JvmStatic fun previewCommand(f: AetherEditor.Fields?): String? {
          try {
            var p: Profile? = toProfile(f, null)
            var args: MutableList<String?>? = AetherEngine.buildArgs(p, "<native>", "<data>/aether", 0, 0)
            // buildArgs(...,0,0) emits --bind 127.0.0.1:0 and omits
            // --psiphon-bind; the real start allocates both (when
            // the shape needs a Psiphon bind). Show explicit
            // placeholders instead of a fake executable bind.
            for (i in (args)!!.indices) {
                if ("127.0.0.1:0".equals((args)!![i])) {
                    (args)!![i] = "127.0.0.1:<random-session-port>"
                }
            }
            if (AetherEngine.needsPsiphonBind(p) &&
                    !((args)!!.contains("--psiphon-bind"))) {
                var bindIdx: Int = (args)!!.indexOf("--bind")
                var at: Int = if (bindIdx >= 0) bindIdx + 2 else (args)!!.size
                (args)!!.add(at, "--psiphon-bind")
                (args)!!.add(at + 1,
                    "127.0.0.1:<random-psiphon-session-port>")
            }
            var sb: StringBuilder? = StringBuilder()
            (sb)!!.append("# PLACEHOLDER preview - NOT the executed command. ")
            (sb)!!.append("<...> values are resolved at start: random session bind(s), ")
            (sb)!!.append("real native/data paths, env + cwd below; Psiphon entries are ")
            (sb)!!.append("materialized from the bundled asset and hash-checked at start.\n")
            // Same env keys/values AetherEngine.start sets (PATH is
            // literal; the rest are <data>/<native> placeholders),
            // then cwd, mirroring ProcessBuilder.directory(stateDir).
            (sb)!!.append("PATH=/system/bin:/bin HOME='<data>/aether' ")
            (sb)!!.append("AETHER_CONFIG='<data>/aether/config' ")
            (sb)!!.append("LD_PRELOAD='<native>/libicybindshim.so' ")
            (sb)!!.append("ICY_UNIX_DIR='<data>/aether/ux' ")
            (sb)!!.append("# cwd='<data>/aether'\n")
            var firstArg: Boolean = true
            __loop23@ for (a in (args)!!) {
                if (!firstArg) {
                    (sb)!!.append(' ')
                }
                firstArg = false
                // v2.92 audit: preview leaked upstream credentials and
                // mis-quoted embedded quotes/newlines.
                var safe: String? = Health.redact(a)
                // File(...).absolutePath prepends the process cwd to
                // the relative <native>/<data> placeholders, making
                // them look like real paths; strip that prefix so
                // the placeholder stays explicit.
                for (marker in arrayOf("<native>", "<data>")) {
                    var mIdx: Int = (safe)!!.indexOf(marker)
                    if (mIdx > 0) {
                        safe = (safe)!!.substring(mIdx)
                    }
                }
                if (((safe)!!.contains(" ") || (safe)!!.contains("'")) || (safe)!!.contains("\n") || (safe)!!.contains("\r") || (safe)!!.contains("<") || (safe)!!.contains(">")) {
                    (sb)!!.append("'")
                    (sb)!!.append(((safe)!!.replace("\r", " "))!!.replace("\n", " ")!!.replace("'", "'\\''"))
                    (sb)!!.append("'")
                } else {
                    (sb)!!.append(safe)
                }
            }
            return (sb)!!.toString()
          } catch (e: Exception) {
            // Validation failure is displayable text, never a crash
            // on editor open / Preview / Copy.
            return "⚠ " + (Health.redact(
                e.message ?: "invalid value") ?: "invalid value")
          }
        }
    }
}
