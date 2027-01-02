package com.ali.icyng

import java.io.ByteArrayOutputStream
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.ArrayList
import java.util.LinkedHashMap
import java.util.Locale
import java.util.TreeMap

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
open class Profile {
    @JvmField var id: String? = ""
    @JvmField var name: String? = ""
    @JvmField var protocol: String? = ""
    // vless|vmess|trojan|shadowsocks|socks|http|hysteria2|wireguard
    @JvmField var address: String? = ""
    // server / endpoint host
    @JvmField var port: Int = 0
    /** uuid (vless/vmess), password (trojan/ss/hy2), private key (wireguard),
         *  username (socks/http; password in params "pass"). May be empty for
         *  unauthenticated socks/http. */
    @JvmField var credential: String? = ""
    @JvmField var rawLink: String? = ""
    @JvmField var subscription: String? = ""
    // legacy: source subscription URL/label
    @JvmField var subscriptionId: String? = ""
    // v2: owning subscription id, "" = manual
    @JvmField var manual: Boolean = true
    // added by hand (survives sub refresh)
    /** Real-delay result: -2 untested, -1 tested/no answer, >=0 ms. */
    @JvmField var pingMs: Long = (-(2)).toLong()
    /** TCPing result, kept separate from real delay. Same encoding. */
    @JvmField var tcpPingMs: Long = (-(2)).toLong()
    /** Which test ran last: "tcp", "real" or "" (none). Only that
         *  result is shown on the config card. */
    @JvmField var lastPingKind: String? = ""
    /** Displayed ping value: last test kind only. */
    open fun displayedPingMs(): Long {
        if ("tcp".equals(lastPingKind)) {
            return tcpPingMs
        }
        if ("real".equals(lastPingKind)) {
            return pingMs
        }
        if ((pingMs != (-(2)).toLong())) {
            return pingMs
        }
        return tcpPingMs
    }
    open fun displayedPingKind(): String? {
        if (("tcp".equals(lastPingKind) || "real".equals(lastPingKind))) {
            return lastPingKind
        }
        return (if ((pingMs != (-(2)).toLong())) "real" else "tcp")
    }
    @JvmField val params: LinkedHashMap<String?, String?>? = LinkedHashMap<String?, String?>()
    /** Transient manual-scan permission (v2.57): set only by the
         *  in-app manual scan button on a throwaway profile copy.
         *  Never serialized, never imported: a scan_fresh=1 param in
         *  a shared link/backup must not enable auto-scan on connect. */
    @Transient @JvmField var manualScan: Boolean = false
    /** Transient: id before a load-time migration (vc32700
     *  standalone Psiphon -> Aether Psiphon-only), so stored
     *  selected/favorite references can be remapped. Never
     *  serialized. */
    @Transient @JvmField var migratedFromId: String? = ""
    open fun `param`(key: String?): String? {
        var v: String? = (params)!!.`get`(key)
        return (if ((v == null)) "" else v)
    }
    open fun `param`(key: String?, def: String?): String? {
        var v: String? = (params)!!.`get`(key)
        return (if (((v == null) || (v)!!.isEmpty())) def else v)
    }
    /** First non-empty of several alias keys. */
    open fun paramAny(vararg keys: String?): String? {
        __loop1@ for (k in (keys)!!) {
            var v: String? = `param`(k)
            if (!((v)!!.isEmpty())) {
                return v
            }
        }
        return ""
    }
    open fun badge(): String? {
        when (protocol) {
            "hysteria2" -> {
                var obfs: String? = `param`("obfs")
                return (("HY2" + ((if ((obfs)!!.isEmpty()) "" else ("+" + obfs)))) + ((if (hasValidPin()) "+pin" else "")))
            }
            "hysteria" -> {
                return "HY1"
            }
            "policygroup" -> {
                return "Policy " + policyGroupStrategy()
            }
            "proxychain" -> {
                return "Proxy chain"
            }
            "customoutbound" -> {
                return "Custom outbound"
            }
            "wireguard" -> {
                return "WireGuard"
            }
            "masque" -> {
                return "MASQUE"
            }
            "aether" -> {
                return ("Aether " + AetherEditor.protocolDisplayLabel(`param`("protocol", "?")))
            }
            "custom" -> {
                var kind: String? = `param`("customKind")
                var variant: String? = `param`("customVariant")
                var base: String? = (if ("mitm".equals(kind)) "MITM" else (if ("serverless".equals(kind)) "Serverless" else "Custom"))
                return (if ((variant)!!.isEmpty()) base else ((base + " ") + variant))
            }
            "shadowsocks" -> {
                var m: String? = `param`("method")
                return (("SS" + ((if ((m)!!.startsWith("2022-")) "2022" else ""))) + ((if ((m)!!.isEmpty()) "" else (" " + m))))
            }
            "socks" -> {
                return "SOCKS5"
            }
            "http" -> {
                return (if ("tls".equals(`param`("security"))) "HTTPS proxy" else "HTTP proxy")
            }
            "trojan" -> {
                return (("Trojan " + (`param`("type", "tcp"))!!.uppercase(Locale.ROOT)) + ((if ("none".equals(`param`("security", "tls"))) "" else ("+" + (`param`("security", "tls"))!!.uppercase(Locale.ROOT)))))
            }
            "vmess" -> {
                return (("VMess " + (`param`("type", "tcp"))!!.uppercase(Locale.ROOT)) + ((if ("none".equals(`param`("security", "none"))) "" else ("+" + (`param`("security"))!!.uppercase(Locale.ROOT)))))
            }
            else -> {
                if (!("vless".equals(protocol))) {
                    return (((protocol ?: "?"))!!.uppercase(Locale.ROOT) + " (unsupported)")
                }
                var type: String? = `param`("type", "tcp")
                var sec: String? = `param`("security", "none")
                var b: StringBuilder? = StringBuilder("VLESS ").append((type)!!.uppercase(Locale.ROOT))
                if (!("none".equals(sec))) {
                    ((b)!!.append("+"))!!.append((sec)!!.uppercase(Locale.ROOT))
                }
                if (!((`param`("flow"))!!.isEmpty())) {
                    (b)!!.append("+Vision")
                }
                if ((!((`param`("encryption"))!!.isEmpty()) && !("none".equals(`param`("encryption"))))) {
                    (b)!!.append("+ML-KEM")
                }
                return (b)!!.toString()
            }
        }
    }
    /** Aether tunnel route, outer -> inner, for card/home
     *  display (audit #56). "" for non-Aether profiles. The
     *  Psiphon shape itself is unchanged; only shown. */
    open fun aetherRoute(): String {
        if (!"aether".equals(protocol)) return ""
        var proto: String = AetherEditor.protocolDisplayLabel(param("protocol", "?"))
        var shape: String = canonicalPsiphonShape(
            paramAny("psiphon", "psiphon_shape")) ?: "off"
        var route: String = when (shape) {
            "chain" -> "Aether " + proto + " \u2192 Psiphon"
            "reverse" -> "Psiphon \u2192 Aether " + proto
            "only" -> "Psiphon only"
            else -> "Aether " + proto
        }
        var exit: String = exitNodeId(this) ?: ""
        if (exit.isNotEmpty()) {
            route += " \u2192 exit"
        }
        return route
    }
    /** Full type line for the profile card (audit #34):
     *  protocol/route, network, security, insecure flag.
     *  Display only; badge() stays the short chip text. */
    open fun typeLine(): String {
        if ("aether".equals(protocol)) return aetherRoute()
        var parts: MutableList<String> = ArrayList()
        parts.add(badge() ?: (protocol ?: "?"))
        var net: String = (paramAny("type", "network") ?: "")
            .trim { it <= ' ' }
        if (net.isNotEmpty()
                && protocol in listOf("vless", "vmess",
                    "trojan")) {
            var netUp: String = net.uppercase(Locale.ROOT)
            if (!(parts[0]).contains(netUp)) parts.add(netUp)
        }
        var sec: String = (param("security") ?: "").trim { it <= ' ' }
        if (sec.isNotEmpty() && !"none".equals(sec, true)) {
            var secUp: String = sec.uppercase(Locale.ROOT)
            if (!(parts[0]).contains(secUp)) parts.add(secUp)
        }
        var insecure: Boolean = listOf("allowInsecure",
            "allow_insecure", "skipCertVerify", "insecure",
            "tlsInsecure").any { k ->
            var v: String = (param(k) ?: "").trim { it <= ' ' }
            v.equals("1") || v.equals("true", true)
        }
        if (insecure) parts.add("tls insecure")
        if ("policygroup".equals(protocol)) {
            var filt: String = (param("policyGroupFilter") ?: "")
                .trim { it <= ' ' }
            if (filt.isNotEmpty()) parts.add("filter: " + filt)
            var fb: String = (paramAny("policyGroupFallbackTag",
                "policyGroupFallback") ?: "").trim { it <= ' ' }
            if (fb.isNotEmpty()) parts.add("fallback: " + fb)
        }
        if ("proxychain".equals(protocol)) {
            parts.add("members: " + chainMemberIds().size)
            var miss: String = (param("chainMembersMissing")
                ?: "").trim { it <= ' ' }
            if (miss.isNotEmpty() && !"0".equals(miss)
                    && !"false".equals(miss, true)) {
                parts.add("member missing")
            }
        }
        return parts.joinToString(" / ")
    }
    /** Pre-v2.37 identity formula, kept only to migrate stored
         *  selected/favorite/chain ids to the length-prefixed form. */
    open fun computeLegacyId(): String? {
        var sb: StringBuilder? = StringBuilder()
        (((((((sb)!!.append(protocol))!!.append('|'))!!.append((address)!!.lowercase(Locale.ROOT)))!!.append('|'))!!.append(port))!!.append('|'))!!.append(credential)
        __loop2@ for (e in (TreeMap<String?, Any?>(params).entries)!!) {
            if (((e)!!.key)!!.equals("freeAlsoIn")) {
                continue@__loop2
            }
            ((((sb)!!.append('|'))!!.append((e)!!.key))!!.append('='))!!.append((e)!!.value)
        }
        return ("p" + (sha256Hex((sb)!!.toString()))!!.substring(0, 24))
    }
    /** Canonical identity params: alias spellings and explicit
         *  defaults that the builders treat identically must not split
         *  one config into two identities (audit v2.36). */
    internal open fun identityParams(): MutableMap<String?, String?>? {
        var `out`: MutableMap<String?, String?>? = TreeMap<String?, String?>()
        __loop3@ for (e in ((params)!!.entries)!!) {
            var k: String? = (e)!!.key
            var v: String? = (if (((e)!!.value == null)) "" else (e)!!.value)
            if (((((k)!!.equals("freeAlsoIn") || (k)!!.startsWith("vmess_")) || (k)!!.equals("userName")) || (k)!!.startsWith("clash_"))) {
                // Legacy mirror fields (incl. clash_name with
                // traffic/expiry text) are bookkeeping, not
                // identity: a rename must not duplicate the
                // station (audit v2.76).
                continue@__loop3
            }
            if ((v)!!.isEmpty()) {
                continue@__loop3
            }
            var lk0: String? = ((k)!!.lowercase(Locale.ROOT))!!.replace('-', '_')
            if (lk0 in setOf("allowinsecure","allow_insecure","skipcertverify",
                    "skip_cert_verify","insecureskipverify","tlsinsecure","tls_insecure")) {
                k = "insecure"
            }
            // Finding 40: alias spellings/cases canonicalize
            // the same way regardless of insertion order
            // (FP/Fingerprint/fingerprint, SNI/serverName,
            // pin aliases, host aliases).
            when (lk0) {
                "fp", "fingerprint", "utls", "utls_fingerprint" ->
                    k = "fp"
                "sni", "servername", "server_name" ->
                    k = "sni"
                "pin", "pinnedpeercertsha256",
                "pinned_peer_cert_sha256" -> k = "pcs"
                "pinsha256" ->
                    k = if (isHexPin(v)) "pcs" else "spkiSHA256"
                "certificate_public_key_sha256", "pinspki",
                "spkisha256" -> k = "spkiSHA256"
                "publickey", "pubkey" -> k = "publicKey"
                "type", "network" -> k = "type"
                "security" -> k = "security"
            }
            if (k == "sni" || k == "host") {
                v = (v)!!.lowercase(Locale.ROOT)
            }
            var __cont4 = false
            when (k) {
                "allowInsecure", "skipCertVerify", "AllowInsecure", "insecure" -> {
                    run __sw5@{
                        k = "insecure"
                        v = (if (("1".equals(v) || "true".equals(v, true))) "1" else "0")
                        if ("0".equals(v)) {
                            __cont4 = true
                            return@__sw5
                        }
                    }
                }
                "pinSHA256" -> {
                    // Hex = cert pin, base64 = SPKI pin: different
                    // hashes, different identities.
                    k = (if (isHexPin(v)) "pcs" else "spkiSHA256")
                }
                "pin", "pinnedPeerCertSha256" -> {
                    k = "pcs"
                }
                "certificate_public_key_sha256", "pinSPKI" -> {
                    k = "spkiSHA256"
                }
                "fingerprint", "utls" -> {
                    k = "fp"
                }
                "serverName" -> {
                    k = "sni"
                }
                "private_key", "masquePrivateKey", "warpPrivateKey" -> {
                    k = "privateKey"
                }
                "public_key", "masquePublicKey", "warpPublicKey" -> {
                    k = "publicKey"
                }
                "masqueAddress", "warpAddress", "tunnelAddress" -> {
                    if ("masque".equals(protocol) || "aether".equals(protocol)) k = "address"
                }
                "pubkey" -> {
                    run __sw6@{
                        if ((params)!!.containsKey("publicKey")) {
                            __cont4 = true
                            return@__sw6
                        }
                        k = "publicKey"
                    }
                }
                "type" -> {
                    run __sw7@{
                        v = (v)!!.lowercase(Locale.ROOT)
                        if (((v)!!.equals("tcp") || (v)!!.equals("raw"))) {
                            __cont4 = true
                            return@__sw7
                        }
                        if ((v)!!.equals("websocket")) {
                            v = "ws"
                        }
                        if ((v)!!.equals("splithttp")) {
                            v = "xhttp"
                        }
                        if ((v)!!.equals("http")) {
                            // Xray http network is the h2
                            // transport under its old name.
                            v = "h2"
                        }
                    }
                }
                "security" -> {
                    run __sw8@{
                        v = (v)!!.lowercase(Locale.ROOT)
                        if ((((v)!!.equals("none") && !("trojan".equals(protocol))) && !("hysteria2".equals(protocol)))) {
                            __cont4 = true
                            return@__sw8
                        }
                        if (((v)!!.equals("tls") && (("trojan".equals(protocol) || "hysteria2".equals(protocol))))) {
                            __cont4 = true
                            return@__sw8
                        }
                    }
                }
                "encryption" -> {
                    run __sw9@{
                        if ((v)!!.equals("none")) {
                            __cont4 = true
                            return@__sw9
                        }
                    }
                }
                "sni", "host" -> {
                    v = (v)!!.lowercase(Locale.ROOT)
                }
                else -> {
                }
            }
            if (__cont4) {
                continue@__loop3
            }
            // Finding 40: conflicting alias values must not
            // depend on insertion order (first-wins gave the
            // same effective profile different ids, and
            // different raw sets the same id). Keep every
            // distinct value, sorted, so identity is
            // deterministic and conflicts stay distinct.
            var prevId: String? = (`out`)!!.get(k)
            if (prevId == null) {
                (`out`)!!.put(k, v)
            } else if (prevId != v) {
                var valsId = (prevId.split("\u0001") + (v ?: ""))
                    .distinct().sorted()
                (`out`)!!.put(k, valsId.joinToString("\u0001"))
            }
        }
        return `out`
    }
    /** Stable canonical identity (see class doc). Length-prefixed
         *  fields: a '|' or '=' inside a decoded param value can no
         *  longer collide with a different param split (audit v2.36). */
    open fun computeId(): String? {
        var sb: StringBuilder? = StringBuilder("v2;")
        idField(sb, protocol)
        idField(sb, ((address)!!.lowercase(Locale.ROOT)).removeSuffix(".")) // batch9-52: trailing-dot host same identity across formats
        idField(sb, java.lang.String.valueOf(port))
        var cred: String? = (if ((credential == null)) "" else credential)
        // v2.92 audit: only true UUID credentials are case-insensitive;
        // a Trojan/SS password that looks like a UUID is case-sensitive.
        if ((("vless".equals(protocol) || "vmess".equals(protocol)) && (cred)!!.matches(Regex("[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")))) {
            cred = (cred)!!.lowercase(Locale.ROOT)
        }
        idField(sb, cred)
        __loop10@ for (e in ((identityParams())!!.entries)!!) {
            idField(sb, (e)!!.key)
            idField(sb, (e)!!.value)
        }
        return ("p" + (sha256Hex((sb)!!.toString()))!!.substring(0, 24))
    }
    open fun refreshId() {
        id = computeId()
    }
    /**
         * Unsafe-config classifier (pure logic; stage-2 UI localizes codes):
         * no-security, hy2-no-pin, fp-unsafe, insecure-flag, ss-weak-method,
         * ss-plugin-unsupported, plain-proxy (socks/http without TLS),
         * http-subscription (added by caller when source sub is http://).
         */
    open fun unsafeReasons(): MutableList<String?>? {
        var `out`: MutableList<String?>? = ArrayList<String?>()
        var sec: String? = (`param`("security", (if ("hysteria2".equals(protocol)) "tls" else (if ("trojan".equals(protocol)) "tls" else "none"))))!!.lowercase(Locale.ROOT)
        if (((("vless".equals(protocol) || "trojan".equals(protocol))) && "none".equals(sec))) {
            (`out`)!!.add("no-security")
        }
        // Custom outbound JSON with security none is equally
        // plaintext; flag it, never hide behind the raw form.
        if ("customoutbound".equals(protocol)) {
            var rawCo: String = (`param`("customOutbound") ?: "")
                .lowercase(Locale.ROOT)
            if (rawCo.contains("\"security\":\"none\"")
                    || rawCo.contains("\"security\" : \"none\"")) {
                (`out`)!!.add("no-security")
            }
        }
        // VMess with scy=none and no TLS is plaintext (audit v2.26).
        if ((("vmess".equals(protocol) && "none".equals(sec)) && "none".equals((`param`("scy", "auto"))!!.trim { it <= ' ' }, true))) {
            (`out`)!!.add("no-security")
        }
        if ((("hysteria2".equals(protocol) && !(hasValidPin())) && insecureFlag())) {
            (`out`)!!.add("hy2-no-pin")
        }
        if ("unsafe".equals(`param`("fp"), true)) {
            (`out`)!!.add("fp-unsafe")
        }
        if (((insecureFlag() && !("hysteria2".equals(protocol))) && ((!(hasValidPin()) || pinDecorative())))) {
            (`out`)!!.add("insecure-flag")
        }
        // Warning stays for any config ASKING for DNS outside,
        // even though an unprovenanced request is not honored
        // (effectiveDnsInside): the user sees what the config
        // wanted, while traffic stays inside the tunnel.
        if (dnsOutsideRequested()) {
            (`out`)!!.add("dns-outside-tunnel")
        }
        if ("shadowsocks".equals(protocol)) {
            var m: String? = (`param`("method"))!!.lowercase(Locale.ROOT)
            if ((!((m)!!.contains("gcm")) && !((m)!!.contains("poly1305")))) {
                (`out`)!!.add("ss-weak-method")
            }
            if ((!((`param`("plugin"))!!.isEmpty()) && !(ssPluginWs(this)))) {
                (`out`)!!.add("ss-plugin-unsupported")
            }
        }
        if ((("aether".equals(protocol) && insecureFlag()) && !((`out`)!!.contains("insecure-flag")))) {
            (`out`)!!.add("insecure-flag")
        }
        if (((("socks".equals(protocol) || "http".equals(protocol))) && !("tls".equals(sec)))) {
            (`out`)!!.add("plain-proxy")
        }
        return `out`
    }
    open fun isUnsafe(): Boolean {
        return !((unsafeReasons())!!.isEmpty())
    }
    /** A pin only counts when it is a real SHA-256 pin (64 hex or
         *  base64 of 32 bytes). pinSHA256=x must not make insecure look
         *  pinned or block the user's allowInsecure toggle (audit v2.25). */
    /** Certificate pin vs SPKI pin are DIFFERENT hashes and must
         *  never be conflated: Xray pinnedPeerCertSha256 / pcs /
         *  Hysteria2 pinSHA256 pin the DER certificate (hex), while
         *  Certificate_public_key_sha256 pins the subject
         *  public key info (base64). A share-link pinSHA256 carries
         *  the cert pin in hex form and the SPKI pin in base64 form
         *  (panel convention), so encoding decides its kind; explicit
         *  pcs/pinnedPeerCertSha256 is always cert, explicit
         *  spkiSHA256/certificate_public_key_sha256 is always SPKI. */
    private fun pinValueFor(vararg keys: String?): String? {
        __loop11@ for (k in (keys)!!) {
            var v: String? = `param`(k)
            if (validPin(v)) {
                return (v)!!.trim { it <= ' ' }
            }
        }
        __loop12@ for (e in ((params)!!.entries)!!) {
            if (((e)!!.key == null)) {
                continue@__loop12
            }
            var k: String = ((e)!!.key)!!.trim { it <= ' ' }
            __loop13@ for (want in (keys)!!) {
                if (((k)!!.equals(want, true) && validPin((e)!!.value))) {
                    return ((e)!!.value)!!.trim { it <= ' ' }
                }
            }
        }
        return ""
    }
    /** DER-certificate SHA-256 pin as lowercase hex, or "". */
    open fun certPin(): String? {
        var v: String? = pinValueFor("pcs", "pinnedPeerCertSha256", "pin")
        if ((v)!!.isEmpty()) {
            var link: String? = pinValueFor("pinSHA256")
            if (isHexPin(link)) {
                v = link
            }
        }
        if ((v)!!.isEmpty()) {
            return ""
        }
        var bare: String? = (v)!!.replace(":", "")
        if (isHexPin(bare)) {
            return (bare)!!.lowercase(Locale.ROOT)
        }
        var raw: ByteArray? = B64.decodeCanonical(bare)
        if (((raw == null) || ((raw)!!.size != 32))) {
            return ""
        }
        var sb: StringBuilder? = StringBuilder()
        __loop14@ for (b in (raw)!!) {
            (sb)!!.append(java.lang.String.format("%02x", ((b).toInt() and 0xff)))
        }
        return (sb)!!.toString()
    }
    /** SPKI SHA-256 pin as base64, or "". */
    open fun spkiPin(): String? {
        var v: String? = pinValueFor("spkiSHA256", "certificate_public_key_sha256", "pinSPKI")
        if ((v)!!.isEmpty()) {
            var link: String? = pinValueFor("pinSHA256")
            if ((!((link)!!.isEmpty()) && !(isHexPin(link)))) {
                v = link
            }
        }
        if ((v)!!.isEmpty()) {
            return ""
        }
        var bare: String? = (v)!!.replace(":", "")
        if (isHexPin(bare)) {
            var raw: ByteArray? = ByteArray(32)
            var i____loop15: Int = 0
            __loop15@ while ((i____loop15 < 32)) {
                (raw)!![i____loop15] = (((java.lang.Integer.parseInt((bare)!!.substring((i____loop15 * 2), ((i____loop15 * 2) + 2)), 16)) as Number?)!!).toByte()
                i____loop15++
            }
            return B64.encode(raw)
        }
        var raw: ByteArray? = B64.decodeCanonical(bare)
        return (if (((raw != null) && ((raw)!!.size == 32))) B64.encode(raw) else "")
    }
    open fun hasValidCertPin(): Boolean {
        return !((certPin())!!.isEmpty())
    }
    open fun hasValidSpkiPin(): Boolean {
        return !((spkiPin())!!.isEmpty())
    }
    /** First VALID pin of either kind (legacy callers that only
         *  ask "is anything pinned"); builders must use certPin() /
         *  spkiPin() for the kind their core actually verifies. */
    open fun firstValidPin(): String? {
        var cert: String? = pinValueFor("pinSHA256", "pcs", "pin", "pinnedPeerCertSha256")
        if (!((cert)!!.isEmpty())) {
            return cert
        }
        return pinValueFor("spkiSHA256", "certificate_public_key_sha256", "pinSPKI")
    }
    open fun hasValidPin(): Boolean {
        return (hasValidCertPin() || hasValidSpkiPin())
    }
    /** Pin that the engine path for this profile cannot apply:
         *  Reality emits no pin; the Aether/Psiphon child receives no
         *  pin; SPKI-only verification (a cert pin there is
         *  decorative); Xray verifies the cert pin only (an SPKI pin
         *  there is decorative). Such a pin must not silence
         *  insecure or look verified. */
    open fun pinDecorative(): Boolean {
        if (!(hasValidPin())) {
            return false
        }
        if ("reality".equals((`param`("security"))!!.trim { it <= ' ' }, true)) {
            return true
        }
        // Enrolled aether-masque dials through Xray masqueOutbound,
        // which really emits the CERT pin.
        if ((((("aether".equals(protocol) && "masque".equals((`param`("protocol"))!!.trim { it <= ' ' }, true)) && !(((paramAny("privateKey", "private_key"))!!.trim { it <= ' ' })!!.isEmpty())) && !(((paramAny("publicKey", "public_key"))!!.trim { it <= ' ' })!!.isEmpty())) && (XrayConfig.needsAetherEngine(this) == false))) {
            return !(hasValidCertPin())
        }
        if ("aether".equals(protocol)) {
            return true
        }
        // Only a CERT pin on a path that really emits
        // tlsSettings counts (P3-60): SS/SOCKS included when
        // security=tls; SPKI-only, security!=tls, wireguard,
        // tor, hysteria v1, custom and group/chain pins are
        // decorative and must not pass the insecure gate.
        when (protocol) {
            "hysteria2", "masque" -> {
                return !(hasValidCertPin())
            }
            "vless", "vmess", "trojan", "shadowsocks",
            "socks", "http" -> {
                var sec: String = ((`param`("security",
                    if ("trojan".equals(protocol)) "tls" else "none")
                    ?: "none")).trim { it <= ' ' }
                    .lowercase(Locale.ROOT)
                return !("tls".equals(sec) && hasValidCertPin())
            }
            else -> {
                return true
            }
        }
    }
    /** Every spelling that asks an engine to skip certificate
         *  verification. Checked as ANY-truthy: "insecure=0&allowInsecure=1"
         *  must not hide behind the first (false) alias. Note
         *  insecure_concurrency is a different option, not TLS. */
    open fun insecureFlag(): Boolean {
        // Case-insensitive key match: AllowInsecure=1 / SKIPCERTVERIFY=1
        // must not evade the check by capitalization.
        __loop16@ for (e in ((params)!!.entries)!!) {
            if (((e)!!.key == null)) {
                continue@__loop16
            }
            __loop17@ for (k in (INSECURE_ALIASES)!!) {
                if (((k)!!.equals(((e)!!.key)!!.trim { it <= ' ' }, true) && AetherEngine.truthy((e)!!.value))) {
                    return true
                }
            }
        }
        return false
    }
    /** True for the transient user-consent key in any spelling,
         *  including a folded detour hop copy. This key is set ONLY by
         *  the service on a throwaway copy when the user's own
         *  allowInsecure toggle is on; an imported/stored/shared profile
         *  must never carry it (import must not turn insecure on). */
    /** Remove imported/stored user-consent keys. Returns true if any
         *  were present. Caller refreshes the id when identity matters. */
    open fun stripUserAllowInsecure(): Boolean {
        var removed: Boolean = false
        var it: MutableIterator<String?>? = ((params)!!.keys)!!.iterator()
        __loop18@ while ((it)!!.hasNext()) {
            if (isUserAllowInsecureKey((it)!!.next())) {
                (it)!!.remove()
                removed = true
            }
        }
        return removed
    }
    /** scan_fresh is never a stored/imported permission (v2.57):
         *  manual scan uses the transient manualScan flag only. */
    open fun stripScanFresh(): Boolean {
        var removed: Boolean = false
        var it: MutableIterator<String?>? = ((params)!!.keys)!!.iterator()
        __loop19@ while ((it)!!.hasNext()) {
            if (isScanFreshKey((it)!!.next())) {
                (it)!!.remove()
                removed = true
            }
        }
        return removed
    }
    open fun userAllowInsecure(): Boolean {
        return AetherEngine.truthy(`param`("user_allow_insecure"))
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
    /** Remove imported/forged explicit-choice markers. */
    open fun stripUserDnsOutside(): Boolean {
        var removed: Boolean = false
        var it: MutableIterator<String?>? = ((params)!!.keys)!!.iterator()
        __loop20@ while ((it)!!.hasNext()) {
            if (isUserDnsOutsideKey((it)!!.next())) {
                (it)!!.remove()
                removed = true
            }
        }
        return removed
    }
    /** Config asks for DNS outside the tunnel (any alias spelling,
         *  checked ANY-false so dns_inside=1 cannot hide dnsInside=0). */
    open fun dnsOutsideRequested(): Boolean {
        __loop21@ for (e in ((params)!!.entries)!!) {
            if ((((e)!!.key == null) || ((e)!!.value == null))) {
                continue@__loop21
            }
            var k: String = ((((e)!!.key)!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT))!!.replace("-", "_")
            if ((!((k)!!.equals("dns_inside")) && !((k)!!.equals("dnsinside")))) {
                continue@__loop21
            }
            var v: String = ((e)!!.value)!!.trim { it <= ' ' }
            if (((((v)!!.equals("0") || (v)!!.equals("false", true)) || (v)!!.equals("off", true)) || (v)!!.equals("no", true))) {
                return true
            }
        }
        return false
    }
    /** The user explicitly chose DNS outside in the editor UI. */
    open fun userChoseDnsOutside(): Boolean {
        if (!(dnsOutsideRequested())) {
            return false
        }
        __loop22@ for (e in ((params)!!.entries)!!) {
            if ((isUserDnsOutsideKey((e)!!.key) && AetherEngine.truthy((e)!!.value))) {
                return true
            }
        }
        return false
    }
    /** Effective DNS placement: inside unless the user chose out. */
    open fun effectiveDnsInside(): Boolean {
        return !(userChoseDnsOutside())
    }
    /** Effective TUN MTU: IPv6 needs >=1280 (a smaller TUN MTU
         *  blackholes v6 PMTU and stalls heavy transfers), and a TUN
         *  MTU above the 1500 underlying link fragments/blackholes
         *  under load. Proxy-only has no TUN: value passes through.
         *  No rate limit is involved; this only avoids PMTU stalls. */
    /** Remove user-consent query params from a share link so the
         *  rawLink itself cannot persist/share the consent either. */
    /** Deep copy (params included): the service/UI must never mutate
         *  a profile that is also in the shared store cache. */
    open fun copy(): Profile? {
        var c: Profile? = Profile()
        (c)!!.id = id
        (c)!!.name = name
        (c)!!.protocol = protocol
        (c)!!.address = address
        (c)!!.port = port
        (c)!!.credential = credential
        (c)!!.rawLink = rawLink
        (c)!!.subscription = subscription
        (c)!!.subscriptionId = subscriptionId
        (c)!!.manual = manual
        (c)!!.pingMs = pingMs
        (c)!!.tcpPingMs = tcpPingMs
        (c)!!.lastPingKind = lastPingKind
        ((c)!!.params)!!.putAll((params)!!)
        return c
    }
    // ---------------------------------------------------------------- parse
    // Only an explicit host:port (proxy convention) counts;
    // a bare web URL is not a config.
    // Import caps must match StoreData decode caps, else a
    // profile imports fine and silently loses params (or
    // its identity changes) after restart (audit v2.35).
    /** 3X-UI/Sanaei: mode may arrive inside extra JSON and extra
         *  may carry server-side downloadSettings. Lift mode to the
         *  top-level param (xhttpSettings.mode), drop server fields,
         *  so export never contains mode/downloadSettings in extra. */
    open fun normalizeXhttpExtra() {
        var extra: String? = `param`("extra")
        if ((extra)!!.isEmpty()) {
            return
        }
        try {
            var m: MutableMap<String?, Any?>? = MiniJson.parseObject((extra)!!.trim { it <= ' ' })
            var mode: Any? = (m)!!.remove("mode")
            var dl: Any? = (m)!!.remove("downloadSettings")
            // A distinct download endpoint is client-side wire
            // behaviour (v2.82): stripping it silently and showing
            // ready connects wrong. Mark unsupported instead.
            if ((dl is MutableMap<*, *>)) {
                var d: MutableMap<*, *>? = ((dl) as MutableMap<*, *>?)
                var dAddr: String = (if (((d)!!.`get`("address") == null)) "" else (java.lang.String.valueOf((d)!!.`get`("address")))!!.trim { it <= ' ' })
                var dPort: String = (if (((d)!!.`get`("port") == null)) "" else (java.lang.String.valueOf((d)!!.`get`("port")))!!.trim { it <= ' ' })
                var differs: Boolean = ((!((dAddr)!!.isEmpty()) && !((dAddr)!!.equals(address, true))) || ((!((dPort)!!.isEmpty()) && !((dPort)!!.equals(java.lang.String.valueOf(port)))) && !((dPort)!!.equals((java.lang.String.valueOf(port) + ".0")))))
                var xs: Any? = (d)!!.`get`("xhttpSettings")
                if ((xs is MutableMap<*, *>)) {
                    var x: MutableMap<*, *>? = ((xs) as MutableMap<*, *>?)
                    var dPath: String = (if (((x)!!.`get`("path") == null)) "" else (java.lang.String.valueOf((x)!!.`get`("path")))!!.trim { it <= ' ' })
                    var dHost: String = (if (((x)!!.`get`("host") == null)) "" else (java.lang.String.valueOf((x)!!.`get`("host")))!!.trim { it <= ' ' })
                    if (((!((dPath)!!.isEmpty()) && !((dPath)!!.equals(`param`("path")))) || (!((dHost)!!.isEmpty()) && !((dHost)!!.equals(`param`("host"), true))))) {
                        differs = true
                    }
                }
                if (differs) {
                    (params)!!.put("xhttpDownloadDiff", "1")
                }
            }
            // Unknown extra keys (newer panels) must not reject
            // the whole profile (v2.81): strip safely, keep the
            // allowlisted valid keys. Mirrors XrayConfig list.
            // Old sessionPlacement/sessionKey kept so XrayConfig can
            // rename them to sessionID* (v2.96); sessionIDTable from
            // the qa-fixed reference audit.
            var allowed: MutableSet<String?>? = java.util.HashSet<String?>(java.util.Arrays.asList("headers", "xPaddingBytes", "xPaddingObfsMode", "xPaddingKey", "xPaddingHeader", "xPaddingPlacement", "xPaddingMethod", "uplinkHTTPMethod", "sessionPlacement", "sessionKey", "sessionIDPlacement", "sessionIDKey", "sessionIDTable", "sessionIDLength", "seqPlacement", "seqKey", "uplinkDataPlacement", "uplinkDataKey", "uplinkChunkSize", "noGRPCHeader", "noSSEHeader", "scMaxEachPostBytes", "scMinPostsIntervalMs", "scMaxBufferedPosts", "scStreamUpServerSecs", "xmux"))
            ((m)!!.keys)!!.retainAll((allowed)!!)
            if (((`param`("mode"))!!.isEmpty() && (mode != null))) {
                (params)!!.put("mode", java.lang.String.valueOf(mode))
            }
            if ((m)!!.isEmpty()) {
                (params)!!.remove("extra")
            } else {
                (params)!!.put("extra", MiniJson.stringify(m))
            }
            rawLink = ""
            // export synthesized, no stale extra
            refreshId()
        } catch (ignored: Exception) {
        }
    }
    /** Split "scheme://userinfo@host:port/path?query#fragment". */
    internal class UriParts {
        internal @JvmField var userinfo: String? = ""
        internal @JvmField var host: String? = ""
        internal @JvmField var fragment: String? = ""
        internal @JvmField var query: String? = ""
        internal @JvmField var path: String? = ""
        internal @JvmField var port: Int = -(1)
        internal @JvmField var portPresent: Boolean = false
    }
    /** Cap + strip bidi/control chars from imported display names. */
    // '@' inside the path must not split userinfo/host
    // (audit v2.51): authority ends at the first '/'.
    /** Known query keys are case-insensitive in the wild
         *  (Security=tls): canonicalize so builders never silently
         *  drop TLS/transport (audit v2.38). Unknown keys keep case. */
    // Conflicting duplicate: first wins, never silent.
    // URI path carries the ws/httpupgrade path in many links
    // (vless://..@host:443/ws-path?type=ws): keep it when the
    // query has no explicit path (audit v2.38).
    // AEAD URI form has '@'; legacy form is base64 JSON (may have #name).
    // Map legacy fields onto the same param names the URI form uses;
    // keep every other legacy field too (unknown params preserved).
    // Unknown fields keep their real name too
    // (audit v2.74), not only the vmess_* mirror.
    // Security fields written by the manual editor (and other
    // clients) must survive as canonical params, not only as
    // vmess_* mirrors the builders never read (audit v2.29).
    // AEAD core ignores >0; kept for identity
    // Legacy insecure spellings unified so insecureFlag() sees
    // them (vmess_allowInsecure alone evaded the check).
    // Strip trailing path (SIP002 uses "/?plugin=...")
    // SIP002: userinfo = base64url(method:password)
    // Legacy: whole body is base64(method:password@host:port)
    // plugin, plugin-opts, udp-over-tcp, etc. preserved
    // ?method=none must not rewrite the real cipher (v2.38).
    /** Zeus/v2ray-plugin SS = SS over WebSocket (+TLS): map to
         *  the Xray ws transport instead of unsupported. */
    // v2.90: only websocket (or unspecified) mode maps to ws;
    // quic etc. must not silently become ws.
    // v2.90: TLS only from a standalone tls token, never a
    // substring inside host/path (notls.example, /tls).
    // v2rayN-style base64(user:pass) userinfo
    // ------------------------------------------------------------- WireGuard
    /** Parse a wg-quick .conf ([Interface]/[Peer]); first peer wins for
         *  endpoint, extra peers are preserved as wg_peerN_* params. */
    // Preserve anything else verbatim (Table/PostUp are NOT executed).
    /** Canonicalize WG param aliases into publicKey/presharedKey/address/
         *  allowedIPs/dns/mtu/reserved/keepalive. */
    // ------------------------------------------------------ Aether / MASQUE

    /** Ordered ProxyChain member profile ids (param
     *  chainMemberIds, PattNG stored order: first stored =
     *  final direct hop, last stored = entry/exit outbound).
     *  Empty for non-proxychain profiles. Local ids only:
     *  never exported in a share link/export. */
    open fun chainMemberIds(): MutableList<String?> {
        return parseChainMemberIds(`param`("chainMemberIds"))
    }
    /** Policy-group strategy (default leastPing). */
    open fun policyGroupStrategy(): String {
        var v: String = (paramAny("policyGroupType",
            "policyGroupStrategy") ?: "").trim { it <= ' ' }
        return if (v.isEmpty()) "leastPing" else v
    }
    /** "" = no/invalid-free custom outbound; else error code.
     *  A per-profile custom outbound (PattNG CUSTOM_OUTBOUND
     *  shape) replaces the generated outbound verbatim after
     *  validation; invalid JSON fails closed, never falls
     *  back to the plain profile dial. */
    open fun customOutboundError(): String {
        var raw: String = (param("customOutbound") ?: "").trim { it <= ' ' }
        if (raw.isEmpty()) {
            return if ("customoutbound".equals(protocol))
                "custom-outbound" else ""
        }
        return try {
            validatedOutboundJson(raw); ""
        } catch (e: Exception) { "custom-outbound" }
    }
    /** "" = ok; ECH outbound (raw JSON outbound the ECH
     *  config query dials through, tlsSettings.echSockopt)
     *  requires an ECH config list beside it. */
    open fun echOutboundError(): String {
        var raw: String = (param("echOutbound") ?: "").trim { it <= ' ' }
        if (raw.isEmpty()) return ""
        var ech: String = (paramAny("ech", "echConfigList",
            "ech_config") ?: "").trim { it <= ' ' }
        if (ech.isEmpty() || "off".equals(ech, true)
                || "auto".equals(ech, true)) {
            return "ech-outbound-needs-ech"
        }
        return try {
            validatedOutboundJson(raw); ""
        } catch (e: Exception) { "ech-outbound" }
    }
    /**
         * Honest connectability for the UI (never show a dead connect):
         * "ready", or "unsupported:<reason>" (e.g. ss-plugin).
         * Aether profiles connect through the bundled Aether child-process
         * engine (AGPL) + Psiphon (GPL); on x86 (no upstream build) the
         * service reports unavailable at runtime. dialMode/Decoy222 applies
         * on the bundled patterniha Xray core.
         */
    open fun connectability(): String? {
        if (isTorRemovedProfile(this)) {
            return "unsupported:tor-removed"
        }
        if (isRemovedProtocol(protocol)) {
            return "unsupported:protocol"
        }
        // Browser Dialer model: OkHttp/WebView dialers only
        // make sense on ws/xhttp transports (the service
        // wiring is separate); any other value, or a valid
        // dialer on another transport, fails closed here so
        // the UI never shows ready for a dead dial.
        var bdGate: String = (paramAny("browserDialer", "browser_dialer") ?: "")
            .trim { it <= ' ' }
        if (!bdGate.isEmpty() && !"0".equals(bdGate)
                && !"false".equals(bdGate, true)) {
            if ("okhttp".equals(bdGate, true)
                    || "webview".equals(bdGate, true)) {
                var bdNet: String = (paramAny("type", "network")
                    ?: "").trim { it <= ' ' }
                    .lowercase(Locale.ROOT)
                if (bdNet !in listOf("ws", "websocket",
                        "xhttp", "splithttp")) {
                    return "unsupported:browser-dialer-transport"
                }
            } else {
                return "unsupported:browser-dialer"
            }
        }
        if (!(param("customOutboundMissing") ?: "").isEmpty()
                || !(param("echOutboundMissing") ?: "").isEmpty()) {
            return "unsupported:custom-outbound-missing"
        }
        // Finding 38: unmapped v2rayN security/transport
        // fields and unknown MultipleLoad must not silently
        // become a different (possibly weaker) profile.
        if (!((`param`("v2raynUnmappedSecurity") ?: "")
                .trim { it <= ' ' }.isEmpty())) {
            return "unsupported:v2rayn-unmapped"
        }
        if (!((`param`("policyGroupStrategyUnknown") ?: "")
                .trim { it <= ' ' }.isEmpty())) {
            return "unsupported:policy-group-strategy"
        }
        var coErr: String = customOutboundError()
        if (!coErr.isEmpty()) return "unsupported:" + coErr
        var eoErr: String = echOutboundError()
        if (!eoErr.isEmpty()) return "unsupported:" + eoErr
        // Conflicting duplicate query params (insecure=0&insecure=1,
        // security=tls&security=none): first-wins silently is unsafe;
        // the marker recorded at parse must actually gate connect.
        if (!((`param`("_dup_param"))!!.isEmpty())) {
            return "unsupported:duplicate-param"
        }
        // Tor is a child-process engine like Aether: its own
        // validator judges it; Xray-path gates below do not
        // apply. A folded detour hop cannot be an engine, so
        // it fails closed.
        // Hysteria v1 (hysteria://) runs in the extra
        // Hysteria1Engine child process (the bundled Xray core
        // only offers hysteria version 2, never a silent hy2
        // dial). Its own validator judges it; binary absence
        // is a runtime NR, like Tor/Aether on x86.
        if ("hysteria".equals(protocol)) {
            return Hysteria1Engine.validateProfile(this)
        }
        if ("tor".equals(protocol)) {
            if (!((`param`("detour_protocol"))!!.trim { it <= ' ' }.isEmpty())
                    || !((`param`("detour_broken"))!!.isEmpty())) {
                return "unsupported:detour"
            }
            return "unsupported:protocol-removed"
        }
        // Row 38: coreMinVersion gate for every protocol, not custom only.
        var coreMin38: String? = `param`("coreMinVersion")
        if ((!((coreMin38)!!.isEmpty()) && (compareVersion(coreMin38, BUNDLED_CORE_VERSION) > 0))) {
            return "unsupported:core-version"
        }
        // Endpoint-required protocols (v3.04 audit): no valid
        // address / port 1..65535 must never show ready.
        if (java.util.Arrays.asList("shadowsocks", "vless", "vmess", "trojan", "hysteria2", "hysteria").contains(protocol)) {
            if (!validHost(address) || port < 1 || port > 65535) {
                return "unsupported:endpoint"
            }
        }
        // Invalid host must not show ready on any import path
        // (SS/WG/JSON/MASQUE raw host; audit v3.02).
        if ((!((address)!!.isEmpty()) && !("aether".equals(protocol)) &&
                !("custom".equals(protocol)) &&
                !("proxychain".equals(protocol)) &&
                !("policygroup".equals(protocol)) &&
                !(validHost(address)))) {
            return "unsupported:invalid-host"
        }
        if (!((`param`("detour_broken"))!!.isEmpty())) {
            return "unsupported:detour"
        }
        // Multi-hop detour chain (v3.04 audit): cycle / depth>8 /
        // a hop this engine cannot dial must fail here, never be
        // silently truncated to the first hop at build time.
        if (!((`param`("detour_protocol"))!!.trim { it <= ' ' }.isEmpty())) {
            try {
                for (hop in (detourChainProfiles())!!) {
                    var hp2: String = ((hop)!!.protocol ?: "").trim { it <= ' ' }.lowercase(Locale.ROOT)
                    if (java.util.Arrays.asList("custom", "aether", "tor").contains(hp2)
                            || isRemovedProtocol(hp2)) {
                        return "unsupported:detour"
                    }
                }
            } catch (e: Exception) {
                return "unsupported:detour"
            }
        }
        if (!((`param`("xhttpDownloadDiff"))!!.isEmpty())) {
            return "unsupported:xhttp-download"
        }
        // Imported fields that cannot be carried safely are
        // gated, never silently dropped (qa v3.02: sockopt
        // mark/interface/tproxy, non-verify/file TLS certs,
        // Reality handshake differing on the Xray path;
        // other engines emit handshake).
        if (!((`param`("sockoptUnsupported"))!!.isEmpty())
                || !((`param`("mark"))!!.trim { it <= ' ' }.isEmpty())
                || !((paramAny("sockoptInterface", "interface"))!!.trim { it <= ' ' }.isEmpty())
                || !((`param`("tproxy"))!!.trim { it <= ' ' }.isEmpty())) {
            return "unsupported:sockopt"
        }
        if (!((`param`("importIncomplete"))!!.isEmpty())
                || ((`param`("extraMembers"))!!.toIntOrNull() ?: 0) > 0) {
            return "unsupported:import-incomplete"
        }
        if (!((`param`("tlsCertUnsupported"))!!.isEmpty())) {
            return "unsupported:tls-cert"
        }
        if (!((`param`("tlsCertificates"))!!.trim { it <= ' ' })!!.isEmpty()) {
            try {
                XrayConfig.validatedTlsCertificates(`param`("tlsCertificates"))
            } catch (e: Exception) {
                return "unsupported:tls-cert"
            }
        }
        run {
            var hs = paramAny("realityHandshakeServer")!!.trim()
            var hp = paramAny("realityHandshakePort")!!.trim()
            if ((hs.isNotEmpty() || hp.isNotEmpty())
                    && !"aether".equals(protocol) && !"custom".equals(protocol)) {
                var hpN = hp.toIntOrNull()
                if ((hs.isNotEmpty() && !hs.equals(address, true)) || (hp.isNotEmpty() && hpN != port)) {
                    return "unsupported:reality-handshake"
                }
            }
        }
        if ((java.util.Arrays.asList("socks", "http"))!!.contains((protocol)!!)) {
            var sec: String = ((`param`("security", "none"))!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT)
            if (!((java.util.Arrays.asList("none", "tls"))!!.contains((sec)!!))) {
                return ("unsupported:security-" + sec)
            }
        }
        // ref22-2: httpupgrade is a builder-emitted transport
        // (incl. shadowsocks); reality+httpupgrade stays gated
        // below. Transport/security the Xray builder cannot
        // emit must not show ready then throw at connect.
        if ((java.util.Arrays.asList("vless", "vmess", "trojan", "shadowsocks"))!!.contains((protocol)!!)) {
            var type: String? = (`param`("type", "tcp"))!!.lowercase(Locale.ROOT)
            if (!((java.util.Arrays.asList("tcp", "raw", "ws", "websocket", "xhttp", "splithttp", "grpc", "gun", "httpupgrade", "kcp", "mkcp", "h2", "http2", "http", "xdrive"))!!.contains((type)!!))) {
                return ("unsupported:transport-" + type)
            }
            var sec: String? = (`param`("security", (if ("trojan".equals(protocol)) "tls" else "none")))!!.lowercase(Locale.ROOT)
            if (!((java.util.Arrays.asList("none", "tls", "reality"))!!.contains((sec)!!))) {
                return ("unsupported:security-" + sec)
            }
            if (("reality".equals(sec) && ((`param`("pbk"))!!.trim { it <= ' ' })!!.isEmpty())) {
                return "unsupported:reality-pbk-required"
            }
            // Reality only works on raw/xhttp/grpc in Xray; ws /
            // httpupgrade / kcp showed ready then failed in core.
            if (("reality".equals(sec) && !(java.util.Arrays.asList("tcp", "raw", "xhttp", "splithttp", "grpc"))!!.contains((type)!!))) {
                return "unsupported:reality-transport"
            }
        }
        // Imported detour hop that cannot be rebuilt/applied must
        // fail clearly, never silently dial direct (audit v2.23).
        if ((!((`param`("detour_protocol"))!!.isEmpty()) && (detourProfile() == null))) {
            return "unsupported:detour"
        }
        // A pin or insecure flag with security=none is decorative:
        // no tlsSettings is emitted, the dial is plaintext while
        // the user believes it is pinned (audit v2.32).
        var secNone: String = ((`param`("security", "none"))!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT)
        if ((("none".equals(secNone) || (secNone)!!.isEmpty()) && (hasValidPin() || insecureFlag()) && !("hysteria2".equals(protocol)) && !("aether".equals(protocol)) && !("custom".equals(protocol)) && !("proxychain".equals(protocol)) && !("policygroup".equals(protocol)))) {
            return "unsupported:pin-without-tls"
        }
        if (pinDecorative()) {
            return "unsupported:pin-unsupported"
        }
        // Row 33: allowInsecure removed in reference Xray; consent
        // cannot make a dead field work. Xray-path insecure without
        // pin requires a pin even with consent (vc32800 TOFU pin
        // capture injects the pin before this gate when consented).
        if ((insecureFlag() && !(hasValidPin()) && !("aether".equals(protocol)) && !("custom".equals(protocol)) && !("proxychain".equals(protocol)) && !("policygroup".equals(protocol)))) {
            return "unsupported:insecure-pin-required"
        }
        // Insecure without a valid pin never connects silently.
        if (((insecureFlag() && !(AetherEngine.truthy(`param`("user_allow_insecure")))) && !(hasValidPin()) && !("proxychain".equals(protocol)) && !("policygroup".equals(protocol)))) {
            return (if ("hysteria2".equals(protocol)) "unsupported:hy2-pin-required" else "unsupported:insecure")
        }
        // Row 38: AntiDpi builder validation mirrored in gate for
        // Xray-path protocols.
        if ((!("aether".equals(protocol)) && !("custom".equals(protocol)))) {
            try {
                if (!(((AntiDpi.fromProfile(this))!!.validate())!!.isEmpty())) return "unsupported:anti-dpi"
            } catch (e38: Throwable) { return "unsupported:anti-dpi" }
        }
        run {
            var sec: String = ((`param`("security", ""))!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT)
            if ("reality".equals(sec)) {
                var pbk: String = (`param`("pbk"))!!.trim { it <= ' ' }
                var pbkOk: Boolean = false
                try {
                    pbkOk = ((B64.decode(pbk))!!.size == 32)
                } catch (ignored: Exception) {
                }
                if (!(pbkOk)) {
                    return "unsupported:reality-pbk"
                }
                var sid: String = (`param`("sid"))!!.trim { it <= ' ' }
                if ((!((sid)!!.isEmpty()) && (((((sid)!!.length > 16) || (((sid)!!.length % 2) != 0)) || !((sid)!!.matches(Regex("[0-9a-fA-F]+"))))))) {
                    return "unsupported:reality-sid"
                }
            }
            var xt: String = ((`param`("type"))!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT)
            if (("xhttp".equals(xt) || "splithttp".equals(xt))) {
                var xm: String = ((`param`("mode"))!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT)
                if ((!((xm)!!.isEmpty()) && !((java.util.Arrays.asList("auto", "packet-up", "stream-up", "stream-one"))!!.contains((xm)!!)))) {
                    return "unsupported:xhttp-mode"
                }
            }
            var extra: String = (`param`("extra"))!!.trim { it <= ' ' }
            if ((!((extra)!!.isEmpty()) && (java.util.Arrays.asList("vless", "vmess", "trojan", "shadowsocks"))!!.contains((protocol)!!) && ("xhttp".equals(xt) || "splithttp".equals(xt)))) {
                try {
                    XrayConfig.validatedXhttpExtra(extra)
                } catch (e: Exception) {
                    return "unsupported:xhttp-extra"
                }
            }
            if ("hysteria2".equals(protocol)) {
                // Invalid raw finalMask throws in
                // hysteriaOutbound; mirror it (connectability
                // alignment guard, share section 2).
                try {
                    XrayConfig.validatedFinalMask(paramAny(
                        "exit_finalmask", "exitFinalMask",
                        "finalMask", "finalmask", "fm"))
                } catch (e: Exception) {
                    return "unsupported:hy2-finalmask"
                }
                var cong: String = ((`param`("congestion"))!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT)
                if ((!((cong)!!.isEmpty()) && !((java.util.Arrays.asList("bbr", "brutal", "reno", "force-brutal"))!!.contains((cong)!!)))) {
                    return "unsupported:hy2-congestion"
                }
                // Effective rate aliases incl. up/down
                // (v3.03 audit): validate what the builder emits.
                for (v in arrayOf(paramAny("upmbps", "upMbps", "brutalUp", "up"),
                        paramAny("downmbps", "downMbps", "brutalDown", "down"))) {
                    if (!((v)!!.trim { it <= ' ' }.isEmpty()) && (hy2RateMbps(v) == null)) {
                        return "unsupported:hy2-rate"
                    }
                }
                if ("force-brutal".equals(cong) &&
                        (paramAny("upmbps", "upMbps", "brutalUp", "up") ?: "")
                            .trim { it <= ' ' }.isEmpty()) {
                    return "unsupported:hy2-congestion"
                }
                var obfsType: String = ((this.`param`("obfs"))!!.trim { it <= ' ' }).lowercase(Locale.ROOT)
                if (!((obfsType)!!.isEmpty()) && !((obfsType)!!.equals("none"))) {
                    if ((!((obfsType)!!.equals("salamander")) && !((obfsType)!!.equals("gecko")))) {
                        return "unsupported:hy2-obfs"
                    }
                    if ((paramAny("obfs-password", "obfsPassword"))!!.trim { it <= ' ' }.isEmpty()) {
                        return "unsupported:hy2-obfs-password"
                    }
                }
                var ports: String = (paramAny("mport", "ports", "portHopping"))!!.trim { it <= ' ' } // B-4
                if (!((ports)!!.isEmpty())) {
                    __loop24@ for (part in (java.util.regex.Pattern.compile(",").split((ports)!!))!!) {
                        var ab: Array<String?>? = java.util.regex.Pattern.compile("-").split(((part)!!.trim { it <= ' ' })!!, -(1))
                        try {
                            var lo: Int = java.lang.Integer.parseInt(((ab)!![0])!!.trim { it <= ' ' })
                            var hi: Int = (if (((ab)!!.size > 1)) java.lang.Integer.parseInt(((ab)!![1])!!.trim { it <= ' ' }) else lo)
                            if ((((lo < 1) || (hi > 65535)) || (lo > hi))) {
                                return "unsupported:hy2-ports"
                            }
                        } catch (e: Exception) {
                            return "unsupported:hy2-ports"
                        }
                    }
                }
            }
        }
        // Connectability mirrors of builder throws (share
        // section 2): a profile the builder rejects must not
        // show ready. Global AntiDpi values are not visible
        // here; profile-carried values are judged exactly as
        // the builder judges them.
        run {
            var mType: String = ((paramAny("type", "network") ?: "")
                .trim { it <= ' ' }).lowercase(Locale.ROOT)
            var mSec: String = ((`param`("security",
                if ("trojan".equals(protocol)) "tls" else "none") ?: "")
                .trim { it <= ' ' }).lowercase(Locale.ROOT)
            // B-1: trojan flow the builder throws on (xdrive
            // drops flow instead, like VLESS).
            if ("trojan".equals(protocol) && !"xdrive".equals(mType)) {
                var tFlow: String = (`param`("flow") ?: "").trim { it <= ' ' }
                if (!tFlow.isEmpty() && !java.util.Arrays.asList(
                        "xtls-rprx-vision",
                        "xtls-rprx-vision-udp443").contains(tFlow)) {
                    return "unsupported:trojan-flow"
                }
            }
            // B-10: REALITY with no resolvable serverName
            // (same fallback chain as realitySettings).
            if ("reality".equals(mSec) && java.util.Arrays.asList(
                    "vless", "vmess", "trojan", "shadowsocks")
                    .contains(protocol)) {
                var realitySni: String =
                    ((XrayConfig.sniHostFallback(this)) ?: "")
                        .trim { it <= ' ' }
                if (realitySni.isEmpty()) {
                    var realityFb: String? =
                        XrayConfig.sniFallback(this)
                    var realityCanon: String? =
                        if ((realityFb)!!.isEmpty()
                                || Routing.isIpLiteral(realityFb))
                            null else canonicalHost(realityFb)
                    if (realityCanon != null) {
                        realitySni = realityCanon
                    }
                }
                if (realitySni.isEmpty()) {
                    return "unsupported:reality-serverName-required"
                }
            }
            // B-12: TLS gates. ALPN other than http/1.1 alone
            // on ws/httpupgrade, and cipherSuites /
            // curvePreferences without the unsafe fingerprint,
            // throw in tlsSettings; MASQUE judges the same
            // cipher/curve gate only on h2 (h3 is Go TLS).
            // Hysteria2 is exempt, as in the builder.
            var mAnti: AntiDpi? = AntiDpi.fromProfile(this)
            var mAlpn: String = ((mAnti)!!.alpn ?: "")
                .trim { it <= ' ' }
            var mFp: String = ((mAnti)!!.fingerprint ?: "")
                .trim { it <= ' ' }.lowercase(Locale.ROOT)
            var mCipherCurve: Boolean =
                !(((mAnti)!!.cipherSuites ?: "").trim { it <= ' ' }
                    .isEmpty())
                || !((`param`("curvePreferences") ?: "")
                    .trim { it <= ' ' }.isEmpty())
            if ("tls".equals(mSec) && java.util.Arrays.asList(
                    "vless", "vmess", "trojan", "shadowsocks",
                    "socks", "http").contains(protocol)) {
                if (java.util.Arrays.asList("ws", "websocket",
                        "httpupgrade").contains(mType)
                        && !mAlpn.isEmpty()
                        && !"http/1.1".equals(mAlpn)) {
                    return "unsupported:tls-settings"
                }
                if (!"unsafe".equals(mFp) && mCipherCurve) {
                    return "unsupported:tls-settings"
                }
            }
            if ("masque".equals(protocol)) {
                var mqAlpn: String = ((`param`("alpn") ?: "")
                    .trim { it <= ' ' }).lowercase(Locale.ROOT)
                var mqHttp: String = ((paramAny("httpVersion",
                    "http_version", "transport") ?: "")
                    .trim { it <= ' ' }).lowercase(Locale.ROOT)
                if (mqAlpn.isEmpty()) {
                    mqAlpn = if ("h2".equals(mqHttp)
                        || "http2".equals(mqHttp)) "h2" else "h3"
                }
                var mqFp: String = ((`param`("fp") ?: "")
                    .trim { it <= ' ' }).lowercase(Locale.ROOT)
                if ("h2".equals(mqAlpn) && !"unsafe".equals(mqFp)
                        && mCipherCurve) {
                    return "unsupported:tls-settings"
                }
            }
        }
        when (protocol) {
            "shadowsocks" -> {
                if ((!((`param`("plugin"))!!.isEmpty()) && !(ssPluginWs(this)))) {
                    return "unsupported:ss-plugin"
                }
                if (((credential == null) || ((credential)!!.trim { it <= ' ' })!!.isEmpty())) {
                    return "unsupported:credential"
                }
                // Finding 44: ready only for methods the
                // builder can emit (AEAD/2022 subset), not the
                // wider parse allowlist (CFB/CTR/camellia/
                // rc4-md5/none/aes-192-gcm fail at build).
                if (!((`param`("ssPluginUnsupported") ?: "")
                        .trim { it <= ' ' }.isEmpty())) {
                    return "unsupported:ss-plugin-option"
                }
                return (if (isSsBuilderMethod((param("method"))!!.trim { it <= ' ' })) "ready" else "unsupported:ss-method")
            }
            "aether" -> {
                // ref-fresh-1: protocol aliases normalized at gate.
                var proto: String? = AetherEditor.normalizeProtocol((`param`("protocol"))!!.lowercase(Locale.ROOT))
                if ((((((((!((proto)!!.isEmpty()) && !((proto)!!.equals("masque"))) && !((proto)!!.equals("wg"))) && !((proto)!!.equals("wireguard"))) && !((proto)!!.equals("gool"))) && !((proto)!!.equals("gool-classic"))) && !((proto)!!.equals("wiw"))) && !((proto)!!.equals("mim")))) {
                    return "unsupported:aether-protocol"
                }
                // Flag-injection / unsafe imported params (audit v2.18):
                // values starting with '-' could be parsed as engine
                // flags; upstream/insecure from an imported link are
                // never applied silently.
                __loop27@ for (k in arrayOf("scan", "dns", "upstream", "team", "exit_loc", "exitLoc", "keepalive", "opener", "masque_sni", "masqueSni", "sni", "api_address", "apiAddress", "api_sni", "apiSni", "api_host", "apiHost", "obfuscation", "noize", "handshake_via", "handshakeVia", "region", "psiphon_region", "cdnIps", "cdnSni", "cdnSets", "nat64", "ip", "ipFamily", "scanMode", "ipVersion", "ip_version", "noise", "httpVersion", "http_version", "transport", "psiphon_mode", "psiphonMode", "handshake_region", "handshakeRegion", "outer_hop", "outerHop", "inner_hop", "innerHop", "peer", "endpoint", "tls_ciphers", "cipherSuites", "ech", "echConfigList")) {
                    var v: String = (`param`(k))!!.trim { it <= ' ' }
                    if ((v)!!.startsWith("-")) {
                        return "unsupported:aether-param"
                    }
                }
                if (!(((`param`("upstream"))!!.trim { it <= ' ' })!!.isEmpty())) {
                    return "unsupported:aether-upstream"
                }
                if (((insecureFlag() && !(userAllowInsecure())) && !(hasValidPin()))) {
                    return "unsupported:aether-insecure"
                }
                if (!(AntiDpi.isValidDialMode(dialMode()))) {
                    return "unsupported:dialmode"
                }
                var shapeIssue: String? = psiphonShapeIssue(proto, psiphonShape())
                if (!((shapeIssue)!!.isEmpty())) {
                    return ("unsupported:" + shapeIssue)
                }
                // Imported handshake combos enforced here too, not
                // only in the editor (audit): engine refuses these.
                var hs: Boolean = (AetherEngine.handshakePsiphon(this) || !(((paramAny("handshake_via", "handshakeVia", "handshake-via"))!!.trim { it <= ' ' })!!.isEmpty()))
                if (hs) {
                    var masqueLike: Boolean = ((((proto)!!.isEmpty() || (proto)!!.equals("masque")) || (proto)!!.equals("gool")) || (proto)!!.equals("mim"))
                    var transport: String? = (paramAny("transport", "httpVersion"))!!.lowercase(Locale.ROOT)
                    var psi: String? = psiphonShape()
                    if (!(masqueLike)) {
                        return "unsupported:handshake-protocol"
                    }
                    if ((((transport)!!.equals("h2") || (transport)!!.equals("http2")) || AetherEngine.truthy(`param`("h2")))) {
                        return "unsupported:handshake-h2"
                    }
                    if ((psi)!!.equals("reverse")) {
                        return "unsupported:handshake-psiphon-reverse"
                    }
                    if ((psi)!!.equals("only")) {
                        return "unsupported:handshake-psiphon-only"
                    }
                    if ((paramAny("ip", "ipVersion", "ipFamily"))!!.equals("v6", true)) {
                        return "unsupported:handshake-ipv6"
                    }
                    var region: String? = paramAny("handshake_region", "handshakeRegion", "handshake_via", "handshakeVia", "handshake-via", "psiphon_region", "psiphonRegion", "region")
                    var bar: Int = (region)!!.indexOf('|')
                    if ((bar > 0)) {
                        // CC|url form: the URL part reaches the
                        // engine unchecked otherwise (audit v2.39).
                        if (privateEndpointHost(((region)!!.substring((bar + 1)))!!.trim { it <= ' ' })) {
                            return "unsupported:handshake-via"
                        }
                        region = (region)!!.substring(0, bar)
                    }
                    if (((region)!!.trim { it <= ' ' })!!.isEmpty()) {
                        return "unsupported:handshake-country-required"
                    }
                    // Row 24: url-only form is a valid engine value
                    // (private hosts still refused above/below).
                    if (((region)!!.contains("://")) && !(privateEndpointHost(region))) {
                        // accepted
                    } else if (!(AetherEditor.validCountry(region))) {
                        return "unsupported:handshake-region"
                    }
                }
                // Imported enum values bypass the editor; unknown
                // values must error here, never reach the engine
                // verbatim or be silently dropped.
                var enumChecks: Array<Array<String?>>? = arrayOf(arrayOf("scan", paramAny("scan", "scanMode")), arrayOf("obfuscation", paramAny("obfuscation", "noize", "noise")), arrayOf("opener", `param`("opener")), arrayOf("ip", paramAny("ip", "ipVersion", "ipFamily")), arrayOf("transport", paramAny("transport", "httpVersion", "http_version")), arrayOf("psiphon-mode", paramAny("psiphon_mode", "psiphonMode", "psiphon-mode")))
                var enumAllowed: Array<Array<String?>>? = arrayOf((AetherEditor.SCAN_MODES)!!, (AetherEditor.OBFUSCATIONS)!!, (AetherEditor.OPENERS)!!, (AetherEditor.IP_VERSIONS)!!, arrayOf("h3", "h2", "http3", "http2"), (AetherEditor.PSIPHON_MODES)!!)
                var i____loop28: Int = 0
                __loop28@ while ((i____loop28 < (enumChecks)!!.size)) {
                    var v: String = ((((enumChecks)!![i____loop28])!![1])!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT)
                    if ((v)!!.isEmpty()) {
                        i____loop28++
                        continue@__loop28
                    }
                    var ok: Boolean = false
                    __loop29@ for (allowed in ((enumAllowed)!![i____loop28])!!) {
                        if ((allowed)!!.equals(v)) {
                            ok = true
                            break@__loop29
                        }
                    }
                    if (!(ok)) {
                        return ("unsupported:aether-" + ((enumChecks)!![i____loop28])!![0])
                    }
                    i____loop28++
                }
                var ech: String = (paramAny("ech", "echConfigList"))!!.trim { it <= ' ' }
                if ((((!((ech)!!.isEmpty()) && !((ech)!!.equals("off", true))) && !((ech)!!.equals("auto", true)) && !((ech)!!.equals("1")) && !((ech)!!.equals("true", true))) && (B64.decodeCanonical(ech) == null))) {
                    return "unsupported:aether-ech"
                }
                // Imported tactics must not smuggle an upstream proxy
                // past the upstream rejection; api/dns must not point
                // at localhost/private endpoints (audit v2.25).
                var tactics: String? = paramAny("psiphon_tactics", "psiphonTactics", "psiphon_config")
                if (tacticsSmugglesProxy(tactics)) {
                    return "unsupported:psiphon-tactics"
                }
                if (privateEndpointList(`param`("dns"))) {
                    return "unsupported:aether-endpoint"
                }
                __loop30@ for (k in arrayOf("api_address", "apiAddress", "api-address", "api_sni", "apiSni", "api_host", "apiHost")) {
                    if (privateEndpointHost(`param`(k))) {
                        return "unsupported:aether-endpoint"
                    }
                }
                __loop31@ for (k in arrayOf("cdnIps", "psiphon_cdn_ips", "cdnSni", "psiphon_cdn_sni")) {
                    if (privateEndpointList(`param`(k))) {
                        return "unsupported:aether-endpoint"
                    }
                }
                if (!(validIsoCountry(paramAny("psiphon_region", "psiphonRegion", "region", "exit_loc", "exitLoc")))) {
                    return "unsupported:psiphon-region"
                }
                var nat64: String? = `param`("nat64")
                if (!(((nat64)!!.trim { it <= ' ' })!!.isEmpty())) {
                    if (!((proto)!!.equals("gool"))) {
                        return "unsupported:nat64-protocol"
                    }
                    if (!(AetherEditor.validNat64(nat64))) {
                        return "unsupported:nat64"
                    }
                }
                return "ready"
            }
            "custom" -> {
                // v2rayn type 2 without any raw JSON field:
                // kept, never silently dropped, explicit error.
                if (!((`param`("v2raynCustomMissing"))!!.trim { it <= ' ' }.isEmpty())) {
                    return "unsupported:custom-config-missing"
                }
                var raw: String? = `param`("rawConfig")
                if (((raw == null) || ((raw)!!.trim { it <= ' ' })!!.isEmpty())) {
                    return "unsupported:custom-config"
                }
                // rawConfig must be a JSON object with a non-empty
                // outbounds list, every entry an object carrying a
                // known protocol (v3.04 audit); Serverless/MITM
                // shapes satisfy this, garbage must not show ready.
                try {
                    var cfgObj: MutableMap<String?, Any?>? = MiniJson.parseObject(raw)
                    var obsAny: Any? = (cfgObj)!!.`get`("outbounds")
                    if (obsAny !is MutableList<*> || (obsAny as MutableList<*>).isEmpty()) {
                        return "unsupported:custom-config"
                    }
                    for (obAny in (obsAny as MutableList<*>)) {
                        if (obAny !is MutableMap<*, *>) return "unsupported:custom-config"
                        XrayConfig.canonicalCustomProtocol((obAny as MutableMap<*, *>).`get`("protocol"))
                    }
                } catch (e: Exception) {
                    return "unsupported:custom-config"
                }
                var min: String? = `param`("coreMinVersion")
                if ((!((min)!!.isEmpty()) && (compareVersion(min, BUNDLED_CORE_VERSION) > 0))) {
                    return "unsupported:core-version"
                }
                return "ready"
            }
            "wireguard" -> {
                // Invalid raw finalMask throws in
                // wireguardOutbound; mirror it.
                try {
                    XrayConfig.validatedFinalMask(paramAny(
                        "exit_finalmask", "exitFinalMask",
                        "finalMask", "finalmask", "fm"))
                } catch (e: Exception) {
                    return "unsupported:wireguard-finalmask"
                }
                if (!((validWgKey(credential) && validWgKey(paramAny("publicKey", "pubkey"))))) {
                    return "unsupported:wireguard-key"
                }
                if ((((address)!!.trim { it <= ' ' }.isEmpty()) || (port < 1) || (port > 65535))) {
                    return "unsupported:wireguard-endpoint"
                }
                // Keepalive unbounded / hostname dns dropped /
                // peer keepalive unchecked (v3.03 audit).
                var kaRaw: String? = paramAny("keepalive", "persistentKeepalive", "persistentkeepalive")
                if (!((kaRaw)!!.trim { it <= ' ' }.isEmpty())) {
                    var ka: Int = parseInt(kaRaw)
                    if ((!((kaRaw)!!.trim { it <= ' ' }.matches(Regex("[0-9]+")))
                            || (ka < 0) || (ka > 65535))) {
                        return "unsupported:wireguard-keepalive"
                    }
                }
                for (d in ((paramAny("dns", "remoteDNS", "remoteDns"))!!.split(Regex("[,;\\s]+")))) {
                    var dv: String = ((d)!!.trim { it <= ' ' }).trim('[', ']')
                    if (!dv.contains("::") && dv.count { it == ':' } == 1) dv = dv.substringBefore(':')
                    if (!((dv)!!.isEmpty()) && !Routing.isIpLiteral(dv)) {
                        return "unsupported:wireguard-dns"
                    }
                }
                // Extra peers 1..64 with valid keys (qa v3.02;
                // builder emits wg_peer1..64).
                for ((pk3, pv3) in (params)!!) {
                    if (pk3 == null || !pk3.startsWith("wg_peer")) continue
                    var rest3: String? = pk3.substring(7)
                    var us3: Int = (rest3)!!.indexOf('_')
                    if (us3 <= 0) continue
                    var idx3: Int? = (rest3)!!.substring(0, us3).toIntOrNull()
                    if (idx3 == null || idx3 < 1 || idx3 > 64) return "unsupported:wireguard-peer"
                    var field3: String? = (rest3)!!.substring(us3 + 1)
                    if ((field3 == "publicKey" || field3 == "pubkey") && pv3 != null
                            && pv3.trim().isNotEmpty() && !validWgKey(pv3.trim())) {
                        return "unsupported:wireguard-peer"
                    }
                }
                for (e in ((params)!!.entries)!!) {
                    var mk: java.util.regex.Matcher? = (java.util.regex.Pattern.compile(
                        "^wg_peer[0-9]+_(persistentkeepalive|persistentKeepAlive|keepalive)$",
                        java.util.regex.Pattern.CASE_INSENSITIVE)).matcher((e)!!.key)
                    if ((mk)!!.matches() && !(((e)!!.value)!!.trim { it <= ' ' }.isEmpty())) {
                        var pk2: Int = parseInt((e)!!.value)
                        if ((!(((e)!!.value)!!.trim { it <= ' ' }.matches(Regex("[0-9]+")))
                                || (pk2 < 0) || (pk2 > 65535))) {
                            return "unsupported:wireguard-keepalive"
                        }
                    }
                }
                return "ready"
            }
            "vless", "vmess", "trojan", "hysteria2" -> {
                // Stored/backup records bypass link parsing:
                // an empty credential must not show ready
                // (audit v2.76).
                if (((credential == null) || ((credential)!!.trim { it <= ' ' })!!.isEmpty())) {
                    return "unsupported:credential"
                }
                if ((protocol == "vless" || protocol == "vmess")
                        && !((credential)!!.trim { it <= ' ' }.matches(
                            Regex("[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")))) {
                    return "unsupported:uuid"
                }
                return "ready"
            }
            "socks", "http" -> {
                if ((((address)!!.trim { it <= ' ' }.isEmpty()) || (port < 1) || (port > 65535))) {
                    return "unsupported:endpoint"
                }
                // Finding 44: builder throws
                // socks4-unsupported-by-core; never show ready.
                if ("socks".equals(protocol) &&
                        "4".equals(((`param`("socksVersion") ?: "")
                            .trim { it <= ' ' }))) {
                    return "unsupported:socks4"
                }
                return "ready"
            }
            "masque" -> {
                // Incomplete MASQUE showed ready (v3.03 audit):
                // no endpoint, partial WARP identity, or a
                // hostname remoteDNS the builder must drop.
                if ((((address)!!.trim { it <= ' ' }.isEmpty()) || (port < 1) || (port > 65535))) {
                    return "unsupported:masque-endpoint"
                }
                var warpPriv: String? = paramAny("privateKey", "masquePrivateKey", "warpPrivateKey", "private_key")
                var warpPub: String? = paramAny("publicKey", "masquePublicKey", "warpPublicKey", "public_key")
                var warpAddr: String? = paramAny("address", "warpAddress", "tunnelAddress", "masqueAddress")
                var warpPresent: Int = listOf(warpPriv, warpPub, warpAddr).count { !it!!.trim().isEmpty() }
                if (warpPresent in 1..2) {
                    return "unsupported:masque-warp-incomplete"
                }
                for (d in ((paramAny("dns", "remoteDNS", "remoteDns"))!!.split(Regex("[,;\\s]+")))) {
                    var dv: String = ((d)!!.trim { it <= ' ' }).trim('[', ']')
                    if (!dv.contains("::") && dv.count { it == ':' } == 1) dv = dv.substringBefore(':')
                    if (!((dv)!!.isEmpty()) && !Routing.isIpLiteral(dv)) {
                        return "unsupported:masque-dns"
                    }
                }
                // Invalid raw finalMask throws in
                // masqueOutbound (validatedFinalMask); mirror
                // it here so it never shows ready.
                try {
                    XrayConfig.validatedFinalMask(paramAny(
                        "exit_finalmask", "exitFinalMask",
                        "finalMask", "finalmask", "fm"))
                } catch (e: Exception) {
                    return "unsupported:masque-finalmask"
                }
                var masqueHeaders: String =
                    ((param("headers") ?: "").trim { it <= ' ' })
                if (masqueHeaders.isNotEmpty()) {
                    var parsedHeaders: MutableMap<String?, Any?>? =
                        try {
                            MiniJson.parseObject(masqueHeaders)
                        } catch (e: Exception) {
                            null
                        }
                    if (parsedHeaders == null ||
                            parsedHeaders.values.any { it !is String }) {
                        return "unsupported:masque-headers"
                    }
                }
                return "ready"
            }
            "policygroup" -> {
                // Finding 36/37: a group whose imported members
                // could not all be resolved, or whose "self"
                // subscription is unresolved (empty id would
                // mean unfiltered pool), must not show ready.
                // Pool emptiness against the live candidate set
                // is judged where candidates exist (service /
                // policyGroupMembers); here the stored shape
                // gates what it can prove.
                var pgMiss: String = (param("policyGroupMissing")
                    ?: "").trim { it <= ' ' }
                if (pgMiss.isNotEmpty() && !"0".equals(pgMiss) &&
                        !"false".equals(pgMiss, true)) {
                    return "unsupported:policy-group-member-missing"
                }
                if ("self".equals((param(
                        "policyGroupSubscriptionId") ?: "")
                        .trim { it <= ' ' }) &&
                        (subscriptionId ?: "")
                            .trim { it <= ' ' }.isEmpty()) {
                    return "unsupported:policy-group-self-unresolved"
                }
                var strat: String = (paramAny("policyGroupType",
                    "policyGroupStrategy") ?: "").trim { it <= ' ' }
                if (strat.isNotEmpty() && strat !in listOf("leastPing",
                        "leastLoad", "roundRobin", "random", "first",
                        "sticky")) {
                    return "unsupported:policy-group-strategy"
                }
                var filt: String = (param("policyGroupFilter") ?: "")
                    .trim { it <= ' ' }
                if (filt.isNotEmpty()) {
                    try { java.util.regex.Pattern.compile(filt) }
                    catch (e: Exception) {
                        return "unsupported:policy-group-filter"
                    }
                }
                return "ready"
            }
            "customoutbound" -> {
                return if ((param("customOutbound") ?: "")
                        .trim { it <= ' ' }.isEmpty())
                    "unsupported:custom-outbound" else "ready"
            }
            "proxychain" -> {
                // Member eligibility (protocol/aether count)
                // is judged at build/service time where the
                // member profiles are resolved; here only the
                // stored member list shape gates ready.
                var miss: String = (param("chainMembersMissing")
                    ?: "").trim { it <= ' ' }
                if (miss.isNotEmpty() && !"0".equals(miss)
                        && !"false".equals(miss, true)) {
                    return "unsupported:proxychain-member-missing"
                }
                var ids: MutableList<String?> = chainMemberIds()
                if (ids.size < 2) {
                    return "unsupported:proxychain-members"
                }
                if (java.util.HashSet<String?>(ids).size
                        != ids.size) {
                    return "unsupported:proxychain-duplicate"
                }
                // Finding 34: builder rejects self-reference;
                // connectability must too (same structural
                // checks both places).
                if (ids.contains(id)) {
                    return "unsupported:proxychain-self"
                }
                return "ready"
            }
            else -> {
                return "unsupported:protocol"
            }
        }
    }
    /** Tactics JSON with unicode-escaped keys ("\\u0075pstream")
         *  evaded the raw substring check while the engine's JSON
         *  parser saw the real key (audit v2.29). Parse and inspect
         *  decoded keys recursively; raw check stays as fallback. */
    /** True when an Aether dns/api value points at a private,
         *  loopback or link-local host in any spelling (incl.
         *  172.16/12 and IPv4-mapped IPv6, audit v2.29). */
    /** Comma/semicolon list of CDN ips/hosts: any private member
         *  (port/brackets stripped by dnsHostOf) fails closed. */
    // Overflow-safe (v2.78): huge components compare by
    // stripped length then lexically, never crash.
    open fun isConnectable(): Boolean {
        return "ready".equals(connectability())
    }
    open fun isCustomKind(kind: String?): Boolean {
        return ("custom".equals(protocol) && (kind)!!.equals(`param`("customKind")))
    }
    /** Real measured ping for every config incl. MITM/Serverless
         *  (owner v2.88): a real number, never N/A exclusion. */
    open fun pingApplicable(): Boolean {
        return !(isRemovedProtocol(protocol))
    }
    /** Serverless/MITM custom configs have no dialable address:
     *  TCPing always returns -1 and ping-based auto-delete wiped
     *  all six profiles (root diagnosis B1-1, P0). They are exempt
     *  from list TCPing/real-delay tests and from auto-delete;
     *  their real ping comes only from the live connected probe. */
    /** Real-delay applicability (finding 18): separate from
     *  TCPing -- UDP/group/chain/custom-outbound profiles are
     *  measured through the core outbound, not a TCP connect.
     *  Only removed protocols, full custom configs (no single
     *  outbound to probe) and Tor (engine, no core probe) are
     *  excluded. */
    open fun realDelayApplicable(): Boolean {
        if (isRemovedProtocol(protocol)) return false
        var pr: String = (protocol ?: "").lowercase(Locale.ROOT)
        return pr != "custom" && pr != "tor"
    }
    open fun tcpPingApplicable(): Boolean {
        // All custom configs (kind detection is heuristic) and
        // profiles with no dialable address/port are exempt:
        // TCPing -1 must never auto-delete them (all-info P0).
        if ("custom".equals(protocol)) return false
        // Engine profiles have no dialable address: TCPing -1
        // must never rank or auto-delete them.
        if ("tor".equals(protocol)) return false
        if (isRemovedProtocol(protocol)) return false
        // batch12-9: UDP protocols have no TCP listener to ping;
        // a -1 there is meaningless and must not rank/delete them.
        var pr12: String? = (protocol ?: "").lowercase(java.util.Locale.ROOT)
        if ((pr12)!!.equals("hysteria2") || (pr12)!!.equals("hy2") || (pr12)!!.equals("hysteria") || (pr12)!!.equals("wireguard") || (pr12)!!.equals("wg") || (pr12)!!.equals("masque") || (pr12)!!.equals("policygroup") || (pr12)!!.equals("proxychain") || (pr12)!!.equals("customoutbound")) return false
        if (address == null || address!!.trim().isEmpty()) return false
        if (port < 1 || port > 65535) return false
        return true
    }
    // ------------------------------------------------ MITM personal CA
    // The MITM CA is generated on this device only; its private
    // key never leaves the app-private folder. Existence of the
    // two files is not proof: a corrupt/expired/mismatched pair
    // must fail clearly at connect time instead of breaking
    // traffic inside the core (audit v2.42).
    /** SHA-256 fingerprint, colon-hex (what the user compares
         *  against the system trust store entry), or "" if unparsable. */
    /** MITM CA pair status at nowMs: "ok", "missing",
         *  "cert-parse", "key-parse", "expired", "not-yet-valid",
         *  "not-ca", "key-mismatch", "bad-signature". Pure/JVM-tested;
         *  the service enforces it on every connect path. */
    // Pair match: RSA modulus of key == modulus of cert.
    /**
         * Honest validation of an Aether protocol + Psiphon shape pair
         * (off/inside/outside/only). Returns "" when the engine can really
         * run it, else a reason code. Reverse (tunnel dialed through
         * Psiphon) refuses plain WireGuard upstream because it needs UDP;
         * MASQUE/gool/mim are carried.
         */
    /** Real ISO country (not just picker list), v2.88. */
    // Any country = auto (v2.91).
    // "only" is valid with any editor protocol selected: the
    // engine runs Psiphon alone and ignores the tunnel protocol.
    /** True only when a Psiphon chain shape is set (chain/reverse/only).
         *  A lone psiphon_mode/region must not silently turn the profile
         *  into an engine profile with no Psiphon shape. */
    open fun hasPsiphon(): Boolean {
        var v: String? = psiphonShape()
        return ("chain".equals(v) || "reverse".equals(v) || "only".equals(v))
    }
    /** Canonical Psiphon shape: chain|reverse|only|off, or the
     *  explicit "unknown-psiphon-shape" error token. Whitespace /
     *  case / boolean spellings canonicalize (v3.04 audit: a
     *  spaced " chain " was silently dropped). */
    open fun psiphonShape(): String? {
        return canonicalPsiphonShape(paramAny("psiphon", "psiphon_shape"))
    }
    /** Exit-node profile id from any alias spelling; "" = no exit
     *  (freedom/none/direct/empty). */
    open fun exitNodeId(): String? {
        return exitNodeId(this)
    }
    /** dialMode as written in the link (oob/ttl/decoy/Decoy222/...), "" if absent.
         *  Preserved + validated, but the stock core has no such sockopt, so it
         *  is never passed to the core or silently ignored at connect time. */
    open fun dialMode(): String? {
        return paramAny("dialMode", "dialmode", "dial_mode", "exit_dialmode", "exitDialMode")
    }
    /** Validation codes for an aether profile (empty = well-formed). */
    open fun aetherIssues(): MutableList<String?>? {
        var `out`: MutableList<String?>? = ArrayList<String?>()
        if (!("aether".equals(protocol))) {
            return `out`
        }
        var proto: String? = (`param`("protocol"))!!.lowercase(Locale.ROOT)
        if (((proto)!!.isEmpty() && !("only".equals(psiphonShape())))) {
            (`out`)!!.add("missing-protocol")
        } else if ((((((((!((proto)!!.isEmpty()) && !((proto)!!.equals("masque"))) && !((proto)!!.equals("wg"))) && !((proto)!!.equals("wireguard"))) && !((proto)!!.equals("gool"))) && !((proto)!!.equals("mim"))) && !((proto)!!.equals("gool-classic"))) && !((proto)!!.equals("wiw")))) {
            (`out`)!!.add("unknown-protocol")
        }
        if (!(AntiDpi.isValidDialMode(dialMode()))) {
            (`out`)!!.add("unknown-dialmode")
        }
        var shapeIssue: String? = psiphonShapeIssue(proto, psiphonShape())
        if (!((shapeIssue)!!.isEmpty())) {
            (`out`)!!.add(shapeIssue)
        }
        var opener: String? = (`param`("opener"))!!.lowercase(Locale.ROOT)
        if ((((((!((opener)!!.isEmpty()) && !((opener)!!.equals("auto"))) && !((opener)!!.equals("stun"))) && !((opener)!!.equals("quic-v2"))) && !((opener)!!.equals("off"))) && !((opener)!!.equals("none")))) {
            (`out`)!!.add("unknown-opener")
        }
        return `out`
    }
    // ALL params preserved verbatim
    // No port in the link = scan, not 443 (editor rule).
    // user
    /** Round-trip exporter for aether (params preserved, pct-encoded). */
    /** Internal-only param keys that must never travel in a
         *  share link (P3-64): user rename flag, free-source
         *  provenance, seen inner hop, local ids/markers. */
    internal fun isInternalExportKey(k: String?): Boolean {
        if (k == null) return true
        var bare: String = k.removePrefix("vmess_")
            .removePrefix("detour_param_")
        var lk: String = bare.lowercase(Locale.ROOT)
            .replace("-", "").replace("_", "")
        return isUserAllowInsecureKey(k) || isUserDnsOutsideKey(k)
            || isScanFreshKey(k) || isScanFreshKey(bare)
            || k.startsWith("detour_") || bare.startsWith("detour_")
            || k.startsWith("clash_")
            || lk in listOf("username", "freealsoin", "innerhopseen",
                "chainmemberids", "chainmembersmissing", "dupparam",
                "customkind", "customvariant", "coreminversion",
                "rawconfig", "policygrouptype", "policygroupstrategy",
                "policygroupfilter", "policygroupsubscriptionid",
                "policygroupfallback", "policygroupfallbacktag",
                "subscriptionid", "subscription", "manual",
                "importincomplete",
                "sspluginunsupported")
    }
    open fun toLink(): String? {
        if ("customoutbound".equals(protocol)) {
            // Scrubbed share form (finding 12): consent markers,
            // insecure settings and sockopt never travel; an
            // unparsable outbound fails closed with "".
            var rawOb: String = (param("customOutbound") ?: "")
                .trim { it <= ' ' }
            if (rawOb.isEmpty()) return ""
            var obMap: MutableMap<String?, Any?>? = try {
                MiniJson.parseObject(rawOb)
            } catch (e: Exception) { null }
            if (obMap == null) return ""
            fun scrubOb(node: Any?) {
                if (node is MutableMap<*, *>) {
                    var mm = node as MutableMap<String?, Any?>
                    var it = mm.keys.iterator()
                    while (it.hasNext()) {
                        var k = it.next() ?: continue
                        var lk = k.lowercase(Locale.ROOT)
                            .replace("-", "").replace("_", "")
                        if (lk in listOf("allowinsecure", "insecure",
                                "skipcertverify", "insecureskipverify",
                                "tlsinsecure", "userallowinsecure",
                                "userdnsoutside", "scanfresh",
                                "chainmemberids", "chainmembersmissing",
                                "innerhopseen", "username", "freealsoin",
                                "dupparam",
                                "sockopt") || lk.startsWith("detour")) {
                            it.remove()
                        }
                    }
                    for (v in ArrayList(mm.values)) scrubOb(v)
                } else if (node is MutableList<*>) {
                    for (v in node) scrubOb(v)
                }
            }
            scrubOb(obMap)
            return MiniJson.stringify(obMap) ?: ""
        }
        if ("policygroup".equals(protocol)
                || "proxychain".equals(protocol)) {
            // Members are local profiles; no share link can
            // carry them honestly (chainMemberIds are local
            // ids and are scrubbed from every share form).
            return ""
        }
        if (!("aether".equals(protocol)) && !("tor".equals(protocol))) {
            if (!(param("customOutbound") ?: "").trim { it <= ' ' }.isEmpty()
                    || !(param("echOutbound") ?: "")
                        .trim { it <= ' ' }.isEmpty()) {
                // Raw link may carry the JSON verbatim;
                // synthesize with the missing marker instead.
                return synthesizeLink()
            }
            if (!((rawLink)!!.isEmpty())) {
                // Stale rawLink after edit (v2.79): never export
                // the old credential/address; rebuild from fields.
                var old: Profile? = parse(rawLink)
                var paramsSame = old != null
                if (paramsSame) {
                    // batch7-1: deleted param must not return via rawLink
                    for (e in (((old)!!.params)!!.entries)!!) {
                        if (isUserAllowInsecureKey((e)!!.key)
                                || isUserDnsOutsideKey((e)!!.key)
                                || isScanFreshKey((e)!!.key)) continue
                        if (!(params)!!.containsKey((e)!!.key)) {
                            paramsSame = false; break
                        }
                    }
                }
                if (paramsSame) {
                    for (e in ((params)!!.entries)!!) {
                        if (isUserAllowInsecureKey((e)!!.key)
                                || isUserDnsOutsideKey((e)!!.key)
                                || isScanFreshKey((e)!!.key)) continue
                        if ((e)!!.value != (old)!!.`param`((e)!!.key)) {
                            paramsSame = false; break
                        }
                    }
                    // Deleted params too (vc30700): a removed
                    // secret/SNI must not reappear via rawLink.
                    if (paramsSame) {
                        for (k in ((old)!!.params)!!.keys) {
                            if (isUserAllowInsecureKey(k)
                                    || isUserDnsOutsideKey(k)
                                    || isScanFreshKey(k)) continue
                            if (!((params)!!.containsKey(k))) {
                                paramsSame = false; break
                            }
                        }
                    }
                }
                // v2.92 audit: deleted params must not resurrect from
                // rawLink, and detour/scan/consent markers in the raw
                // link must never travel verbatim (hop credential leak).
                // Protected params in the DECODED profile (e.g.
                // inside VMess base64 JSON, invisible to the
                // literal raw check) must never ride the raw
                // link back out (finding 11).
                if (paramsSame && old != null) {
                    fun protectedKey(k: String?): Boolean {
                        return isInternalExportKey(k)
                    }
                    if (((old)!!.params)!!.keys.any { protectedKey(it) } ||
                            ((params)!!.keys).any { protectedKey(it) }) {
                        paramsSame = false
                    }
                }
                if (paramsSame && old != null) {
                    __loop32t@ for (e in ((old)!!.params)!!.entries) {
                        var ok2: String? = (e)!!.key
                        if (((isUserAllowInsecureKey(ok2) || isUserDnsOutsideKey(ok2)) || isScanFreshKey(ok2)) || (ok2)!!.startsWith("clash_") || (ok2)!!.startsWith("vmess_")) {
                            continue@__loop32t
                        }
                        if (!(((e)!!.value)!!.equals(`param`(ok2)))) {
                            paramsSame = false
                            break@__loop32t
                        }
                    }
                    var rawLc: String? = (rawLink)!!.lowercase(Locale.ROOT)
                    if (((rawLc)!!.contains("detour_") || (rawLc)!!.contains("scan_fresh")) || (rawLc)!!.contains("scan-fresh") || (rawLc)!!.contains("user_allow_insecure") || (rawLc)!!.contains("user_dns_outside") || (rawLc)!!.contains("username=") || (rawLc)!!.contains("freealsoin") || (rawLc)!!.contains("inner_hop_seen")) {
                        paramsSame = false
                    }
                }
                if (old != null && ((old)!!.protocol)!!.equals(protocol) && ((old)!!.address)!!.equals(address) && (old)!!.port == port && ((old)!!.credential)!!.equals(credential) && ((old)!!.name)!!.equals(name) && paramsSame && ((old)!!.`param`("pass"))!!.equals(`param`("pass"))) {
                    return rawLink
                }
            }
            return synthesizeLink()
        }
        var sb: StringBuilder? = StringBuilder(protocol).append("://")
        if (!((credential)!!.isEmpty())) {
            ((sb)!!.append(pctEncode(credential)))!!.append('@')
        }
        if (!((address)!!.isEmpty())) {
            if (((address)!!.contains(":") && !((address)!!.startsWith("[")))) {
                (((sb)!!.append('['))!!.append(address))!!.append(']')
            } else {
                (sb)!!.append(address)
            }
            // Port 0 = scan: omit it, "host:0" would not re-parse.
            if ((port > 0)) {
                ((sb)!!.append(':'))!!.append(port)
            }
        }
        if (!((params)!!.isEmpty())) {
            (sb)!!.append('?')
            var first: Boolean = true
            __loop32@ for (e in ((params)!!.entries)!!) {
                if (isInternalExportKey((e)!!.key)) {
                    continue@__loop32
                }
                if (!(first)) {
                    (sb)!!.append('&')
                }
                first = false
                var outVal: String? = if ("protocol".equals((e)!!.key, true))
                    AetherEditor.protocolToLink((e)!!.value) else (e)!!.value
                (((sb)!!.append(pctEncode((e)!!.key)))!!.append('='))!!.append(pctEncode(outVal))
            }
        }
        // Detour cannot travel in link: mark broken so the
        // receiver fails closed instead of dialing direct.
        if (((params)!!.keys)!!.any { (it)!!.startsWith("detour_") }) {
            (sb)!!.append(when {
                (sb)!!.endsWith("?") -> "detour_broken=1"
                (sb)!!.contains('?') -> "&detour_broken=1"
                else -> "?detour_broken=1"
            })
        }
        if (!((name)!!.isEmpty())) {
            ((sb)!!.append('#'))!!.append(pctEncode(name))
        }
        return (sb)!!.toString()
    }
    /** Rebuild a shareable URI from fields (manual/JSON profiles
         *  have no rawLink; share/QR must not be empty, v2.35). */
    internal open fun synthesizeLink(): String? {
        var scheme: String? = null
        when (protocol) {
            "vless", "trojan", "hysteria2", "hysteria", "masque", "wireguard" -> {
                scheme = protocol
            }
            "shadowsocks" -> {
                scheme = "ss"
            }
            "socks" -> {
                scheme = "socks5"
            }
            "http" -> {
                scheme = (if ("tls".equals(`param`("security"))) "https" else "http")
            }
            "vmess" -> {
                // Legacy base64-JSON form (re-importable).
                var m: MutableMap<String?, Any?>? = LinkedHashMap<String?, Any?>()
                (m)!!.put("v", "2")
                (m)!!.put("ps", name)
                (m)!!.put("add", address)
                (m)!!.put("port", java.lang.String.valueOf(port))
                (m)!!.put("id", credential)
                (m)!!.put("aid", `param`("alterId", "0"))
                (m)!!.put("scy", `param`("scy", "auto"))
                (m)!!.put("net", `param`("type", "tcp"))
                (m)!!.put("type", `param`("headerType", "none"))
                (m)!!.put("host", `param`("host"))
                (m)!!.put("path", `param`("path"))
                (m)!!.put("tls", (if ("tls".equals(`param`("security"))) "tls" else (if ("reality".equals(`param`("security"))) "reality" else "")))
                (m)!!.put("sni", `param`("sni"))
                (m)!!.put("alpn", `param`("alpn"))
                (m)!!.put("fp", `param`("fp"))
                __loop33@ for (k in arrayOf("pcs", "ech", "serviceName", "mode", "decoySni", "pbk", "sid", "spx", "pqv", "cipherSuites", "curvePreferences", "sessionResumption", "vcn", "finalMask", "mux", "dialMode", "tcpUserTimeout", "browserDialer", "targetStrategy")) {
                    if (!((`param`(k))!!.isEmpty())) {
                        (m)!!.put(k, `param`(k))
                    }
                }
                if (insecureFlag()) {
                    (m)!!.put("allowInsecure", "1")
                }
                if ((!((`param`("detour_protocol"))!!.isEmpty()) || !((`param`("detour_broken"))!!.isEmpty()))) {
                    (m)!!.put("detour_broken", "1")
                }
                // Unknown/detour params survive export
                // (audit v2.74); vmess_* mirrors and mapped
                // keys are already represented above.
                var mapped: MutableSet<String?>? = java.util.HashSet<String?>(java.util.Arrays.asList("alterId", "scy", "type", "headerType", "host", "path", "security", "sni", "alpn", "fp", "insecure", "allowInsecure", "skipCertVerify", "rawConfig", "customKind", "customVariant", "coreMinVersion"))
                __loop34@ for (e in ((params)!!.entries)!!) {
                    var k: String? = (e)!!.key
                    if (((mapped)!!.contains((k)!!)
                            || (k)!!.startsWith("vmess_")
                            || isInternalExportKey(k))) {
                        continue@__loop34
                    }
                    if (!((m)!!.containsKey(k))) {
                        (m)!!.put(k, (e)!!.value)
                    }
                }
                return ("vmess://" + B64.encode((MiniJson.stringify(m))!!.toByteArray(StandardCharsets.UTF_8)))
            }
            else -> {
                return ""
            }
        }
        if (((address)!!.isEmpty() || (port <= 0))) {
            return ""
        }
        var sb: StringBuilder? = StringBuilder(scheme).append("://")
        if ("shadowsocks".equals(protocol)) {
            var userinfo: String? = ((`param`("method") + ":") + credential)
            // SIP002 Base64URL without padding (v2.79).
            (sb)!!.append(B64.encodeUrlNoPad((userinfo)!!.toByteArray(StandardCharsets.UTF_8)))
        } else if ((!((credential)!!.isEmpty()) || !((`param`("pass"))!!.isEmpty()))) {
            // Password-only SOCKS/HTTP (v2.79): ":pass@" kept.
            (sb)!!.append(pctEncode(credential))
            var pass: String? = `param`("pass")
            if (!((pass)!!.isEmpty())) {
                ((sb)!!.append(':'))!!.append(pctEncode(pass))
            }
        }
        if (((sb)!![((sb)!!.length - 1)] != '/')) {
            (sb)!!.append('@')
        }
        if (((address)!!.contains(":") && !((address)!!.startsWith("[")))) {
            (((sb)!!.append('['))!!.append(address))!!.append(']')
        } else {
            (sb)!!.append(address)
        }
        ((sb)!!.append(':'))!!.append(port)
        var q: StringBuilder? = StringBuilder()
        __loop35@ for (e in ((params)!!.entries)!!) {
            var k: String? = (e)!!.key
            if (isInternalExportKey(k) || "pass".equals(k) || "customOutbound".equals(k) || "echOutbound".equals(k) || ("shadowsocks".equals(protocol) && "method".equals(k)) || "detour".equals(k)) {
                continue@__loop35
            }
            if (((q)!!.length > 0)) {
                (q)!!.append('&')
            }
            (((q)!!.append(pctEncode(k)))!!.append('='))!!.append(pctEncode((e)!!.value))
        }
        // Chain cannot travel in a share link without leaking
        // the hop credential (v2.36), but dropping it silently
        // made the receiver dial direct (audit v2.74): mark
        // detour_broken so the receiver fails closed.
        if ((!((`param`("detour_protocol"))!!.isEmpty()) || !((`param`("detour_broken"))!!.isEmpty()))) {
            if (((q)!!.length > 0)) {
                (q)!!.append('&')
            }
            (q)!!.append("detour_broken=1")
        }
        // Custom/ECH outbound JSON carries credentials and
        // cannot travel in a share link; mark it missing so
        // the receiver fails closed instead of dialing the
        // plain profile the sender did not use.
        if (!(param("customOutbound") ?: "").trim { it <= ' ' }.isEmpty()) {
            if (((q)!!.length > 0)) (q)!!.append('&')
            (q)!!.append("customOutboundMissing=1")
        }
        if (!(param("echOutbound") ?: "").trim { it <= ' ' }.isEmpty()) {
            if (((q)!!.length > 0)) (q)!!.append('&')
            (q)!!.append("echOutboundMissing=1")
        }
        if (((q)!!.length > 0)) {
            ((sb)!!.append('?'))!!.append(q)
        }
        if (!((name)!!.isEmpty())) {
            ((sb)!!.append('#'))!!.append(pctEncode(name))
        }
        return (sb)!!.toString()
    }
    /** Link with secrets masked, safe for logs/sharing previews. */
    open fun redactedLink(): String? {
        if ("aether".equals(protocol) || "tor".equals(protocol)) {
            var copy: Profile? = Profile()
            (copy)!!.protocol = protocol
            (copy)!!.address = address
            (copy)!!.port = port
            (copy)!!.name = name
            (copy)!!.credential = (if ((credential)!!.isEmpty()) "" else "[redacted]")
            __loop36@ for (e in ((params)!!.entries)!!) {
                var v: String? = (e)!!.value
                var secret: Boolean = (((isSecretKey((e)!!.key) || (((e)!!.key)!!.lowercase(Locale.ROOT))!!.contains("tactics")) || (((e)!!.key)!!.lowercase(Locale.ROOT))!!.contains("upstream") || ((e)!!.key)!!.lowercase(Locale.ROOT).let { lk -> lk.contains("psiphon_config") || lk.contains("customheaders") || lk.contains("cookie") || lk.contains("seed") || lk.contains("session") || lk.contains("bearer") || lk.contains("config") || lk.contains("bridge") }) || (((v != null) && (v)!!.contains("://")) && (v)!!.contains("@")))
                ((copy)!!.params)!!.put((e)!!.key, (if (secret) "[redacted]" else v))
            }
            return ((copy)!!.toLink())!!.replace("%5Bredacted%5D", "[redacted]")
        }
        // Manual profile without rawLink (v2.79): redact the
        // rebuilt link instead of returning empty.
        return Health.redact((if (((rawLink == null) || (rawLink)!!.isEmpty())) toLink() else rawLink))
    }
    // ---------------------------------------------------------------- import
    /**
         * Import arbitrary pasted text: a WireGuard .conf, or whitespace/newline
         * separated share links. Unknown lines are skipped, never guessed.
         */
    /** Hard parse caps: a hostile/huge paste or subscription
         *  body must not OOM the UI thread before Store caps apply
         *  (audit v2.33). Store MAX_PROFILES is 2000. */
    class ImportResult {
        @JvmField val profiles: MutableList<Profile?>? = ArrayList<Profile?>()
        /** Parse caps cut the input: absent profiles may exist
                 *  beyond the cut, so a merge must not delete them. */
        @JvmField var truncated: Boolean = false
        /** Tokens/records that looked like configs but failed to parse. */
        @JvmField var invalid: Int = 0
        /** JSON records rejected (dangerous/unsupported/invalid),
         *  counted separately from truncated (vc309/312). */
        @JvmField var rejected: Int = 0
    }
    // Parse the head instead of returning empty (v2.81):
    // gzip subs up to 16MiB hit this and refresh failed
    // as "empty" despite valid profiles up front.
    // JSON array of share links (audit v2.76).
    // Single-profile JSON export (StoreData.profileJson,
    // share/QR for custom) must re-import (audit v2.74):
    // it is a profile record, not an outbound config.
    // Import is not a UI choice: forged
    // consent markers never survive.
    // Mixed paste: share links alongside the WG conf
    // are parsed too, not discarded (audit v2.51).
    // Salvage complete share links from the JSON head:
    // strip JSON punctuation so quoted links tokenise.
    // Pasted/QR/clipboard base64 subscription body decodes the
    // same way a fetched one does (audit v2.30).
    // ---------------------------------------------------------- JSON import
    /**
         * Result of a JSON import (row 36): imported profiles plus an
         * honest count of what was rejected and why, so the UI can tell
         * the user instead of silently dropping outbounds.
         */
    class ImportReport {
        @JvmField val profiles: MutableList<Profile?>? = ArrayList<Profile?>()
        /** direct/block/dns/freedom/blackhole/loopback/selector/urltest. */
        @JvmField var rejectedDangerous: Int = 0
        /** Unknown or fork-only types the bundled cores cannot run. */
        @JvmField var rejectedUnsupported: Int = 0
        /** Known type but missing/invalid connection fields. */
        @JvmField var rejectedInvalid: Int = 0
        @JvmField val rejectedTypes: MutableList<String?>? = ArrayList<String?>()
    }
    /** Removed typed full-config shape: endpoints/route keys, or
         *  outbounds/inbounds typed with "type" and none carrying the
         *  Xray "protocol" key. Such configs are rejected, never
         *  imported as Xray custom configs (vc32700). */
    /**
         * Import an Xray JSON config (row 36). Only real proxy
         * outbounds become profiles; structural/dangerous outbounds
         * (direct/block/dns/freedom/blackhole/loopback/selector/urltest)
         * are rejected and counted, never turned into connectable
         * profiles. Typed outbounds and unknown/fork-only types are
         * rejected as unsupported, never guessed. Accepts a full
         * Xray config ({outbounds:[...]}), a bare outbound object,
         * or a JSON array of outbounds.
         */
    // Full Xray configs (Serverless / MITM-DomainFronting style:
    // inbounds+outbounds+routing, freedom/dns outbounds) become
    // custom profiles run as-is with our TUN inbound added.
    // A removed typed config also has inbounds+outbounds, but
    // it is NOT an Xray custom config and must never run through
    // the Xray custom path. Only Xray full configs (outbounds
    // carry "protocol") become custom profiles; typed shapes
    // fall through and every typed outbound is rejected below.
    // No donation content in the app: strip credit blocks
    // shipped inside upstream full configs.
    // Decode cap: importing it would lose rawConfig
    // after restart (audit v2.35).
    // MITM-DomainFronting / Serverless-for-Iran detection
    // (official patterniha subscriptions): drives the
    // certificate check, port/IPv6/DNS guidance and the
    // "ping is not a criterion" rule.
    // Name-independent: subscription remarks vary;
    // mixed-in 10808 + frag mechanism is Serverless.
    // Tags referenced as detour/dialerProxy are chain hops, not
    // standalone stations (detour hops already behaved so);
    // they are folded into their main profile instead of being
    // listed twice.
    // Detour cycle members are not standalone hops to skip:
    // skipping both silently lost the config with
    // rejectedInvalid=0 (audit v2.74). They import with
    // detour_broken via the depth cap instead.
    // Xray "hysteria" with version 2 is Hysteria2.
    /**
         * Fold a detour/dialerProxy hop into the main profile as
         * detour_* params (consumed by XrayConfig chain
         * generation). Only hops this app can really dial are folded;
         * anything else leaves the profile without a chain rather than
         * inventing one.
         */
    // Missing hop tag / too-deep chain must never silently
    // dial direct (audit v2.31): mark broken explicitly.
    // A hop that is only insecure-without-consent is folded
    // anyway: consent is a connect-time user decision, not an
    // import-time permanent break (audit v2.30). detourProfile()
    // re-checks connectability with the consent applied.
    // A broken/unsafe hop must never silently dial direct
    // (audit v2.26): mark the profile unsupported instead.
    /** Fold an already-built hop profile into p as detour_*
         *  params; null/unusable hops fail closed (detour_broken). */
    // A hop that itself needs an Aether engine cannot be a
    // dialerProxy inside Xray; keep only Xray-dialable hops here.
    // Legacy bookkeeping params are not dial settings.
    /** Rebuild the detour hop profile stored by putDetourParams, or null. */
    /** Raw first detour hop without the connectability gate
     *  (finding 42): the service needs it to run TOFU pin
     *  capture for an insecure hop under user consent,
     *  before connectability can pass. */
    open fun detourHopRaw(): Profile? {
        var proto: String? = `param`("detour_protocol")
        if ((proto)!!.isEmpty()) {
            return null
        }
        var hp: Profile? = Profile()
        (hp)!!.protocol = proto
        (hp)!!.address = `param`("detour_address")
        (hp)!!.port = parseInt(`param`("detour_port"))
        (hp)!!.credential = `param`("detour_credential")
        (hp)!!.name = "detour"
        __loop37@ for (e in ((params)!!.entries)!!) {
            if (((e)!!.key)!!.startsWith("detour_param_")) {
                ((hp)!!.params)!!.put(((e)!!.key)!!.substring("detour_param_".length), (e)!!.value)
            }
        }
        (hp)!!.stripUserAllowInsecure()
        // Global user consent covers the hop too (audit v2.27);
        // a valid pin on the hop still wins.
        if ((userAllowInsecure() && !((hp)!!.hasValidPin()))) {
            ((hp)!!.params)!!.put("user_allow_insecure", "1")
        }
        (hp)!!.refreshId()
        return hp
    }
    open fun detourProfile(): Profile? {
        var hp: Profile? = detourHopRaw() ?: return null
        // A hop with no usable endpoint is not connectable, whatever
        // its protocol branch says (audit v2.23).
        var endpointOk: Boolean = ((("custom".equals((hp)!!.protocol) || "aether".equals((hp)!!.protocol))) || ((!((((hp)!!.address)!!.trim { it <= ' ' })!!.isEmpty()) && ((hp)!!.port >= 1)) && ((hp)!!.port <= 65535)))
        return (if ((endpointOk && (hp)!!.isConnectable())) hp else null)
    }
    /** Full detour chain in dial order [first hop, second, ...],
     *  following nested detour_* params recursively. Cycle or
     *  depth > 8 is an explicit error, never silent truncation
     *  (v3.04 audit). A configured-but-unusable hop also throws. */
    open fun detourChainProfiles(): MutableList<Profile?>? {
        var out: MutableList<Profile?>? = ArrayList<Profile?>()
        var seen: MutableSet<String?>? = java.util.HashSet<String?>()
        var cur: Profile? = this
        while (true) {
            var proto: String = ((cur)!!.`param`("detour_protocol"))!!.trim { it <= ' ' }
            if ((proto)!!.isEmpty()) break
            if ((out)!!.size >= 8) {
                throw IllegalArgumentException("unsupported:detour depth>8")
            }
            var hop: Profile? = (cur)!!.detourProfile()
            if (hop == null) {
                throw IllegalArgumentException("unsupported:detour hop unusable")
            }
            // Finding 64: the cycle signature must cover every
            // dial-affecting hop parameter (transport, security,
            // SNI, path, host, ...), not only nested detour_*
            // params: two distinct hops to the same endpoint
            // with different SNI/path are not a cycle. Sorted
            // keys keep the signature order-independent.
            // Transient consent/scan markers are excluded: they
            // are injected uniformly and are not hop identity.
            // Nested detour_* params are excluded too: the next
            // hop is compared on its own when the walk reaches
            // it, and including them made even identical
            // consecutive hops compare unequal.
            var sig: StringBuilder? = StringBuilder()
            (sig)!!.append((hop)!!.protocol).append('|').append((hop)!!.address)
                .append('|').append((hop)!!.port).append('|').append((hop)!!.credential)
            var sigKeys64: MutableList<String?> = ArrayList<String?>(
                ((hop)!!.params)!!.keys)
            sigKeys64.sortWith(compareBy { it ?: "" })
            for (k64 in sigKeys64) {
                if (k64 == "user_allow_insecure" ||
                    k64 == "scan_fresh" ||
                    (k64 != null && k64.startsWith("detour_"))) {
                    continue
                }
                (sig)!!.append('|').append(k64).append('=')
                    .append(((hop)!!.params)!!.get(k64))
            }
            if (!(seen)!!.add((sig)!!.toString())) {
                throw IllegalArgumentException("unsupported:detour cycle")
            }
            (out)!!.add(hop)
            cur = hop
        }
        return out
    }
    companion object {
        /** Finding 41: the one bundled-core version every
         *  coreMinVersion gate compares against (builder doc:
         *  bundled core is 26.12.30). */
        const val BUNDLED_CORE_VERSION: String = "26.12.30"
        /** Protocols removed in vc32700. Stored records of these
         *  types are cleanly dropped on load (never counted as
         *  corruption); standalone Psiphon records migrate to an
         *  Aether profile with the Psiphon-only shape instead. */
        @JvmStatic fun isRemovedProtocol(protocol: String?): Boolean {
            return when ((protocol ?: "").trim { it <= ' ' }.lowercase(Locale.ROOT)) {
                "tuic", "naive", "anytls", "shadowtls", "tor" -> true
                else -> false
            }
        }
        /** Stored Tor state: tor protocol/link or a
         *  non-none tor_pt choice. Preserved, fail-closed
         *  by name, never silently rerouted or deleted. */
        @JvmStatic fun isTorRemovedProfile(p: Profile?): Boolean {
            if (p == null) return false
            if ((p.protocol ?: "").trim { it <= ' ' }
                    .lowercase(Locale.ROOT) == "tor") return true
            val pt = (p.paramAny("tor_pt", "torPt") ?: "")
                .trim { it <= ' ' }.lowercase(Locale.ROOT)
            if (pt.isNotEmpty() && pt !in
                    listOf("none", "off", "false", "0")) return true
            // Tor inside an Aether link is the same removed
            // feature: preserved, fail-closed by name, never
            // silently dialed without it. Bridge/relay values
            // alone do not enable Tor in the reference either.
            if ((p.protocol ?: "").trim { it <= ' ' }
                    .lowercase(Locale.ROOT) == "aether") {
                val tor = (p.paramAny("tor") ?: "")
                    .trim { it <= ' ' }.lowercase(Locale.ROOT)
                if (tor in listOf("chain", "reverse", "only")) {
                    return true
                }
            }
            return false
        }
        /** True for a share link whose scheme was removed. */
        @JvmStatic fun isRemovedLink(link: String?): Boolean {
            var s: String = (link ?: "").trim { it <= ' ' }.lowercase(Locale.ROOT)
            return s.startsWith("tor://") || s.startsWith("tuic://") || s.startsWith("naive://")
                || s.startsWith("naive+https://") || s.startsWith("anytls://")
                || s.startsWith("shadowtls://")
        }
        /** Canonical Psiphon shape (v3.04 audit): trim/lowercase;
         *  chain/inside/true/1 -> chain; off/false/0/no/"" -> off;
         *  reverse/only pass; anything else is the explicit
         *  "unknown-psiphon-shape" error token. */
        @JvmStatic fun canonicalPsiphonShape(v: String?): String? {
            var s: String = (if (v == null) "" else (v)!!.trim { it <= ' ' }.lowercase(Locale.ROOT))
            return when (s) {
                "chain", "inside", "true", "1" -> "chain"
                "off", "false", "0", "no", "" -> "off"
                "reverse" -> "reverse"
                "only" -> "only"
                else -> "unknown-psiphon-shape"
            }
        }
        /** Exit-node id from exit_node/exitNode/exit-node/exit;
         *  freedom/none/direct/empty = no exit (""). */
        @JvmStatic fun exitNodeId(p: Profile?): String? {
            if (p == null) return ""
            var v: String = ((p)!!.paramAny("exit_node", "exitNode", "exit-node", "exit"))!!.trim { it <= ' ' }
            var low: String? = (v)!!.lowercase(Locale.ROOT)
            if ((low)!!.isEmpty() || (low)!!.equals("freedom") || (low)!!.equals("none") || (low)!!.equals("direct")) {
                return ""
            }
            return v
        }
        /** Canonical host (v3.04 audit): IDN -> punycode, underscore
         *  rejected everywhere, one trailing dot removed,
         *  all-numeric only as a real IPv4 quad, label/total caps.
         *  IPv6 literals pass lowercased (zone-id rejected).
         *  Null = invalid host. */
        @JvmStatic fun canonicalHost(h: String?): String? {
            if (h == null) return null
            var s: String = (h)!!.trim { it <= ' ' }
            if ((s)!!.isEmpty()) return null
            for (c in (s)!!) {
                if (c <= ' ' || c.toInt() == 0x7f) return null
            }
            if ((s)!!.contains(":")) {
                if ((s)!!.contains("%")) return null
                var v6: String? = (s)!!.lowercase(Locale.ROOT)
                return if (Routing.expandIpv6(v6) != null) v6 else null
            }
            if ((s)!!.contains("_")) return null
            if ((s)!!.endsWith(".")) s = (s)!!.substring(0, (s)!!.length - 1)
            if ((s)!!.isEmpty() || (s)!!.length > 253) return null
            var ascii: String? = null
            try {
                ascii = java.net.IDN.toASCII(s, java.net.IDN.USE_STD3_ASCII_RULES)
            } catch (e: Exception) {
                return null
            }
            ascii = (ascii)!!.lowercase(Locale.ROOT)
            if ((ascii)!!.isEmpty() || (ascii)!!.length > 253) return null
            var parts: Array<String?>? = java.util.regex.Pattern.compile("\\.").split(ascii, -1)
            var allNum: Boolean = true
            for (g in (parts)!!) {
                if ((g)!!.isEmpty() || (g)!!.length > 63) return null
                if (!((g)!!.matches(Regex("[a-z0-9]([a-z0-9-]*[a-z0-9])?")))) return null
                if (!((g)!!.all { Character.isDigit(it) })) allNum = false
            }
            if (allNum) {
                if ((parts)!!.size != 4) return null
                for (g in (parts)!!) {
                    var v: Int = (g)!!.toIntOrNull() ?: return null
                    if (v > 255 || ((g)!!.length > 1 && (g)!!.startsWith("0"))) return null
                }
            }
            return ascii
        }
        private @JvmStatic fun idField(sb: StringBuilder?, v: String?) {
            var v = v
            if ((v == null)) {
                v = ""
            }
            ((((sb)!!.append((v)!!.length))!!.append(':'))!!.append(v))!!.append(';')
        }
        internal @JvmStatic fun sha256Hex(s: String?): String? {
            try {
                var d: ByteArray? = (MessageDigest.getInstance("SHA-256"))!!.digest((s)!!.toByteArray(StandardCharsets.UTF_8))
                var sb: StringBuilder? = StringBuilder()
                __loop38@ for (b in (d)!!) {
                    (sb)!!.append(java.lang.String.format("%02x", ((b).toInt() and 0xff)))
                }
                return (sb)!!.toString()
            } catch (e: Exception) {
                return java.lang.Integer.toHexString((s)!!.hashCode())
            }
        }
        @JvmStatic fun validPin(pin: String?): Boolean {
            if ((pin == null)) {
                return false
            }
            var v: String = ((pin)!!.trim { it <= ' ' })!!.replace(":", "")
            if ((v)!!.matches(Regex("[0-9a-fA-F]{64}"))) {
                return true
            }
            var raw: ByteArray? = B64.decodeCanonical(v)
            return ((raw != null) && ((raw)!!.size == 32))
        }
        private @JvmStatic fun isHexPin(v: String?): Boolean {
            return ((v != null) && (((v)!!.trim { it <= ' ' })!!.replace(":", ""))!!.matches(Regex("[0-9a-fA-F]{64}")))
        }
        @JvmField val INSECURE_ALIASES: Array<String?>? = arrayOf("insecure", "allowInsecure", "allow_insecure", "allow-insecure", "skipCertVerify", "skip-cert-verify", "skip_cert_verify", "insecureSkipVerify", "tlsInsecure", "tls_insecure")
        @JvmStatic fun isUserAllowInsecureKey(key: String?): Boolean {
            if ((key == null)) {
                return false
            }
            var k: String = ((key)!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT)
            __loop39@ for (prefix in arrayOf("detour_param_", "wg_iface_", "vmess_")) {
                if ((k)!!.startsWith((prefix)!!)) {
                    k = (k)!!.substring((prefix)!!.length)
                }
            }
            if ((k)!!.startsWith("wg_peer")) {
                var us: Int = (k)!!.indexOf('_', 7)
                if ((us > 0)) {
                    k = (k)!!.substring((us + 1))
                }
            }
            return (((k)!!.equals("user_allow_insecure") || (k)!!.equals("userallowinsecure")) || (k)!!.equals("user-allow-insecure"))
        }
        @JvmStatic fun isScanFreshKey(key: String?): Boolean {
            return key != null && (key)!!.trim { it <= ' ' }
                .lowercase(Locale.ROOT).replace("-", "").replace("_", "") == "scanfresh"
        }
        const val USER_DNS_OUTSIDE_KEY: String = "user_dns_outside"
        @JvmStatic fun isUserDnsOutsideKey(key: String?): Boolean {
            if ((key == null)) {
                return false
            }
            var k: String = ((key)!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT)
            __loop40@ for (prefix in arrayOf("detour_param_", "wg_iface_", "vmess_")) {
                if ((k)!!.startsWith((prefix)!!)) {
                    k = (k)!!.substring((prefix)!!.length)
                }
            }
            if ((k)!!.startsWith("wg_peer")) {
                var us: Int = (k)!!.indexOf('_', 7)
                if ((us > 0)) {
                    k = (k)!!.substring((us + 1))
                }
            }
            return (((k)!!.equals("user_dns_outside") || (k)!!.equals("userdnsoutside")) || (k)!!.equals("user-dns-outside"))
        }
        @JvmStatic fun clampTunMtu(mtu: Int, proxyOnly: Boolean): Int {
            if (proxyOnly) {
                return mtu
            }
            if ((mtu < 1280)) {
                return 1280
            }
            if ((mtu > 1500)) {
                return 1500
            }
            return mtu
        }
        /** Parse a chainMemberIds CSV (ordered, trimmed,
         *  empty tokens dropped; duplicates kept so the
         *  connectability gate can reject them openly). */
        @JvmStatic fun parseChainMemberIds(csv: String?):
                MutableList<String?> {
            var out: MutableList<String?> = ArrayList()
            for (tok in (csv ?: "").split(",")) {
                var t: String = tok.trim { it <= ' ' }
                if (t.isNotEmpty()) out.add(t)
            }
            return out
        }
        @JvmStatic fun scrubUserAllowFromLink(link: String?): String? {
            if ((link == null)) {
                return ""
            }
            var q: Int = (link)!!.indexOf('?')
            if ((q < 0)) {
                return link
            }
            var hash: Int = (link)!!.indexOf('#', q)
            var query: String? = (if ((hash >= 0)) (link)!!.substring((q + 1), hash) else (link)!!.substring((q + 1)))
            var kept: StringBuilder? = StringBuilder()
            __loop41@ for (pair in (java.util.regex.Pattern.compile("&").split((query)!!))!!) {
                if ((pair)!!.isEmpty()) {
                    continue@__loop41
                }
                var eq: Int = (pair)!!.indexOf('=')
                var k: String? = pctDecode((if ((eq < 0)) pair else (pair)!!.substring(0, eq)))
                if ((isUserAllowInsecureKey(k) || isUserDnsOutsideKey(k) || isScanFreshKey(k) || "chainMemberIds".equals(k, true) || "chainMembersMissing".equals(k, true))) {
                    continue@__loop41
                }
                if (((kept)!!.length > 0)) {
                    (kept)!!.append('&')
                }
                (kept)!!.append(pair)
            }
            var `out`: StringBuilder? = StringBuilder((link)!!.substring(0, q))
            if (((kept)!!.length > 0)) {
                ((`out`)!!.append('?'))!!.append(kept)
            }
            if ((hash >= 0)) {
                (`out`)!!.append((link)!!.substring(hash))
            }
            return (`out`)!!.toString()
        }

        /** Validate a raw outbound JSON object (custom/ECH
         *  outbound): known non-direct protocol, no inbound/
         *  routing/dns sections, bounded size. Returns the
         *  parsed map; throws IllegalArgumentException. */
        @JvmStatic fun validatedOutboundJson(raw: String?):
                MutableMap<String?, Any?> {
            var text: String = (raw ?: "").trim { it <= ' ' }
            if (text.isEmpty() || text.length > 65536) {
                throw IllegalArgumentException("custom outbound size")
            }
            var m: MutableMap<String?, Any?>? = try {
                MiniJson.parseObject(text)
            } catch (e: Exception) {
                throw IllegalArgumentException("custom outbound json")
            }
            if (m == null) {
                throw IllegalArgumentException("custom outbound json")
            }
            for (k in listOf("inbounds", "routing", "dns",
                    "outbounds", "balancers", "observatory",
                    "burstObservatory", "policy", "stats", "api",
                    "metrics", "reverse", "fakedns", "log")) {
                if ((m)!!.containsKey(k)) {
                    throw IllegalArgumentException(
                        "custom outbound section: " + k)
                }
            }
            var proto: String = (MiniJson.str(m, "protocol", "") ?: "")
                .trim { it <= ' ' }.lowercase(Locale.ROOT)
            if (proto in listOf("freedom", "direct", "blackhole",
                    "block", "dns", "loopback", "null", "selector",
                    "urltest") || isRemovedProtocol(proto)) {
                throw IllegalArgumentException(
                    "custom outbound protocol: " + proto)
            }
            // canonicalCustomProtocol throws on unknown types
            // (incl. hysteria v1 settings version != 2 shapes
            // are judged by the builder's own guards).
            XrayConfig.canonicalCustomProtocol(proto)
            if ("hysteria".equals(proto)) {
                var ss: Any? = (m)!!.get("streamSettings")
                var hy: Any? = if (ss is MutableMap<*, *>)
                    (ss as MutableMap<String?, Any?>)
                        .get("hysteriaSettings") else null
                var ver: Long = if (hy is MutableMap<*, *>)
                    MiniJson.lng(hy as MutableMap<String?, Any?>,
                        "version", 2L) else 2L
                if (ver != 2L) {
                    throw IllegalArgumentException(
                        "custom outbound hysteria v1")
                }
            }
            return m
        }
        /** Aether get-new-keys settings -> core arguments
         *  (pure validation/builder; running the core and
         *  identity storage live in AetherEngine). Keys:
         *  kind(all|wg|masque), enrollAddress, apiSni, apiHost,
         *  fragment, fragmentSize, fragmentDelay, ech, echDns,
         *  echDomain, fingerprint, exitNode, finalMask,
         *  dialMode. Throws IllegalArgumentException with a
         *  stable code on invalid input; flag-like values
         *  (leading '-') are always refused. */
        @JvmStatic fun aetherKeysArguments(
                settings: MutableMap<String?, String?>?):
                MutableList<String?> {
            fun v(k: String): String =
                ((settings?.get(k)) ?: "").trim { it <= ' ' }
            fun bad(code: String): Nothing =
                throw IllegalArgumentException(code)
            var kind: String = v("kind").lowercase(Locale.ROOT)
            if (kind.isEmpty()) kind = "all"
            if (kind !in listOf("all", "wg", "wireguard",
                    "masque")) bad("aether-keys-kind")
            var out: MutableList<String?> = ArrayList()
            out.add("--register")
            out.add(if ("wireguard".equals(kind)) "wg" else kind)
            var enroll: String = v("enrollAddress")
            if (enroll.isNotEmpty()) {
                if (enroll.startsWith("-")
                        || enroll.any { it <= ' ' }
                        || enroll.contains("://")) {
                    bad("aether-keys-enroll-address")
                }
                var host: String = enroll
                var colon: Int = enroll.lastIndexOf(':')
                if (colon > 0 && !enroll.startsWith("[")) {
                    host = enroll.substring(0, colon)
                    var port: Int? = enroll.substring(colon + 1)
                        .toIntOrNull()
                    if (port == null || port < 1 || port > 65535) {
                        bad("aether-keys-enroll-address")
                    }
                }
                if (canonicalHost(host.trim('[', ']')) == null) {
                    bad("aether-keys-enroll-address")
                }
                out.add("--api-address"); out.add(enroll)
            }
            for ((key, flag) in listOf("apiSni" to "--api-sni",
                    "apiHost" to "--api-host",
                    "exitNode" to "--exit-node",
                    "finalMask" to "--final-mask",
                    "dialMode" to "--dial-mode",
                    "fingerprint" to "--fingerprint")) {
                var value: String = v(key)
                if (value.isEmpty()) continue
                if (value.startsWith("-")
                        || value.any { it <= ' ' }) {
                    bad("aether-keys-" + key)
                }
                out.add(flag); out.add(value)
            }
            if (AetherEngine.truthy(v("fragment"))) {
                out.add("--fragment")
                for ((key, flag) in listOf(
                        "fragmentSize" to "--fragment-size",
                        "fragmentDelay" to "--fragment-delay")) {
                    var value: String = v(key)
                    if (value.isEmpty()) continue
                    if (!value.matches(Regex("[0-9]+(-[0-9]+)?"))) {
                        bad("aether-keys-" + key)
                    }
                    out.add(flag); out.add(value)
                }
            }
            if (AetherEngine.truthy(v("ech"))) {
                var dns: String = v("echDns")
                    .ifEmpty { "udp://1.1.1.1" }
                var domain: String = v("echDomain")
                    .ifEmpty { "cloudflare-ech.com" }
                if (dns.startsWith("-")
                        || !(dns.startsWith("udp://")
                            || dns.startsWith("tcp://")
                            || dns.startsWith("https://"))) {
                    bad("aether-keys-ech-dns")
                }
                if (canonicalHost(domain) == null) {
                    bad("aether-keys-ech-domain")
                }
                out.add("--ech-dns"); out.add(dns)
                out.add("--ech-domain"); out.add(domain)
            }
            return out
        }
        @JvmStatic fun parse(link: String?): Profile? {
            if ((link == null)) {
                return null
            }
            var s: String = (link)!!.trim { it <= ' ' }
            if ((s)!!.isEmpty()) {
                return null
            }
            var lower: String? = (s)!!.lowercase(Locale.ROOT)
            var result: Profile? = null
            try {
                if ((lower)!!.startsWith("vless://")) {
                    result = parseUri(s, "vless")
                } else if (((lower)!!.startsWith("trojan://") || (lower)!!.startsWith("trojan-go://"))) {
                    result = parseUri(s, "trojan")
                } else if (((lower)!!.startsWith("hysteria2://") || (lower)!!.startsWith("hy2://"))) {
                    result = parseUri(s, "hysteria2")
                    if (result == null) {
                        // Reference default: a hysteria2 link
                        // without a port means 443.
                        var uHy2: Profile.UriParts? = splitUri(s)
                        if (uHy2 != null && !uHy2.portPresent
                                && (uHy2.host ?: "").isNotEmpty()) {
                            uHy2.port = 443
                            uHy2.portPresent = true
                            var pHy2: Profile? = base("hysteria2", s, uHy2)
                            if (pHy2 != null) {
                                pHy2.credential =
                                    pctDecode(uHy2.userinfo)
                                if (!((pHy2.credential ?: "").isEmpty())) {
                                    if ((((pHy2.`param`("obfs") ?: "")
                                            .trim { it <= ' ' })
                                            .equals("none", true))) {
                                        ((pHy2.params)!!).remove("obfs")
                                    }
                                    pHy2.refreshId()
                                    result = pHy2
                                }
                            }
                        }
                    }
                } else if ((lower)!!.startsWith("hysteria://")) {
                    // v1: kept with explicit connect error
                    // (core offers hysteria version 2 only).
                    result = parseUri(s, "hysteria")
                } else if ((lower)!!.startsWith("v2rayn://")) {
                    result = parseV2rayN(s)
                } else if ((lower)!!.startsWith("vmess://")) {
                    result = parseVmess(s)
                } else if ((lower)!!.startsWith("ss://")) {
                    result = parseShadowsocks(s)
                } else if ((lower)!!.startsWith("socks4://") || (lower)!!.startsWith("socks4a://")) {
                    result = parseSocksHttp(s, "socks")
                    if (result != null) ((result)!!.params)!!.put("socksVersion", "4")
                } else if ((((lower)!!.startsWith("socks://") || (lower)!!.startsWith("socks5://")) || (lower)!!.startsWith("socks5h://"))) {
                    result = parseSocksHttp(s, "socks")
                } else if (((lower)!!.startsWith("httpproxy://") || (lower)!!.startsWith("httpsproxy://"))) {
                    result = parseSocksHttp(s, "http")
                } else if (((lower)!!.startsWith("http://") || (lower)!!.startsWith("https://"))) {
                    var p: Profile? = parseSocksHttp(s, "http")
                    result = (if (((p != null) && hasExplicitPort(s))) p else null)
                } else if ((lower)!!.startsWith("wireguard://")) {
                    result = parseWireGuardUri(s)
                } else if ((lower)!!.startsWith("wg://")) {
                    result = parseWireGuardB64(s)
                } else if ((lower)!!.startsWith("masque://")) {
                    result = parseMasque(s)
                } else if ((lower)!!.startsWith("aether://")) {
                    result = parseAether(s)
                } else if ((lower)!!.startsWith("tor://")) {
                    result = parseTor(s)
                }
            } catch (e: Exception) {
                return null
            }
            if ((result != null)) {
                (result)!!.normalizeXhttpExtra()
            }
            if ((result != null)) {
                if ((((result)!!.params)!!.size > 128)) {
                    return null
                }
                __loop42@ for (e in (((result)!!.params)!!.entries)!!) {
                    var cap: Int = (if ("rawConfig".equals((e)!!.key)) 1048576 else 65536)
                    if (((((e)!!.key)!!.length > 128) || (((e)!!.value)!!.length > cap))) {
                        return null
                    }
                }
            }
            if ((result != null)) {
                // WS / HTTPUpgrade over TLS connect only with
                // alpn http/1.1 or none; shared links often
                // carry h2 or h2,http/1.1.
                var protoFix: String = (((result)!!.protocol ?: "")
                    .trim { it <= ' ' }).lowercase(Locale.ROOT)
                var secFix: String = (((result)!!.`param`("security")
                    ?: "").trim { it <= ' ' }).lowercase(Locale.ROOT)
                var netFix: String = (((result)!!.`param`("type") ?: "")
                    .trim { it <= ' ' }).lowercase(Locale.ROOT)
                var alpnParts: List<String> =
                    (((result)!!.`param`("alpn") ?: "")
                        .split(",").map {
                            it.trim { c -> c <= ' ' }
                                .lowercase(Locale.ROOT)
                        }.filter { it.isNotEmpty() })
                if (protoFix in listOf("vless", "vmess", "trojan",
                        "shadowsocks")
                        && secFix == "tls"
                        && netFix in listOf("ws", "websocket",
                            "httpupgrade")
                        && alpnParts.isNotEmpty()
                        && alpnParts != listOf("http/1.1")) {
                    ((result)!!.params)!!.put("alpn", "http/1.1")
                    (result)!!.refreshId()
                }
                var stripped: Boolean = (result)!!.stripUserAllowInsecure()
                stripped = (stripped or (result)!!.stripUserDnsOutside())
                stripped = (stripped or (result)!!.stripScanFresh())
                if (stripped) {
                    (result)!!.rawLink = scrubUserAllowFromLink((result)!!.rawLink)
                    (result)!!.refreshId()
                }
            }
            return result
        }
        private @JvmStatic fun hasExplicitPort(s: String?): Boolean {
            var rest: String? = (s)!!.substring(((s)!!.indexOf("://") + 3))
            var hash: Int = (rest)!!.indexOf('#')
            if ((hash >= 0)) {
                rest = (rest)!!.substring(0, hash)
            }
            var q: Int = (rest)!!.indexOf('?')
            if ((q >= 0)) {
                rest = (rest)!!.substring(0, q)
            }
            var slash: Int = (rest)!!.indexOf('/')
            if ((slash >= 0)) {
                rest = (rest)!!.substring(0, slash)
            }
            var at: Int = (rest)!!.lastIndexOf('@')
            var hp: String? = (if ((at >= 0)) (rest)!!.substring((at + 1)) else rest)
            if ((hp)!!.startsWith("[")) {
                return (hp)!!.contains("]:")
            }
            return ((hp)!!.lastIndexOf(':') > 0)
        }
        @JvmStatic fun sanitizeName(name: String?): String? {
            if ((name == null)) {
                return ""
            }
            var sb: StringBuilder? = StringBuilder()
            var i____loop43: Int = 0
            __loop43@ while (((i____loop43 < (name)!!.length) && ((sb)!!.length < 128))) {
                var c: Char = (name)!![i____loop43]
                if (((c).toInt() < 0x20) || (c).toInt() in 0x7f..0x9f || (c).toInt() in 0x200b..0x200f || (c).toInt() == 0xfeff || (c).toInt() == 0x2028 || (c).toInt() == 0x2029) {
                    i____loop43++
                    continue@__loop43
                }
                if ((((c).toInt() >= 0x202a) && ((c).toInt() <= 0x202e))) {
                    i____loop43++
                    continue@__loop43
                }
                if ((((c).toInt() >= 0x2066) && ((c).toInt() <= 0x2069))) {
                    i____loop43++
                    continue@__loop43
                }
                (sb)!!.append(c)
                i____loop43++
            }
            var out: String = ((sb)!!.toString())!!.trim { it <= ' ' }
            if ((out)!!.isNotEmpty() && Character.isHighSurrogate((out)!![(out)!!.length - 1])) {
                out = (out)!!.substring(0, (out)!!.length - 1)
            }
            return out
        }
        internal @JvmStatic fun splitUri(s: String?): Profile.UriParts? {
            var u: Profile.UriParts? = Profile.UriParts()
            var rest: String? = (s)!!.substring(((s)!!.indexOf("://") + 3))
            var hash: Int = (rest)!!.indexOf('#')
            if ((hash >= 0)) {
                (u)!!.fragment = sanitizeName(pctDecode((rest)!!.substring((hash + 1))))
                rest = (rest)!!.substring(0, hash)
            }
            var q: Int = (rest)!!.indexOf('?')
            if ((q >= 0)) {
                (u)!!.query = (rest)!!.substring((q + 1))
                rest = (rest)!!.substring(0, q)
            }
            var slash0: Int = (rest)!!.indexOf('/')
            var authority: String? = (if ((slash0 >= 0)) (rest)!!.substring(0, slash0) else rest)
            var at: Int = (authority)!!.lastIndexOf('@')
            var hostPort: String? = null
            if ((at >= 0)) {
                (u)!!.userinfo = (rest)!!.substring(0, at)
                hostPort = (rest)!!.substring((at + 1))
            } else {
                hostPort = rest
            }
            var slash: Int = (hostPort)!!.indexOf('/')
            if ((slash >= 0)) {
                (u)!!.path = (hostPort)!!.substring(slash)
                hostPort = (hostPort)!!.substring(0, slash)
            }
            if ((hostPort)!!.startsWith("[")) {
                var close: Int = (hostPort)!!.indexOf(']')
                if ((close < 0)) {
                    return null
                }
                (u)!!.host = (hostPort)!!.substring(1, close)
                var tail: String? = (hostPort)!!.substring((close + 1))
                if ((tail)!!.startsWith(":")) {
                    (u)!!.portPresent = true
                    (u)!!.port = parseInt((tail)!!.substring(1))
                } else if (!((tail)!!.isEmpty())) {
                    return null
                }
            } else {
                var colon: Int = (hostPort)!!.lastIndexOf(':')
                if ((colon >= 0)) {
                    (u)!!.host = pctDecode((hostPort)!!.substring(0, colon))
                    (u)!!.portPresent = true
                    (u)!!.port = parseInt((hostPort)!!.substring((colon + 1)))
                } else {
                    (u)!!.host = pctDecode(hostPort)
                }
            }
            return u
        }
        internal @JvmStatic fun canonicalKey(k: String?): String? {
            when ((k)!!.lowercase(Locale.ROOT)) {
                "security" -> {
                    return "security"
                }
                "type" -> {
                    return "type"
                }
                "path" -> {
                    return "path"
                }
                "host" -> {
                    return "host"
                }
                "sni" -> {
                    return "sni"
                }
                "servername" -> {
                    return "serverName"
                }
                "fp" -> {
                    return "fp"
                }
                "fingerprint" -> {
                    return "fingerprint"
                }
                "alpn" -> {
                    return "alpn"
                }
                "flow" -> {
                    return "flow"
                }
                "encryption" -> {
                    return "encryption"
                }
                "servicename" -> {
                    return "serviceName"
                }
                "headertype" -> {
                    return "headerType"
                }
                "mode" -> {
                    return "mode"
                }
                "extra" -> {
                    return "extra"
                }
                "pbk" -> {
                    return "pbk"
                }
                "sid" -> {
                    return "sid"
                }
                "spx" -> {
                    return "spx"
                }
                "pqv" -> {
                    return "pqv"
                }
                "insecure" -> {
                    return "insecure"
                }
                "allowinsecure" -> {
                    return "allowInsecure"
                }
                "skipcertverify" -> {
                    return "skipCertVerify"
                }
                "pinsha256" -> {
                    return "pinSHA256"
                }
                "pcs" -> {
                    return "pcs"
                }
                "vcn" -> {
                    return "vcn"
                }
                "ech" -> {
                    return "ech"
                }
                "plugin" -> {
                    return "plugin"
                }
                "plugin-opts" -> {
                    return "plugin-opts"
                }
                "method" -> {
                    return "method"
                }
                "seed" -> {
                    return "seed"
                }
                "key" -> {
                    return "key"
                }
                "mtu" -> {
                    return "mtu"
                }
                "reserved" -> {
                    return "reserved"
                }
                "congestion" -> {
                    return "congestion"
                }
                "udp" -> {
                    return "udp"
                }
                "obfs" -> {
                    return "obfs"
                }
                "obfs-password" -> {
                    return "obfs-password"
                }
                "obfspassword" -> {
                    return "obfsPassword"
                }
                "auth" -> {
                    return "auth"
                }
                "peer" -> {
                    return "peer"
                }
                "upmbps" -> {
                    return "upmbps"
                }
                "downmbps" -> {
                    return "downmbps"
                }
                "ports" -> {
                    return "ports"
                }
                "up" -> {
                    return "up"
                }
                "down" -> {
                    return "down"
                }
                "cp" -> {
                    return "curvePreferences"
                }
                "esr" -> {
                    return "sessionResumption"
                }
                "tut" -> {
                    return "tcpUserTimeout"
                }
                "publickey" -> {
                    return "publicKey"
                }
                else -> {
                    return k
                }
            }
        }
        internal @JvmStatic fun fillParams(p: Profile?, query: String?) {
            if (((query == null) || (query)!!.isEmpty())) {
                return
            }
            __loop44@ for (pair in (java.util.regex.Pattern.compile("&").split((query)!!))!!) {
                if ((pair)!!.isEmpty()) {
                    continue@__loop44
                }
                var eq: Int = (pair)!!.indexOf('=')
                var k: String? = canonicalKey(pctDecode((if ((eq < 0)) pair else (pair)!!.substring(0, eq))))
                var v: String? = (if ((eq < 0)) "" else pctDecode((pair)!!.substring((eq + 1))))
                if ((((p)!!.params)!!.containsKey(k) && !((((p)!!.params)!!.`get`(k))!!.equals(v)))) {
                    ((p)!!.params)!!.put("_dup_param", k)
                } else {
                    ((p)!!.params)!!.put(k, v)
                }
            }
        }
        /** FQDN trailing dot is legal DNS; normalize it away so
         *  example.com. imports and dials as example.com (v2.96). */
        internal @JvmStatic fun normalizeHost(h: String?): String {
            var c: String? = canonicalHost(h)
            if (c != null) return c
            var s: String = (h ?: "").trim { it <= ' ' }
            while (s.endsWith(".")) s = s.dropLast(1)
            return s
        }
        internal @JvmStatic fun validHost(h: String?): Boolean {
            if (h.isNullOrEmpty()) return false
            // Strict form: no surrounding whitespace (canonicalHost
            // trims for normalization; validation must not).
            if ((h)!!.trim { it <= ' ' } != h) return false
            return canonicalHost(h) != null
        }
        private @JvmStatic fun base(proto: String?, raw: String?, u: Profile.UriParts?): Profile? {
            if (((((u == null) || ((u)!!.host)!!.isEmpty()) || ((u)!!.port <= 0)) || ((u)!!.port > 65535))) {
                return null
            }
            var i____loop45: Int = 0
            __loop45@ while ((i____loop45 < ((u)!!.host)!!.length)) {
                var c: Char = ((u)!!.host)!![i____loop45]
                if ((c).toInt() <= 0x20 || (c).toInt() == 0x7f
                        || c in "@%/?#[]") {
                    return null
                }
                i____loop45++
            }
            if (!validHost((u)!!.host)) return null
            var p: Profile? = Profile()
            (p)!!.protocol = proto
            (p)!!.rawLink = raw
            (p)!!.address = normalizeHost((u)!!.host)
            (p)!!.port = (u)!!.port
            fillParams(p, (u)!!.query)
            if (((((u)!!.path != null) && (((u)!!.path)!!.length > 1)) && ((p)!!.`param`("path"))!!.isEmpty())) {
                ((p)!!.params)!!.put("path", pctDecode((u)!!.path))
            }
            (p)!!.name = (if (((u)!!.fragment)!!.isEmpty()) ((((proto + " ") + (p)!!.address) + ":") + (p)!!.port) else (u)!!.fragment)
            return p
        }
        private @JvmStatic fun parseUri(s: String?, proto: String?): Profile? {
            var u: Profile.UriParts? = splitUri(s)
            var p: Profile? = base(proto, s, u)
            if ((p == null)) {
                return null
            }
            (p)!!.credential = pctDecode((u)!!.userinfo)
            if ("hysteria".equals(proto)) {
                // Hysteria v1 completeness: auth may ride the
                // query (auth=) instead of userinfo, and may
                // be absent entirely; obfs/obfsPassword,
                // up/down/upmbps/downmbps, alpn, sni/peer and
                // insecure params are preserved verbatim by
                // fillParams. Connectability stays the
                // Hysteria1Engine extra engine.
                if (((p)!!.credential)!!.isEmpty()) {
                    (p)!!.credential = (p)!!.paramAny(
                        "auth", "authStr", "auth_str")
                }
                if (((p)!!.`param`("sni"))!!.isEmpty()
                        && !(((p)!!.`param`("peer"))!!.isEmpty())) {
                    ((p)!!.params)!!.put("sni",
                        (p)!!.`param`("peer"))
                }
            } else if (((p)!!.credential)!!.isEmpty()) {
                return null
            }
            // obfs=none is the reference spelling of "no obfs";
            // it must not read as an unknown obfs type.
            if ("hysteria2".equals(proto)
                    && (((p)!!.`param`("obfs") ?: "")
                        .trim { it <= ' ' }).equals("none", true)) {
                ((p)!!.params)!!.remove("obfs")
            }
            (p)!!.refreshId()
            return p
        }

        /** v2rayn://<base64 JSON share item> (v2rayN inner
         *  format, behavior reference only). ConfigType:
         *  1 vmess, 2 custom, 3 ss, 4 socks, 5 vless,
         *  6 trojan, 7 hysteria2, 9 wireguard, 10 http,
         *  101 policy group, 102 proxy chain. Others
         *  (removed) are skipped as unrepresentable here.
         *  Group/chain member linking by IndexId happens
         *  in parseManyResult. */
        private @JvmStatic fun parseV2rayN(s: String?): Profile? {
            // Strip only the known scheme prefix: standard
            // base64 payloads contain '/' and must decode whole
            // (finding 9).
            var body: String = (s)!!.trim { it <= ' ' }
            var schemeEnd: Int = body.indexOf("://")
            if (schemeEnd >= 0) body = body.substring(schemeEnd + 3)
            body = body.trim { it <= ' ' }
                .substringBefore('#').trim { it <= ' ' }
            var json: String? = b64DecodeToString(body)
                ?: return null
            var m: MutableMap<String?, Any?>? = try {
                MiniJson.parseObject(json)
            } catch (e: Exception) { return null }
            if (m == null) return null
            var proto: String? = when (MiniJson.lng(m,
                    "ConfigType", -1L).toInt()) {
                1 -> "vmess"; 2 -> "custom"
                3 -> "shadowsocks"; 4 -> "socks"
                5 -> "vless"; 6 -> "trojan"; 7 -> "hysteria2"
                9 -> "wireguard"; 10 -> "http"
                101 -> "policygroup"; 102 -> "proxychain"
                else -> return null
            }
            var p: Profile? = Profile()
            (p)!!.protocol = proto
            (p)!!.rawLink = s
            var remarks: String = sanitizeName(
                MiniJson.str(m, "Remarks", "")) ?: ""
            (p)!!.name = if (remarks.isEmpty()) proto else remarks
            var extra: MutableMap<String?, Any?>? = asMap(
                (m)!!.get("ProtoExtraObj"))
            var trans: MutableMap<String?, Any?>? = asMap(
                (m)!!.get("TransportExtraObj"))
            fun put(k: String, v: String?) {
                if (v != null && v.trim { it <= ' ' }.isNotEmpty()) {
                    ((p)!!.params)!!.put(k, v.trim { it <= ' ' })
                }
            }
            fun putM(map: MutableMap<String?, Any?>?, src: String,
                    dst: String) {
                if (map != null) put(dst, MiniJson.str(map, src, ""))
            }
            // Finding 38: credential/path values are preserved
            // verbatim; trimming every value corrupted
            // passwords/keys with meaningful edge spaces.
            fun putRaw(k: String, v: String?) {
                if (v != null && v.isNotEmpty()) {
                    ((p)!!.params)!!.put(k, v)
                }
            }
            fun putMRaw(map: MutableMap<String?, Any?>?,
                    src: String, dst: String) {
                if (map != null) {
                    var v: Any? = (map)!!.get(src)
                    if (v is String) putRaw(dst, v)
                }
            }
            if ("policygroup".equals(proto)
                    || "proxychain".equals(proto)) {
                if ("policygroup".equals(proto)) {
                    var load: Long = if (extra == null) 1L
                        else MiniJson.lng(extra,
                            "MultipleLoad", 1L)
                    // Finding 38: unknown MultipleLoad is
                    // explicit, never silently leastPing.
                    if (load.toInt() !in listOf(1, 2, 3, 4)) {
                        put("policyGroupStrategyUnknown",
                            load.toString())
                    }
                    put("policyGroupType", when (load.toInt()) {
                        2 -> "random"; 3 -> "roundRobin"
                        4 -> "leastLoad"; else -> "leastPing"
                    })
                    putM(extra, "Filter", "policyGroupFilter")
                }
                // ChildItems: ordered IndexIds (strings, or
                // objects carrying IndexId). Order is the
                // stored order and is preserved verbatim;
                // linking to member profile ids happens in
                // linkV2rayNGroups.
                var childIds: MutableList<String?> =
                    v2raynChildIds(extra)
                if (childIds.isNotEmpty()) {
                    put("v2raynChildIds",
                        childIds.joinToString(","))
                }
                if (extra != null && "self".equals(
                        MiniJson.str(extra, "SubChildItems", ""))) {
                    if ("policygroup".equals(proto)) {
                        put("policyGroupSubscriptionId", "self")
                    } else {
                        put("proxychainSubscriptionId", "self")
                    }
                }
                put("v2raynIndexId", MiniJson.str(m, "IndexId", ""))
                (p)!!.refreshId()
                return p
            }
            if ("custom".equals(proto)) {
                // Type 2: raw core JSON may ride a Config /
                // CustomConfig / RawConfig style field in the
                // item or its ProtoExtraObj, as a JSON string
                // or an inline object. With it, the existing
                // custom path validates/connects; without it
                // the profile is kept with an explicit
                // missing marker, never dropped silently.
                var rawCustom: String = ""
                for (src in listOf(m, extra)) {
                    if (src == null || rawCustom.isNotEmpty()) {
                        continue
                    }
                    for (key in listOf("Config", "CustomConfig",
                            "RawConfig", "config", "customConfig",
                            "rawConfig", "Custom", "Json",
                            "Outbound")) {
                        var v: Any? = (src)!!.get(key)
                        if (v is String
                                && (v as String).trim { it <= ' ' }
                                    .isNotEmpty()) {
                            rawCustom = (v as String)
                                .trim { it <= ' ' }
                            break
                        }
                        if (v is MutableMap<*, *>
                                && !(v as MutableMap<*, *>)
                                    .isEmpty()) {
                            rawCustom = MiniJson.stringify(
                                v as MutableMap<String?, Any?>)
                                ?: ""
                            break
                        }
                    }
                }
                if (rawCustom.isNotEmpty()) {
                    // Finding 38: a single outbound object is
                    // not a full config; wrap it so the custom
                    // path (which requires outbounds[]) can
                    // judge/connect it instead of losing it.
                    var wrappedCustom: String = rawCustom
                    try {
                        var co: MutableMap<String?, Any?>? =
                            MiniJson.parseObject(rawCustom)
                        if (co != null &&
                                co.containsKey("protocol") &&
                                !co.containsKey("outbounds")) {
                            wrappedCustom =
                                "{\"outbounds\":[" + rawCustom + "]}"
                        }
                    } catch (ignored: Exception) {}
                    ((p)!!.params)!!.put("rawConfig", wrappedCustom)
                } else {
                    put("v2raynCustomMissing", "1")
                }
                var cAddr: String? = MiniJson.str(m, "Address", "")
                if (validHost(cAddr)) {
                    (p)!!.address = normalizeHost(cAddr)
                }
                var cPort: Long = MiniJson.lng(m, "Port", -1L)
                if (cPort >= 1 && cPort <= 65535) {
                    (p)!!.port = cPort.toInt()
                }
                put("v2raynIndexId", MiniJson.str(m, "IndexId", ""))
                (p)!!.refreshId()
                return p
            }
            var addr: String? = MiniJson.str(m, "Address", "")
            if (!validHost(addr)) return null
            (p)!!.address = normalizeHost(addr)
            var port: Long = MiniJson.lng(m, "Port", -1L)
            if (port < 1 || port > 65535) return null
            (p)!!.port = port.toInt()
            var password: String? = MiniJson.str(m, "Password", "")
            var username: String? = MiniJson.str(m, "Username", "")
            when (proto) {
                "socks", "http" -> {
                    (p)!!.credential = username
                    put("pass", password)
                }
                else -> (p)!!.credential = password
            }
            if (((p)!!.credential ?: "").isEmpty()
                    && !"socks".equals(proto)
                    && !"http".equals(proto)) return null
            var network: String = (MiniJson.str(m, "Network", "") ?: "")
                .trim { it <= ' ' }.lowercase(Locale.ROOT)
            if ("raw".equals(network)) network = "tcp"
            if (!"hysteria2".equals(proto)
                    && !"wireguard".equals(proto)) {
                put("type", if (network.isEmpty()) "tcp" else network)
            }
            put("security", (MiniJson.str(m, "StreamSecurity", "") ?: "")
                .lowercase(Locale.ROOT))
            put("sni", MiniJson.str(m, "Sni", ""))
            put("alpn", MiniJson.str(m, "Alpn", ""))
            put("fp", MiniJson.str(m, "Fingerprint", ""))
            put("cipherSuites", MiniJson.str(m, "CipherSuites", ""))
            put("curvePreferences",
                MiniJson.str(m, "CurvePreferences", ""))
            if (MiniJson.bool(m, "EnableSessionResumption", false)) {
                put("sessionResumption", "1")
            }
            var tutV: Long = MiniJson.lng(m, "TcpUserTimeout", 0L)
            if (tutV > 0) put("tcpUserTimeout", tutV.toString())
            put("dialMode", MiniJson.str(m, "DialMode", ""))
            put("pbk", MiniJson.str(m, "PublicKey", ""))
            put("sid", MiniJson.str(m, "ShortId", ""))
            put("spx", MiniJson.str(m, "SpiderX", ""))
            put("pqv", MiniJson.str(m, "Mldsa65Verify", ""))
            put("pcs", MiniJson.str(m, "CertSha", ""))
            put("ech", MiniJson.str(m, "EchConfigList", ""))
            put("echOutbound", MiniJson.str(m, "EchOutbound", ""))
            put("vcn", MiniJson.str(m, "VerifyPeerCertByName", ""))
            put("finalMask", MiniJson.str(m, "Finalmask", ""))
            // allowInsecure is preserved as a flag only; it
            // never becomes consent (connectability gate).
            // Finding 38: typed value -- JSON boolean, "1"
            // and 1 count, not only the string "true".
            var aiRaw: Any? = (m)!!.get("AllowInsecure")
            if (aiRaw == true || aiRaw == 1 || aiRaw == 1L ||
                    "true".equals(aiRaw?.toString(), true) ||
                    "1".equals(aiRaw?.toString()?.trim())) {
                put("allowInsecure", "1")
            }
            if (extra != null) {
                when (proto) {
                    "vmess" -> {
                        putM(extra, "VmessSecurity", "scy")
                        var aid: Long = MiniJson.lng(extra,
                            "AlterId", 0L)
                        if (aid > 0) put("alterId", aid.toString())
                    }
                    "shadowsocks" ->
                        putM(extra, "SsMethod", "method")
                    "vless" -> {
                        putM(extra, "Flow", "flow")
                        putM(extra, "VlessEncryption", "encryption")
                    }
                    "wireguard" -> {
                        putM(extra, "WgPublicKey", "publicKey")
                        putMRaw(extra, "WgPresharedKey", "presharedKey")
                        putM(extra, "WgInterfaceAddress", "address")
                        putM(extra, "WgReserved", "reserved")
                        var mtu: Long = MiniJson.lng(extra,
                            "WgMtu", 0L)
                        if (mtu > 0) put("mtu", mtu.toString())
                    }
                    "hysteria2" -> {
                        var salamander: String = MiniJson.str(
                            extra, "SalamanderPass", "") ?: ""
                        if (salamander.isNotEmpty()) {
                            put("obfs", "salamander")
                            putRaw("obfs-password", salamander)
                        }
                        var up: Long = MiniJson.lng(extra,
                            "UpMbps", 0L)
                        var down: Long = MiniJson.lng(extra,
                            "DownMbps", 0L)
                        if (up > 0) put("upmbps", up.toString())
                        if (down > 0) {
                            put("downmbps", down.toString())
                        }
                        putM(extra, "Ports", "mport")
                    }
                }
            }
            if (extra != null) {
                // Finding 38: map the remaining known
                // HY2/WireGuard extra fields instead of
                // dropping them.
                when (proto) {
                    "hysteria2" -> {
                        putM(extra, "Congestion", "congestion")
                        putM(extra, "Hy2Congestion", "congestion")
                        putM(extra, "ObfsType", "obfs")
                        putMRaw(extra, "ObfsPassword",
                            "obfs-password")
                        putM(extra, "HopInterval", "hopInterval")
                        putM(extra, "PinSHA256", "pinSHA256")
                    }
                    "wireguard" -> {
                        putM(extra, "WgDns", "dns")
                        putM(extra, "WgKeepalive", "keepalive")
                        putM(extra, "WgAddress", "address")
                    }
                }
                // Unmapped security/transport-ish extra keys
                // are reported fail-closed, not dropped.
                var knownExtra = setOf(
                    "VmessSecurity", "AlterId", "SsMethod",
                    "Flow", "VlessEncryption", "WgPublicKey",
                    "WgPresharedKey", "WgInterfaceAddress",
                    "WgReserved", "WgMtu", "WgDns",
                    "WgKeepalive", "WgAddress",
                    "SalamanderPass", "UpMbps", "DownMbps",
                    "Ports", "Congestion", "Hy2Congestion",
                    "ObfsType", "ObfsPassword", "HopInterval",
                    "PinSHA256", "MultipleLoad", "Filter",
                    "ChildItems", "SubChildItems")
                var unmappedSec: MutableList<String> = ArrayList()
                for (k in (extra)!!.keys) {
                    if (k == null || k in knownExtra) continue
                    var lk: String = k.lowercase(Locale.ROOT)
                    if (listOf("tls", "security", "insecure",
                            "transport", "obfs", "congestion",
                            "pin", "cert", "sni", "fingerprint")
                            .any { lk.contains(it) }) {
                        unmappedSec.add(k)
                    }
                }
                if (unmappedSec.isNotEmpty()) {
                    put("v2raynUnmappedSecurity",
                        unmappedSec.joinToString(","))
                }
            }
            if (trans != null) {
                putM(trans, "Host", "host")
                putMRaw(trans, "Path", "path")
                putM(trans, "GrpcServiceName", "serviceName")
                putM(trans, "GrpcAuthority", "authority")
                // Finding 38: GrpcMode and XhttpMode both wrote
                // "mode" and XHTTP overwrote gRPC. The active
                // transport's mode goes to "mode"; the other is
                // preserved under its own key.
                if (network == "grpc" || network == "gun") {
                    putM(trans, "GrpcMode", "mode")
                    putM(trans, "XhttpMode", "xhttpMode")
                } else if (network == "xhttp" ||
                        network == "splithttp") {
                    putM(trans, "XhttpMode", "mode")
                    putM(trans, "GrpcMode", "grpcMode")
                } else {
                    putM(trans, "GrpcMode", "grpcMode")
                    putM(trans, "XhttpMode", "xhttpMode")
                }
                putM(trans, "XhttpExtra", "extra")
                putM(trans, "KcpSeed", "seed")
                var kcpMtuV: Long = MiniJson.lng(trans, "KcpMtu", 0L)
                if (kcpMtuV > 0) put("mtu", kcpMtuV.toString())
                var header: String? = if ("kcp".equals(network))
                    MiniJson.str(trans, "KcpHeaderType", "")
                    else MiniJson.str(trans, "RawHeaderType", "")
                put("headerType", header)
            }
            var muxExtra: MutableMap<String?, Any?>? = asMap(
                asMap((m)!!.get("MuxExtraObj"))?.get("Xray"))
            if (muxExtra != null &&
                    MiniJson.bool(muxExtra, "Enabled", false)) {
                var maxInner: Long = MiniJson.lng(
                    muxExtra, "MaxInnerConns", 0L)
                if (maxInner > 0) put("mux", maxInner.toString())
                var xudpInner: Long = MiniJson.lng(
                    muxExtra, "XudpMaxInnerConns", 0L)
                if (xudpInner > 0) {
                    put("xudpConcurrency", xudpInner.toString())
                    put("muxXudpConcurrency", xudpInner.toString())
                }
                var muxReuse: Long = MiniJson.lng(
                    muxExtra, "MaxReuseTimes", -1L)
                if (muxReuse >= 0) {
                    put("muxMaxReuseTimes", muxReuse.toString())
                }
                var muxXReuse: Long = MiniJson.lng(
                    muxExtra, "XudpMaxReuseTimes", -1L)
                if (muxXReuse >= 0) {
                    put("muxXudpMaxReuseTimes", muxXReuse.toString())
                }
                put("xudpProxyUDP443",
                    MiniJson.str(muxExtra, "XudpProxyUDP443", ""))
                put("muxXudpProxyUDP443",
                    MiniJson.str(muxExtra, "XudpProxyUDP443", ""))
                if ((((p)!!.`param`("mux")) ?: "").isEmpty() &&
                        (((p)!!.`param`("xudpConcurrency")) ?: "")
                            .isEmpty()) {
                    put("mux", "8")
                }
            }
            put("v2raynIndexId", MiniJson.str(m, "IndexId", ""))
            (p)!!.refreshId()
            return p
        }
        /** Ordered ChildItems IndexIds from ProtoExtraObj:
         *  a list of id strings/numbers or of objects
         *  carrying IndexId, or a comma string. */
        private @JvmStatic fun v2raynChildIds(
                extra: MutableMap<String?, Any?>?):
                MutableList<String?> {
            var out: MutableList<String?> = ArrayList()
            if (extra == null) return out
            var childItems: Any? = (extra)!!.get("ChildItems")
            if (childItems is MutableList<*>) {
                for (it in childItems) {
                    var id: String = when (it) {
                        is MutableMap<*, *> -> MiniJson.str(
                            it as MutableMap<String?, Any?>,
                            "IndexId", "") ?: ""
                        null -> ""
                        else -> java.lang.String.valueOf(it)
                    }
                    id = id.trim { c -> c <= ' ' }
                    if (id.isNotEmpty()) out.add(id)
                }
            } else if (childItems is String) {
                for (tok in (childItems as String).split(",")) {
                    var t: String = tok.trim { it <= ' ' }
                    if (t.isNotEmpty()) out.add(t)
                }
            }
            return out
        }
        /** Link v2rayn policy groups / proxy chains to batch
         *  members by IndexId. Policy groups get a remarks
         *  regex filter; proxy chains get chainMemberIds in
         *  stored order (first stored = final direct hop,
         *  last stored = entry/exit outbound). A group/chain
         *  whose listed members are all absent is dropped
         *  (unless self-sub); a chain with some members
         *  absent keeps the resolved ones and is marked
         *  chainMembersMissing=1 so connecting fails closed
         *  explicitly. Transient v2rayn* params are stripped;
         *  member ids are taken after that strip so they are
         *  the members' final ids. */
        private @JvmStatic fun linkV2rayNGroups(
                res: Profile.ImportResult?) {
            var out: MutableList<Profile?>? = (res)!!.profiles
            var byIndex: MutableMap<String?, Profile?> =
                LinkedHashMap()
            // Finding 37: duplicate IndexId is ambiguous --
            // first wins for lookup, but any group referencing
            // a duplicated id is marked missing (fail-closed)
            // instead of silently last-wins.
            var dupIndex: MutableSet<String?> = HashSet()
            for (p in out!!) {
                if (p == null) continue
                var idx: String = (p)!!.param("v2raynIndexId") ?: ""
                if (idx.isNotEmpty()) {
                    if (byIndex.containsKey(idx)) {
                        dupIndex.add(idx)
                        (res)!!.invalid++
                    } else {
                        byIndex.put(idx, p)
                    }
                }
            }
            // Strip the transient index id first and refresh:
            // chainMemberIds must reference final member ids.
            for (p in out) {
                if (p == null) continue
                if (((p)!!.params)!!.remove("v2raynIndexId")
                        != null) {
                    (p)!!.refreshId()
                }
            }
            var kept: MutableList<Profile?> = ArrayList()
            for (p in out) {
                if (p == null) continue
                var childIds: String =
                    (p)!!.param("v2raynChildIds") ?: ""
                if ("policygroup".equals((p)!!.protocol)
                        && childIds.isNotEmpty()) {
                    var memberNames: MutableList<String?> =
                        ArrayList()
                    var unresolvedPg: Int = 0
                    for (id in childIds.split(",")) {
                        var tid: String = id.trim { it <= ' ' }
                        var mp: Profile? = if (tid in dupIndex)
                            null else byIndex.get(tid)
                        var n: String? = mp?.name
                        if (n != null && n.isNotEmpty()) {
                            memberNames.add(n)
                        } else {
                            unresolvedPg++
                        }
                    }
                    // Finding 37: preserve the original Filter
                    // semantics; only synthesize a name regex
                    // when no filter was stated. Unresolved
                    // members are explicit (policyGroupMissing,
                    // gated in connectability), never silently
                    // dropped, and the group is kept fail-closed
                    // like a proxychain.
                    var origFilter: String = ((p)!!.param(
                        "policyGroupFilter") ?: "")
                        .trim { it <= ' ' }
                    if (origFilter.isEmpty() &&
                            memberNames.isNotEmpty()) {
                        var rx: String = memberNames.joinToString(
                            "|", "^(", ")$") {
                            java.util.regex.Pattern.quote(it ?: "")
                        }
                        ((p)!!.params)!!.put(
                            "policyGroupFilter", rx)
                    }
                    if (unresolvedPg > 0 ||
                            (memberNames.isEmpty() &&
                                origFilter.isEmpty() &&
                                !"self".equals((p)!!.param(
                                    "policyGroupSubscriptionId")))) {
                        ((p)!!.params)!!.put(
                            "policyGroupMissing", "1")
                    }
                }
                if ("proxychain".equals((p)!!.protocol)) {
                    var memberIds: MutableList<String?> =
                        ArrayList()
                    var unresolved: Int = 0
                    for (id in parseChainMemberIds(childIds)) {
                        var mp: Profile? = if (id in dupIndex)
                            null else byIndex.get(id)
                        if (mp == null || mp === p) {
                            unresolved++
                        } else if (memberIds.contains((mp)!!.id)) {
                            // Finding 37: duplicate child id is
                            // explicit, not silently deduped.
                            unresolved++
                        } else {
                            memberIds.add((mp)!!.id)
                        }
                    }
                    if (memberIds.isNotEmpty()) {
                        ((p)!!.params)!!.put(
                            "chainMemberIds",
                            memberIds.joinToString(","))
                    }
                    if (unresolved > 0 || memberIds.isEmpty()) {
                        ((p)!!.params)!!.put(
                            "chainMembersMissing", "1")
                    }
                }
                ((p)!!.params)!!.remove("v2raynChildIds")
                (p)!!.refreshId()
                kept.add(p)
            }
            out.clear(); out.addAll(kept)
        }
        private @JvmStatic fun parseVmess(s: String?): Profile? {
            var body: String? = (s)!!.substring("vmess://".length)
            var noFrag: String? = body
            var hash: Int = (noFrag)!!.indexOf('#')
            if ((hash >= 0)) {
                noFrag = (noFrag)!!.substring(0, hash)
            }
            if ((noFrag)!!.contains("@")) {
                var p: Profile? = parseUri(s, "vmess")
                if ((((p != null) && ((p)!!.`param`("scy"))!!.isEmpty()) && !(((p)!!.`param`("encryption"))!!.isEmpty()))) {
                    ((p)!!.params)!!.put("scy", (p)!!.`param`("encryption"))
                }
                if ((p != null)) {
                    (p)!!.refreshId()
                }
                return p
            }
            var json: String? = b64DecodeToString((noFrag)!!.trim { it <= ' ' })
            if ((json == null)) {
                return null
            }
            var m: MutableMap<String?, Any?>? = MiniJson.parseObject(json)
            var p: Profile? = Profile()
            (p)!!.protocol = "vmess"
            (p)!!.rawLink = s
            // VMess JSON address gets the same host validation as
            // URI profiles; a broken host must not import (v2.96).
            // Validate the raw address first (qa-fixed strict form:
            // at most one trailing dot, no trimming), then normalize.
            var vmessAddr: String? = MiniJson.str(m, "add", "")
            if (!validHost(vmessAddr)) return null
            (p)!!.address = normalizeHost(vmessAddr)
            var rawPort: Any? = (m)!!.`get`("port")
            if (rawPort is Number && (rawPort).toDouble() != Math.floor((rawPort).toDouble())) {
                return null
            }
            if (rawPort is String && !((rawPort).trim { it <= ' ' }.matches(Regex("[0-9]+")))) {
                return null
            }
            var vmessPort: Long = MiniJson.lng(m, "port", (-(1)).toLong())
            (p)!!.port = (if ((vmessPort > (65535).toLong())) -(1) else (vmessPort).toInt())
            (p)!!.credential = MiniJson.str(m, "id", "")
            if ((((((p)!!.address)!!.isEmpty() || ((p)!!.port <= 0)) || ((p)!!.port > 65535)) || ((p)!!.credential)!!.isEmpty())) {
                return null
            }
            var name: String? = MiniJson.str(m, "ps", "")
            if (((hash >= 0) && (name)!!.isEmpty())) {
                name = pctDecode((body)!!.substring((hash + 1)))
            }
            name = sanitizeName(name)
            (p)!!.name = (if ((name)!!.isEmpty()) ((("vmess " + (p)!!.address) + ":") + (p)!!.port) else name)
            var legacyKeys: MutableSet<String?>? = java.util.HashSet<String?>(java.util.Arrays.asList("v", "ps", "add", "port", "id", "aid", "scy", "net", "type", "host", "path", "tls", "sni", "alpn", "fp"))
            __loop46@ for (e in ((m)!!.entries)!!) {
                if (((e)!!.value == null)) {
                    continue@__loop46
                }
                ((p)!!.params)!!.put(("vmess_" + (e)!!.key), java.lang.String.valueOf((e)!!.value))
                if (!((legacyKeys)!!.contains(((e)!!.key)!!))) {
                    ((p)!!.params)!!.put((e)!!.key, java.lang.String.valueOf((e)!!.value))
                }
            }
            putIf(p, "type", MiniJson.str(m, "net", "tcp"))
            var tls: String = (MiniJson.str(m, "tls", "") ?: "")
                .trim { it <= ' ' }.lowercase(Locale.ROOT)
            // Legacy spellings (finding 10): true/1/xtls mean
            // TLS; an unknown non-empty value fails closed
            // instead of silently downgrading to plaintext.
            var vmessSecurity: String = when (tls) {
                "", "none", "false", "0" -> "none"
                "tls", "true", "1", "xtls" -> "tls"
                "reality" -> "reality"
                else -> return null
            }
            putIf(p, "security", vmessSecurity)
            putIf(p, "scy", MiniJson.str(m, "scy", "auto"))
            putIf(p, "host", MiniJson.str(m, "host", ""))
            putIf(p, "path", MiniJson.str(m, "path", ""))
            // Transport-specific reuse of type/host/path in the
            // vmess JSON form: kcp carries its seed in path, grpc
            // carries mode/serviceName/authority in type/path/host.
            when ((MiniJson.str(m, "net", "tcp") ?: "tcp")
                    .trim { it <= ' ' }.lowercase(Locale.ROOT)) {
                "kcp", "mkcp" ->
                    putIf(p, "seed", MiniJson.str(m, "path", ""))
                "grpc", "gun" -> {
                    putIf(p, "mode", MiniJson.str(m, "type", ""))
                    putIf(p, "serviceName", MiniJson.str(m, "path", ""))
                    putIf(p, "authority", MiniJson.str(m, "host", ""))
                }
            }
            putIf(p, "sni", MiniJson.str(m, "sni", ""))
            putIf(p, "alpn", MiniJson.str(m, "alpn", ""))
            putIf(p, "pcs", MiniJson.str(m, "pcs", ""))
            putIf(p, "pinSHA256", MiniJson.str(m, "pinSHA256", ""))
            putIf(p, "ech", MiniJson.str(m, "ech", ""))
            putIf(p, "finalMask", MiniJson.str(m, "finalMask", ""))
            putIf(p, "mux", MiniJson.str(m, "mux", ""))
            putIf(p, "dialMode", MiniJson.str(m, "dialMode", ""))
            putIf(p, "fp", MiniJson.str(m, "fp", ""))
            putIf(p, "headerType", MiniJson.str(m, "type", ""))
            // PattNG vmess JSON spellings cp/esr/tut name the same
            // fields the query aliases name; without this they are
            // preserved raw but dead (no consumer reads them).
            putIf(p, "curvePreferences", MiniJson.str(m, "cp", ""))
            putIf(p, "sessionResumption", MiniJson.str(m, "esr", ""))
            putIf(p, "tcpUserTimeout", MiniJson.str(m, "tut", ""))
            __loop47@ for (k in arrayOf("cipherSuites", "curvePreferences", "sessionResumption", "vcn", "decoySni", "tcpUserTimeout", "browserDialer", "targetStrategy", "spx", "pqv", "mode", "serviceName", "pbk", "sid")) {
                putIf(p, k, MiniJson.str(m, k, ""))
            }
            var aid: String? = MiniJson.str(m, "aid", "0")
            if (!("0".equals(aid))) {
                ((p)!!.params)!!.put("alterId", aid)
            }
            __loop48@ for (k in arrayOf("allowInsecure", "insecure", "skipCertVerify", "allow_insecure")) {
                if (MiniJson.bool(m, k, false)) {
                    ((p)!!.params)!!.put("insecure", "1")
                }
            }
            (p)!!.stripUserAllowInsecure()
            (p)!!.refreshId()
            return p
        }
        private @JvmStatic fun putIf(p: Profile?, k: String?, v: String?) {
            if (((v != null) && !((v)!!.isEmpty()))) {
                ((p)!!.params)!!.put(k, v)
            }
        }
        private @JvmStatic fun parseShadowsocks(s: String?): Profile? {
            var body: String? = (s)!!.substring("ss://".length)
            var fragment: String? = ""
            var hash: Int = (body)!!.indexOf('#')
            if ((hash >= 0)) {
                fragment = pctDecode((body)!!.substring((hash + 1)))
                body = (body)!!.substring(0, hash)
            }
            var query: String? = ""
            var q: Int = (body)!!.indexOf('?')
            if ((q >= 0)) {
                query = (body)!!.substring((q + 1))
                body = (body)!!.substring(0, q)
            }
            if ((body)!!.endsWith("/")) {
                body = (body)!!.substring(0, ((body)!!.length - 1))
            }
            var method: String? = ""
            var password: String? = ""
            var hostPort: String? = ""
            var at: Int = (body)!!.lastIndexOf('@')
            if ((at >= 0)) {
                var userinfo: String? = (body)!!.substring(0, at)
                hostPort = (body)!!.substring((at + 1))
                var decoded: String? = pctDecode(userinfo)
                var colon: Int = (decoded)!!.indexOf(':')
                if (((colon >= 0) && isSsMethod((decoded)!!.substring(0, colon)))) {
                    method = (decoded)!!.substring(0, colon)
                    password = (decoded)!!.substring((colon + 1))
                } else {
                    var b64: String? = b64DecodeToString(userinfo)
                    if ((b64 == null)) {
                        return null
                    }
                    var c2: Int = (b64)!!.indexOf(':')
                    if ((c2 < 0)) {
                        return null
                    }
                    method = (b64)!!.substring(0, c2)
                    password = (b64)!!.substring((c2 + 1))
                }
            } else {
                var decoded: String? = b64DecodeToString(body)
                if ((decoded == null)) {
                    return null
                }
                var at2: Int = (decoded)!!.lastIndexOf('@')
                if ((at2 < 0)) {
                    return null
                }
                var cred: String? = (decoded)!!.substring(0, at2)
                hostPort = (decoded)!!.substring((at2 + 1))
                var colon: Int = (cred)!!.indexOf(':')
                if ((colon < 0)) {
                    return null
                }
                method = (cred)!!.substring(0, colon)
                password = (cred)!!.substring((colon + 1))
            }
            if ((!(isSsMethod(method)) || (password)!!.isEmpty())) {
                return null
            }
            var u: Profile.UriParts? = splitUri(("ss://x@" + hostPort))
            if (((((u == null) || ((u)!!.host)!!.isEmpty()) || ((u)!!.port <= 0)) || ((u)!!.port > 65535))) {
                return null
            }
            if (!validHost((u)!!.host)) return null
            var p: Profile? = Profile()
            (p)!!.protocol = "shadowsocks"
            (p)!!.rawLink = s
            (p)!!.address = normalizeHost((u)!!.host)
            (p)!!.port = (u)!!.port
            (p)!!.credential = password
            ((p)!!.params)!!.put("method", (method)!!.lowercase(Locale.ROOT))
            fillParams(p, query)
            normalizeSsPlugin(p)
            ((p)!!.params)!!.put("method", (method)!!.lowercase(Locale.ROOT))
            (p)!!.name = (if ((fragment)!!.isEmpty()) ((("ss " + (p)!!.address) + ":") + (p)!!.port) else sanitizeName(fragment))
            (p)!!.refreshId()
            return p
        }
        /** Hysteria2 brutal rate in Mbps, or null when invalid.
             *  Some sources write up/down as "50", "50 Mbps" or "1 Gbps";
             *  only upmbps was validated before (v3.03 audit), so a
             *  A bad rate reached the core as "abc mbps". */
        internal @JvmStatic fun hy2RateMbps(v: String?): Double? {
            if ((v == null)) return null
            var m: java.util.regex.Matcher? = (java.util.regex.Pattern.compile(
                "^([0-9]+(?:\\.[0-9]+)?)\\s*(bps|kbps|mbps|gbps)?$",
                java.util.regex.Pattern.CASE_INSENSITIVE)).matcher((v)!!.trim { it <= ' ' })
            if (!((m)!!.matches())) return null
            var n: Double = java.lang.Double.parseDouble((m)!!.group(1))
            var unit: String? = ((m)!!.group(2) ?: "mbps")!!.lowercase(Locale.ROOT)
            var mbps: Double = when (unit) {
                "bps" -> n / 1000000.0
                "kbps" -> n / 1000.0
                "gbps" -> n * 1000.0
                else -> n
            }
            return (if (((mbps > 0) && (mbps <= 1000000.0))) mbps else null)
        }
        internal @JvmStatic fun hy2RateText(mbps: Double?): String? {
            var v: Double = mbps ?: 0.0
            return (if ((v == Math.floor(v))) java.lang.String.valueOf((v).toLong())
                else java.lang.String.format(Locale.US, "%s", v))
        }
        @JvmStatic fun ssPluginWs(p: Profile?): Boolean {
            var pl: String = (((p)!!.`param`("plugin"))!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT)
            var semi: Int = (pl)!!.indexOf(';')
            var name: String = (if ((semi >= 0)) ((pl)!!.substring(0, semi))!!.trim { it <= ' ' } else pl)
            if (!((name)!!.equals("v2ray-plugin"))) {
                return false
            }
            var all: String? = ((pl + ";") + ((p)!!.`param`("plugin-opts"))!!.lowercase(Locale.ROOT))
            __loop50@ for (part in (java.util.regex.Pattern.compile(";").split((all)!!))!!) {
                var t: String = (part)!!.trim { it <= ' ' }
                if ((t)!!.startsWith("mode=")) {
                    var mode: String = ((t)!!.substring(5))!!.trim { it <= ' ' }
                    return ((mode)!!.equals("websocket") || (mode)!!.equals("ws"))
                }
            }
            return true
        }
        @JvmStatic fun normalizeSsPlugin(p: Profile?) {
            // obfs-local / simple-obfs with obfs=http is the one
            // plugin form the reference converts: plain TCP with
            // an HTTP header camouflage, host/path from the opts.
            var pluginRaw: String = ((p)!!.`param`("plugin") ?: "")
            var pluginName: String = pluginRaw
                .substringBefore(';').trim { it <= ' ' }
                .lowercase(Locale.ROOT)
            if (pluginName == "obfs-local" || pluginName == "simple-obfs"
                    || pluginName == "obfs") {
                var obfsOpts: MutableMap<String?, String?> =
                    LinkedHashMap<String?, String?>()
                for (part in (pluginRaw + ";"
                        + ((p)!!.`param`("plugin-opts") ?: ""))
                        .split(";")) {
                    var eq: Int = part.indexOf('=')
                    if (eq > 0) {
                        obfsOpts.put(
                            part.substring(0, eq).trim { it <= ' ' }
                                .lowercase(Locale.ROOT),
                            part.substring(eq + 1).trim { it <= ' ' })
                    }
                }
                if ((obfsOpts["obfs"] ?: "").equals("http", true)) {
                    if (((p)!!.`param`("type") ?: "").isEmpty()) {
                        ((p)!!.params)!!.put("type", "tcp")
                    }
                    if (((p)!!.`param`("headerType") ?: "").isEmpty()) {
                        ((p)!!.params)!!.put("headerType", "http")
                    }
                    var obfsHost: String? = obfsOpts["obfs-host"]
                    if (!obfsHost.isNullOrEmpty()
                            && ((p)!!.`param`("host") ?: "").isEmpty()) {
                        ((p)!!.params)!!.put("host", obfsHost)
                    }
                    var obfsPath: String? = obfsOpts["path"]
                    if (!obfsPath.isNullOrEmpty()
                            && ((p)!!.`param`("path") ?: "").isEmpty()) {
                        ((p)!!.params)!!.put("path", obfsPath)
                    }
                    ((p)!!.params)!!.remove("plugin")
                    return
                }
            }
            if (!(ssPluginWs(p))) {
                return
            }
            var opts: String? = (((p)!!.`param`("plugin") + ";") + (p)!!.`param`("plugin-opts"))
            // Finding 43: explicit link fields win over
            // plugin-derived values; normalization must not
            // overwrite a stated type/security/host/path/sni.
            var explicitType: String = (((p)!!.`param`("type")) ?: "")
                .trim { it <= ' ' }.lowercase(Locale.ROOT)
            if (explicitType.isEmpty() ||
                    explicitType == "tcp" ||
                    explicitType == "raw") {
                ((p)!!.params)!!.put("type", "ws")
            } else if (explicitType != "ws" &&
                    explicitType != "websocket" &&
                    explicitType != "httpupgrade") {
                // Explicit non-WS transport + WS plugin is a
                // conflict, not a silent plugin drop.
                ((p)!!.params)!!.put("ssPluginUnsupported",
                    "type-conflict")
            }
            var tls: Boolean = false
            __loop51@ for (part in (java.util.regex.Pattern.compile(";").split((opts)!!))!!) {
                var t: String = ((part)!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT)
                if ((((t)!!.equals("tls") || (t)!!.equals("tls=true")) || (t)!!.equals("tls=1"))) {
                    tls = true
                }
            }
            // Preserve an explicit security=tls from the link
            // (Zeus, v2.95): plugin opts without a tls token must
            // not silently downgrade it to none. An explicit
            // security=none likewise wins over a plugin tls
            // token only when stated -- record the conflict
            // as unsupported instead of silently picking one.
            var explicitSec: String = (((p)!!.`param`("security")) ?: "")
                .trim { it <= ' ' }.lowercase(Locale.ROOT)
            if (explicitSec.isEmpty()) {
                ((p)!!.params)!!.put("security",
                    (if (tls) "tls" else "none"))
            } else if (explicitSec == "none" && tls) {
                ((p)!!.params)!!.put("ssPluginUnsupported",
                    "security-conflict")
            }
            tls = (tls || explicitSec == "tls") &&
                explicitSec != "none"
            var unknownOpts: MutableList<String> = ArrayList()
            __loop52@ for (part in (java.util.regex.Pattern.compile("(?<!\\\\)(?:\\\\)*;").split((opts)!!))!!) { // batch9-48
                var eq: Int = (part)!!.indexOf('=')
                if ((eq <= 0)) {
                    var bare: String = ((part)!!.trim { it <= ' ' })
                        .lowercase(Locale.ROOT)
                    if (bare.isNotEmpty() && bare != "v2ray-plugin" &&
                            bare != "tls" && bare != "mode") {
                        // Bare unknown token: not applied by
                        // generation, mark it (finding 43).
                        if (!bare.startsWith("v2ray-plugin")) {
                            unknownOpts.add(bare)
                        }
                    }
                    continue@__loop52
                }
                var k: String = (((part)!!.substring(0, eq))!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT)
                var v: String = ((part)!!.substring((eq + 1)))!!.trim { it <= ' ' }
                var uv: String? = (v)!!.replace("\\;", ";").replace("\\=", "=").replace("\\\\", "\\")
                fun putIfAbsent(key: String, value: String?) {
                    if ((((p)!!.`param`(key)) ?: "").trim { it <= ' ' }
                            .isEmpty()) {
                        ((p)!!.params)!!.put(key, value)
                    }
                }
                when (k) {
                    "host" -> {
                        putIfAbsent("host", uv)
                        if (tls) putIfAbsent("sni", uv)
                    }
                    "path" -> putIfAbsent("path", uv)
                    "mux" -> putIfAbsent("mux", uv)
                    "fingerprint" -> putIfAbsent("fp", uv)
                    "sni" -> putIfAbsent("sni", uv)
                    "mode", "tls" -> { /* handled above */ }
                    "skip-cert-verify" -> {
                        // Finding 43: was preserved as
                        // ss_skip_cert_verify and never applied.
                        // Surface it as the real insecure flag
                        // so the pin/consent gate judges it;
                        // never silently enable insecure.
                        if (uv.equals("true", true) ||
                                uv == "1") {
                            putIfAbsent("allowInsecure", "1")
                        }
                        ((p)!!.params)!!.put(
                            "ss_skip_cert_verify", uv)
                    }
                    "v2ray-http-upgrade", "http-upgrade" -> {
                        ((p)!!.params)!!.put("ss_http_upgrade", uv)
                        if (!((uv)!!.equals("false", true) || (uv)!!.equals("0"))) {
                            if (explicitType.isEmpty() ||
                                    explicitType == "tcp" ||
                                    explicitType == "raw" ||
                                    explicitType == "ws") {
                                ((p)!!.params)!!.put("type",
                                    "httpupgrade")
                            }
                        }
                    }
                    else -> {
                        if ((k)!!.startsWith("headers.")) {
                            ((p)!!.params)!!.put(("ws_header_" + (k)!!.substring(8)), uv)
                        } else {
                            // Unknown option generation ignores:
                            // mark unsupported (finding 43).
                            unknownOpts.add(k)
                        }
                    }
                }
            }
            if (unknownOpts.isNotEmpty() &&
                    (((p)!!.`param`("ssPluginUnsupported")) ?: "")
                        .trim { it <= ' ' }.isEmpty()) {
                ((p)!!.params)!!.put("ssPluginUnsupported",
                    unknownOpts.distinct().joinToString(","))
            }
        }
        /** Finding 44: shared capability table -- SS methods
         *  XrayConfig.shadowsocksOutbound can emit. Keep in
         *  sync with that builder list. */
        internal @JvmStatic fun isSsBuilderMethod(m: String?): Boolean {
            if (m == null) return false
            var x: String = (m)!!.trim { it <= ' ' }
                .lowercase(Locale.ROOT)
            return x in setOf(
                "aes-128-gcm", "aead_aes_128_gcm",
                "aes-256-gcm", "aead_aes_256_gcm",
                "chacha20-poly1305", "aead_chacha20_poly1305",
                "chacha20-ietf-poly1305",
                "xchacha20-poly1305", "aead_xchacha20_poly1305",
                "xchacha20-ietf-poly1305",
                "2022-blake3-aes-128-gcm",
                "2022-blake3-aes-256-gcm",
                "2022-blake3-chacha20-poly1305")
        }
        internal @JvmStatic fun isSsMethod(m: String?): Boolean {
            if ((m == null)) {
                return false
            }
            var x: String = ((m)!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT)
            // v2.92 audit: exact allowlist; fake-cfb / 2022-blake3-fake
            // used to import as ready and fail only in the core.
            return (x)!!.equals("aes-128-gcm") || (x)!!.equals("aes-192-gcm") || (x)!!.equals("aes-256-gcm") || (x)!!.equals("chacha20-poly1305") || (x)!!.equals("chacha20-ietf-poly1305") || (x)!!.equals("xchacha20-poly1305") || (x)!!.equals("xchacha20-ietf-poly1305") || (x)!!.equals("2022-blake3-aes-128-gcm") || (x)!!.equals("2022-blake3-aes-256-gcm") || (x)!!.equals("2022-blake3-chacha20-poly1305") || (x)!!.equals("aes-128-cfb") || (x)!!.equals("aes-192-cfb") || (x)!!.equals("aes-256-cfb") || (x)!!.equals("camellia-128-cfb") || (x)!!.equals("camellia-192-cfb") || (x)!!.equals("camellia-256-cfb") || (x)!!.equals("aes-128-ctr") || (x)!!.equals("aes-192-ctr") || (x)!!.equals("aes-256-ctr") || (x)!!.equals("camellia-128-ctr") || (x)!!.equals("camellia-192-ctr") || (x)!!.equals("camellia-256-ctr") || (x)!!.equals("chacha20-ietf") || (x)!!.equals("rc4-md5") || (x)!!.equals("none")
        }
        private @JvmStatic fun parseSocksHttp(s: String?, proto: String?): Profile? {
            var u: Profile.UriParts? = splitUri(s)
            if ((u == null)) {
                return null
            }
            if (((u)!!.portPresent && ((((u)!!.port <= 0) || ((u)!!.port > 65535))))) {
                return null
            }
            if (((u)!!.port <= 0)) {
                (u)!!.port = (if ("http".equals(proto)) (if (((s)!!.lowercase(Locale.ROOT))!!.startsWith("https")) 443 else 80) else 1080)
            }
            var p: Profile? = base(proto, s, u)
            if ((p == null)) {
                return null
            }
            var userinfo: String? = pctDecode((u)!!.userinfo)
            if (!((userinfo)!!.isEmpty())) {
                var colon: Int = (userinfo)!!.indexOf(':')
                if ((colon >= 0)) {
                    (p)!!.credential = (userinfo)!!.substring(0, colon)
                    ((p)!!.params)!!.put("pass", (userinfo)!!.substring((colon + 1)))
                } else {
                    var b64: String? = b64DecodeToString((u)!!.userinfo)
                    if (((b64 != null) && (b64)!!.contains(":"))) {
                        var c2: Int = (b64)!!.indexOf(':')
                        (p)!!.credential = (b64)!!.substring(0, c2)
                        ((p)!!.params)!!.put("pass", (b64)!!.substring((c2 + 1)))
                    } else {
                        (p)!!.credential = userinfo
                    }
                }
            }
            if ((("http".equals(proto) && ((((s)!!.lowercase(Locale.ROOT))!!.startsWith("https://") || ((s)!!.lowercase(Locale.ROOT))!!.startsWith("httpsproxy://")))) && ((p)!!.`param`("security"))!!.isEmpty())) {
                ((p)!!.params)!!.put("security", "tls")
            }
            (p)!!.refreshId()
            return p
        }
        private @JvmStatic fun parseWireGuardUri(s: String?): Profile? {
            var u: Profile.UriParts? = splitUri(s)
            var p: Profile? = base("wireguard", s, u)
            if ((p == null)) {
                return null
            }
            (p)!!.credential = pctDecode((u)!!.userinfo)
            if (((p)!!.credential)!!.isEmpty()) {
                (p)!!.credential = (p)!!.paramAny("privateKey", "privatekey", "secretKey")
            }
            normalizeWgParams(p)
            if ((!(validWgKey((p)!!.credential)) || !(validWgKey((p)!!.`param`("publicKey"))))) {
                return null
            }
            (p)!!.refreshId()
            return p
        }
        private @JvmStatic fun parseWireGuardB64(s: String?): Profile? {
            var body: String? = (s)!!.substring("wg://".length)
            var fragment: String? = ""
            var hash: Int = (body)!!.indexOf('#')
            if ((hash >= 0)) {
                fragment = pctDecode((body)!!.substring((hash + 1)))
                body = (body)!!.substring(0, hash)
            }
            var conf: String? = b64DecodeToString((body)!!.trim { it <= ' ' })
            if ((conf == null)) {
                return null
            }
            var p: Profile? = parseWireGuardConf(conf, fragment)
            if ((p != null)) {
                (p)!!.rawLink = s
                (p)!!.refreshId()
            }
            return p
        }
        @JvmStatic fun parseWireGuardConf(conf: String?, nameHint: String?): Profile? {
            if ((conf == null)) {
                return null
            }
            var iface: LinkedHashMap<String?, String?>? = LinkedHashMap<String?, String?>()
            var peers: MutableList<LinkedHashMap<String?, String?>?>? = ArrayList<LinkedHashMap<String?, String?>?>()
            var cur: LinkedHashMap<String?, String?>? = null
            __loop53@ for (rawLine in (java.util.regex.Pattern.compile("\\r?\\n").split((conf)!!))!!) {
                var line: String = (rawLine)!!.trim { it <= ' ' }
                if ((((line)!!.isEmpty() || (line)!!.startsWith("#")) || (line)!!.startsWith(";"))) {
                    continue@__loop53
                }
                if ((line)!!.equals("[Interface]", true)) {
                    cur = iface
                    continue@__loop53
                }
                if ((line)!!.equals("[Peer]", true)) {
                    cur = LinkedHashMap<String?, String?>()
                    (peers)!!.add(cur)
                    continue@__loop53
                }
                var eq: Int = (line)!!.indexOf('=')
                if (((eq < 0) || (cur == null))) {
                    continue@__loop53
                }
                // batch7-4: strip trailing comment; merge duplicate list keys
                var wgK: String = (((line)!!.substring(0, eq))!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT)
                var wgV: String = ((line)!!.substring((eq + 1)))!!.trim { it <= ' ' }
                var wgHash: Int = (wgV)!!.indexOf(" #")
                var wgSemi: Int = (wgV)!!.indexOf(" ;")
                var wgCut: Int = if (wgHash >= 0 && wgSemi >= 0) minOf(wgHash, wgSemi) else maxOf(wgHash, wgSemi)
                if (wgCut >= 0) wgV = ((wgV)!!.substring(0, wgCut))!!.trim { it <= ' ' }
                var wgPrev: String? = (cur)!!.get(wgK)
                if (wgPrev != null && (wgK == "address" || wgK == "allowedips" || wgK == "dns")) {
                    wgV = (wgPrev)!! + "," + (wgV)!!
                }
                (cur)!!.put(wgK, wgV)
            }
            if ((peers)!!.isEmpty()) {
                return null
            }
            var priv: String? = (iface)!!.getOrDefault("privatekey", "")
            var peer: LinkedHashMap<String?, String?>? = (peers)!!.`get`(0)
            var endpoint: String? = (peer)!!.getOrDefault("endpoint", "")
            var u: Profile.UriParts? = (if ((endpoint)!!.isEmpty()) null else splitUri(("wg://x@" + endpoint)))
            if (((((u == null) || ((u)!!.host)!!.isEmpty()) || ((u)!!.port <= 0)) || ((u)!!.port > 65535))) {
                return null
            }
            if (!validHost((u)!!.host)) return null
            var p: Profile? = Profile()
            (p)!!.protocol = "wireguard"
            (p)!!.rawLink = (conf)!!.trim { it <= ' ' }
            (p)!!.address = normalizeHost((u)!!.host)
            (p)!!.port = (u)!!.port
            (p)!!.credential = canonicalWgKey(priv)
            putIf(p, "publicKey", canonicalWgKey((peer)!!.getOrDefault("publickey", "")))
            putIf(p, "presharedKey", canonicalWgKey((peer)!!.getOrDefault("presharedkey", "")))
            putIf(p, "allowedIPs", (peer)!!.getOrDefault("allowedips", ""))
            putIf(p, "keepalive", (peer)!!.getOrDefault("persistentkeepalive", ""))
            putIf(p, "reserved", (peer)!!.getOrDefault("reserved", (iface)!!.getOrDefault("reserved", "")))
            putIf(p, "address", (iface)!!.getOrDefault("address", ""))
            putIf(p, "dns", (iface)!!.getOrDefault("dns", ""))
            putIf(p, "mtu", (iface)!!.getOrDefault("mtu", ""))
            __loop55@ for (e in ((iface)!!.entries)!!) {
                if (((!(((p)!!.params)!!.containsKey(("wg_iface_" + (e)!!.key))) && !("privatekey".equals((e)!!.key))) && !(isUserAllowInsecureKey(("wg_iface_" + (e)!!.key))))) {
                    ((p)!!.params)!!.put(("wg_iface_" + (e)!!.key), (e)!!.value)
                }
            }
            var i____loop56: Int = 1
            __loop56@ while ((i____loop56 < (peers)!!.size)) {
                __loop57@ for (e in (((peers)!!.`get`(i____loop56))!!.entries)!!) {
                    if (isUserAllowInsecureKey(((("wg_peer" + i____loop56) + "_") + (e)!!.key))) {
                        continue@__loop57
                    }
                    ((p)!!.params)!!.put(((("wg_peer" + i____loop56) + "_") + (e)!!.key), (e)!!.value)
                }
                i____loop56++
            }
            normalizeWgParams(p)
            if ((!(validWgKey((p)!!.credential)) || !(validWgKey((p)!!.`param`("publicKey"))))) {
                return null
            }
            (p)!!.name = (if (((nameHint == null) || (sanitizeName(nameHint))!!.isEmpty())) ((("WireGuard " + (p)!!.address) + ":") + (p)!!.port) else sanitizeName(nameHint))
            (p)!!.refreshId()
            return p
        }
        internal @JvmStatic fun normalizeWgParams(p: Profile?) {
            alias(p, "publicKey", "publickey", "pubkey", "peerPublicKey")
            alias(p, "presharedKey", "presharedkey", "preSharedKey", "psk")
            alias(p, "address", "ip", "localAddress", "interfaceAddress")
            alias(p, "allowedIPs", "allowedips", "allowedIps")
            alias(p, "keepalive", "persistentKeepalive", "persistentkeepalive")
            alias(p, "dns", "remoteDNS", "remoteDns")
            if (((p)!!.`param`("address"))!!.isEmpty()) {
                ((p)!!.params)!!.put("address", "10.0.0.2/32")
            }
            if (((p)!!.`param`("allowedIPs"))!!.isEmpty()) {
                ((p)!!.params)!!.put("allowedIPs", "0.0.0.0/0,::/0")
            }
        }
        private @JvmStatic fun alias(p: Profile?, canonical: String?, vararg aliases: String?) {
            if (!(((p)!!.`param`(canonical))!!.isEmpty())) {
                return
            }
            __loop58@ for (a in (aliases)!!) {
                if (!(((p)!!.`param`(a))!!.isEmpty())) {
                    ((p)!!.params)!!.put(canonical, (p)!!.`param`(a))
                    return
                }
            }
        }
        /** wg-quick import: accept a 44-char key whose pad
         *  bits are non-zero and store the canonical spelling;
         *  stored-profile validation stays canonical-strict. */
        internal @JvmStatic fun canonicalWgKey(k: String?): String? {
            var t: String = (k ?: "").trim { it <= ' ' }
            if ((t)!!.length != 44 || !(t)!!.endsWith("=")) return t
            var alpha: String? = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
            var bytes: ByteArray? = ByteArray(32)
            var acc: Int = 0
            var accBits: Int = 0
            var out: Int = 0
            for (i in 0 until 43) {
                var v: Int = (alpha)!!.indexOf((t)!![i])
                if (v < 0) return t
                acc = (acc shl 6) or v
                accBits += 6
                if (accBits >= 8) {
                    accBits -= 8
                    if (out < 32) (bytes)!![out++] = (acc shr accBits).toByte()
                }
            }
            return if (out == 32) B64.encode(bytes) else t
        }
        internal @JvmStatic fun validWgKey(k: String?): Boolean {
            if (((k == null) || (k)!!.isEmpty())) {
                return false
            }
            try {
                var b: ByteArray? = B64.decodeCanonical((k)!!.trim { it <= ' ' })
                return ((b != null) && ((b)!!.size == 32))
            } catch (e: Exception) {
                return false
            }
        }
        internal @JvmStatic fun tacticsSmugglesProxy(tactics: String?): Boolean {
            if (((tactics == null) || ((tactics)!!.trim { it <= ' ' })!!.isEmpty())) {
                return false
            }
            var raw: String? = (tactics)!!.lowercase(Locale.ROOT)
            if (((raw)!!.contains("upstream") || (raw)!!.contains("proxy"))) {
                return true
            }
            try {
                var parsed: Any? = MiniJson.parse((tactics)!!.trim { it <= ' ' })
                return (jsonKeyContains(parsed, "upstream") || jsonKeyContains(parsed, "proxy"))
            } catch (ignored: Exception) {
                return false
            }
        }
        private @JvmStatic fun jsonKeyContains(node: Any?, needle: String?): Boolean {
            if ((node is MutableMap<*, *>)) {
                __loop59@ for (e in ((((node) as MutableMap<*, *>?))!!.entries)!!) {
                    if (((java.lang.String.valueOf((e)!!.key))!!.lowercase(Locale.ROOT))!!.contains((needle)!!)) {
                        return true
                    }
                    if (jsonKeyContains((e)!!.value, needle)) {
                        return true
                    }
                }
            } else if ((node is MutableList<*>)) {
                __loop60@ for (v in (((node) as MutableList<*>?))!!) {
                    if (jsonKeyContains(v, needle)) {
                        return true
                    }
                }
            }
            return false
        }
        internal @JvmStatic fun privateEndpointHost(`value`: String?): Boolean {
            if (((`value` == null) || ((`value`)!!.trim { it <= ' ' })!!.isEmpty())) {
                return false
            }
            var host: String? = XrayConfig.dnsHostOf((`value`)!!.trim { it <= ' ' })
            __loop61@ while ((host)!!.endsWith(".")) {
                host = (host)!!.substring(0, ((host)!!.length - 1))
            }
            if (((((host)!!.equals("localhost") || (host)!!.endsWith(".localhost")) || (host)!!.equals("0.0.0.0")) || (host)!!.equals("::"))) {
                return true
            }
            return Routing.privateLiteralHost(host)
        }
        internal @JvmStatic fun privateEndpointList(`value`: String?): Boolean {
            if (((`value` == null) || ((`value`)!!.trim { it <= ' ' })!!.isEmpty())) {
                return false
            }
            __loop62@ for (part in (java.util.regex.Pattern.compile("[,;]").split((`value`)!!))!!) {
                if (privateEndpointHost((part)!!.trim { it <= ' ' })) {
                    return true
                }
            }
            return false
        }
        internal @JvmStatic fun compareVersion(a: String?, b: String?): Int {
            var pa: Array<String?>? = java.util.regex.Pattern.compile("[^0-9]+").split((a)!!)
            var pb: Array<String?>? = java.util.regex.Pattern.compile("[^0-9]+").split((b)!!)
            var i____loop63: Int = 0
            __loop63@ while ((i____loop63 < Math.max((pa)!!.size, (pb)!!.size))) {
                var sa: String? = (if ((i____loop63 < (pa)!!.size)) ((pa)!![i____loop63])!!.replaceFirst(Regex("^0+(?!\$)"), "") else "0")
                var sb2: String? = (if ((i____loop63 < (pb)!!.size)) ((pb)!![i____loop63])!!.replaceFirst(Regex("^0+(?!\$)"), "") else "0")
                if ((sa)!!.isEmpty()) {
                    sa = "0"
                }
                if ((sb2)!!.isEmpty()) {
                    sb2 = "0"
                }
                if (((sa)!!.length != (sb2)!!.length)) {
                    return java.lang.Integer.compare((sa)!!.length, (sb2)!!.length)
                }
                var cmp: Int = (sa)!!.compareTo((sb2)!!)
                if ((cmp != 0)) {
                    return cmp
                }
                i____loop63++
            }
            return 0
        }
        /** PEM DER for the MITM probe factory (table 1). */
        @JvmStatic fun pemDerPublic(pem: String?,
                label: String?): ByteArray? = pemDer(pem, label)
        /** Colon-hex SHA-256 of DER bytes (table 2): the
         *  AndroidCAStore gate compares fingerprints, never
         *  version-dependent aliases. */
        @JvmStatic fun certFingerprintDer(der: ByteArray?): String {
            if (der == null || der.isEmpty()) return ""
            return try {
                var d = MessageDigest.getInstance("SHA-256")
                    .digest(der)
                d.joinToString(":") {
                    String.format("%02X", it.toInt() and 0xff) }
            } catch (e: Exception) { "" }
        }
        private @JvmStatic fun pemDer(pem: String?, label: String?): ByteArray? {
            if ((pem == null)) {
                return null
            }
            var begin: String? = (("-----BEGIN " + label) + "-----")
            var end: String? = (("-----END " + label) + "-----")
            var i: Int = (pem)!!.indexOf((begin)!!)
            var j: Int = (pem)!!.indexOf((end)!!)
            if ((((i < 0) || (j < 0)) || (j <= i))) {
                return null
            }
            var b64: String? = ((pem)!!.substring((i + (begin)!!.length), j))!!.replace(Regex("[\\s]+"), "")
            return B64.decodeCanonical(b64)
        }
        private @JvmStatic fun parseCert(certPem: String?): java.security.cert.X509Certificate? {
            var der: ByteArray? = pemDer(certPem, "CERTIFICATE")
            if ((der == null)) {
                return null
            }
            try {
                return (((java.security.cert.CertificateFactory.getInstance("X.509"))!!.generateCertificate(java.io.ByteArrayInputStream(der))) as java.security.cert.X509Certificate?)
            } catch (e: Exception) {
                return null
            }
        }
        @JvmStatic fun certFingerprintSha256(certPem: String?): String? {
            var c: java.security.cert.X509Certificate? = parseCert(certPem)
            if ((c == null)) {
                return ""
            }
            try {
                var d: ByteArray? = (MessageDigest.getInstance("SHA-256"))!!.digest((c)!!.getEncoded())
                var sb: StringBuilder? = StringBuilder()
                var i____loop64: Int = 0
                __loop64@ while ((i____loop64 < (d)!!.size)) {
                    if ((i____loop64 > 0)) {
                        (sb)!!.append(':')
                    }
                    (sb)!!.append(java.lang.String.format("%02X", (((d)!![i____loop64]).toInt() and 0xff)))
                    i____loop64++
                }
                return (sb)!!.toString()
            } catch (e: Exception) {
                return ""
            }
        }
        /** Structural MITM: tunnel inbound + exact issue
         *  mycert pair (audit P2), not substring/customKind. */
        @JvmStatic fun isStructuralMitm306(node: Any?): Boolean {
            // QA vc30600: only a real root inbounds[] tunnel
            // entry counts. A remarks/nested map shaped like a
            // tunnel inbound is not MITM, and security, when
            // present, must be tls.
            if (!(node is MutableMap<*, *>)) return false
            var root: MutableMap<*, *>? = ((node) as MutableMap<*, *>)
            var inbounds: Any? = XrayConfig.ciGet(root, "inbounds")
            if (!(inbounds is MutableList<*>)) return false
            for (ib in ((inbounds) as MutableList<Any?>)) {
                if (!(ib is MutableMap<*, *>)) continue
                var m: MutableMap<*, *>? = ((ib) as MutableMap<*, *>)
                if (!"tunnel".equals(java.lang.String.valueOf(
                        XrayConfig.ciGet(m, "protocol")), true)) continue
                var ss: Any? = XrayConfig.ciGet(m, "streamSettings")
                if (!(ss is MutableMap<*, *>)) continue
                var sec: Any? = XrayConfig.ciGet(
                    ((ss) as MutableMap<*, *>), "security")
                if (sec != null && !"tls".equals(
                        java.lang.String.valueOf(sec), true)) continue
                var tls: Any? = XrayConfig.ciGet(
                    ((ss) as MutableMap<*, *>), "tlsSettings")
                var certs: Any? = if (tls is MutableMap<*, *>)
                    XrayConfig.ciGet(((tls) as MutableMap<*, *>),
                        "certificates") else null
                if (!(certs is MutableList<*>)) continue
                for (c in ((certs) as MutableList<Any?>)) {
                    if (!(c is MutableMap<*, *>)) continue
                    var cm: MutableMap<*, *>? = ((c) as MutableMap<*, *>)
                    if ("issue".equals(java.lang.String.valueOf(
                            XrayConfig.ciGet(cm, "usage")), true)
                        && "mycert.crt".equals(java.lang.String
                            .valueOf(XrayConfig.ciGet(cm,
                                "certificateFile")))
                        && "mycert.key".equals(java.lang.String
                            .valueOf(XrayConfig.ciGet(cm, "keyFile")))
                        && XrayConfig.ciGet(cm, "certificate") == null
                        && XrayConfig.ciGet(cm, "key") == null) {
                        return true
                    }
                }
            }
            return false
        }
        @JvmStatic fun profileIsMitm306(p: Profile?): Boolean {
            if (p == null || !"custom".equals((p)!!.protocol)) {
                return false
            }
            return try {
                isStructuralMitm306(MiniJson.parseObject(
                    (p)!!.`param`("rawConfig")))
            } catch (e: Exception) { false }
        }
        @JvmStatic fun mitmCertStatus(certPem: String?, keyPem: String?, nowMs: Long): String? {
            if (((((certPem == null) || ((certPem)!!.trim { it <= ' ' })!!.isEmpty()) || (keyPem == null)) || ((keyPem)!!.trim { it <= ' ' })!!.isEmpty())) {
                return "missing"
            }
            // Extra PEM blocks: app reads first, core may read
            // another; reject ambiguity (QA vc30600).
            if (certPem!!.split("-----BEGIN CERTIFICATE-----").size > 2
                    || keyPem!!.split("-----BEGIN").size > 2) {
                return "cert-parse"
            }
            var c: java.security.cert.X509Certificate? = parseCert(certPem)
            if ((c == null)) {
                return "cert-parse"
            }
            var keyDer: ByteArray? = pemDer(keyPem, "PRIVATE KEY")
            if ((keyDer == null)) {
                return "key-parse"
            }
            var key: java.security.PrivateKey? = null
            try {
                key = (java.security.KeyFactory.getInstance("RSA"))!!.generatePrivate(java.security.spec.PKCS8EncodedKeySpec(keyDer))
            } catch (e: Exception) {
                return "key-parse"
            }
            if ((nowMs > ((c)!!.getNotAfter())!!.getTime())) {
                return "expired"
            }
            if ((nowMs < ((c)!!.getNotBefore())!!.getTime())) {
                return "not-yet-valid"
            }
            if (((c)!!.getBasicConstraints() < 0)) {
                return "not-ca"
            }
            // Same profile CertGen generates (audit P2):
            // pathLen 0, keyCertSign, NameConstraints,
            // issuer==subject, SHA-256+ signature, RSA>=2048
            // with odd exponent >= 65537 (QA vc30600).
            if ((c)!!.getBasicConstraints() != 0) return "ca-pathlen"
            var ku: BooleanArray? = (c)!!.getKeyUsage()
            if (ku == null || ku.size <= 5 || !ku[5]) return "ca-keyusage"
            if ((c)!!.getExtensionValue("2.5.29.30") == null) {
                return "ca-nameconstraints"
            }
            if (!(c)!!.getIssuerX500Principal()
                    .equals((c)!!.getSubjectX500Principal())) {
                return "ca-issuer"
            }
            var sigAlg: String? = ((c)!!.getSigAlgName())!!
                .uppercase(java.util.Locale.ROOT)
            if (!((sigAlg)!!.contains("SHA256")
                    || (sigAlg)!!.contains("SHA384")
                    || (sigAlg)!!.contains("SHA512"))) {
                return "ca-sigalg"
            }
            var pub: java.security.PublicKey? = (c)!!.getPublicKey()
            if (pub is java.security.interfaces.RSAPublicKey
                && ((pub)!!.getModulus()!!.bitLength() < 2048
                    || (pub)!!.getPublicExponent() == null
                    || (pub)!!.getPublicExponent()!!
                        .compareTo(java.math.BigInteger
                            .valueOf(65537L)) < 0
                    || !(pub)!!.getPublicExponent()!!.testBit(0))) {
                return "ca-weak-key"
            }
            try {
                (c)!!.verify((c)!!.getPublicKey())
            } catch (e: Exception) {
                return "bad-signature"
            }
            if (((key is java.security.interfaces.RSAPrivateCrtKey) && ((c)!!.getPublicKey() is java.security.interfaces.RSAPublicKey))) {
                var km: java.math.BigInteger? = (((key) as java.security.interfaces.RSAPrivateCrtKey?))!!.getModulus()
                var cm: java.math.BigInteger? = ((((c)!!.getPublicKey()) as java.security.interfaces.RSAPublicKey?))!!.getModulus()
                if (!((km)!!.equals(cm))) {
                    return "key-mismatch"
                }
            } else {
                return "key-mismatch"
            }
            return "ok"
        }
        @JvmStatic fun validIsoCountry(v: String?): Boolean {
            if (((v == null) || ((v)!!.trim { it <= ' ' })!!.isEmpty())) {
                return true
            }
            var a: String = ((v)!!.trim { it <= ' ' })!!.uppercase(Locale.ROOT)
            if ((((a)!!.equals("AUTO") || (a)!!.equals("ANY")) || (a)!!.equals("*"))) {
                return true
            }
            var c: String = ((v)!!.trim { it <= ' ' })!!.uppercase(Locale.ROOT)
            if ((!((c)!!.matches(Regex("[A-Z]{2}"))) || (c)!!.equals("XX"))) {
                return false
            }
            __loop65@ for (iso in (Locale.getISOCountries())!!) {
                if ((iso)!!.equals(c)) {
                    return true
                }
            }
            return false
        }
        @JvmStatic fun psiphonShapeIssue(protocol: String?, psiphonShape: String?): String? {
            var proto: String = (if ((protocol == null)) "" else (protocol)!!.trim { it <= ' ' }.lowercase(Locale.ROOT))
            var shape: String? = canonicalPsiphonShape(psiphonShape)
            if ("unknown-psiphon-shape".equals(shape)) {
                return "unknown-psiphon-shape"
            }
            if (("reverse".equals(shape) && ((((proto)!!.equals("wg") || (proto)!!.equals("wireguard")) || (proto)!!.equals("gool-classic"))))) {
                return "psiphon-reverse-needs-masque"
            }
            return ""
        }
        @JvmStatic fun isKnownDialMode(v: String?): Boolean {
            if (((v == null) || (v)!!.isEmpty())) {
                return true
            }
            when ((v)!!.lowercase(Locale.ROOT)) {
                "none", "normal", "oob", "ttl", "decoy", "decoy222", "mirage", "snimirage" -> {
                    return true
                }
                else -> {
                    return false
                }
            }
        }
        private @JvmStatic fun parseAether(s: String?): Profile? {
            var u: Profile.UriParts? = splitUri(s)
            if ((u == null)) {
                return null
            }
            var p: Profile? = Profile()
            (p)!!.protocol = "aether"
            (p)!!.rawLink = s
            fillParams(p, (u)!!.query)
            // Link boundary: PattNG gool = WARP-in-WARP.
            if (!((p)!!.`param`("protocol") ?: "").isEmpty()) {
                ((p)!!.params)!!.put("protocol",
                    AetherEditor.protocolFromLink((p)!!.`param`("protocol")))
            }
            // Reference link spellings for the two hops and the
            // Psiphon CDN overrides; the engine reads the
            // outer_hop / psiphon_cdn_* names only. Hops map
            // only for two-hop protocols, and a same-host inner
            // hop is dropped for gool/mim as in the reference.
            var aetherProto: String =
                ((p)!!.`param`("protocol") ?: "")
                    .trim { it <= ' ' }.lowercase(Locale.ROOT)
            if (aetherProto in listOf("gool-classic", "mim", "gool")) {
                var outerVal: String? = (p)!!.`param`("outer")
                if (!outerVal.isNullOrEmpty()
                        && ((p)!!.`param`("outer_hop") ?: "").isEmpty()) {
                    ((p)!!.params)!!.put("outer_hop", outerVal)
                }
                var innerVal: String? = (p)!!.`param`("inner")
                var outerHost: String = (outerVal ?: "")
                    .substringBeforeLast(':').trim('[', ']')
                var innerHost: String = (innerVal ?: "")
                    .substringBeforeLast(':').trim('[', ']')
                var distinctNeeded: Boolean =
                    aetherProto == "gool-classic" || aetherProto == "mim"
                if (!innerVal.isNullOrEmpty()
                        && ((p)!!.`param`("inner_hop") ?: "").isEmpty()
                        && !(distinctNeeded && innerHost.isNotEmpty()
                            && innerHost.equals(outerHost, true))) {
                    ((p)!!.params)!!.put("inner_hop", innerVal)
                }
            }
            for ((linkKey, engineKey) in listOf(
                    "cdn_ips" to "psiphon_cdn_ips",
                    "cdn_sni" to "psiphon_cdn_sni",
                    "cdn_sets" to "psiphon_cdn_sets")) {
                var linkVal: String? = (p)!!.`param`(linkKey)
                if (!linkVal.isNullOrEmpty()
                        && ((p)!!.`param`(engineKey) ?: "").isEmpty()) {
                    ((p)!!.params)!!.put(engineKey, linkVal)
                }
            }
            (p)!!.credential = pctDecode((u)!!.userinfo)
            if (((u)!!.portPresent && ((((u)!!.port <= 0) || ((u)!!.port > 65535))))) {
                return null
            }
            (p)!!.address = (u)!!.host
            (p)!!.port = (if (((u)!!.port > 0)) (u)!!.port else 0)
            if (((p)!!.address)!!.isEmpty()) {
                var endpoint: String? = (p)!!.paramAny("endpoint", "server", "host")
                if (!((endpoint)!!.isEmpty())) {
                    var e: Profile.UriParts? = splitUri(("aether://x@" + endpoint))
                    if ((e != null) && !((e)!!.host)!!.isEmpty()) {
                        if (!validHost((e)!!.host)) return null
                        if (((e)!!.portPresent
                                && (((e)!!.port <= 0)
                                    || ((e)!!.port > 65535)))) {
                            return null
                        }
                        (p)!!.address = (e)!!.host
                        if (((e)!!.port > 0)) {
                            (p)!!.port = (e)!!.port
                        }
                    }
                }
            }
            if (!((p)!!.address)!!.isEmpty()) {
                if (!validHost((p)!!.address)) return null
                (p)!!.address = normalizeHost((p)!!.address)
            }
            (p)!!.name = (if (((u)!!.fragment)!!.isEmpty()) (("Aether " + (p)!!.`param`("protocol", "?")) + ((if (((p)!!.address)!!.isEmpty()) "" else (((" " + (p)!!.address) + ":") + (p)!!.port)))) else (u)!!.fragment)
            (p)!!.refreshId()
            return p
        }
        /**
         * Tor engine link: tor://[name@][host[:port]]?params#name.
         * Address/port are optional display fields only; the
         * engine config lives in params (transport/bridges/
         * exit_country). Bridge lines are secrets: they are
         * masked by redactedLink and never logged.
         */
        private @JvmStatic fun parseTor(s: String?): Profile? {
            var u: Profile.UriParts? = splitUri(s)
            if ((u == null)) {
                return null
            }
            var p: Profile? = Profile()
            (p)!!.protocol = "tor"
            (p)!!.rawLink = s
            fillParams(p, (u)!!.query)
            (p)!!.credential = pctDecode((u)!!.userinfo)
            if (((u)!!.portPresent && ((((u)!!.port <= 0) || ((u)!!.port > 65535))))) {
                return null
            }
            (p)!!.address = (u)!!.host
            (p)!!.port = (if (((u)!!.port > 0)) (u)!!.port else 0)
            if (!((p)!!.address)!!.isEmpty()) {
                if (!validHost((p)!!.address)) return null
                (p)!!.address = normalizeHost((p)!!.address)
            }
            (p)!!.name = (if (((u)!!.fragment)!!.isEmpty())
                "Tor" else (u)!!.fragment)
            (p)!!.refreshId()
            return p
        }
        private @JvmStatic fun parseMasque(s: String?): Profile? {
            var u: Profile.UriParts? = splitUri(s)
            if (((u == null) || ((u)!!.host)!!.isEmpty())) {
                return null
            }
            var p: Profile? = Profile()
            (p)!!.protocol = "masque"
            (p)!!.rawLink = s
            if (((u)!!.portPresent && ((((u)!!.port <= 0) || ((u)!!.port > 65535))))) {
                return null
            }
            if (!validHost((u)!!.host)) return null
            (p)!!.address = normalizeHost((u)!!.host)
            (p)!!.port = (if (((u)!!.port > 0)) (u)!!.port else 443)
            fillParams(p, (u)!!.query)
            // The userinfo of a masque link is the secret key
            // itself; splitting it on ':' corrupts it.
            (p)!!.credential = pctDecode((u)!!.userinfo)
            var masqueAlpn: String = (((p)!!.`param`("alpn") ?: "")
                .trim { it <= ' ' }).lowercase(Locale.ROOT)
            if (masqueAlpn.isEmpty()) {
                ((p)!!.params)!!.put("alpn", "h3")
            } else if (masqueAlpn != "h2" && masqueAlpn != "h3") {
                return null
            } else {
                ((p)!!.params)!!.put("alpn", masqueAlpn)
            }
            (p)!!.name = (if (((u)!!.fragment)!!.isEmpty()) ((("MASQUE " + (p)!!.address) + ":") + (p)!!.port) else (u)!!.fragment)
            (p)!!.refreshId()
            return p
        }
        internal @JvmStatic fun isSecretKey(k: String?): Boolean {
            var x: String? = (k)!!.lowercase(Locale.ROOT)
            return (((((((x)!!.contains("key") || (x)!!.contains("pass")) || (x)!!.contains("secret")) || (x)!!.contains("token")) || (x)!!.contains("auth")) || (x)!!.contains("credential")) || (x)!!.equals("psk"))
        }
        internal @JvmStatic fun pctEncode(s: String?): String? {
            var sb: StringBuilder? = StringBuilder()
            __loop66@ for (b in ((s)!!.toByteArray(StandardCharsets.UTF_8))!!) {
                var c: Int = ((b).toInt() and 0xff)
                if (((((((((c >= ('A').toInt()) && (c <= ('Z').toInt())) || ((c >= ('a').toInt()) && (c <= ('z').toInt()))) || ((c >= ('0').toInt()) && (c <= ('9').toInt()))) || (c == ('-').toInt())) || (c == ('.').toInt())) || (c == ('_').toInt())) || (c == ('~').toInt()))) {
                    (sb)!!.append((c).toChar())
                } else {
                    (sb)!!.append(java.lang.String.format("%%%02X", c))
                }
            }
            return (sb)!!.toString()
        }
        const val MAX_PARSE_PROFILES: Int = 2000
        const val MAX_IMPORT_CHARS: Int = ((4 * 1024) * 1024)
        @JvmStatic fun parseImport(text: String?): MutableList<Profile?>? {
            return (parseImportResult(text))!!.profiles
        }
        private val importDepth309 = ThreadLocal.withInitial { 0 }
        @JvmStatic fun parseImportResult(text: String?): Profile.ImportResult? {
            var res: Profile.ImportResult? = Profile.ImportResult()
            if ((importDepth309.get() ?: 0) >= 4) { (res)!!.truncated = true; return res }
            importDepth309.set((importDepth309.get() ?: 0) + 1)
            try { return parseImportResultInner309(text, res) }
            finally { importDepth309.set((importDepth309.get() ?: 1) - 1) }
        }
        private fun parseImportResultInner309(text: String?, resIn: Profile.ImportResult?): Profile.ImportResult? {
            var res: Profile.ImportResult? = resIn
            var `out`: MutableList<Profile?>? = (res)!!.profiles
            if ((text == null)) {
                return res
            }
            var oversize: Boolean = ((text)!!.length > MAX_IMPORT_CHARS)
            var raw: String? = text
            if (oversize) {
                var cut: Int = (raw)!!.lastIndexOf('\n', MAX_IMPORT_CHARS)
                raw = (raw)!!.substring(0, (if ((cut > 0)) cut else MAX_IMPORT_CHARS))
                (res)!!.truncated = true
            }
            var t: String = ((raw)!!.replace("﻿", ""))!!.trim { it <= ' ' }
            if (((t)!!.startsWith("{") || (t)!!.startsWith("["))) {
                if ((t)!!.startsWith("[")) {
                    try {
                        var arr: Any? = MiniJson.parse(t)
                        if ((arr is MutableList<*>)) {
                            var anyString: Boolean = false
                            __loop67@ for (o in (((arr) as MutableList<*>?))!!) {
                                if ((o is String)) {
                                    anyString = true
                                    var one: Profile.ImportResult? = parseImportResult(((o) as String?))
                                    __loop68@ for (q in ((one)!!.profiles)!!) {
                                        if (((`out`)!!.size >= MAX_PARSE_PROFILES)) {
                                            (res)!!.truncated = true
                                            break@__loop68
                                        }
                                        (`out`)!!.add(q)
                                    }
                                    if ((one)!!.truncated) {
                                        (res)!!.truncated = true
                                    }
                                    (res)!!.rejected += (one)!!.rejected
                                    (res)!!.invalid += (one)!!.invalid
                                }
                            }
                            if (anyString) {
                                // Mixed array (qa v3.02): link
                                // strings AND config objects in
                                // one array; neither side may
                                // swallow the other.
                                var jrMixed: Profile.ImportReport? =
                                    parseJsonImportReport(t)
                                (res)!!.rejected += ((jrMixed)!!.rejectedDangerous + (jrMixed)!!.rejectedUnsupported) + (jrMixed)!!.rejectedInvalid
                                __loop68b@ for (q in ((jrMixed)!!.profiles)!!) {
                                    if (((`out`)!!.size >= MAX_PARSE_PROFILES)) {
                                        (res)!!.truncated = true
                                        break@__loop68b
                                    }
                                    var dupMixed: Boolean = false
                                    for (have in (`out`)!!) {
                                        if (((have)!!.id)!!.equals((q)!!.id)) {
                                            dupMixed = true; break
                                        }
                                    }
                                    if (!dupMixed) (`out`)!!.add(q)
                                }
                                if (!((`out`)!!.isEmpty())) return res
                            }
                        }
                    } catch (ignored: Exception) {
                    }
                }
                var jr: Profile.ImportReport? = parseJsonImportReport(t)
                if (!(((jr)!!.profiles)!!.isEmpty())) {
                    (`out`)!!.addAll(((jr)!!.profiles)!!)
                    (res)!!.rejected = ((jr)!!.rejectedDangerous + (jr)!!.rejectedUnsupported) + (jr)!!.rejectedInvalid
                    if (((jr)!!.profiles)!!.size >= MAX_PARSE_PROFILES) {
                        (res)!!.truncated = true
                    }
                    return res
                }
                try {
                    var parsed: Any? = MiniJson.parse(t)
                    if ((parsed is MutableMap<*, *>)) {
                        var rec: MutableMap<String?, Any?>? = ((parsed) as MutableMap<String?, Any?>?)
                        if (((rec)!!.containsKey("protocol") && ((rec)!!.`get`("params") is MutableMap<*, *>))) {
                            var one: Profile? = StoreData.profileFromMap(rec)
                            if ((one != null)) {
                                // Finding 39: a shared/imported
                                // single record is not a trusted
                                // backup restore: transient scan
                                // consent and local chain id
                                // references must not ride along.
                                var stripped: Boolean = (one)!!.stripUserAllowInsecure()
                                stripped = (stripped or (one)!!.stripUserDnsOutside())
                                stripped = (stripped or (one)!!.stripScanFresh())
                                if (((one)!!.params)!!.remove(
                                        "chainMemberIds") != null) {
                                    stripped = true
                                    ((one)!!.params)!!.put(
                                        "chainMembersMissing", "1")
                                }
                                if (stripped) {
                                    (one)!!.refreshId()
                                }
                                (`out`)!!.add(one)
                                return res
                            }
                        }
                    }
                } catch (ignored: Exception) {
                }
                // batch9-40: NDJSON, one JSON object per line
                for (line40 in (t)!!.split("\n")) {
                    var lt40: String = (line40)!!.trim { it <= ' ' }
                    if (((lt40)!!.startsWith("{") && (lt40)!!.endsWith("}"))) {
                        var jr40: Profile.ImportReport? = parseJsonImportReport(lt40)
                        (res)!!.rejected += ((jr40)!!.rejectedDangerous + (jr40)!!.rejectedUnsupported) + (jr40)!!.rejectedInvalid
                        for (q40 in ((jr40)!!.profiles)!!) {
                            if ((`out`)!!.size < MAX_PARSE_PROFILES) (`out`)!!.add(q40)
                        }
                    }
                }
                if (!((`out`)!!.isEmpty())) return res
            }
            if ((((t)!!.lowercase(Locale.ROOT))!!.contains("[interface]") && ((t)!!.lowercase(Locale.ROOT))!!.contains("[peer]"))) {
                var p: Profile? = parseWireGuardConf(t, "")
                if ((p != null)) {
                    if ((p)!!.stripUserDnsOutside()) {
                        (p)!!.refreshId()
                    }
                    (`out`)!!.add(p)
                }
                var manyWg: Profile.ImportResult? = parseManyResult(t)
                __loop69@ for (q in ((manyWg)!!.profiles)!!) {
                    var dup: Boolean = false
                    __loop70@ for (have in (`out`)!!) {
                        if (((have)!!.id)!!.equals((q)!!.id)) {
                            dup = true
                            break@__loop70
                        }
                    }
                    if (!(dup)) {
                        (`out`)!!.add(q)
                    }
                }
                if ((manyWg)!!.truncated) {
                    (res)!!.truncated = true
                }
                (res)!!.rejected += (manyWg)!!.rejected
                (res)!!.invalid += (manyWg)!!.invalid
                return res
            }
            // YAML proxy lists are not imported (vc32700): mark
            // truncated so a subscription refresh in that format
            // keeps existing profiles instead of deleting them.
            if ((t)!!.contains("proxies:") || (t)!!.contains("proxy-providers:")) {
                (res)!!.truncated = true
                (res)!!.invalid++
            }
            var many: Profile.ImportResult? = parseManyResult(t)
            if ((res)!!.truncated) {
                (many)!!.truncated = true
            }
            (many)!!.invalid += (res)!!.invalid
            (many)!!.rejected += (res)!!.rejected
            // batch9-45: mixed plain links + base64 blob
            for (tok45 in (t)!!.split(Regex("\\s+"))) {
                if ((tok45)!!.length >= 24 && !(tok45)!!.contains("://")) {
                    var dec45: String? = b64DecodeToString(tok45)
                    if (dec45 != null && (dec45)!!.contains("://")) {
                        var sub45: Profile.ImportResult? = parseManyResult(dec45)
                        for (q45 in ((sub45)!!.profiles)!!) {
                            var dup45: Boolean = false
                            for (have45 in ((many)!!.profiles)!!) {
                                if (((have45)!!.id)!!.equals((q45)!!.id)) dup45 = true
                            }
                            if (!dup45 && ((many)!!.profiles)!!.size < MAX_PARSE_PROFILES) {
                                ((many)!!.profiles)!!.add(q45)
                            }
                        }
                    }
                }
            }
            if (!(((many)!!.profiles)!!.isEmpty())) {
                return many
            }
            if ((oversize && (t)!!.startsWith("["))) {
                var salvaged: Profile.ImportResult? = parseManyResult(((((t)!!.replace('"', ' '))!!.replace(',', ' '))!!.replace('[', ' '))!!.replace(']', ' '))
                (salvaged)!!.truncated = true
                if (!(((salvaged)!!.profiles)!!.isEmpty())) {
                    return salvaged
                }
                (res)!!.truncated = true
                return res
            }
            var decoded: String? = decodeSubscription(t)
            if (!((decoded)!!.equals(t))) {
                var dec: Profile.ImportResult? = parseImportResult(decoded)
                if ((res)!!.truncated) {
                    (dec)!!.truncated = true
                }
                (dec)!!.rejected += (res)!!.rejected
                (dec)!!.invalid += (res)!!.invalid
                return dec
            }
            return many
        }
        private @JvmStatic fun isDangerousOutbound(type: String?): Boolean {
            when (type) {
                "direct", "block", "dns", "freedom", "blackhole", "loopback", "selector", "urltest" -> {
                    return true
                }
                else -> {
                    return false
                }
            }
        }
        private @JvmStatic fun isKnownOutbound(type: String?): Boolean {
            when (type) {
                "vless", "vmess", "trojan", "shadowsocks", "socks", "http", "hysteria2", "hysteria", "wireguard", "masque" -> {
                    return true
                }
                else -> {
                    return false
                }
            }
        }
        private @JvmStatic fun isTypedFullConfig(cfg: MutableMap<String?, Any?>?): Boolean {
            if (((cfg)!!.containsKey("endpoints") || (cfg)!!.containsKey("route"))) {
                return true
            }
            var typed: Boolean = false
            __loop87@ for (key in arrayOf("outbounds", "inbounds")) {
                var items: MutableList<Any?>? = asList((cfg)!!.`get`(key))
                if ((items == null)) {
                    continue@__loop87
                }
                __loop88@ for (o in (items)!!) {
                    var m: MutableMap<String?, Any?>? = asMap(o)
                    if ((m == null)) {
                        continue@__loop88
                    }
                    if ((m)!!.containsKey("protocol")) {
                        return false
                    }
                    if ((m)!!.containsKey("type")) {
                        typed = true
                    }
                }
            }
            return typed
        }
        @JvmStatic fun parseJsonImportReport(text: String?): Profile.ImportReport? {
            var text = text
            var report: Profile.ImportReport? = Profile.ImportReport()
            if (((text != null) && ((text)!!.length > MAX_IMPORT_CHARS))) {
                return report
            }
            if ((text != null)) {
                text = (text)!!.replace("﻿", "")
            }
            var parsed: Any? = null
            try {
                parsed = MiniJson.parse(text)
            } catch (e: Exception) {
                return report
            }
            // Single raw outbound JSON (PattNG custom
            // outbound): validated, stored as customoutbound.
            if ((parsed is MutableMap<*, *>)
                    && ((parsed as MutableMap<String?, Any?>))
                        .containsKey("protocol")
                    && !((parsed as MutableMap<String?, Any?>))
                        .containsKey("outbounds")
                    && !((parsed as MutableMap<String?, Any?>))
                        .containsKey("params")) {
                try {
                    var rawOb: String? = MiniJson.stringify(
                        parsed as MutableMap<String?, Any?>)
                    validatedOutboundJson(rawOb)
                    var cpOb: Profile? = Profile()
                    (cpOb)!!.protocol = "customoutbound"
                    var tagOb: String? = MiniJson.str(
                        parsed as MutableMap<String?, Any?>,
                        "tag", "")
                    (cpOb)!!.name = if ((sanitizeName(tagOb) ?: "")
                            .isEmpty()) "Custom outbound"
                        else sanitizeName(tagOb)
                    ((cpOb)!!.params)!!.put("customOutbound", rawOb)
                    (cpOb)!!.refreshId()
                    ((report)!!.profiles)!!.add(cpOb)
                    return report
                } catch (e: Exception) {
                    (report)!!.rejectedInvalid++
                    return report
                }
            }
            var fullConfigs: MutableList<MutableMap<String?, Any?>?>? = ArrayList<MutableMap<String?, Any?>?>()
            if (((((parsed is MutableMap<*, *>) && (((parsed) as MutableMap<*, *>?))!!.containsKey("inbounds")) && (((parsed) as MutableMap<*, *>?))!!.containsKey("outbounds")) && !(isTypedFullConfig(((parsed) as MutableMap<String?, Any?>?))))) {
                (fullConfigs)!!.add(((parsed) as MutableMap<String?, Any?>?))
            } else if ((parsed is MutableList<*>)) {
                __loop89@ for (o in (((parsed) as MutableList<Any?>?))!!) {
                    if (((((o is MutableMap<*, *>) && (((o) as MutableMap<*, *>?))!!.containsKey("inbounds")) && (((o) as MutableMap<*, *>?))!!.containsKey("outbounds")) && !(isTypedFullConfig(((o) as MutableMap<String?, Any?>?))))) {
                        if (((fullConfigs)!!.size >= MAX_PARSE_PROFILES)) {
                            (report)!!.rejectedInvalid++
                            continue@__loop89
                        }
                        (fullConfigs)!!.add(((o) as MutableMap<String?, Any?>?))
                    }
                }
            }
            if (!((fullConfigs)!!.isEmpty())) {
                __loop90@ for (cfg in (fullConfigs)!!) {
                    if ((((report)!!.profiles)!!.size >= MAX_PARSE_PROFILES)) {
                        (report)!!.rejectedInvalid++
                        continue@__loop90
                    }
                    var cp: Profile? = Profile()
                    (cp)!!.protocol = "custom"
                    var nm: String? = MiniJson.str(cfg, "remarks", "")
                    if ((nm)!!.isEmpty()) {
                        nm = MiniJson.str(cfg, "name", "")
                    }
                    (cp)!!.name = (if ((sanitizeName(nm))!!.isEmpty()) "Custom config" else sanitizeName(nm))
                    (cp)!!.address = ""
                    (cp)!!.port = 0
                    (cfg)!!.remove("__Credits__")
                    var raw: String? = MiniJson.stringify(cfg)
                    if (((raw)!!.length > 1048576)) {
                        (report)!!.rejectedInvalid++
                        continue@__loop90
                    }
                    ((cp)!!.params)!!.put("rawConfig", raw)
                    var lowerName: String? = ((cp)!!.name)!!.lowercase(Locale.ROOT)
                    if (isStructuralMitm306(cfg)) {
                        ((cp)!!.params)!!.put("customKind", "mitm")
                    } else if (((raw)!!.contains("10808") && (((((lowerName)!!.contains("serverless") || ((raw)!!.lowercase(Locale.ROOT))!!.contains("dialmode")) || ((raw)!!.lowercase(Locale.ROOT))!!.contains("finalmask")) || (raw)!!.contains("\"fragment\""))))) {
                        ((cp)!!.params)!!.put("customKind", "serverless")
                    }
                    __loop91@ for (variant in arrayOf("fragA", "fragB", "oob")) {
                        if ((lowerName)!!.contains(((variant)!!.lowercase(Locale.ROOT))!!)) {
                            ((cp)!!.params)!!.put("customVariant", variant)
                            break@__loop91
                        }
                    }
                    var ver: Any? = (cfg)!!.`get`("version")
                    if ((ver is MutableMap<*, *>)) {
                        var min: String? = MiniJson.str(((ver) as MutableMap<String?, Any?>?), "min", "")
                        if (!((min)!!.isEmpty())) {
                            ((cp)!!.params)!!.put("coreMinVersion", min)
                        }
                    }
                    (cp)!!.rawLink = ""
                    (cp)!!.stripUserAllowInsecure()
                    (cp)!!.stripUserDnsOutside()
                    (cp)!!.refreshId()
                    ((report)!!.profiles)!!.add(cp)
                }
                if ((parsed is MutableList<*>)) {
                    var rest: MutableList<Any?>? = ArrayList<Any?>()
                    for (o in (((parsed) as MutableList<Any?>?))!!) {
                        var isFull: Boolean = (((o is MutableMap<*, *>)
                                && (((o) as MutableMap<*, *>?))!!.containsKey("inbounds"))
                                && (((o) as MutableMap<*, *>?))!!.containsKey("outbounds"))
                                && !(isTypedFullConfig(((o) as MutableMap<String?, Any?>?)))
                        if (!(isFull)) {
                            (rest)!!.add(o)
                        }
                    }
                    if (!((rest)!!.isEmpty())) {
                        // batch7-12: mixed array rest counted
                        // (via the sub-report counts below, not
                        // double-counted here).
                        var sub: Profile.ImportReport? = parseJsonImportReport(MiniJson.stringify(rest))
                        for (pr in ((sub)!!.profiles)!!) {
                            if ((((report)!!.profiles)!!.size >= MAX_PARSE_PROFILES)) {
                                (report)!!.rejectedInvalid++
                            } else {
                                ((report)!!.profiles)!!.add(pr)
                            }
                        }
                        (report)!!.rejectedDangerous += (sub)!!.rejectedDangerous
                        (report)!!.rejectedUnsupported += (sub)!!.rejectedUnsupported
                        (report)!!.rejectedInvalid += (sub)!!.rejectedInvalid
                        (report)!!.rejectedTypes!!.addAll(((sub)!!.rejectedTypes)!!)
                    }
                }
                return report
            }
            var outbounds: MutableList<MutableMap<String?, Any?>?>? = ArrayList<MutableMap<String?, Any?>?>()
            if ((parsed is MutableList<*>)) {
                __loop92@ for (o in (((parsed) as MutableList<Any?>?))!!) {
                    if ((o is MutableMap<*, *>)) {
                        (outbounds)!!.add(((o) as MutableMap<String?, Any?>?))
                    } else {
                        (report)!!.rejectedInvalid++
                    }
                }
            } else if ((parsed is MutableMap<*, *>)) {
                var root: MutableMap<String?, Any?>? = ((parsed) as MutableMap<String?, Any?>?)
                var obs: Any? = (root)!!.`get`("outbounds")
                if ((obs is MutableList<*>)) {
                    __loop93@ for (o in (((obs) as MutableList<Any?>?))!!) {
                        if ((o is MutableMap<*, *>)) {
                            (outbounds)!!.add(((o) as MutableMap<String?, Any?>?))
                        } else {
                            (report)!!.rejectedInvalid++
                        }
                    }
                }
                var endpoints: Any? = (root)!!.`get`("endpoints")
                if ((endpoints is MutableList<*>)) {
                    __loop94@ for (o in (((endpoints) as MutableList<Any?>?))!!) {
                        if ((o is MutableMap<*, *>)) {
                            (outbounds)!!.add(((o) as MutableMap<String?, Any?>?))
                        } else {
                            (report)!!.rejectedInvalid++
                        }
                    }
                }
                // batch9-39: SIP008 servers list
                var sip008: Any? = (root)!!.`get`("servers")
                if ((sip008 is MutableList<*>)) {
                    for (o39 in (((sip008) as MutableList<Any?>?))!!) {
                        if ((o39 is MutableMap<*, *>)) {
                            var sv39: MutableMap<String?, Any?>? = ((o39) as MutableMap<String?, Any?>?)
                            var sp39: Profile? = jsonBase("shadowsocks", sv39, MiniJson.str(sv39, "server", ""), MiniJson.lng(sv39, "server_port", (0).toLong()), MiniJson.str(sv39, "remarks", ""))
                            if ((sp39 == null) || ((MiniJson.str(sv39, "password", ""))!!.isEmpty()) || !(isSsMethod(MiniJson.str(sv39, "method", "")))) {
                                (report)!!.rejectedInvalid++
                            } else {
                                (sp39)!!.credential = MiniJson.str(sv39, "password", "")
                                putIf(sp39, "method", MiniJson.str(sv39, "method", ""))
                                putIf(sp39, "plugin", MiniJson.str(sv39, "plugin", ""))
                                putIf(sp39, "plugin-opts", MiniJson.str(sv39, "plugin_opts", ""))
                                normalizeSsPlugin(sp39)
                                (sp39)!!.refreshId()
                                if ((((report)!!.profiles)!!.size >= MAX_PARSE_PROFILES)) {
                                    (report)!!.rejectedInvalid++
                                } else {
                                    ((report)!!.profiles)!!.add(sp39)
                                }
                            }
                        } else {
                            (report)!!.rejectedInvalid++
                        }
                    }
                }
                if (((outbounds)!!.isEmpty() && (((root)!!.containsKey("type") || (root)!!.containsKey("protocol"))))) {
                    (outbounds)!!.add(root)
                }
            }
            if (((outbounds)!!.size > 10000)) {
                (report)!!.rejectedInvalid = ((report)!!.rejectedInvalid + ((outbounds)!!.size - 10000))
                outbounds = ArrayList<MutableMap<String?, Any?>?>((outbounds)!!.subList(0, 10000))
            }
            var byTag: MutableMap<String?, MutableMap<String?, Any?>?>? = LinkedHashMap<String?, MutableMap<String?, Any?>?>()
            __loop95@ for (m in (outbounds)!!) {
                var tag: String? = MiniJson.str(m, "tag", "")
                if (!((tag)!!.isEmpty())) {
                    (byTag)!!.put(tag, m)
                }
            }
            var detourTags: MutableSet<String?>? = java.util.HashSet<String?>()
            __loop96@ for (m in (outbounds)!!) {
                var detour: String? = MiniJson.str(m, "detour", "")
                if (!((detour)!!.isEmpty())) {
                    (detourTags)!!.add(detour)
                }
                var stream: MutableMap<String?, Any?>? = asMap((m)!!.`get`("streamSettings"))
                if ((stream != null)) {
                    var sockopt: MutableMap<String?, Any?>? = asMap((stream)!!.`get`("sockopt"))
                    if ((sockopt != null)) {
                        var dialer: String? = MiniJson.str(sockopt, "dialerProxy", "")
                        if (!((dialer)!!.isEmpty())) {
                            (detourTags)!!.add(dialer)
                        }
                    }
                }
            }
            var detourCycle: MutableSet<String?>? = java.util.HashSet<String?>()
            __loop97@ for (m in (outbounds)!!) {
                var seen: MutableSet<String?>? = java.util.HashSet<String?>()
                var curTag: String? = MiniJson.str(m, "tag", "")
                __loop98@ while ((!((curTag)!!.isEmpty()) && (seen)!!.add(curTag))) {
                    var cur: MutableMap<String?, Any?>? = (byTag)!!.`get`(curTag)
                    if ((cur == null)) {
                        break@__loop98
                    }
                    curTag = MiniJson.str(cur, "detour", "")
                }
                if ((!((curTag)!!.isEmpty()) && (seen)!!.contains((curTag)!!))) {
                    (detourCycle)!!.addAll((seen)!!)
                }
            }
            __loop99@ for (m in (outbounds)!!) {
                if ((((report)!!.profiles)!!.size >= MAX_PARSE_PROFILES)) {
                    (report)!!.rejectedInvalid++
                    continue@__loop99
                }
                var type: String? = (if ((m)!!.containsKey("type")) (MiniJson.str(m, "type", ""))!!.lowercase(Locale.ROOT) else (MiniJson.str(m, "protocol", ""))!!.lowercase(Locale.ROOT))
                var tag: String? = MiniJson.str(m, "tag", "")
                if ((((detourTags)!!.contains((tag)!!) && !((tag)!!.isEmpty())) && !((detourCycle)!!.contains((tag)!!)))) {
                    continue@__loop99
                }
                if ((m)!!.containsKey("type")) {
                    // Typed-outbound JSON import removed (vc32700):
                    // every typed outbound is rejected unsupported.
                    // Xray JSON (protocol key) below is unaffected,
                    // so Serverless/MITM full configs still import.
                    if (isDangerousOutbound(type)) {
                        (report)!!.rejectedDangerous++
                    } else {
                        (report)!!.rejectedUnsupported++
                    }
                    if ((((report)!!.rejectedTypes)!!.size < 100)) {
                        ((report)!!.rejectedTypes)!!.add((if ((type)!!.isEmpty()) "?" else type))
                    }
                    continue@__loop99
                }
                if (isDangerousOutbound(type)) {
                    (report)!!.rejectedDangerous++
                    if ((((report)!!.rejectedTypes)!!.size < 100)) {
                        ((report)!!.rejectedTypes)!!.add(type)
                    }
                    continue@__loop99
                }
                if ((!(isKnownOutbound(type)) || ("hysteria".equals(type) && (m)!!.containsKey("type")))) {
                    (report)!!.rejectedUnsupported++
                    if ((((report)!!.rejectedTypes)!!.size < 100)) {
                        ((report)!!.rejectedTypes)!!.add((if ((type)!!.isEmpty()) "?" else type))
                    }
                    continue@__loop99
                }
                var p: Profile? = fromXrayOutbound(m, byTag)
                if ((p == null)) {
                    (report)!!.rejectedInvalid++
                    if ((((report)!!.rejectedTypes)!!.size < 100)) {
                        ((report)!!.rejectedTypes)!!.add(type)
                    }
                } else {
                    var stripped: Boolean = (p)!!.stripUserAllowInsecure()
                    stripped = (stripped or (p)!!.stripUserDnsOutside())
                    if (stripped) {
                        (p)!!.refreshId()
                    }
                    ((report)!!.profiles)!!.add(p)
                }
            }
            return report
        }
        @JvmStatic fun parseJsonImport(text: String?): MutableList<Profile?>? {
            return (parseJsonImportReport(text))!!.profiles
        }
        private val DETOUR_DEPTH: ThreadLocal<Int?>? = ThreadLocal.withInitial({ 0 })
        private @JvmStatic fun putDetourParams(p: Profile?, hop: MutableMap<String?, Any?>?, byTag: MutableMap<String?, MutableMap<String?, Any?>?>?) {
            if ((p == null)) {
                return
            }
            if (((hop == null) || (((DETOUR_DEPTH)!!.`get`())!! >= 8))) {
                ((p)!!.params)!!.put("detour_broken", "1")
                (p)!!.refreshId()
                return
            }
            (DETOUR_DEPTH)!!.`set`((((DETOUR_DEPTH)!!.`get`())!! + 1))
            try {
                putDetourParamsInner(p, hop, byTag)
            } finally {
                (DETOUR_DEPTH)!!.`set`((((DETOUR_DEPTH)!!.`get`())!! - 1))
            }
        }
        private @JvmStatic fun putDetourParamsInner(p: Profile?, hop: MutableMap<String?, Any?>?, byTag: MutableMap<String?, MutableMap<String?, Any?>?>?) {
            var hp: Profile? = if ((hop)!!.containsKey("type")) null else fromXrayOutbound(hop, byTag)
            var hopOk: Boolean = ((hp != null) && ((((hp)!!.isConnectable() || "unsupported:insecure".equals((hp)!!.connectability())) || "unsupported:insecure-pin-required".equals((hp)!!.connectability())) || "unsupported:hy2-pin-required".equals((hp)!!.connectability())))
            // Nested detour chain is folded recursively (v3.04
            // audit); only a broken nested chain fails closed.
            if ((!(hopOk) || !(((hp)!!.`param`("detour_broken"))!!.isEmpty()))) {
                ((p)!!.params)!!.put("detour_broken", "1")
                (p)!!.refreshId()
                return
            }
            foldDetourProfile(p, hp)
        }
        internal @JvmStatic fun foldDetourProfile(p: Profile?, hp: Profile?) {
            var hopOk: Boolean = ((hp != null) && ((((hp)!!.isConnectable() || "unsupported:insecure".equals((hp)!!.connectability())) || "unsupported:insecure-pin-required".equals((hp)!!.connectability())) || "unsupported:hy2-pin-required".equals((hp)!!.connectability())))
            // Multi-hop chain folds as nested detour_param_detour_*
            // (v3.04 audit); cycle/depth>8 (incl. this hop) or a
            // broken nested chain fails closed as detour_broken.
            var chainOk: Boolean = true
            if (hp != null && !(((hp)!!.`param`("detour_protocol"))!!.trim { it <= ' ' }.isEmpty())) {
                try {
                    if (((hp)!!.detourChainProfiles())!!.size > 7) chainOk = false
                } catch (e: Exception) {
                    chainOk = false
                }
            }
            if ((!(hopOk) || !(chainOk) || !(((hp)!!.`param`("detour_broken"))!!.isEmpty()))) {
                ((p)!!.params)!!.put("detour_broken", "1")
                (p)!!.refreshId()
                return
            }
            when ((hp)!!.protocol) {
                "vless", "vmess", "trojan", "shadowsocks", "socks", "http", "hysteria2", "wireguard", "masque" -> {
                }
                else -> {
                    ((p)!!.params)!!.put("detour_broken", "1")
                    (p)!!.refreshId()
                    return
                }
            }
            ((p)!!.params)!!.put("detour_protocol", (hp)!!.protocol)
            ((p)!!.params)!!.put("detour_address", (hp)!!.address)
            ((p)!!.params)!!.put("detour_port", java.lang.String.valueOf((hp)!!.port))
            ((p)!!.params)!!.put("detour_credential", (hp)!!.credential)
            __loop100@ for (e in (((hp)!!.params)!!.entries)!!) {
                if (((e)!!.key)!!.startsWith("clash_")) {
                    continue@__loop100
                }
                ((p)!!.params)!!.put(("detour_param_" + (e)!!.key), (e)!!.value)
            }
            (p)!!.refreshId()
        }
        private @JvmStatic fun asMap(o: Any?): MutableMap<String?, Any?>? {
            return (if ((o is MutableMap<*, *>)) ((o) as MutableMap<String?, Any?>?) else null)
        }
        private @JvmStatic fun asList(o: Any?): MutableList<Any?>? {
            return (if ((o is MutableList<*>)) ((o) as MutableList<Any?>?) else null)
        }
        private @JvmStatic fun jsonBase(proto: String?, m: MutableMap<String?, Any?>?, server: String?, port: Long, name: String?): Profile? {
            if (((((server == null) || (server)!!.isEmpty()) || (port <= (0).toLong())) || (port > (65535).toLong()))) {
                return null
            }
            var canonServer: String? = canonicalHost(
                (server)!!.trim { it <= ' ' })
            if (canonServer == null) return null
            var p: Profile? = Profile()
            (p)!!.protocol = proto
            (p)!!.address = canonServer
            (p)!!.port = (port).toInt()
            (p)!!.name = (if (((name == null) || (sanitizeName(name))!!.isEmpty())) ((((proto + " ") + server) + ":") + port) else sanitizeName(name))
            (p)!!.rawLink = ""
            return p
        }
        /** False = a TLS field this app cannot represent (file
             *  refs, ECH config_path, Reality handshake to another
             *  endpoint): reject explicitly, never drop silently
             *  (v3.03 audit). */
        private @JvmStatic fun joinList(items: MutableList<Any?>?): String? {
            var sb: StringBuilder? = StringBuilder()
            __loop102@ for (a in (items)!!) {
                if (((sb)!!.length > 0)) {
                    (sb)!!.append(',')
                }
                (sb)!!.append(java.lang.String.valueOf(a))
            }
            return (sb)!!.toString()
        }
        /** All transport headers (v3.03 audit): Host becomes the
             *  host param, every other header is preserved as
             *  ws_header_* which the builders emit. Values may be
             *  strings or string lists (first wins for Host). */
        // batch7-9: keep other transport headers (ws/http/
        // httpupgrade), Host mapped to the host param.
        private @JvmStatic fun putHeaderParams(p: Profile?, headers: MutableMap<String?, Any?>?) {
            if ((headers == null)) return
            for (e in ((headers)!!.entries)!!) {
                var hn: String = ((e)!!.key)!!.trim { it <= ' ' }
                if (!((hn)!!.matches(Regex("[A-Za-z0-9-]+")))) {
                    ((p)!!.params)!!.put("importIncomplete", "header")
                    continue
                }
                var hv: String? = ""
                if (((e)!!.value is MutableList<*>)) {
                    var hl: MutableList<Any?>? = asList((e)!!.value)
                    if (((hl != null) && (hl)!!.size > 1)) {
                        ((p)!!.params)!!.put("importIncomplete", "header-multi")
                    }
                    if (((hl != null) && !((hl)!!.isEmpty()))) {
                        hv = java.lang.String.valueOf((hl)!!.`get`(0))
                    }
                } else if (((e)!!.value != null)) {
                    hv = java.lang.String.valueOf((e)!!.value)
                }
                if ((hv)!!.isEmpty()) continue
                if (((hv)!!.length > 4096)
                        || (hv)!!.any { it.code < 0x20 || it.code == 0x7f }) {
                    ((p)!!.params)!!.put("importIncomplete", "header-value")
                    continue
                }
                if ((hn)!!.equals("host", true)) {
                    if (((p)!!.`param`("host"))!!.isEmpty()) {
                        ((p)!!.params)!!.put("host", hv)
                    }
                } else {
                    ((p)!!.params)!!.put(("ws_header_" + hn), hv)
                }
            }
        }
        private @JvmStatic fun fromXrayOutbound(m: MutableMap<String?, Any?>?, byTag: MutableMap<String?, MutableMap<String?, Any?>?>?): Profile? {
            var proto: String? = (MiniJson.str(m, "protocol", ""))!!.lowercase(Locale.ROOT)
            when (proto) {
                "freedom", "blackhole", "dns", "loopback" -> {
                    return null
                }
                else -> {
                }
            }
            // dangerous/structural, never a profile
            var settings: MutableMap<String?, Any?>? = asMap((m)!!.`get`("settings"))
            if ((settings == null)) {
                return null
            }
            var tag: String? = MiniJson.str(m, "tag", "")
            var p: Profile? = null
            var vnext: MutableList<Any?>? = asList((settings)!!.`get`("vnext"))
            var servers: MutableList<Any?>? = asList((settings)!!.`get`("servers"))
            // batch9-41: extra array members counted, not silent
            var extraMembers41: Int = 0
            if (vnext != null && vnext.size > 1) extraMembers41 += vnext.size - 1
            if (servers != null && servers.size > 1) extraMembers41 += servers.size - 1
            // Extra users/peers are dropped by the single-profile
            // model: count them like extra members so connectability
            // fails closed instead of silently using only the first.
            for (arrKey in arrayOf("vnext", "servers")) {
                var arr41: MutableList<Any?>? = asList((settings)!!.`get`(arrKey))
                if (arr41 != null) for (item41 in arr41) {
                    var im41: MutableMap<String?, Any?>? = asMap(item41)
                    var us41: MutableList<Any?>? =
                        if (im41 == null) null else asList((im41)!!.`get`("users"))
                    if (us41 != null && us41.size > 1) extraMembers41 += us41.size - 1
                }
            }
            var peers41: MutableList<Any?>? = asList((settings)!!.`get`("peers"))
            if (peers41 != null && peers41.size > 1) extraMembers41 += peers41.size - 1
            if ("hysteria".equals(proto)) {
                // Xray hysteria outbound, version 2 only (v1 not offered).
                var version: Long = MiniJson.lng(settings, "version", (2).toLong())
                if ((version != (2).toLong())) {
                    return null
                }
                p = jsonBase("hysteria2", m, MiniJson.str(settings, "address", ""), MiniJson.lng(settings, "port", (-(1)).toLong()), tag)
                if ((p == null)) {
                    return null
                }
                var stream0: MutableMap<String?, Any?>? = asMap((m)!!.`get`("streamSettings"))
                var hy: MutableMap<String?, Any?>? = (if ((stream0 == null)) null else asMap((stream0)!!.`get`("hysteriaSettings")))
                if ((hy != null)) {
                    (p)!!.credential = MiniJson.str(hy, "auth", "")
                }
                if (((p)!!.credential)!!.isEmpty()) {
                    (p)!!.credential = MiniJson.str(settings, "auth", "")
                }
            } else if ((((("vless".equals(proto) || "vmess".equals(proto))) && (vnext != null)) && !((vnext)!!.isEmpty()))) {
                var v: MutableMap<String?, Any?>? = asMap((vnext)!!.`get`(0))
                if ((v == null)) {
                    return null
                }
                p = jsonBase(proto, m, MiniJson.str(v, "address", ""), MiniJson.lng(v, "port", (-(1)).toLong()), tag)
                if ((p == null)) {
                    return null
                }
                var users: MutableList<Any?>? = asList((v)!!.`get`("users"))
                if (((users != null) && !((users)!!.isEmpty()))) {
                    var u: MutableMap<String?, Any?>? = asMap((users)!!.`get`(0))
                    if ((u != null)) {
                        (p)!!.credential = MiniJson.str(u, "id", "")
                        putIf(p, "flow", MiniJson.str(u, "flow", ""))
                        putIf(p, "encryption", MiniJson.str(u, "encryption", ""))
                        putIf(p, "scy", MiniJson.str(u, "security", ""))
                        var alterId: Long = MiniJson.lng(u, "alterId", (0).toLong())
                        // batch7-3: Xray user aid alias kept as alterId
                        if ((alterId <= (0).toLong())) {
                            alterId = MiniJson.lng(u, "aid", (0).toLong())
                        }
                        if ((alterId > (0).toLong())) {
                            ((p)!!.params)!!.put("alterId", java.lang.String.valueOf(alterId))
                        }
                    }
                }
            } else if (((servers != null) && !((servers)!!.isEmpty()))) {
                var sv: MutableMap<String?, Any?>? = asMap((servers)!!.`get`(0))
                if ((sv == null)) {
                    return null
                }
                p = jsonBase(proto, m, MiniJson.str(sv, "address", ""), MiniJson.lng(sv, "port", (-(1)).toLong()), tag)
                if ((p == null)) {
                    return null
                }
                (p)!!.credential = MiniJson.str(sv, "password", "")
                putIf(p, "method", MiniJson.str(sv, "method", ""))
                if (MiniJson.bool(sv, "uot", false)) {
                    ((p)!!.params)!!.put("udp-over-tcp", "1")
                }
                var users: MutableList<Any?>? = asList((sv)!!.`get`("users"))
                if (((users != null) && !((users)!!.isEmpty()))) {
                    var u: MutableMap<String?, Any?>? = asMap((users)!!.`get`(0))
                    if ((u != null)) {
                        (p)!!.credential = MiniJson.str(u, "user", (p)!!.credential)
                        putIf(p, "pass", MiniJson.str(u, "pass", ""))
                    }
                }
            } else if ("wireguard".equals(proto)) {
                var peers: MutableList<Any?>? = asList((settings)!!.`get`("peers"))
                if (((peers == null) || (peers)!!.isEmpty())) {
                    return null
                }
                var peer: MutableMap<String?, Any?>? = asMap((peers)!!.`get`(0))
                if ((peer == null)) {
                    return null
                }
                var endpoint: String? = MiniJson.str(peer, "endpoint", "")
                var host: String? = endpoint
                var port: Int = -(1)
                var colon: Int = (endpoint)!!.lastIndexOf(':')
                if (((colon > 0) && !((endpoint)!!.endsWith("]")))) {
                    host = (endpoint)!!.substring(0, colon)
                    port = parseInt((endpoint)!!.substring((colon + 1)))
                    if ((port <= 0)) {
                        port = -(1)
                    }
                }
                if (((host)!!.startsWith("[") && (host)!!.endsWith("]"))) {
                    host = (host)!!.substring(1, ((host)!!.length - 1))
                }
                p = jsonBase(proto, m, host, (port).toLong(), tag)
                if ((p == null)) {
                    return null
                }
                putIf(p, "publicKey", MiniJson.str(peer, "publicKey", ""))
                putIf(p, "presharedKey", MiniJson.str(peer, "preSharedKey", ""))
                var keepalive: Long = MiniJson.lng(peer, "keepAlive", (0).toLong())
                if ((keepalive > (0).toLong())) {
                    ((p)!!.params)!!.put("keepalive", java.lang.String.valueOf(keepalive))
                }
                var allowed: MutableList<Any?>? = asList((peer)!!.`get`("allowedIPs"))
                if (((allowed != null) && !((allowed)!!.isEmpty()))) {
                    ((p)!!.params)!!.put("allowedIPs", joinList(allowed))
                }
                (p)!!.credential = MiniJson.str(settings, "secretKey", "")
                var addr: MutableList<Any?>? = asList((settings)!!.`get`("address"))
                if (((addr != null) && !((addr)!!.isEmpty()))) {
                    ((p)!!.params)!!.put("address", joinList(addr))
                }
                var mtu: Long = MiniJson.lng(settings, "mtu", (0).toLong())
                if ((mtu > (0).toLong())) {
                    ((p)!!.params)!!.put("mtu", java.lang.String.valueOf(mtu))
                }
                var reserved: MutableList<Any?>? = asList((settings)!!.`get`("reserved"))
                if (((reserved != null) && ((reserved)!!.size == 3))) {
                    ((p)!!.params)!!.put("reserved", joinList(reserved))
                }
                var remoteDns: MutableList<Any?>? = asList((settings)!!.`get`("remoteDNS"))
                if (((remoteDns != null) && !((remoteDns)!!.isEmpty()))) {
                    ((p)!!.params)!!.put("dns", joinList(remoteDns))
                }
            } else if (!((MiniJson.str(settings, "address", ""))!!.isEmpty())) {
                // Flat settings shape of the current core line:
                // address/port beside id/password/method/user/pass.
                p = jsonBase(proto, m, MiniJson.str(settings, "address", ""), MiniJson.lng(settings, "port", (-(1)).toLong()), tag)
                if ((p == null)) {
                    return null
                }
                when (proto) {
                    "vless", "vmess" -> {
                        (p)!!.credential = MiniJson.str(settings, "id", "")
                        putIf(p, "flow", MiniJson.str(settings, "flow", ""))
                        putIf(p, "encryption", MiniJson.str(settings, "encryption", ""))
                        putIf(p, "scy", MiniJson.str(settings, "security", ""))
                    }
                    "trojan", "shadowsocks" -> {
                        (p)!!.credential = MiniJson.str(settings, "password", "")
                        putIf(p, "method", MiniJson.str(settings, "method", ""))
                        if (MiniJson.bool(settings, "uot", false)) {
                            ((p)!!.params)!!.put("udp-over-tcp", "1")
                        }
                    }
                    "socks", "http" -> {
                        (p)!!.credential = MiniJson.str(settings, "user", "")
                        putIf(p, "pass", MiniJson.str(settings, "pass", ""))
                    }
                    else -> {
                        return null
                    }
                }
            }
            if ((p == null)) {
                return null
            }
            if (extraMembers41 > 0) ((p)!!.params)!!.put("extraMembers", extraMembers41.toString())
            // batch7-10: mux/multiplex preserved
            var mux10: MutableMap<String?, Any?>? = asMap((m)!!.`get`("mux"))
            if (mux10 != null && MiniJson.bool(mux10, "enabled", false)) {
                ((p)!!.params)!!.put("mux", "1")
                var conc10: Long = MiniJson.lng(mux10, "concurrency", 0)
                if (conc10 > 0) ((p)!!.params)!!.put("muxConcurrency", conc10.toString())
            }
            var stream: MutableMap<String?, Any?>? = asMap((m)!!.`get`("streamSettings"))
            if ((stream != null)) {
                var network: String? = MiniJson.str(stream, "network", "")
                if ((!((network)!!.isEmpty()) && !("hysteria".equals(network)))) {
                    ((p)!!.params)!!.put("type", network)
                }
                var security: String? = MiniJson.str(stream, "security", "")
                if ((!((security)!!.isEmpty()) && !("none".equals(security)))) {
                    ((p)!!.params)!!.put("security", security)
                } else if ("trojan".equals((p)!!.protocol)) {
                    // Explicit none: absent security is plain trojan,
                    // not the downstream trojan TLS default (v2.76).
                    ((p)!!.params)!!.put("security", "none")
                }
                var tls: MutableMap<String?, Any?>? = asMap((stream)!!.`get`("tlsSettings"))
                if ((tls != null)) {
                    putIf(p, "sni", MiniJson.str(tls, "serverName", ""))
                    var alpn: MutableList<Any?>? = asList((tls)!!.`get`("alpn"))
                    if (((alpn != null) && !((alpn)!!.isEmpty()))) {
                        ((p)!!.params)!!.put("alpn", joinList(alpn))
                    }
                    if ((((MiniJson.bool(tls, "allowInsecure", false) || MiniJson.bool(tls, "insecure", false)) || MiniJson.bool(tls, "skipCertVerify", false)) || MiniJson.bool(tls, "skip-cert-verify", false))) {
                        ((p)!!.params)!!.put("insecure", "1")
                    }
                    putIf(p, "fp", MiniJson.str(tls, "fingerprint", ""))
                    putIf(p, "pcs", MiniJson.str(tls, "pinnedPeerCertSha256", ""))
                    putIf(p, "vcn", MiniJson.str(tls, "verifyPeerCertByName", ""))
                    if (((p)!!.`param`("vcn"))!!.isEmpty()) {
                        putIf(p, "vcn", MiniJson.str(tls, "verifyName", ""))
                    }
                    var echObj: Any? = (tls)!!.`get`("echConfigList")
                    if ((echObj is MutableList<*>)) {
                        var echList: MutableList<Any?>? = asList(echObj)
                        if ((echList != null) && !((echList)!!.isEmpty())) {
                            putIf(p, "ech", java.lang.String.valueOf((echList)!![0]))
                        }
                    } else {
                        putIf(p, "ech", MiniJson.str(tls, "echConfigList", ""))
                    }
                    // batch7-11: TLS fields preserved (supported
                    // TLS fields were silently dropped on JSON
                    // import, v3.03 audit).
                    putIf(p, "tlsMinVersion", MiniJson.str(tls, "minVersion", ""))
                    putIf(p, "tlsMaxVersion", MiniJson.str(tls, "maxVersion", ""))
                    var csObj: Any? = (tls)!!.`get`("cipherSuites")
                    if ((csObj is MutableList<*>)) {
                        putIf(p, "cipherSuites", joinList(asList(csObj)))
                    } else {
                        putIf(p, "cipherSuites", MiniJson.str(tls, "cipherSuites", ""))
                    }
                    var curveObj: Any? = (tls)!!.`get`("curvePreferences")
                    if ((curveObj is MutableList<*>)) {
                        putIf(p, "curvePreferences", joinList(asList(curveObj)))
                    } else {
                        putIf(p, "curvePreferences", MiniJson.str(tls, "curvePreferences", ""))
                    }
                    if (MiniJson.bool(tls, "enableSessionResumption", false)
                            || MiniJson.bool(tls, "sessionResumption", false)) {
                        ((p)!!.params)!!.put("sessionResumption", "1")
                    }
                    if (MiniJson.bool(tls, "disableSystemRoot", false)) {
                        ((p)!!.params)!!.put("disableSystemRoot", "1")
                    }
                    var certsObj: Any? = (tls)!!.`get`("certificates")
                    if ((certsObj is MutableList<*>)
                            && !(((certsObj) as MutableList<*>? )!!.isEmpty())) {
                        // Only inline verify PEM is carried;
                        // file/key/non-verify gates (qa v3.02).
                        var keptCerts = java.util.ArrayList<Any?>()
                        var badCert = false
                        for (c in ((certsObj) as MutableList<*>? )!!) {
                            var cm: MutableMap<String?, Any?>? = asMap(c)
                            if (cm == null) { badCert = true; continue }
                            var usage: String? = MiniJson.str(cm, "usage", "verify")
                            var hasFile: Boolean = MiniJson.str(cm, "certificateFile", "")!!.isNotEmpty()
                                || MiniJson.str(cm, "keyFile", "")!!.isNotEmpty()
                                || MiniJson.str(cm, "key", "")!!.isNotEmpty()
                            if (!usage!!.equals("verify", true) || hasFile) {
                                badCert = true
                            } else {
                                keptCerts.add(cm)
                            }
                        }
                        if (badCert) ((p)!!.params)!!.put("tlsCertUnsupported", "1")
                        if (!keptCerts.isEmpty()) {
                            ((p)!!.params)!!.put("tlsCertificates", MiniJson.stringify(keptCerts))
                        }
                    }
                }
                var reality: MutableMap<String?, Any?>? = asMap((stream)!!.`get`("realitySettings"))
                if ((reality != null)) {
                    // Own builder writes "password"; accept both so a
                    // re-imported config keeps its Reality key (v2.30).
                    putIf(p, "pbk", MiniJson.str(reality, "publicKey", ""))
                    if (((p)!!.`param`("pbk"))!!.isEmpty()) {
                        putIf(p, "pbk", MiniJson.str(reality, "password", ""))
                    }
                    putIf(p, "sid", MiniJson.str(reality, "shortId", ""))
                    putIf(p, "sni", MiniJson.str(reality, "serverName", ""))
                    putIf(p, "fp", MiniJson.str(reality, "fingerprint", ""))
                    putIf(p, "spx", MiniJson.str(reality, "spiderX", ""))
                    putIf(p, "pqv", MiniJson.str(reality, "mldsa65Verify", ""))
                    var hsObj: MutableMap<String?, Any?>? = asMap((reality)!!.`get`("handshake"))
                    if ((hsObj != null)) {
                        var hsServer: String? = MiniJson.str(hsObj, "server", "")
                        var hsPort: Long = MiniJson.lng(hsObj, "server_port", (0).toLong())
                        if ((hsPort <= (0).toLong())) {
                            hsPort = MiniJson.lng(hsObj, "port", (0).toLong())
                        }
                        putIf(p, "realityHandshakeServer", hsServer)
                        if (hsPort > 0) ((p)!!.params)!!.put("realityHandshakePort", java.lang.String.valueOf(hsPort))
                    }
                }
                var ws: MutableMap<String?, Any?>? = asMap((stream)!!.`get`("wsSettings"))
                if ((ws != null)) {
                    putIf(p, "path", MiniJson.str(ws, "path", ""))
                    putIf(p, "host", MiniJson.str(ws, "host", ""))
                    putHeaderParams(p, asMap((ws)!!.`get`("headers")))
                }
                var xhttp: MutableMap<String?, Any?>? = asMap((stream)!!.`get`("xhttpSettings"))
                if ((xhttp != null)) {
                    putIf(p, "path", MiniJson.str(xhttp, "path", ""))
                    putIf(p, "host", MiniJson.str(xhttp, "host", ""))
                    putIf(p, "mode", MiniJson.str(xhttp, "mode", ""))
                    // extra (xmux/downloadSettings) was dropped on
                    // JSON import while the link path kept it
                    // (audit v2.76).
                    var extra: Any? = (xhttp)!!.`get`("extra")
                    if ((extra is MutableMap<*, *>)) {
                        putIf(p, "extra", MiniJson.stringify(extra))
                    } else if ((extra is String)) {
                        putIf(p, "extra", ((extra) as String?))
                    }
                    var dl: Any? = (xhttp)!!.`get`("downloadSettings")
                    if ((dl is MutableMap<*, *>)) {
                        var ex: MutableMap<String?, Any?>? = java.util.LinkedHashMap<String?, Any?>()
                        var cur: String? = (p)!!.`param`("extra")
                        if (!((cur)!!.isEmpty())) {
                            try {
                                (ex)!!.putAll((MiniJson.parseObject(cur))!!)
                            } catch (ignored: Exception) {
                            }
                        }
                        (ex)!!.put("downloadSettings", dl)
                        ((p)!!.params)!!.put("extra", MiniJson.stringify(ex))
                    }
                    var xhHeaders: MutableMap<String?, Any?>? = asMap((xhttp)!!.`get`("headers"))
                    if (((xhHeaders != null) && !((xhHeaders)!!.isEmpty()))) {
                        var ex2: MutableMap<String?, Any?>? = java.util.LinkedHashMap<String?, Any?>()
                        var cur2: String? = (p)!!.`param`("extra")
                        if (!((cur2)!!.isEmpty())) {
                            try { (ex2)!!.putAll((MiniJson.parseObject(cur2))!!) }
                            catch (ignored: Exception) { }
                        }
                        if (!((ex2)!!.containsKey("headers"))) {
                            (ex2)!!.put("headers", xhHeaders)
                            ((p)!!.params)!!.put("extra", MiniJson.stringify(ex2))
                        }
                    }
                    (p)!!.normalizeXhttpExtra()
                }
                var grpc: MutableMap<String?, Any?>? = asMap((stream)!!.`get`("grpcSettings"))
                if ((grpc != null)) {
                    putIf(p, "serviceName", MiniJson.str(grpc, "serviceName", ""))
                    putIf(p, "authority", MiniJson.str(grpc, "authority", ""))
                    if (MiniJson.bool(grpc, "multiMode", false)) {
                        ((p)!!.params)!!.put("multiMode", "1")
                    }
                }
                var http: MutableMap<String?, Any?>? = asMap((stream)!!.`get`("httpSettings"))
                if ((http != null)) {
                    putIf(p, "path", MiniJson.str(http, "path", ""))
                    var hosts: MutableList<Any?>? = asList((http)!!.`get`("host"))
                    if (((hosts != null) && !((hosts)!!.isEmpty()))) {
                        ((p)!!.params)!!.put("host", joinList(hosts))
                    } else {
                        putIf(p, "host", MiniJson.str(http, "host", ""))
                    }
                    putHeaderParams(p, asMap((http)!!.`get`("headers")))
                }
                var xdrive: MutableMap<String?, Any?>? = asMap((stream)!!.`get`("xdriveSettings"))
                if ((xdrive != null)) {
                    putIf(p, "xdriveService", MiniJson.str(xdrive, "service", ""))
                    var xdSecrets: Any? = (xdrive)!!.`get`("secrets")
                    if ((xdSecrets is MutableList<*>)) {
                        if (!(((xdSecrets as MutableList<*>?))!!.isEmpty())) {
                            ((p)!!.params)!!.put("xdriveSecrets",
                                joinList((xdSecrets as MutableList<Any?>?)))
                        }
                    } else if ((xdSecrets is String)) {
                        putIf(p, "xdriveSecrets", ((xdSecrets) as String?))
                    }
                    // B-9: flat xdriveSettings form the builder
                    // emits: remoteFolder returns to path, and
                    // every other flat key (segmentBytes, s3,
                    // xmux, ...) returns as JSON in xdriveExtra.
                    // The old nested "extra" form is still read
                    // so existing profiles do not break; flat
                    // keys win over nested ones.
                    putIf(p, "path",
                        MiniJson.str(xdrive, "remoteFolder", ""))
                    var xdMerged: MutableMap<String?, Any?>? = null
                    var xdExtra: Any? = (xdrive)!!.`get`("extra")
                    if ((xdExtra is MutableMap<*, *>)) {
                        xdMerged = java.util.LinkedHashMap<String?, Any?>(
                            ((xdExtra) as MutableMap<String?, Any?>?))
                    } else if ((xdExtra is String)
                            && !(((xdExtra) as String?)!!.trim { it <= ' ' }
                                .isEmpty())) {
                        try {
                            xdMerged = MiniJson.parseObject(
                                ((xdExtra) as String?)!!.trim { it <= ' ' })
                        } catch (ignored: Exception) {
                            // Unparseable nested extra is kept
                            // verbatim below; the builder throws
                            // on it explicitly.
                            putIf(p, "xdriveExtra", ((xdExtra) as String?))
                        }
                    }
                    for (xe in ((xdrive)!!.entries)!!) {
                        var xk: String? = (xe)!!.key
                        if ("service".equals(xk)
                                || "secrets".equals(xk)
                                || "remoteFolder".equals(xk)
                                || "extra".equals(xk)) {
                            continue
                        }
                        if (xdMerged == null) {
                            xdMerged = java.util.LinkedHashMap<String?, Any?>()
                        }
                        (xdMerged)!!.put(xk, (xe)!!.value)
                    }
                    if (xdMerged != null && !(xdMerged)!!.isEmpty()) {
                        putIf(p, "xdriveExtra",
                            MiniJson.stringify(xdMerged))
                    }
                }
                var upgrade: MutableMap<String?, Any?>? = asMap((stream)!!.`get`("httpupgradeSettings"))
                if ((upgrade != null)) {
                    putIf(p, "path", MiniJson.str(upgrade, "path", ""))
                    putIf(p, "host", MiniJson.str(upgrade, "host", ""))
                    putHeaderParams(p, asMap((upgrade)!!.`get`("headers")))
                }
                // raw/tcp header camouflage (v3.03 audit).
                var rawSet: MutableMap<String?, Any?>? = asMap((stream)!!.`get`("rawSettings"))
                if ((rawSet == null)) {
                    rawSet = asMap((stream)!!.`get`("tcpSettings"))
                }
                if ((rawSet != null)) {
                    var rawHeader: MutableMap<String?, Any?>? = asMap((rawSet)!!.`get`("header"))
                    if ((rawHeader != null)) {
                        putIf(p, "headerType", MiniJson.str(rawHeader, "type", ""))
                        var rawReq: MutableMap<String?, Any?>? = asMap((rawHeader)!!.`get`("request"))
                        if ((rawReq != null)) {
                            var rawPaths: MutableList<Any?>? = asList((rawReq)!!.`get`("path"))
                            if (((rawPaths != null) && !((rawPaths)!!.isEmpty()))) {
                                ((p)!!.params)!!.put("path", java.lang.String.valueOf((rawPaths)!!.`get`(0)))
                            } else {
                                putIf(p, "path", MiniJson.str(rawReq, "path", ""))
                            }
                            putHeaderParams(p, asMap((rawReq)!!.`get`("headers")))
                        }
                    }
                }
                var kcp: MutableMap<String?, Any?>? = asMap((stream)!!.`get`("kcpSettings"))
                if ((kcp != null)) {
                    putIf(p, "seed", MiniJson.str(kcp, "seed", ""))
                    var header: MutableMap<String?, Any?>? = asMap((kcp)!!.`get`("header"))
                    if ((header != null)) {
                        putIf(p, "headerType", MiniJson.str(header, "type", ""))
                    }
                    putIf(p, "mtu", MiniJson.str(kcp, "mtu", ""))
                    putIf(p, "tti", MiniJson.str(kcp, "tti", ""))
                }
                // Hysteria2 obfs / port hopping from finalmask.
                var finalmask: MutableMap<String?, Any?>? = asMap((stream)!!.`get`("finalmask")) ?: asMap((stream)!!.`get`("finalMask"))
                if ((finalmask != null)) {
                    var udp: MutableList<Any?>? = asList((finalmask)!!.`get`("udp"))
                    if ((udp != null)) {
                        __loop104@ for (o in (udp)!!) {
                            var mask: MutableMap<String?, Any?>? = asMap(o)
                            if ((mask == null)) {
                                continue@__loop104
                            }
                            if ("mkcp-legacy".equals(MiniJson.str(mask, "type", ""))) {
                                var ks: MutableMap<String?, Any?>? = asMap((mask)!!.`get`("settings"))
                                if ((ks != null)) {
                                    putIf(p, "seed", MiniJson.str(ks, "seed", ""))
                                    putIf(p, "headerType", MiniJson.str(ks, "header", ""))
                                }
                            }
                            if ("salamander".equals(MiniJson.str(mask, "type", ""))) {
                                var ms: MutableMap<String?, Any?>? = asMap((mask)!!.`get`("settings"))
                                ((p)!!.params)!!.put("obfs", "salamander")
                                if ((ms != null)) {
                                    putIf(p, "obfs-password", MiniJson.str(ms, "password", ""))
                                    putIf(p, "packetSize", MiniJson.str(ms, "packetSize", ""))
                                }
                            }
                            if ("udphop".equals(MiniJson.str(mask, "type", ""))) {
                                // Own builder emits this mask;
                                // import must read it back or
                                // round-trip loses port hopping.
                                var hs: MutableMap<String?, Any?>? = asMap((mask)!!.`get`("settings"))
                                if ((hs != null)) {
                                    putIf(p, "mport", MiniJson.str(hs, "remotePorts", ""))
                                    var hopInterval: Long = MiniJson.lng(hs, "interval", (0).toLong())
                                    if ((hopInterval > (0).toLong())) {
                                        ((p)!!.params)!!.put("hopInterval", java.lang.String.valueOf(hopInterval))
                                    }
                                }
                            }
                        }
                    }
                    var quic: MutableMap<String?, Any?>? = asMap((finalmask)!!.`get`("quicParams"))
                    if ((quic != null)) {
                        putIf(p, "congestion", MiniJson.str(quic, "congestion", ""))
                        for ((bk, pk) in listOf(Pair("brutalUp", "upmbps"),
                                Pair("brutalDown", "downmbps"))) {
                            var bv: String = MiniJson.str(quic, bk, "")!!.trim { it <= ' ' }
                            if (bv.isEmpty()) continue
                            var bm = Regex("(?i)^([0-9]+(?:\\.[0-9]+)?)\\s*(mbps|gbps|kbps)?$")
                                .matchEntire(bv)
                            if (bm == null) {
                                ((p)!!.params)!!.put("importIncomplete", bk)
                                continue
                            }
                            var mult: Double = when ((bm.groupValues[2]).lowercase(Locale.ROOT)) {
                                "gbps" -> 1000.0
                                "kbps" -> 0.001
                                else -> 1.0
                            }
                            var mbps: Double = bm.groupValues[1].toDouble() * mult
                            if (mbps <= 0.0 || mbps != Math.floor(mbps)) {
                                ((p)!!.params)!!.put("importIncomplete", bk)
                                continue
                            }
                            ((p)!!.params)!!.put(pk, mbps.toLong().toString())
                        }
                        var hop: MutableMap<String?, Any?>? = asMap((quic)!!.`get`("udpHop"))
                        if ((hop != null)) {
                            putIf(p, "mport", MiniJson.str(hop, "ports", ""))
                            var interval: Long = MiniJson.lng(hop, "interval", (0).toLong())
                            if ((interval > (0).toLong())) {
                                ((p)!!.params)!!.put("hopInterval", java.lang.String.valueOf(interval))
                            }
                        }
                    }
                }
            }
            // mux + sockopt (v3.03 audit): supported fields were
            // silently dropped on JSON import.
            var muxObj: MutableMap<String?, Any?>? = asMap((m)!!.`get`("mux"))
            if ((muxObj != null) && MiniJson.bool(muxObj, "enabled", false)) {
                var conc: Long = MiniJson.lng(muxObj, "concurrency", (0).toLong())
                if ((conc > (0).toLong())) {
                    ((p)!!.params)!!.put("mux", java.lang.String.valueOf(conc))
                }
                var xconc: Long = MiniJson.lng(muxObj, "xudpConcurrency", (0).toLong())
                if ((xconc > (0).toLong())) {
                    ((p)!!.params)!!.put("xudpConcurrency", java.lang.String.valueOf(xconc))
                    ((p)!!.params)!!.put("muxXudpConcurrency", java.lang.String.valueOf(xconc))
                }
                var reuse: Long = MiniJson.lng(muxObj, "maxReuseTimes", (-1).toLong())
                if ((reuse >= (0).toLong())) ((p)!!.params)!!.put("muxMaxReuseTimes", java.lang.String.valueOf(reuse))
                var xreuse: Long = MiniJson.lng(muxObj, "xudpMaxReuseTimes", (-1).toLong())
                if ((xreuse >= (0).toLong())) ((p)!!.params)!!.put("muxXudpMaxReuseTimes", java.lang.String.valueOf(xreuse))
                putIf(p, "xudpProxyUDP443", MiniJson.str(muxObj, "xudpProxyUDP443", ""))
                putIf(p, "muxXudpProxyUDP443", MiniJson.str(muxObj, "xudpProxyUDP443", ""))
                if ((((p)!!.`param`("mux"))!!.isEmpty())
                        && (((p)!!.`param`("xudpConcurrency"))!!.isEmpty())) {
                    ((p)!!.params)!!.put("mux", "8")
                }
            }
            if ((stream != null)) {
                var soObj: MutableMap<String?, Any?>? = asMap((stream)!!.`get`("sockopt"))
                if ((soObj != null)) {
                    putIf(p, "targetStrategy", MiniJson.str(soObj, "targetStrategy", ""))
                    putIf(p, "dialMode", MiniJson.str(soObj, "dialMode", ""))
                    for (sk in arrayOf("tcpUserTimeout", "tcpKeepAliveInterval",
                            "tcpKeepAliveIdle")) {
                        var sv: Long = MiniJson.lng(soObj, sk, (0).toLong())
                        if ((sv > (0).toLong())) {
                            ((p)!!.params)!!.put(sk, java.lang.String.valueOf(sv))
                            // QA-line aliases (same values).
                            if (sk == "tcpKeepAliveInterval") ((p)!!.params)!!.put("sockoptTcpKeepAliveInterval", java.lang.String.valueOf(sv))
                            if (sk == "tcpKeepAliveIdle") ((p)!!.params)!!.put("sockoptTcpKeepAliveIdle", java.lang.String.valueOf(sv))
                        }
                    }
                    for (sk in arrayOf("tcpMptcp", "tcpNoDelay")) {
                        if (MiniJson.bool(soObj, sk, false)) {
                            ((p)!!.params)!!.put(sk, "1")
                            ((p)!!.params)!!.put("sockopt" + sk.replaceFirstChar { it.uppercase() }, "1")
                        }
                    }
                    // mark/interface/tproxy can bypass TUN:
                    // gate, never store emittable (qa v3.02).
                    for (sk2 in (soObj)!!.keys) {
                        if (sk2 !in setOf("targetStrategy", "dialMode",
                                "tcpUserTimeout", "tcpKeepAliveInterval",
                                "tcpKeepAliveIdle", "tcpMptcp", "tcpNoDelay",
                                "mark", "interface", "tproxy", "happyEyeballs",
                                "dialerProxy", "domainStrategy")) {
                            ((p)!!.params)!!.put("importIncomplete", "sockopt")
                        }
                    }
                    for (bad in arrayOf("mark", "interface", "tproxy")) {
                        var bv: Any? = (soObj)!!.`get`(bad)
                        if (bv != null && java.lang.String.valueOf(bv).trim().isNotEmpty()
                                && java.lang.String.valueOf(bv).trim() != "0"
                                && !java.lang.String.valueOf(bv).trim().equals("off", true)) {
                            ((p)!!.params)!!.put("sockoptUnsupported", "1")
                        }
                    }
                    var heObj: Any? = (soObj)!!.`get`("happyEyeballs")
                    if ((heObj is MutableMap<*, *>)) {
                        ((p)!!.params)!!.put("happyEyeballs", MiniJson.stringify(heObj))
                        var heMap: MutableMap<String?, Any?>? = asMap(heObj)
                        var heDelay: Long = MiniJson.lng(heMap, "tryDelayMs", (-1).toLong())
                        if (heDelay >= 0) ((p)!!.params)!!.put("heTryDelayMs", java.lang.String.valueOf(heDelay))
                        if ((heMap)!!.containsKey("prioritizeIPv6")) {
                            ((p)!!.params)!!.put("hePrioritizeIPv6", if (MiniJson.bool(heMap, "prioritizeIPv6", false)) "true" else "false")
                        }
                        var heInter: Long = MiniJson.lng(heMap, "interleave", (0).toLong())
                        if (heInter > 0) ((p)!!.params)!!.put("heInterleave", java.lang.String.valueOf(heInter))
                        var heMax: Long = MiniJson.lng(heMap, "maxConcurrentTry", (0).toLong())
                        if (heMax > 0) ((p)!!.params)!!.put("heMaxConcurrentTry", java.lang.String.valueOf(heMax))
                    }
                }
                var fmObj: Any? = (stream)!!.`get`("finalMask")
                if ((fmObj is MutableMap<*, *>)
                        && ((p)!!.paramAny("finalMask", "finalmask", "fm"))!!.isEmpty()
                        && !("hysteria2".equals((p)!!.protocol))) {
                    ((p)!!.params)!!.put("finalMask", MiniJson.stringify(fmObj))
                }
            }
            if (("trojan".equals((p)!!.protocol) && (stream == null))) {
                ((p)!!.params)!!.put("security", "none")
            }
            if (((((p)!!.credential)!!.isEmpty() && !("socks".equals((p)!!.protocol))) && !("http".equals((p)!!.protocol)))) {
                return null
            }
            (p)!!.refreshId()
            // dialerProxy chain folded in as detour_* params.
            if ((stream != null)) {
                var sockopt: MutableMap<String?, Any?>? = asMap((stream)!!.`get`("sockopt"))
                if ((sockopt != null)) {
                    var dialer: String? = MiniJson.str(sockopt, "dialerProxy", "")
                    if (!((dialer)!!.isEmpty())) {
                        putDetourParams(p, (byTag)!!.`get`(dialer), byTag)
                    }
                }
            }
            return p
        }
        @JvmStatic fun parseMany(text: String?): MutableList<Profile?>? {
            return (parseManyResult(text))!!.profiles
        }
        @JvmStatic fun parseManyResult(text: String?): Profile.ImportResult? {
            var res: Profile.ImportResult? = Profile.ImportResult()
            var `out`: MutableList<Profile?>? = (res)!!.profiles
            if ((text == null)) {
                return res
            }
            if (((text)!!.length > MAX_IMPORT_CHARS)) {
                (res)!!.truncated = true
                return res
            }
            // Scan tokens without split(): a 4M-char paste of "x x x..."
            // allocated ~2M strings before any cap applied, and only
            // successful profiles were capped (audit v2.35).
            var scanned: Int = 0
            var i: Int = 0
            var n: Int = (text)!!.length
            __loop105@ while ((((i < n) && (scanned < 10000)) && ((`out`)!!.size < MAX_PARSE_PROFILES))) {
                __loop106@ while (((i < n) && (java.lang.Character.isWhitespace((text)!![i]) || java.lang.Character.isSpaceChar((text)!![i])))) {
                    i++
                }
                if ((i >= n)) {
                    break@__loop105
                }
                var j: Int = i
                __loop107@ while (((j < n) && !(java.lang.Character.isWhitespace((text)!![j]) || java.lang.Character.isSpaceChar((text)!![j])))) {
                    j++
                }
                scanned++
                var tok: String? = (text)!!.substring(i, j)
                // Finding 33: try the whole token first -- a
                // valid link may contain an unencoded comma
                // (alpn=h2,http/1.1) and comma-splitting it
                // silently truncated the profile. Comma
                // salvage only when the whole token fails.
                var wholeTok: String = (tok)!!.trim {
                    it <= ' ' || it == '<' || it == '>' ||
                    it == '`' || it == '"' || it == '\'' ||
                    it == '(' || it == ')' || it == '[' ||
                    it == ']' }
                var anyOk: Boolean = false
                // A token carrying a second scheme is two
                // comma-joined links whose first fragment
                // would swallow the second; salvage-split it
                // instead of accepting the whole token.
                var multiScheme: Boolean =
                    wholeTok.indexOf("://") >= 0 &&
                    wholeTok.indexOf("://",
                        wholeTok.indexOf("://") + 3) >= 0
                var wholeP: Profile? = if (wholeTok.isEmpty()
                        || multiScheme)
                    null else parse(wholeTok)
                if (wholeP != null &&
                        ((`out`)!!.size < MAX_PARSE_PROFILES)) {
                    (`out`)!!.add(wholeP)
                    anyOk = true
                } else {
                    // batch9-49: salvage chat-wrapped /
                    // comma-joined links
                    for (part in (tok)!!.split(",")) {
                        var c: String = part.trim { it <= ' ' || it == '<' || it == '>' || it == '`' || it == '"' || it == '\'' || it == '(' || it == ')' || it == '[' || it == ']' }
                        if ((c)!!.isEmpty()) continue
                        var p: Profile? = parse(c)
                        if ((p != null) && ((`out`)!!.size < MAX_PARSE_PROFILES)) {
                            (`out`)!!.add(p)
                            anyOk = true
                        }
                    }
                }
                if (!anyOk && (tok)!!.contains("://")) {
                    (res)!!.invalid++
                }
                i = j
            }
            // Token/profile cap reached with input left over: profiles
            // beyond the cut are unknown, not deleted (audit v2.38).
            if (((scanned >= 10000) || ((`out`)!!.size >= MAX_PARSE_PROFILES))) {
                var k: Int = i
                __loop108@ while (((k < n) && (java.lang.Character.isWhitespace((text)!![k]) || java.lang.Character.isSpaceChar((text)!![k])))) {
                    k++
                }
                if ((k < n)) {
                    (res)!!.truncated = true
                }
            }
            linkV2rayNGroups(res)
            return res
        }
        /** Decode subscription body: plain lines or base64 (standard/urlsafe, padded or not). */
        @JvmStatic fun decodeSubscription(body: String?): String? {
            if ((body == null)) {
                return ""
            }
            var t: String = ((body)!!.replace("﻿", ""))!!.trim { it <= ' ' }
            // batch9-47: data: URI + percent-encoded base64
            if (((t)!!.lowercase(Locale.ROOT))!!.startsWith("data:")) {
                var comma: Int = (t)!!.indexOf(',')
                if (comma > 0) t = ((t)!!.substring(comma + 1))!!.trim { it <= ' ' }
            }
            // Percent-decode ONLY a provably fully-encoded body
            // (no literal scheme): decoding a plain link list
            // turns %26/%23/%3F/%40/%2F inside credentials and
            // names into structural delimiters (finding 13).
            if ((t)!!.contains("%") && !(t)!!.contains("://")) {
                var pd: String? = pctDecode(t)
                if (pd != null && !(pd)!!.equals(t)) t = pd
            }
            if (((t)!!.contains("://") || ((t)!!.lowercase(Locale.ROOT))!!.contains("[interface]"))) {
                return t
            }
            var decoded: String? = b64DecodeToString((t)!!.replace(Regex("\\s+"), ""))
            return (if ((decoded == null)) t else decoded)
        }
        internal @JvmStatic fun b64DecodeToString(s: String?): String? {
            if (((s == null) || (s)!!.isEmpty())) {
                return null
            }
            // Copied links often end in an emoji or an invisible
            // mark; drop only trailing characters outside the
            // base64 alphabets, keep the strict shape checks for
            // everything inside the payload.
            var cleaned: String = (s)!!.trim { it <= ' ' }
            while (cleaned.isNotEmpty()
                    && cleaned[cleaned.length - 1] !in
                        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/-_=") {
                cleaned = cleaned.substring(0, cleaned.length - 1)
            }
            if (cleaned.isEmpty()) return null
            var b64: String = ((cleaned)!!.replace('-', '+'))!!.replace('_', '/')
            __loop109@ while ((((b64)!!.length % 4) != 0)) {
                b64 += "="
            }
            try {
                // batch9-46: strict UTF-8, no replacement chars.
                return StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(
                        java.nio.charset.CodingErrorAction.REPORT)
                    .onUnmappableCharacter(
                        java.nio.charset.CodingErrorAction.REPORT)
                    .decode(java.nio.ByteBuffer.wrap(
                        (B64.decode(b64))!!)).toString()
            } catch (e: Exception) {
                return null
            }
        }
        internal @JvmStatic fun parseInt(s: String?): Int {
            try {
                return java.lang.Integer.parseInt((s)!!.trim { it <= ' ' })
            } catch (e: Exception) {
                return -(1)
            }
        }
        /**
             * Percent-decode only: %XX -> UTF-8 bytes; '+' is a literal plus
             * (audit fix — URLDecoder corrupted '+' in ML-KEM/WG values).
             * Invalid % sequences are kept verbatim.
             */
        internal @JvmStatic fun pctDecode(s: String?): String? {
            if ((s == null)) {
                return ""
            }
            if (((s)!!.indexOf('%') < 0)) {
                return s
            }
            var bytes: ByteArrayOutputStream? = ByteArrayOutputStream()
            var i____loop110: Int = 0
            __loop110@ while ((i____loop110 < (s)!!.length)) {
                var c: Char = (s)!![i____loop110]
                if (((c == '%') && ((i____loop110 + 2) < (s)!!.length))) {
                    // ASCII hex only (batch11-11): Arabic-Indic
                    // digits are not a %XX escape.
                    var hiC: Char = (s)!![(i____loop110 + 1)]
                    var loC: Char = (s)!![(i____loop110 + 2)]
                    var hi: Int = if (hiC in '0'..'9' || hiC in 'a'..'f'
                        || hiC in 'A'..'F') {
                        java.lang.Character.digit(hiC, 16)
                    } else -1
                    var lo: Int = if (loC in '0'..'9' || loC in 'a'..'f'
                        || loC in 'A'..'F') {
                        java.lang.Character.digit(loC, 16)
                    } else -1
                    if (((hi >= 0) && (lo >= 0))) {
                        (bytes)!!.write(((((hi shl 4)) + lo))!!)
                        i____loop110 = (i____loop110 + 2)
                        i____loop110++
                        continue@__loop110
                    }
                }
                var cp: Int = (s)!!.codePointAt(i____loop110)
                var b: ByteArray? = String((java.lang.Character.toChars(cp))!!).toByteArray(StandardCharsets.UTF_8)
                (bytes)!!.write((b)!!, 0, (b)!!.size)
                i____loop110 = (i____loop110 + (java.lang.Character.charCount(cp) - 1))
                i____loop110++
            }
            // Strict UTF-8 (batch11-11): invalid/overlong
            // sequences keep the original text verbatim
            // instead of silent U+FFFD corruption.
            return try {
                StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(
                        java.nio.charset.CodingErrorAction.REPORT)
                    .onUnmappableCharacter(
                        java.nio.charset.CodingErrorAction.REPORT)
                    .decode(java.nio.ByteBuffer.wrap(
                        (bytes)!!.toByteArray())).toString()
            } catch (e: Exception) {
                s
            }
        }
        /** Back-compat alias (old name); semantics are pctDecode now. */
        internal @JvmStatic fun decode(s: String?): String? {
            return pctDecode(s)
        }
        // batch9-51: UTF-16 BOM / windows-1256 / CR-only import files
        @JvmStatic fun decodeImportBytes(b: ByteArray?): String? {
            if (b == null) return ""
            var text: String? = when {
                (b)!!.size >= 2 && (b)!![0] == 0xFF.toByte() && (b)!![1] == 0xFE.toByte() ->
                    String(b, java.nio.charset.StandardCharsets.UTF_16LE)
                (b)!!.size >= 2 && (b)!![0] == 0xFE.toByte() && (b)!![1] == 0xFF.toByte() ->
                    String(b, java.nio.charset.StandardCharsets.UTF_16BE)
                else -> {
                    var strict: String? = try {
                        java.nio.charset.StandardCharsets.UTF_8.newDecoder()
                            .onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
                            .onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT)
                            .decode(java.nio.ByteBuffer.wrap(b)).toString()
                    } catch (e: Exception) { null }
                    strict ?: String(b, java.nio.charset.Charset.forName("windows-1256"))
                }
            }
            return ((text)!!.replace("\uFEFF", "")).replace('\r', '\n')
        }
    }
}
