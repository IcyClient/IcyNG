package com.ali.icyng

import java.nio.charset.StandardCharsets
import java.util.ArrayList
import java.util.LinkedHashMap
import java.util.Locale

/**
 * Manual per-protocol editor model + link builder (pure, original).
 * The editor collects field-by-field values (remarks/address/port plus
 * protocol fields and shared transport/security fields); this class
 * validates them and builds a standard share link that Profile.parse
 * round-trips. No placeholder values are ever invented: required
 * fields must be supplied by the user.
 */
class ManualProfile {
    private constructor() {
    }
    /** Editor fields; unused fields for a protocol stay empty. */
    class Fields {
        @JvmField var protocol: String? = ""
        @JvmField var name: String? = ""
        @JvmField var address: String? = ""
        @JvmField var port: String? = "443"
        // VMess/VLESS
        @JvmField var uuid: String? = ""
        @JvmField var flow: String? = ""
        @JvmField var encryption: String? = ""
        // vless encryption / vmess scy
        // Trojan/Hysteria2/Shadowsocks password; HY2 extras
        @JvmField var password: String? = ""
        @JvmField var obfs: String? = ""
        // hysteria2: salamander|gecko
        @JvmField var obfsPassword: String? = ""
        @JvmField var pinSha256: String? = ""
        // Shadowsocks
        @JvmField var method: String? = ""
        // SOCKS/HTTP
        @JvmField var username: String? = ""
        // WireGuard
        @JvmField var privateKey: String? = ""
        @JvmField var publicKey: String? = ""
        @JvmField var localAddress: String? = ""
        // interface address, e.g. 10.0.0.2/32
        @JvmField var mtu: String? = ""
        @JvmField var presharedKey: String? = ""
        @JvmField var reserved: String? = ""
        // WG reserved bytes "0,0,0"
        @JvmField var remoteDns: String? = ""
        // WG remoteDNS (IP list)
        // Hysteria2 bandwidth / port-hop / packet size
        @JvmField var hy2Up: String? = ""
        @JvmField var hy2Down: String? = ""
        @JvmField var hy2Mport: String? = ""
        @JvmField var hy2HopInterval: String? = ""
        @JvmField var hy2MinPacket: String? = ""
        @JvmField var hy2MaxPacket: String? = ""
        // Shared transport/security (where relevant)
        @JvmField var transport: String? = ""
        // tcp|ws|grpc|xhttp|httpupgrade
        @JvmField var security: String? = ""
        // none|tls|reality
        @JvmField var sni: String? = ""
        @JvmField var host: String? = ""
        @JvmField var path: String? = ""
        @JvmField var fingerprint: String? = ""
        // fp
        @JvmField var publicKeyReality: String? = ""
        // pbk
        @JvmField var shortId: String? = ""
        // sid
        // Generic credential (e.g. MASQUE/custom).
        @JvmField var credential: String? = ""
        @JvmField var mux: String? = ""
        @JvmField var finalMask: String? = ""
        @JvmField var dialMode: String? = ""
        @JvmField var decoySni: String? = ""
        @JvmField var tcpUserTimeout: String? = ""
        @JvmField var browserDialer: String? = ""
        @JvmField var targetStrategy: String? = ""
        @JvmField var allowInsecure: String? = ""
        @JvmField var alpn: String? = ""
        @JvmField var cipherSuites: String? = ""
        @JvmField var curvePreferences: String? = ""
        @JvmField var sessionResumption: String? = ""
        @JvmField var ech: String? = ""
        /** Raw JSON outbound for ECH config query. */
        @JvmField var echOutbound: String? = ""
        /** Raw JSON outbound replacing generated outbound. */
        @JvmField var customOutbound: String? = ""
        @JvmField var policyGroupType: String? = ""
        @JvmField var policyGroupFilter: String? = ""
        @JvmField var policyGroupSubscriptionId: String? = ""
        @JvmField var policyGroupFallback: String? = ""
        /** ProxyChain ordered member profile ids, CSV in
         *  stored order (first = final direct hop, last =
         *  entry/exit outbound). */
        @JvmField var chainMemberIds: String? = ""
        /** Finding 35: fail-closed missing-member marker and
         *  the member ids it belonged to, so a rename-only
         *  edit preserves it. */
        @JvmField var chainMembersMissing: String? = ""
        @JvmField var chainMemberIdsOriginal: String? = ""
        @JvmField var verifyName: String? = ""
        @JvmField var certFingerprint: String? = ""
        @JvmField var spiderX: String? = ""
        @JvmField var pqv: String? = ""
        @JvmField var mode: String? = ""
        @JvmField var serviceName: String? = ""
        @JvmField var headerType: String? = ""
        @JvmField var alterId: String? = ""
        /** Every other stored parameter, editable field-by-field and
                 *  preserved verbatim on save (unknown params included). */
        @JvmField val extraParams: LinkedHashMap<String?, String?>? = LinkedHashMap<String?, String?>()
    }
    companion object {
        /** Validation error codes; empty = buildable. */
        // No "quic": validate() never accepted it and no builder
        // emits it, so the chooser option was dead (audit v2.76).
        @JvmField val TRANSPORTS: Array<String?>? = arrayOf("tcp", "ws", "grpc", "xhttp", "httpupgrade", "kcp", "h2", "xdrive")
        /** Canonical transport spelling: imported aliases
             *  (websocket/splithttp/raw/mkcp, any case) must land on the
             *  chooser value instead of silently resetting to tcp when
             *  the editor opens (audit v2.76). Unknown values pass
             *  through unchanged so validation can reject them openly. */
        @JvmStatic fun normalizeTransport(t: String?): String? {
            when (norm(t)) {
                "websocket" -> {
                    return "ws"
                }
                "splithttp" -> {
                    return "xhttp"
                }
                "raw" -> {
                    return "tcp"
                }
                "mkcp" -> {
                    return "kcp"
                }
                // Public HTTP/2 transport: "http2" and the
                // old Xray network name "http" both alias to
                // h2 (httpSettings transport).
                "http2", "http" -> {
                    return "h2"
                }
                else -> {
                    return norm(t)
                }
            }
        }
        /** Canonical security spelling (case/alias-safe). */
        @JvmStatic fun normalizeSecurity(s: String?): String? {
            when (norm(s)) {
                "", "none" -> {
                    return "none"
                }
                "tls" -> {
                    return "tls"
                }
                "reality" -> {
                    return "reality"
                }
                else -> {
                    return norm(s)
                }
            }
        }
        @JvmField val SECURITIES: Array<String?>? = arrayOf("none", "tls", "reality")
        @JvmStatic fun hasTransport(proto: String?): Boolean {
            return (((proto)!!.equals("vmess") || (proto)!!.equals("vless")) || (proto)!!.equals("trojan"))
        }
        /**
             * Field matrix: which dependent fields a protocol/transport/
             * security combination shows (and applies). Keys match the
             * editor field names.
             */
        @JvmStatic fun visibleFields(proto: String?, transport: String?, security: String?): MutableSet<String?>? {
            var v: MutableSet<String?>? = java.util.HashSet<String?>()
            var t: String? = normalizeTransport(transport)
            var sec: String? = (if (((security == null) || ((security)!!.trim { it <= ' ' })!!.isEmpty())) "" else normalizeSecurity(security))
            if (hasTransport(proto)) {
                (v)!!.add("transport")
                (v)!!.add("security")
                if (((((t)!!.equals("ws") || (t)!!.equals("httpupgrade")) || (t)!!.equals("xhttp")) || (t)!!.equals("h2"))) {
                    (v)!!.add("host")
                    (v)!!.add("path")
                }
                if ((t)!!.equals("xdrive")) {
                    // No dedicated Fields yet: these live in
                    // extraParams (preserved verbatim by build())
                    // until the editor grows advanced fields.
                    (v)!!.add("xdriveService")
                    (v)!!.add("xdriveSecrets")
                    (v)!!.add("xdriveExtra")
                }
                if ((t)!!.equals("grpc")) {
                    (v)!!.add("serviceName")
                }
                if ((t)!!.equals("xhttp")) {
                    (v)!!.add("mode")
                }
                if ((t)!!.equals("tcp")) {
                    (v)!!.add("headerType")
                    (v)!!.add("host")
                    (v)!!.add("path")
                }
                if ((t)!!.equals("kcp")) {
                    (v)!!.add("headerType")
                    (v)!!.add("path")
                }
                if (((sec)!!.equals("tls") || (sec)!!.equals("reality"))) {
                    (v)!!.add("sni")
                    (v)!!.add("fingerprint")
                    (v)!!.add("alpn")
                    (v)!!.add("allowInsecure")
                    (v)!!.add("ech")
                    (v)!!.add("echOutbound")
                    (v)!!.add("customOutbound")
                    (v)!!.add("cipherSuites")
                    (v)!!.add("curvePreferences")
                    (v)!!.add("sessionResumption")
                    (v)!!.add("verifyName")
                    (v)!!.add("certFingerprint")
                }
                if ((sec)!!.equals("reality")) {
                    (v)!!.add("publicKeyReality")
                    (v)!!.add("shortId")
                    (v)!!.add("spiderX")
                    (v)!!.add("pqv")
                }
                (v)!!.add("mux")
                (v)!!.add("finalMask")
                (v)!!.add("dialMode")
                (v)!!.add("decoySni")
                (v)!!.add("tcpUserTimeout")
                (v)!!.add("browserDialer")
                (v)!!.add("targetStrategy")
            }
            if ((proto)!!.equals("vmess")) {
                (v)!!.add("alterId")
            }
            if ((proto)!!.equals("wireguard")) {
                (v)!!.add("presharedKey")
                (v)!!.add("reserved")
                (v)!!.add("remoteDns")
            }
            if ((proto)!!.equals("hysteria2")) {
                (v)!!.add("hy2Up")
                (v)!!.add("hy2Down")
                (v)!!.add("hy2Mport")
                (v)!!.add("hy2HopInterval")
                (v)!!.add("hy2MinPacket")
                (v)!!.add("hy2MaxPacket")
                (v)!!.add("sni")
                (v)!!.add("alpn")
                (v)!!.add("allowInsecure")
                (v)!!.add("certFingerprint")
                (v)!!.add("finalMask")
                (v)!!.add("dialMode")
                (v)!!.add("decoySni")
            }
            if ((proto)!!.equals("masque")) {
                (v)!!.add("sni")
                (v)!!.add("allowInsecure")
                (v)!!.add("certFingerprint")
            }
            if (proto in listOf("shadowsocks")) {
                (v)!!.add("allowInsecure")
                (v)!!.add("sni")
                (v)!!.add("alpn")
            }
            if ((proto)!!.equals("policygroup")) {
                (v)!!.add("policyGroupType")
                (v)!!.add("policyGroupFilter")
                (v)!!.add("policyGroupSubscriptionId")
                (v)!!.add("policyGroupFallback")
            }
            if ((proto)!!.equals("proxychain")) {
                (v)!!.add("chainMemberIds")
            }
            if ((proto)!!.equals("customoutbound")) {
                (v)!!.add("customOutbound")
            }
            if ((proto)!!.equals("hysteria")) {
                // Hysteria v1 completeness (kept/preserved;
                // connectability via Hysteria1Engine).
                // hy2Up/hy2Down carry upmbps/downmbps here.
                (v)!!.add("obfs")
                (v)!!.add("obfsPassword")
                (v)!!.add("hy2Up")
                (v)!!.add("hy2Down")
                (v)!!.add("sni")
                (v)!!.add("alpn")
                (v)!!.add("allowInsecure")
            }
            if ((proto)!!.equals("http")) {
                (v)!!.add("security")
                if ((sec)!!.equals("tls")) {
                    (v)!!.add("sni")
                    (v)!!.add("alpn")
                    (v)!!.add("allowInsecure")
                    (v)!!.add("certFingerprint")
                }
            }
            return v
        }
        @JvmStatic fun validManualCidr(entry: String?): Boolean {
            var e: String? = trim(entry)
            if ((e)!!.isEmpty()) return false
            var slash: Int = (e)!!.lastIndexOf('/')
            if (slash < 0) return false
            var ip: String? = (e)!!.substring(0, slash)
            var isV4: Boolean = Routing.ipv4ToLong(ip) >= (0).toLong()
            var isV6: Boolean = Routing.expandIpv6(ip) != null
            if (!(isV4 || isV6)) return false
            var prefix: String? = (e)!!.substring(slash + 1)
            if (!((prefix)!!.matches(Regex("[0-9]{1,3}")))) return false
            var n: Int = java.lang.Integer.parseInt(prefix)
            return if (isV4) n <= 32 else n <= 128
        }
        @JvmStatic fun validate(f: ManualProfile.Fields?): MutableList<String?>? {
            var e: MutableList<String?>? = ArrayList<String?>()
            if ((f == null)) {
                (e)!!.add("empty")
                return e
            }
            var p: String? = norm((f)!!.protocol)
            if ((p)!!.equals("tor")) {
                // Stored Tor profile: preserved and editable,
                // never creatable (isSupported stays false)
                // and never connectable.
                return e
            }
            if (!(isSupported(p))) {
                (e)!!.add("protocol")
            }
            if (!((p)!!.equals("custom"))
                    && !((p)!!.equals("policygroup"))
                    && !((p)!!.equals("proxychain"))
                    && !((p)!!.equals("customoutbound"))) {
                if (!(validAddress((f)!!.address))) {
                    (e)!!.add("address")
                }
                var port: Int = Profile.parseInt(trim((f)!!.port))
                if (((port < 1) || (port > 65535))) {
                    (e)!!.add("port")
                }
            }
            when (p) {
                "vmess", "vless" -> {
                    // UUID is not a free-form password: edge
                    // whitespace makes it invalid, not a distinct
                    // secret (audit v2.74).
                    if (((blankSecret((f)!!.uuid) || !((exact((f)!!.uuid))!!.equals(trim((f)!!.uuid)))) || !((trim((f)!!.uuid))!!.matches(Regex(("[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}" + "-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")))))) {
                        (e)!!.add("uuid")
                    }
                }
                "trojan", "hysteria2", "hysteria" -> {
                    // Hysteria v1 auth may be empty (table 18):
                    // an imported no-auth profile stays editable.
                    if (!((p)!!.equals("hysteria"))
                            && blankSecret((f)!!.password)) {
                        (e)!!.add("password")
                    }
                    if ((p)!!.equals("hysteria2") && !((norm((f)!!.obfs))!!.isEmpty())) {
                        if (((!((norm((f)!!.obfs))!!.equals("salamander")))
                                && !((norm((f)!!.obfs))!!.equals("gecko")))) {
                            (e)!!.add("obfs")
                        } else if (blankSecret((f)!!.obfsPassword)) {
                            (e)!!.add("obfsPassword")
                        }
                    }
                }
                "shadowsocks" -> {
                    if (!(Profile.isSsMethod(trim((f)!!.method)))) {
                        (e)!!.add("method")
                    }
                    if (blankSecret((f)!!.password)) {
                        (e)!!.add("password")
                    }
                }
                "wireguard" -> {
                    if ((!((exact((f)!!.privateKey))!!.equals(trim((f)!!.privateKey))) || !(Profile.validWgKey(exact((f)!!.privateKey))))) {
                        (e)!!.add("privateKey")
                    }
                    if (!(Profile.validWgKey(trim((f)!!.publicKey)))) {
                        (e)!!.add("publicKey")
                    }
                    if (!((trim((f)!!.mtu))!!.isEmpty())) {
                        var mtu: Int = Profile.parseInt(trim((f)!!.mtu))
                        if (((mtu < 576) || (mtu > 9000))) {
                            (e)!!.add("mtu")
                        }
                    }
                }
                "masque" -> {
                }
                "custom" -> {
                    // Creation via editor (audit v2.53): the raw JSON
                    // may come from the credential field when there is
                    // no existing rawConfig extra param yet.
                    // Credential field is the raw JSON and wins over
                    // a stale extraParams copy (audit v2.54).
                    var rawCustom: String? = trim((f)!!.credential)
                    if ((rawCustom)!!.isEmpty()) {
                        rawCustom = ((f)!!.extraParams)!!.getOrDefault("rawConfig", "")
                    }
                    if ((trim(rawCustom))!!.isEmpty()) {
                        (e)!!.add("rawConfig")
                    } else {
                        try {
                            var cfg: MutableMap<String?, Any?>? = MiniJson.parseObject(trim(rawCustom))
                            var `in`: Any? = (cfg)!!.`get`("inbounds")
                            var `out`: Any? = (cfg)!!.`get`("outbounds")
                            var shape: Boolean = ((((((trim(rawCustom))!!.length <= 1048576) && (`in` is MutableList<*>)) && !((((`in`) as MutableList<*>?))!!.isEmpty())) && (`out` is MutableList<*>)) && !((((`out`) as MutableList<*>?))!!.isEmpty()))
                            if (shape) {
                                __loop1@ for (o in (((`in`) as MutableList<*>?))!!) {
                                    if (!((o is MutableMap<*, *>))) {
                                        shape = false
                                    }
                                }
                                __loop2@ for (o in (((`out`) as MutableList<*>?))!!) {
                                    if ((!((o is MutableMap<*, *>)) || ((trim(MiniJson.str(((o) as MutableMap<String?, Any?>?), "protocol", "")))!!.isEmpty() && (trim(MiniJson.str(((o) as MutableMap<String?, Any?>?), "type", "")))!!.isEmpty()))) {
                                        shape = false
                                    }
                                }
                            }
                            if (!(shape)) {
                                (e)!!.add("rawConfig")
                            }
                        } catch (ex: Exception) {
                            (e)!!.add("rawConfig")
                        }
                    }
                }
                else -> {
                }
            }
            // Field-level validation (batch4-15).
            if ("reality".equals(trim((f)!!.security))) {
                if ((trim((f)!!.shortId))!!.isNotEmpty()
                    && (!((trim((f)!!.shortId))!!.matches(Regex("[0-9a-fA-F]{0,16}")))
                        || ((trim((f)!!.shortId))!!.length % 2 != 0))) {
                    // Current Xray REALITY shortId is hex bytes:
                    // odd length fails only inside the core.
                    (e)!!.add("shortId")
                }
                if ((trim((f)!!.spiderX))!!.isNotEmpty()
                    && !(trim((f)!!.spiderX))!!.startsWith("/")) {
                    (e)!!.add("spiderX")
                }
            }
            if ("vless".equals(p) && (trim((f)!!.flow))!!.isNotEmpty()
                && !(trim((f)!!.flow))!!.matches(Regex("xtls-rprx-vision(-udp443)?"))) {
                // Current Xray accepts only these VLESS flows;
                // the editor must not save an unconnectable one.
                (e)!!.add("flow")
            }
            if ("hysteria2".equals(p)
                && (trim((f)!!.pinSha256))!!.isNotEmpty()
                && !Profile.validPin(trim((f)!!.pinSha256))) {
                (e)!!.add("pinSha256")
            }
            if ("wireguard".equals(p)
                && (trim((f)!!.localAddress))!!.isNotEmpty()) {
                for (laEntry in (trim((f)!!.localAddress))!!.split(",")) {
                    if (!(validManualCidr(laEntry.trim { it <= ' ' }))) {
                        (e)!!.add("localAddress")
                        break
                    }
                }
            }
            if ("wireguard".equals(p)) {
                if ((trim((f)!!.presharedKey))!!.isNotEmpty()
                        && !(Profile.validWgKey(
                            trim((f)!!.presharedKey)))) {
                    (e)!!.add("presharedKey")
                }
                if ((trim((f)!!.reserved))!!.isNotEmpty()) {
                    var rb: List<String> =
                        (trim((f)!!.reserved))!!.split(",")
                    var rOk: Boolean = rb.size == 3 && rb.all {
                        var n: Int = Profile.parseInt(
                            it.trim { c -> c <= ' ' })
                        it.trim { c -> c <= ' ' }
                            .matches(Regex("[0-9]+"))
                            && n in 0..255
                    }
                    if (!rOk) (e)!!.add("reserved")
                }
                if ((trim((f)!!.remoteDns))!!.isNotEmpty()) {
                    for (d in (trim((f)!!.remoteDns))!!
                            .split(Regex("[,;\\s]+"))) {
                        var dv: String = d.trim { it <= ' ' }
                            .trim('[', ']')
                        if (dv.isNotEmpty()
                                && !Routing.isIpLiteral(dv)) {
                            (e)!!.add("remoteDns")
                            break
                        }
                    }
                }
            }
            if ("hysteria2".equals(p)) {
                for ((rate, key) in listOf(
                        Pair((f)!!.hy2Up, "hy2Up"),
                        Pair((f)!!.hy2Down, "hy2Down"))) {
                    if ((trim(rate))!!.isNotEmpty()
                            && Profile.hy2RateMbps(
                                trim(rate)) == null) {
                        (e)!!.add(key)
                    }
                }
                if ((trim((f)!!.hy2Mport))!!.isNotEmpty()) {
                    var mpOk: Boolean = (trim((f)!!.hy2Mport))!!
                        .split(",").all { part ->
                            var seg: List<String> = part
                                .trim { it <= ' ' }.split("-")
                            var nums: List<Int> = seg.map {
                                Profile.parseInt(it.trim { c -> c <= ' ' }) }
                            seg.size in 1..2 && nums.all { it in 1..65535 }
                                && (nums.size == 1 || nums[0] <= nums[1])
                        }
                    if (!mpOk) (e)!!.add("hy2Mport")
                }
                if ((trim((f)!!.hy2HopInterval) ?: "").isNotEmpty()) {
                    var hiParts: List<String> =
                        (trim((f)!!.hy2HopInterval) ?: "").split("-")
                    var hiNums: List<Int> = hiParts.map {
                        if (it.trim { c -> c <= ' ' }
                                .matches(Regex("[0-9]+")))
                            Profile.parseInt(it.trim { c -> c <= ' ' })
                        else -1 }
                    if (hiParts.size !in 1..2
                            || hiNums.any { it < 5 || it > 3600 }
                            || (hiNums.size == 2 && hiNums[0] > hiNums[1])) {
                        (e)!!.add("hy2HopInterval")
                    }
                }
                var minP: Int = Profile.parseInt(
                    trim((f)!!.hy2MinPacket))
                var maxP: Int = Profile.parseInt(
                    trim((f)!!.hy2MaxPacket))
                if ((trim((f)!!.hy2MinPacket))!!.isNotEmpty()
                        && (minP < 1 || minP > 2048)) {
                    (e)!!.add("hy2MinPacket")
                }
                if ((trim((f)!!.hy2MaxPacket))!!.isNotEmpty()
                        && (maxP < 1 || maxP > 2048
                            || ((trim((f)!!.hy2MinPacket))!!
                                .isNotEmpty() && maxP < minP))) {
                    (e)!!.add("hy2MaxPacket")
                }
            }
            for (hostField in listOf((f)!!.sni, (f)!!.host, (f)!!.path)) {
                var hv: String = trim(hostField) ?: ""
                if (hv.any { it.code < 0x20 || it.code == 0x7f }
                        || (hostField !== (f)!!.path && hv.isNotEmpty()
                            && (hv.contains(" ") || hv.contains("://")))) {
                    (e)!!.add("sni")
                    break
                }
            }
            if ((trim((f)!!.alpn))!!.isNotEmpty()
                && (trim((f)!!.alpn))!!.contains(" ")) {
                (e)!!.add("alpn")
            }
            if ((trim((f)!!.fingerprint))!!.isNotEmpty()
                && !(trim((f)!!.fingerprint))!!.matches(Regex("[A-Za-z0-9._-]{1,32}"))) {
                (e)!!.add("fingerprint")
            }
            // Credential formats + free fields (batch5-26/31).
            if ((trim((f)!!.mux))!!.isNotEmpty()
                && Profile.parseInt(trim((f)!!.mux)) < 0) {
                (e)!!.add("mux")
            }
            if ((trim((f)!!.targetStrategy))!!.isNotEmpty()
                && trim((f)!!.targetStrategy) !in
                    listOf("AsIs", "ForceIP", "UseIP", "UseIPv4", "UseIPv6", "ForceIPv4",
                        "ForceIPv6", "ForceIPv4v6", "ForceIPv6v4")) {
                (e)!!.add("targetStrategy")
            }
            if ((trim((f)!!.alterId))!!.isNotEmpty()
                && Profile.parseInt(trim((f)!!.alterId)) < 0) {
                (e)!!.add("alterId")
            }
            if ("wireguard".equals(p)
                && (trim((f)!!.localAddress))!!.isNotEmpty()
                && !(trim((f)!!.localAddress))!!
                    .matches(Regex("[0-9a-fA-F:.]+/\\d{1,3}(\\s*,\\s*[0-9a-fA-F:.]+/\\d{1,3})*"))) {
                (e)!!.add("localAddress")
            }
            // socks/http: username/password optional
            var transport: String? = normalizeTransport((f)!!.transport)
            if (((((((((!((transport)!!.isEmpty()) && !((transport)!!.equals("tcp"))) && !((transport)!!.equals("ws"))) && !((transport)!!.equals("grpc"))) && !((transport)!!.equals("xhttp"))) && !((transport)!!.equals("kcp"))) && !((transport)!!.equals("httpupgrade"))) && !((transport)!!.equals("h2"))) && !((transport)!!.equals("xdrive")))) {
                (e)!!.add("transport")
            }
            // xdrive params ride extraParams; validate what the
            // builder would reject so save fails openly, not connect.
            if ((transport)!!.equals("xdrive")) {
                var xdService: String? = trim(((f)!!.extraParams)!!.getOrDefault("xdriveService", ""))
                if (!((xdService)!!.isEmpty())
                        && !((xdService)!!.matches(Regex("[A-Za-z0-9._-]{1,64}")))) {
                    (e)!!.add("xdriveService")
                }
                var xdExtra: String? = trim(((f)!!.extraParams)!!.getOrDefault("xdriveExtra", ""))
                if (!((xdExtra)!!.isEmpty())) {
                    var xdExtraOk: Boolean = false
                    try {
                        xdExtraOk = (xdExtra)!!.length <= 16384 &&
                            MiniJson.parseObject(xdExtra) != null
                    } catch (ignored: Exception) {
                    }
                    if (!(xdExtraOk)) {
                        (e)!!.add("xdriveExtra")
                    }
                }
            }
            var security: String? = normalizeSecurity((f)!!.security)
            if ((((f)!!.security != null) && (((f)!!.security)!!.trim { it <= ' ' })!!.isEmpty())) {
                security = ""
            }
            if ((((!((security)!!.isEmpty()) && !((security)!!.equals("none"))) && !((security)!!.equals("tls"))) && !((security)!!.equals("reality")))) {
                (e)!!.add("security")
            }
            if (((security)!!.equals("reality") && (trim((f)!!.publicKeyReality))!!.isEmpty())) {
                (e)!!.add("reality-public-key")
            }
            // No silent downgrade (v2.78): settings the builder
            // cannot apply are explicit errors, never plain dial.
            if ((((p)!!.equals("socks") && !((security)!!.isEmpty())) && !((security)!!.equals("none")))) {
                (e)!!.add("security")
            }
            if (((((p)!!.equals("http") && !((security)!!.isEmpty())) && !((security)!!.equals("none"))) && !((security)!!.equals("tls")))) {
                (e)!!.add("security")
            }
            if ((("shadowsocks".equals(p) || "hysteria2".equals(p) || "wireguard".equals(p)) && !(transport)!!.isEmpty() && !("tcp".equals(transport)))) {
                (e)!!.add("transport")
            }
            // Values that validate here but fail connectability /
            // the builder later (v3.03 audit).
            if ((security)!!.equals("reality")) {
                var pbkOk: Boolean = false
                try {
                    pbkOk = ((B64.decode(trim((f)!!.publicKeyReality)))!!.size == 32)
                } catch (ignored: Exception) {
                }
                if (!(pbkOk)) {
                    (e)!!.add("reality-public-key")
                }
                var sid: String? = trim((f)!!.shortId)
                if ((!((sid)!!.isEmpty())
                        && (((sid)!!.length > 16) || (((sid)!!.length % 2) != 0)
                            || !((sid)!!.matches(Regex("[0-9a-fA-F]+")))))) {
                    (e)!!.add("shortId")
                }
                if ((!((transport)!!.isEmpty())
                        && !((java.util.Arrays.asList("tcp", "grpc", "xhttp"))!!.contains((transport)!!)))) {
                    (e)!!.add("transport")
                }
            }
            if ((transport)!!.equals("xhttp") && !((trim((f)!!.mode))!!.isEmpty())
                    && !((java.util.Arrays.asList("auto", "packet-up", "stream-up", "stream-one"))
                        !!.contains(((trim((f)!!.mode))!!.lowercase(Locale.ROOT))!!))) {
                (e)!!.add("mode")
            }
            var ht: String? = norm((f)!!.headerType)
            if (!((ht)!!.isEmpty()) && !((ht)!!.equals("none"))) {
                var htOk: Boolean = (if ((transport)!!.equals("kcp"))
                    (java.util.Arrays.asList("dns", "srtp", "utp", "wechat", "wechat-video", "dtls", "wireguard"))!!.contains((ht)!!)
                    else if ((transport)!!.equals("h2") || (transport)!!.equals("xdrive"))
                        false
                    else (ht)!!.equals("http"))
                if (!(htOk)) {
                    (e)!!.add("headerType")
                }
            }
            if (!((trim((f)!!.alterId))!!.isEmpty())
                    && !((trim((f)!!.alterId))!!.matches(Regex("[0-9]{1,9}")))) {
                (e)!!.add("alterId")
            }
            if ((p)!!.equals("vmess") && !((trim((f)!!.alterId))!!.isEmpty())
                    && (trim((f)!!.alterId))!!.matches(Regex("[0-9]{1,9}"))
                    && Profile.parseInt(trim((f)!!.alterId)) > 0) {
                // Current Xray removed VMess alterId; only 0 saves.
                (e)!!.add("alterId")
            }
            if ((p)!!.equals("vmess") && !((trim((f)!!.encryption))!!.isEmpty())
                    && !((java.util.Arrays.asList("auto", "aes-128-gcm", "chacha20-poly1305"))
                        !!.contains(((trim((f)!!.encryption))!!.lowercase(Locale.ROOT))!!))) {
                (e)!!.add("encryption")
            }
            var fpv: String? = norm((f)!!.fingerprint)
            if (!((fpv)!!.isEmpty())
                    && !((fpv)!!.matches(Regex("chrome|firefox|safari|ios|android|edge|360|qq|random|randomized|unsafe|none")))) {
                (e)!!.add("fingerprint")
            }
            var muxv: String? = trim((f)!!.mux)
            if (!((muxv)!!.isEmpty()) && !((muxv)!!.equals("true", true))
                    && !((muxv)!!.equals("false", true))
                    && !((muxv)!!.matches(Regex("[0-9]{1,9}")))) {
                (e)!!.add("mux")
            }
            if (!((trim((f)!!.tcpUserTimeout))!!.isEmpty())
                    && !((trim((f)!!.tcpUserTimeout))!!.matches(Regex("[0-9]{1,9}")))) {
                (e)!!.add("tcpUserTimeout")
            }
            if (!((trim((f)!!.targetStrategy))!!.isEmpty())
                    && !((java.util.Arrays.asList("AsIs", "ForceIP", "UseIP", "UseIPv4", "UseIPv6", "ForceIPv4",
                            "ForceIPv6", "ForceIPv4v6", "ForceIPv6v4"))
                        !!.contains((trim((f)!!.targetStrategy))!!))) {
                (e)!!.add("targetStrategy")
            }
            if (!(AntiDpi.isValidDialMode(trim((f)!!.dialMode)))) {
                (e)!!.add("dialMode")
            }
            if ((trim((f)!!.customOutbound))!!.isNotEmpty()) {
                try {
                    Profile.validatedOutboundJson(
                        trim((f)!!.customOutbound))
                } catch (ex: Exception) {
                    (e)!!.add("customOutbound")
                }
            }
            if ((p)!!.equals("customoutbound")
                    && (trim((f)!!.customOutbound))!!.isEmpty()
                    && (trim((f)!!.credential))!!.isEmpty()) {
                (e)!!.add("customOutbound")
            }
            if ((trim((f)!!.echOutbound))!!.isNotEmpty()) {
                try {
                    Profile.validatedOutboundJson(
                        trim((f)!!.echOutbound))
                } catch (ex: Exception) {
                    (e)!!.add("echOutbound")
                }
                if ((trim((f)!!.ech))!!.isEmpty()) {
                    (e)!!.add("echOutbound")
                }
            }
            if ((p)!!.equals("policygroup")) {
                var strat: String? = trim((f)!!.policyGroupType)
                if ((strat)!!.isNotEmpty() && strat !in listOf(
                        "leastPing", "leastLoad", "roundRobin",
                        "random", "first", "sticky")) {
                    (e)!!.add("policyGroupType")
                }
                var filt: String? = trim((f)!!.policyGroupFilter)
                if ((filt)!!.isNotEmpty()) {
                    try {
                        java.util.regex.Pattern.compile(filt)
                    } catch (ex: Exception) {
                        (e)!!.add("policyGroupFilter")
                    }
                }
            }
            if ((p)!!.equals("proxychain")) {
                var ids: MutableList<String?> =
                    Profile.parseChainMemberIds(
                        (f)!!.chainMemberIds)
                if (ids.size < 2
                        || java.util.HashSet<String?>(ids).size
                            != ids.size
                        || ids.any { (it ?: "").any { c ->
                            c <= ' ' } }) {
                    (e)!!.add("chainMemberIds")
                }
            }
            if ((p)!!.equals("hysteria")) {
                // v1 up/down rates validated like hy2 rates;
                // obfs may itself carry the obfs value in v1,
                // so obfsPassword is not required beside it.
                for ((rate, key) in listOf(
                        Pair((f)!!.hy2Up, "hy2Up"),
                        Pair((f)!!.hy2Down, "hy2Down"))) {
                    if ((trim(rate))!!.isNotEmpty()
                            && Profile.hy2RateMbps(
                                trim(rate)) == null) {
                        (e)!!.add(key)
                    }
                }
            }
            run {
                // Browser Dialer model, same gate as
                // Profile.connectability: OkHttp/WebView only
                // on ws/xhttp; other values rejected openly.
                var bd: String = trim((f)!!.browserDialer) ?: ""
                if (bd.isNotEmpty() && !"0".equals(bd)
                        && !"false".equals(bd, true)) {
                    if ("okhttp".equals(bd, true)
                            || "webview".equals(bd, true)) {
                        if (hasTransport(p)
                                && transport !in listOf(
                                    "ws", "xhttp")) {
                            (e)!!.add("browserDialer")
                        }
                    } else {
                        (e)!!.add("browserDialer")
                    }
                }
            }
            // finalMask is NOT validated here: a legacy/opaque
            // value must survive a rename-only edit so the user
            // can repair it (v2.30 keeper); the builder throws a
            // named error at connect time instead.
            return e
        }
        @JvmStatic fun isSupported(protocol: String?): Boolean {
            when (norm(protocol)) {
                "vmess", "vless", "shadowsocks", "socks", "http", "trojan", "wireguard", "hysteria2", "hysteria", "masque", "custom", "policygroup", "proxychain", "customoutbound" -> {
                    return true
                }
                else -> {
                    return false
                }
            }
        }
        /** Build the share link, or "" when validation fails. */
        @JvmStatic fun build(f: ManualProfile.Fields?): String? =
            buildInternal(f, false)
        // Editor save/repair (qa v3.02): a non-connectable
        // profile must still be saveable; connectability
        // gates connecting, not editing.
        internal @JvmStatic fun buildInternal(f: ManualProfile.Fields?, skipValidate: Boolean): String? {
            if (!skipValidate && !((validate(f))!!.isEmpty())) {
                return ""
            }
            if ((norm((f)!!.protocol))!!.equals("custom")) {
                var raw: String? = trim((f)!!.credential)
                if ((raw)!!.isEmpty()) {
                    raw = ((f)!!.extraParams)!!.getOrDefault("rawConfig", "")
                }
                // Rename inside the JSON so the edit really applies.
                try {
                    var cfg: MutableMap<String?, Any?>? = MiniJson.parseObject(raw)
                    if (!((trim((f)!!.name))!!.isEmpty())) {
                        (cfg)!!.put("remarks", trim((f)!!.name))
                        (cfg)!!.remove("name")
                    } else {
                        (cfg)!!.remove("remarks")
                        (cfg)!!.remove("name")
                    }
                    return MiniJson.stringify(cfg)
                } catch (e: Exception) {
                    return ""
                }
            }
            var p: String? = norm((f)!!.protocol)
            if ((p)!!.equals("customoutbound")) {
                var rawOb: String? = trim((f)!!.customOutbound)
                if ((rawOb)!!.isEmpty()) {
                    rawOb = trim((f)!!.credential)
                }
                return rawOb
            }
            if ((p)!!.equals("policygroup")
                    || (p)!!.equals("proxychain")) {
                // No share link; toEditedProfile builds the
                // profile directly.
                return ""
            }
            var name: String? = (if ((trim((f)!!.name))!!.isEmpty()) p else trim((f)!!.name))
            // Canonical host in the built link (v3.04 audit):
            // IDN -> punycode so build -> parse round-trips;
            // IPv6 literals keep their form for bracketing below.
            var addr: String? = trim((f)!!.address)
            if (!((addr)!!.contains(":"))) {
                addr = Profile.canonicalHost(addr) ?: addr
            }
            var port: Int = Profile.parseInt(trim((f)!!.port))
            if ((p)!!.equals("tor")) {
                var q: MutableMap<String?, String?>? =
                    LinkedHashMap<String?, String?>()
                for ((k, v) in ((f)!!.extraParams)!!.entries) {
                    if (k != null && !(v ?: "").isEmpty() &&
                            !internalOnlyKey(
                                k.lowercase(
                                    java.util.Locale.ROOT))) {
                        (q)!!.put(k, v)
                    }
                }
                var host: String? = addr
                if ((host)!!.contains(":") &&
                        !(host)!!.startsWith("[")) {
                    host = "[" + host + "]"
                }
                var link: String? = "tor://" + host +
                    (if (port in 1..65535) ":" + port else "")
                if (!((q)!!.isEmpty())) {
                    link += "?" + (q)!!.entries.joinToString("&") { (k, v) -> java.net.URLEncoder.encode(k, "UTF-8") + "=" + java.net.URLEncoder.encode(v, "UTF-8") }
                }
                return link + "#" + java.net.URLEncoder.encode(name, "UTF-8").replace("+", "%20")
            }
            if ((p)!!.equals("vmess")) {
                var net: String? = (if ((normalizeTransport((f)!!.transport))!!.isEmpty()) "tcp" else normalizeTransport((f)!!.transport))
                var tls: String? = (if ((normalizeSecurity((f)!!.security))!!.equals("tls")) "tls" else (if ((normalizeSecurity((f)!!.security))!!.equals("reality")) "reality" else ""))
                var json: String? = ((((((((((((((((((((((((("{\"v\":\"2\",\"ps\":" + MiniJson.stringify(name)) + ",\"add\":") + MiniJson.stringify(addr)) + ",\"port\":\"") + port) + "\",\"id\":") + MiniJson.stringify(exact((f)!!.uuid))) + ",\"aid\":") + MiniJson.stringify((if ((trim((f)!!.alterId))!!.isEmpty()) "0" else trim((f)!!.alterId)))) + ",\"scy\":") + MiniJson.stringify((if ((trim((f)!!.encryption))!!.isEmpty()) "auto" else trim((f)!!.encryption)))) + ",\"net\":") + MiniJson.stringify(net)) + ",\"type\":") + MiniJson.stringify((if ((trim((f)!!.headerType))!!.isEmpty()) "none" else trim((f)!!.headerType)))) + ",\"host\":") + MiniJson.stringify(trim((f)!!.host))) + ",\"path\":") + MiniJson.stringify(trim((f)!!.path))) + ",\"tls\":") + MiniJson.stringify(tls)) + ",\"sni\":") + MiniJson.stringify(trim((f)!!.sni))) + ",\"fp\":") + MiniJson.stringify(trim((f)!!.fingerprint)))
                // Security/advanced fields the editor shows for VMess
                // must be written too: renaming alone silently dropped
                // allowInsecure/alpn/pin and broke self-signed servers
                // (audit v2.29).
                var vmessExtra: Array<Array<String?>>? = arrayOf(arrayOf("allowInsecure", trim((f)!!.allowInsecure)), arrayOf("alpn", trim((f)!!.alpn)), arrayOf("ech", trim((f)!!.ech)), arrayOf("pcs", trim((f)!!.certFingerprint)), arrayOf("finalMask", trim((f)!!.finalMask)), arrayOf("mux", trim((f)!!.mux)), arrayOf("dialMode", trim((f)!!.dialMode)), arrayOf("cipherSuites", trim((f)!!.cipherSuites)), arrayOf("curvePreferences", trim((f)!!.curvePreferences)), arrayOf("sessionResumption", trim((f)!!.sessionResumption)), arrayOf("vcn", trim((f)!!.verifyName)), arrayOf("decoySni", trim((f)!!.decoySni)), arrayOf("tcpUserTimeout", trim((f)!!.tcpUserTimeout)), arrayOf("browserDialer", trim((f)!!.browserDialer)), arrayOf("targetStrategy", trim((f)!!.targetStrategy)), arrayOf("spx", trim((f)!!.spiderX)), arrayOf("pqv", trim((f)!!.pqv)), arrayOf("mode", trim((f)!!.mode)), arrayOf("serviceName", trim((f)!!.serviceName)), arrayOf("pbk", trim((f)!!.publicKeyReality)), arrayOf("sid", trim((f)!!.shortId)))
                __loop3@ for (kv in (vmessExtra)!!) {
                    if (!(((kv)!![1])!!.isEmpty())) {
                        json += ((("," + MiniJson.stringify((kv)!![0])) + ":") + MiniJson.stringify((kv)!![1]))
                    }
                }
                var core: MutableSet<String?>? = java.util.HashSet<String?>(java.util.Arrays.asList("v", "ps", "add", "port", "id", "aid", "scy", "net", "type", "host", "path", "tls", "sni", "fp", "allowInsecure", "alpn", "ech", "pcs", "finalMask", "mux", "dialMode", "cipherSuites", "curvePreferences", "sessionResumption", "vcn", "decoySni", "tcpUserTimeout", "browserDialer", "targetStrategy", "spx", "pqv", "mode", "serviceName", "pbk", "sid"))
                var seenKeys: MutableSet<String?>? = java.util.HashSet<String?>()
                __loop4@ for (e in (((f)!!.extraParams)!!.entries)!!) {
                    var key: String? = (if (((e)!!.key)!!.startsWith("vmess_")) ((e)!!.key)!!.substring(6) else (e)!!.key)
                    var lk: String? = (key)!!.lowercase(java.util.Locale.ROOT)
                    if (internalOnlyKey(lk)) continue@__loop4
                    if (((core)!!.contains((key)!!) || (exact((e)!!.value))!!.isEmpty())) {
                        continue@__loop4
                    }
                    if (!((seenKeys)!!.add(key))) continue@__loop4
                    json += ((("," + MiniJson.stringify(key)) + ":") + MiniJson.stringify(exact((e)!!.value)))
                }
                json += "}"
                return ("vmess://" + B64.encode((json)!!.toByteArray(StandardCharsets.UTF_8)))
            }
            var q: MutableMap<String?, String?>? = LinkedHashMap<String?, String?>()
            var scheme: String? = null
            var userinfo: String? = ""
            when (p) {
                "vless" -> {
                    scheme = "vless"
                    userinfo = exact((f)!!.uuid)
                    put(q, "encryption", (if ((trim((f)!!.encryption))!!.isEmpty()) "none" else trim((f)!!.encryption)))
                    put(q, "flow", trim((f)!!.flow))
                    addTransportSecurity(f, q)
                }
                "trojan" -> {
                    scheme = "trojan"
                    userinfo = exact((f)!!.password)
                    addTransportSecurity(f, q)
                }
                "hysteria" -> {
                    // v1 share link carries the preserved
                    // fields; alpn/allowInsecure ride the
                    // generic puts below, auth rides userinfo
                    // (and extraParams auth if it differs).
                    scheme = "hysteria"
                    userinfo = exact((f)!!.password)
                    put(q, "sni", trim((f)!!.sni))
                    put(q, "obfs", trim((f)!!.obfs))
                    put(q, "obfs-password",
                        exact((f)!!.obfsPassword))
                    put(q, "upmbps", trim((f)!!.hy2Up))
                    put(q, "downmbps", trim((f)!!.hy2Down))
                }
                "hysteria2" -> {
                    scheme = "hysteria2"
                    userinfo = exact((f)!!.password)
                    put(q, "sni", trim((f)!!.sni))
                    put(q, "obfs", norm((f)!!.obfs))
                    put(q, "obfs-password", exact((f)!!.obfsPassword))
                    put(q, "pinSHA256", trim((f)!!.pinSha256))
                    put(q, "up", trim((f)!!.hy2Up))
                    put(q, "down", trim((f)!!.hy2Down))
                    put(q, "mport", trim((f)!!.hy2Mport))
                    put(q, "hopInterval",
                        trim((f)!!.hy2HopInterval))
                    put(q, "minPacketSize",
                        trim((f)!!.hy2MinPacket))
                    put(q, "maxPacketSize",
                        trim((f)!!.hy2MaxPacket))
                }
                "shadowsocks" -> {
                    scheme = "ss"
                    put(q, "sni", trim((f)!!.sni))
                    var cred: String? = (((trim((f)!!.method))!!.lowercase(Locale.ROOT) + ":") + exact((f)!!.password))
                    userinfo = B64.encodeUrlNoPad((cred)!!.toByteArray(StandardCharsets.UTF_8))
                }
                "socks", "http" -> {
                    scheme = p
                    if ((!((exact((f)!!.username))!!.isEmpty()) || !((exact((f)!!.password))!!.isEmpty()))) {
                        userinfo = (exact((f)!!.username) + ((if ((exact((f)!!.password))!!.isEmpty()) "" else (":" + exact((f)!!.password)))))
                    }
                    if (((p)!!.equals("http") && (normalizeSecurity((f)!!.security))!!.equals("tls"))) {
                        (q)!!.put("security", "tls")
                        put(q, "sni", trim((f)!!.sni))
                    }
                }
                "wireguard" -> {
                    scheme = "wireguard"
                    userinfo = exact((f)!!.privateKey)
                    put(q, "publicKey", trim((f)!!.publicKey))
                    put(q, "address", trim((f)!!.localAddress))
                    put(q, "mtu", trim((f)!!.mtu))
                    put(q, "presharedKey",
                        trim((f)!!.presharedKey))
                    put(q, "reserved", trim((f)!!.reserved))
                    put(q, "dns", trim((f)!!.remoteDns))
                }
                "masque" -> {
                    scheme = "masque"
                    userinfo = exact((f)!!.credential)
                    put(q, "sni", trim((f)!!.sni))
                }
                "custom" -> {
                    scheme = p
                    userinfo = exact((f)!!.credential)
                }
                else -> {
                    return ""
                }
            }
            put(q, "mux", trim((f)!!.mux))
            put(q, "finalMask", trim((f)!!.finalMask))
            put(q, "dialMode", trim((f)!!.dialMode))
            put(q, "decoySni", trim((f)!!.decoySni))
            put(q, "tcpUserTimeout", trim((f)!!.tcpUserTimeout))
            put(q, "browserDialer", trim((f)!!.browserDialer))
            put(q, "targetStrategy", trim((f)!!.targetStrategy))
            put(q, "allowInsecure", trim((f)!!.allowInsecure))
            put(q, "alpn", trim((f)!!.alpn))
            put(q, "cipherSuites", trim((f)!!.cipherSuites))
            put(q, "curvePreferences", trim((f)!!.curvePreferences))
            put(q, "sessionResumption", trim((f)!!.sessionResumption))
            put(q, "ech", trim((f)!!.ech))
            put(q, "echOutbound", trim((f)!!.echOutbound))
            put(q, "customOutbound", trim((f)!!.customOutbound))
            put(q, "vcn", trim((f)!!.verifyName))
            put(q, "pcs", trim((f)!!.certFingerprint))
            put(q, "spx", trim((f)!!.spiderX))
            put(q, "pqv", trim((f)!!.pqv))
            put(q, "mode", trim((f)!!.mode))
            put(q, "serviceName", trim((f)!!.serviceName))
            put(q, "headerType", trim((f)!!.headerType))
            __loop5@ for (e in (((f)!!.extraParams)!!.entries)!!) {
                var key: String? = trim((e)!!.key)
                var `value`: String? = exact((e)!!.value)
                // Internal-only keys never enter the built link
                // (audit v2.80): detour_credential leaked into
                // rawLink and then share/export; legacy clash_*/consent
                // markers likewise stay inside the app.
                var lk: String? = (key)!!.lowercase(java.util.Locale.ROOT)
                if (internalOnlyKey(lk)) continue@__loop5
                if (((!((key)!!.isEmpty()) && !((`value`)!!.isEmpty())) && !((q)!!.containsKey(key)))) {
                    (q)!!.put(key, `value`)
                }
            }
            var sb: StringBuilder? = StringBuilder(scheme).append("://")
            if (!((userinfo)!!.isEmpty())) {
                // SS userinfo is already base64url; others are pct-encoded
                // per component so ':' separators survive.
                if ((p)!!.equals("shadowsocks")) {
                    ((sb)!!.append(userinfo))!!.append('@')
                } else {
                    var colon: Int = (userinfo)!!.indexOf(':')
                    if (((colon >= 0) && ((((p)!!.equals("socks") || (p)!!.equals("http")) || (p)!!.equals("masque"))))) {
                        ((((sb)!!.append(Profile.pctEncode((userinfo)!!.substring(0, colon))))!!.append(':'))!!.append(Profile.pctEncode((userinfo)!!.substring((colon + 1)))))!!.append('@')
                    } else {
                        ((sb)!!.append(Profile.pctEncode(userinfo)))!!.append('@')
                    }
                }
            }
            // Addressless profiles: never emit ":-1" or a
            // dangling colon.
            if (!((addr)!!.isEmpty())) {
                if (((addr)!!.contains(":") && !((addr)!!.startsWith("[")))) {
                    (((sb)!!.append('['))!!.append(addr))!!.append(']')
                } else {
                    (sb)!!.append(addr)
                }
                if (port > 0) ((sb)!!.append(':'))!!.append(port)
            }
            if (!((q)!!.isEmpty())) {
                (sb)!!.append('?')
                var first: Boolean = true
                __loop6@ for (e in ((q)!!.entries)!!) {
                    if (!(first)) {
                        (sb)!!.append('&')
                    }
                    first = false
                    (((sb)!!.append(Profile.pctEncode((e)!!.key)))!!.append('='))!!.append(Profile.pctEncode((e)!!.value))
                }
            }
            ((sb)!!.append('#'))!!.append(Profile.pctEncode(name))
            return (sb)!!.toString()
        }
        private @JvmStatic fun addTransportSecurity(f: ManualProfile.Fields?, q: MutableMap<String?, String?>?) {
            var transport: String? = normalizeTransport((f)!!.transport)
            if (!((transport)!!.isEmpty())) {
                (q)!!.put("type", transport)
            }
            var security: String? = (if ((((f)!!.security == null) || (((f)!!.security)!!.trim { it <= ' ' })!!.isEmpty())) "" else normalizeSecurity((f)!!.security))
            if (!((security)!!.isEmpty())) {
                (q)!!.put("security", security)
            }
            put(q, "sni", trim((f)!!.sni))
            put(q, "host", trim((f)!!.host))
            put(q, "path", trim((f)!!.path))
            put(q, "fp", trim((f)!!.fingerprint))
            if ((security)!!.equals("reality")) {
                put(q, "pbk", trim((f)!!.publicKeyReality))
                put(q, "sid", trim((f)!!.shortId))
            }
        }
        private @JvmStatic fun put(q: MutableMap<String?, String?>?, key: String?, `value`: String?) {
            if (((`value` != null) && !((`value`)!!.isEmpty()))) {
                (q)!!.put(key, `value`)
            }
        }
        /** Secret/credential fields are never trimmed (audit v2.72):
             *  a password with edge spaces is a different password, and a
             *  rename-only edit must not silently corrupt it. */
        private @JvmStatic fun exact(s: String?): String? {
            return (if ((s == null)) "" else s)
        }
        /** Whitespace-only secret is no secret (audit v2.73):
             *  edge spaces around real content stay preserved
             *  (v2.72), but "   " must not pass as a password/uuid. */
        private @JvmStatic fun blankSecret(s: String?): Boolean {
            return ((s == null) || ((s)!!.trim { it <= ' ' })!!.isEmpty())
        }
        /** Address must be a bare host/IP literal (audit v2.72): the
             *  raw value is placed in the link authority, so URI
             *  delimiters (@ / ? #), whitespace/control and stray
             *  brackets/colons would inject userinfo, path, query or a
             *  second port. Bracketed/bare IPv6 (with optional zone) and
             *  ordinary hostnames/IPs stay valid. */
        internal @JvmStatic fun validAddress(raw: String?): Boolean {
            var a: String? = trim(raw)
            if (((a)!!.isEmpty() || ((a)!!.length > 255))) {
                return false
            }
            var i____loop7: Int = 0
            __loop7@ while ((i____loop7 < (a)!!.length)) {
                var c: Char = (a)!![i____loop7]
                if ((((c <= ' ') || ((c).toInt() == 0x7f)) || (("@/?#\\^`{|}<>\"'".indexOf(c)).toInt() >= 0))) {
                    return false
                }
                i____loop7++
            }
            var host: String? = a
            var bracketed: Boolean = ((a)!!.startsWith("[") || (a)!!.endsWith("]"))
            if (bracketed) {
                if (!((((a)!!.startsWith("[") && (a)!!.endsWith("]")) && ((a)!!.length > 2)))) {
                    return false
                }
                host = (a)!!.substring(1, ((a)!!.length - 1))
                if (!((host)!!.contains(":"))) {
                    return false
                }
            }
            if ((host)!!.contains(":")) {
                // IPv6 literal must really parse (audit v2.73):
                // ":::", "1::2::3", "12345::" passed the old
                // charset regex. Optional zone after %.
                var zp: Array<String?>? = java.util.regex.Pattern.compile("%").split((host)!!, -(1))
                if (((zp)!!.size > 2)) {
                    return false
                }
                if ((((zp)!!.size == 2) && !(((zp)!![1])!!.matches(Regex("[0-9A-Za-z._~-]+"))))) {
                    return false
                }
                return (Routing.expandIpv6((zp)!![0]) != null)
            }
            if ((((host)!!.contains("[") || (host)!!.contains("]")) || (host)!!.contains("%"))) {
                return false
            }
            // Hostname/IPv4 via the shared canonicalHost (v3.04
            // audit): IDN valid, underscore rejected everywhere,
            // one trailing dot, all-numeric only a real quad.
            return Profile.canonicalHost(host) != null
        }
        private @JvmStatic fun norm(s: String?): String? {
            return (if ((s == null)) "" else ((s)!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT))
        }
        private @JvmStatic fun trim(s: String?): String? {
            return (if ((s == null)) "" else (s)!!.trim { it <= ' ' })
        }
        /**
             * Fill editor fields from any stored profile (manual, subscription
             * or imported). Structured fields are mapped per protocol; every
             * remaining parameter lands in extraParams so nothing is hidden or
             * dropped when the edited config is saved.
             */
        @JvmStatic fun fromProfile(p: Profile?): ManualProfile.Fields? {
            var f: ManualProfile.Fields? = ManualProfile.Fields()
            if ((p == null)) {
                return f
            }
            (f)!!.protocol = (p)!!.protocol
            (f)!!.name = (p)!!.name
            (f)!!.address = (p)!!.address
            (f)!!.port = java.lang.String.valueOf((p)!!.port)
            ((f)!!.extraParams)!!.putAll(((p)!!.params)!!)
            var used: java.util.function.Consumer<String?>? = object : java.util.function.Consumer<String?> { override fun accept(k: String?) { ((f)!!.extraParams)!!.remove(k) } }
            // Alias group (P3-63): only aliases EQUAL to the chosen
            // structured value are consumed; a differing alias
            // stays in extraParams so an edit never silently
            // deletes it (build() re-emits it beside the field).
            fun usedAliases(vararg keys: String?) {
                var chosen: String = (p)!!.paramAny(*keys) ?: ""
                for (k in keys) {
                    var v: String = (p)!!.`param`(k) ?: ""
                    if (v.isEmpty() || v.equals(chosen)) {
                        ((f)!!.extraParams)!!.remove(k)
                    }
                }
            }
            fun usedAliasValue(chosen: String?, vararg keys: String?) {
                for (k in keys) {
                    var v: String = (p)!!.`param`(k) ?: ""
                    if (v.isEmpty() || v.equals(chosen ?: "")) {
                        ((f)!!.extraParams)!!.remove(k)
                    }
                }
            }
            if ("custom".equals(norm((p)!!.protocol))) {
                // Raw JSON lives in the credential field; kind/
                // variant/min-version are re-derived from it on
                // save, so showing them as editable extras beside
                // an empty credential field was dead UI (v2.54).
                (f)!!.credential = (p)!!.`param`("rawConfig")
                (used)!!.accept("rawConfig")
            }
            // customKind/customVariant/coreMinVersion stay in
            // extraParams: hidden in the editor, preserved and
            // reapplied on save (not all are re-derivable).
            when (norm((p)!!.protocol)) {
                "vmess", "vless" -> {
                    (f)!!.uuid = (p)!!.credential
                    (f)!!.flow = (p)!!.`param`("flow")
                    (used)!!.accept("flow")
                    (f)!!.encryption = (p)!!.paramAny("encryption", "scy")
                    usedAliases("encryption", "scy")
                }
                "trojan", "hysteria2", "hysteria" -> {
                    (f)!!.password = (p)!!.credential
                }
                "shadowsocks" -> {
                    (f)!!.method = (p)!!.`param`("method")
                    (used)!!.accept("method")
                    (f)!!.password = (p)!!.credential
                    (f)!!.sni = (p)!!.paramAny("sni", "serverName", "peer")
                    usedAliases("sni", "serverName", "peer")
                }
                "socks", "http" -> {
                    (f)!!.username = (p)!!.credential
                    (f)!!.password = (p)!!.`param`("pass")
                    (used)!!.accept("pass")
                    (f)!!.security = (if (((p)!!.`param`("security"))!!.isEmpty()) "" else normalizeSecurity((p)!!.`param`("security")))
                    (used)!!.accept("security")
                    (f)!!.sni = (p)!!.paramAny("sni", "serverName", "peer")
                    usedAliases("sni", "serverName", "peer")
                }
                "wireguard" -> {
                    (f)!!.privateKey = (p)!!.credential
                    (f)!!.publicKey = (p)!!.paramAny("publicKey", "pubkey", "public_key", "peerPublicKey")
                    usedAliases("publicKey", "pubkey", "public_key", "peerPublicKey")
                    (f)!!.localAddress = (p)!!.`param`("address")
                    (used)!!.accept("address")
                    (f)!!.mtu = (p)!!.`param`("mtu")
                    (used)!!.accept("mtu")
                    (f)!!.presharedKey = (p)!!.paramAny(
                        "presharedKey", "presharedkey",
                        "preSharedKey", "psk")
                    usedAliases("presharedKey", "presharedkey",
                        "preSharedKey", "psk")
                    (f)!!.reserved = (p)!!.`param`("reserved")
                    (used)!!.accept("reserved")
                    (f)!!.remoteDns = (p)!!.paramAny("dns",
                        "remoteDNS", "remoteDns")
                    usedAliases("dns", "remoteDNS", "remoteDns")
                }
                "masque" -> {
                    (f)!!.sni = (p)!!.paramAny("sni", "serverName", "peer")
                    usedAliases("sni", "serverName", "peer")
                    (f)!!.credential = (p)!!.credential
                }
                "custom" -> {
                }
                else -> {
                    // credential already holds rawConfig
                    (f)!!.credential = (p)!!.credential
                }
            }
            if ("hysteria2".equals(norm((p)!!.protocol))) {
                (f)!!.sni = (p)!!.paramAny("sni", "peer", "serverName")
                usedAliases("sni", "peer", "serverName")
                (f)!!.obfs = (p)!!.`param`("obfs")
                (used)!!.accept("obfs")
                (f)!!.obfsPassword = (p)!!.paramAny("obfs-password", "obfsPassword")
                usedAliases("obfs-password", "obfsPassword")
                // Hysteria2 pinSHA256 is the cert fingerprint; a pcs
                // value is the same cert pin under its Xray name.
                // Raw value kept so an invalid pin stays visible and
                // editable instead of silently vanishing.
                (f)!!.pinSha256 = (if (!(((p)!!.`param`("pinSHA256"))!!.isEmpty())) (p)!!.`param`("pinSHA256") else (p)!!.`param`("pcs"))
                usedAliasValue((f)!!.pinSha256, "pinSHA256", "pcs")
                (f)!!.hy2Up = (p)!!.paramAny("upmbps",
                    "upMbps", "brutalUp", "up")
                (f)!!.hy2Down = (p)!!.paramAny("downmbps",
                    "downMbps", "brutalDown", "down")
                (f)!!.hy2Mport = (p)!!.paramAny("mport",
                    "ports", "portHopping")
                (f)!!.hy2HopInterval = (p)!!.paramAny(
                    "hopInterval", "hop-interval")
                (f)!!.hy2MinPacket = (p)!!.paramAny(
                    "minPacketSize", "min-packet-size")
                (f)!!.hy2MaxPacket = (p)!!.paramAny(
                    "maxPacketSize", "max-packet-size")
                usedAliases("upmbps", "upMbps", "brutalUp", "up")
                usedAliases("downmbps", "downMbps", "brutalDown", "down")
                usedAliases("mport", "ports", "portHopping")
                usedAliases("hopInterval", "hop-interval")
                usedAliases("minPacketSize", "min-packet-size")
                usedAliases("maxPacketSize", "max-packet-size")
            }
            if ("proxychain".equals(norm((p)!!.protocol))) {
                (f)!!.chainMemberIds =
                    (p)!!.`param`("chainMemberIds")
                (f)!!.chainMemberIdsOriginal =
                    (p)!!.`param`("chainMemberIds")
                (f)!!.chainMembersMissing =
                    (p)!!.`param`("chainMembersMissing")
                (used)!!.accept("chainMemberIds")
                (used)!!.accept("chainMembersMissing")
            }
            if ("hysteria".equals(norm((p)!!.protocol))) {
                (f)!!.sni = (p)!!.paramAny("sni", "peer")
                usedAliases("sni", "peer")
                (f)!!.obfs = (p)!!.`param`("obfs")
                (used)!!.accept("obfs")
                (f)!!.obfsPassword = (p)!!.paramAny(
                    "obfs-password", "obfsPassword")
                usedAliases("obfs-password", "obfsPassword")
                (f)!!.hy2Up = (p)!!.paramAny(
                    "upmbps", "upMbps", "up")
                (f)!!.hy2Down = (p)!!.paramAny(
                    "downmbps", "downMbps", "down")
                usedAliases("upmbps", "upMbps", "up")
                usedAliases("downmbps", "downMbps", "down")
                // Auth in query form becomes the password
                // field; a differing auth param stays in
                // extraParams verbatim.
                var authParam: String? = (p)!!.paramAny(
                    "auth", "authStr", "auth_str")
                if (((f)!!.password ?: "").isEmpty()
                        && !(authParam ?: "").isEmpty()) {
                    (f)!!.password = authParam
                    usedAliases("auth", "authStr", "auth_str")
                }
            }
            var proto: String? = norm((p)!!.protocol)
            if ((((proto)!!.equals("vmess") || (proto)!!.equals("vless")) || (proto)!!.equals("trojan"))) {
                // Aliases canonicalized so the chooser shows the
                // real transport/security, not a silent reset to
                // tcp/none on save (audit v2.76).
                (f)!!.transport = normalizeTransport((p)!!.`param`("type"))
                (used)!!.accept("type")
                (f)!!.security = (if (((p)!!.`param`("security"))!!.isEmpty()) "" else normalizeSecurity((p)!!.`param`("security")))
                (used)!!.accept("security")
                (f)!!.sni = (p)!!.paramAny("sni", "serverName", "peer")
                usedAliases("sni", "serverName", "peer")
                (f)!!.host = (p)!!.`param`("host")
                (used)!!.accept("host")
                (f)!!.path = (p)!!.`param`("path")
                (used)!!.accept("path")
                (f)!!.fingerprint = (p)!!.paramAny("fp", "fingerprint", "utls")
                usedAliases("fp", "fingerprint", "utls")
                (f)!!.publicKeyReality = (p)!!.`param`("pbk")
                (used)!!.accept("pbk")
                (f)!!.shortId = (p)!!.`param`("sid")
                (used)!!.accept("sid")
                // VMess legacy mirrors of structured fields:
                // consumed only when they agree with the field;
                // a differing mirror stays visible (P3-63).
                usedAliasValue((p)!!.name, "vmess_ps")
                usedAliasValue((p)!!.address, "vmess_add")
                usedAliasValue(java.lang.String.valueOf((p)!!.port),
                    "vmess_port")
                usedAliasValue((p)!!.credential, "vmess_id")
                usedAliasValue((f)!!.encryption, "vmess_scy")
                usedAliasValue((f)!!.transport, "vmess_net")
                usedAliasValue((f)!!.security, "vmess_tls")
                usedAliasValue((f)!!.host, "vmess_host")
                usedAliasValue((f)!!.path, "vmess_path")
                usedAliasValue((f)!!.sni, "vmess_sni")
                usedAliasValue((f)!!.fingerprint, "vmess_fp")
            }
            (f)!!.mux = (p)!!.`param`("mux")
            (used)!!.accept("mux")
            (f)!!.finalMask = (p)!!.paramAny("finalMask", "finalmask")
            usedAliases("finalMask", "finalmask")
            (f)!!.dialMode = (p)!!.dialMode()
            usedAliasValue((f)!!.dialMode, "dialMode", "dialmode",
                "dial_mode", "exit_dialmode", "exitDialMode")
            (f)!!.decoySni = (p)!!.paramAny("decoySni", "decoy_sni")
            usedAliases("decoySni", "decoy_sni")
            (f)!!.tcpUserTimeout = (p)!!.`param`("tcpUserTimeout")
            (used)!!.accept("tcpUserTimeout")
            (f)!!.browserDialer = (p)!!.paramAny("browserDialer", "browser_dialer")
            usedAliases("browserDialer", "browser_dialer")
            (f)!!.targetStrategy = (p)!!.`param`("targetStrategy")
            (used)!!.accept("targetStrategy")
            (f)!!.allowInsecure = if ((p)!!.insecureFlag()) "1" else
                (p)!!.paramAny("allowInsecure", "insecure", "allow_insecure", "allow-insecure", "skipCertVerify", "skip-cert-verify", "skip_cert_verify", "insecureSkipVerify", "tlsInsecure", "tls_insecure")
            for (a in (Profile.INSECURE_ALIASES)!!) (used)!!.accept(a)
            (f)!!.alpn = (p)!!.`param`("alpn")
            (used)!!.accept("alpn")
            (f)!!.cipherSuites = (p)!!.paramAny("cipherSuites", "cs")
            usedAliases("cipherSuites", "cs")
            (f)!!.curvePreferences = (p)!!.`param`("curvePreferences")
            (used)!!.accept("curvePreferences")
            (f)!!.sessionResumption = (p)!!.paramAny("sessionResumption", "enableSessionResumption")
            usedAliases("sessionResumption", "enableSessionResumption")
            (f)!!.ech = (p)!!.`param`("ech")
            (used)!!.accept("ech")
            (f)!!.echOutbound = (p)!!.`param`("echOutbound")
            (used)!!.accept("echOutbound")
            (f)!!.customOutbound = (p)!!.`param`("customOutbound")
            (used)!!.accept("customOutbound")
            (f)!!.policyGroupType = (p)!!.paramAny(
                "policyGroupType", "policyGroupStrategy")
            usedAliases("policyGroupType", "policyGroupStrategy")
            (f)!!.policyGroupFilter =
                (p)!!.`param`("policyGroupFilter")
            (used)!!.accept("policyGroupFilter")
            (f)!!.policyGroupSubscriptionId =
                (p)!!.`param`("policyGroupSubscriptionId")
            (used)!!.accept("policyGroupSubscriptionId")
            (f)!!.policyGroupFallback = (p)!!.paramAny(
                "policyGroupFallbackTag", "policyGroupFallback")
            usedAliases("policyGroupFallbackTag",
                "policyGroupFallback")
            (f)!!.verifyName = (p)!!.`param`("vcn")
            (used)!!.accept("vcn")
            if (!("hysteria2".equals(norm((p)!!.protocol)))) {
                // Cert fingerprint field only: a base64 pinSHA256 is
                // an SPKI pin and stays in extraParams verbatim. Raw
                // cert value kept (even invalid) so it stays editable.
                if (!(((p)!!.`param`("pcs"))!!.isEmpty())) {
                    (f)!!.certFingerprint = (p)!!.`param`("pcs")
                } else if (((p)!!.`param`("pinSHA256"))!!.matches(Regex("[0-9a-fA-F:]+"))) {
                    (f)!!.certFingerprint = (p)!!.`param`("pinSHA256")
                }
                usedAliasValue((f)!!.certFingerprint,
                    "pcs", "pinSHA256")
            }
            (f)!!.spiderX = (p)!!.`param`("spx")
            (used)!!.accept("spx")
            (f)!!.pqv = (p)!!.`param`("pqv")
            (used)!!.accept("pqv")
            (f)!!.mode = (p)!!.`param`("mode")
            (used)!!.accept("mode")
            (f)!!.serviceName = (p)!!.`param`("serviceName")
            (used)!!.accept("serviceName")
            (f)!!.headerType = (p)!!.`param`("headerType")
            (used)!!.accept("headerType")
            (f)!!.alterId = (p)!!.`param`("alterId")
            (used)!!.accept("alterId")
            return f
        }
        /**
             * Build the edited profile from editor fields, or null when the
             * fields do not form a connectable config. The edited config
             * becomes a manual config (detached from its subscription) so a
             * subscription refresh can never silently overwrite the edit;
             * ping results are reset because the endpoint may have changed.
             */
        internal @JvmStatic fun compareVersion(a: String?, b: String?): Int {
            var x: Array<String?>? = java.util.regex.Pattern.compile("\\.").split((trim(a))!!)
            var y: Array<String?>? = java.util.regex.Pattern.compile("\\.").split((trim(b))!!)
            var i____loop10: Int = 0
            __loop10@ while ((i____loop10 < Math.max((x)!!.size, (y)!!.size))) {
                var xi: Int = (if ((i____loop10 < (x)!!.size)) Profile.parseInt((x)!![i____loop10]) else 0)
                var yi: Int = (if ((i____loop10 < (y)!!.size)) Profile.parseInt((y)!![i____loop10]) else 0)
                if ((xi != yi)) {
                    return java.lang.Integer.compare(xi, yi)
                }
                i____loop10++
            }
            return 0
        }
        @JvmStatic fun toEditedProfile(f: ManualProfile.Fields?): Profile? {
            if ("proxychain".equals(norm((f)!!.protocol))) {
                var cp: Profile? = Profile()
                (cp)!!.protocol = "proxychain"
                (cp)!!.name = if ((trim((f)!!.name))!!.isEmpty())
                    "Proxy chain" else trim((f)!!.name)
                var ids: MutableList<String?> =
                    Profile.parseChainMemberIds(
                        (f)!!.chainMemberIds)
                if (ids.isNotEmpty()) {
                    ((cp)!!.params)!!.put("chainMemberIds",
                        ids.joinToString(","))
                }
                // Finding 35: preserve the missing marker when
                // the member list is unchanged (rename-only
                // edit); only an explicitly re-specified list
                // clears it, and service-side resolution then
                // judges the new members.
                var origIds: MutableList<String?> =
                    Profile.parseChainMemberIds(
                        (f)!!.chainMemberIdsOriginal)
                var missMark: String =
                    trim((f)!!.chainMembersMissing) ?: ""
                if (missMark.isNotEmpty() &&
                        !"0".equals(missMark) &&
                        !"false".equals(missMark, true) &&
                        ids == origIds) {
                    ((cp)!!.params)!!.put(
                        "chainMembersMissing", "1")
                }
                for (e in (((f)!!.extraParams)!!.entries)!!) {
                    var ek: String? = (e)!!.key
                    if (!((cp)!!.params)!!.containsKey(ek)
                            && !internalOnlyKey(
                                (ek)!!.lowercase(Locale.ROOT))) {
                        ((cp)!!.params)!!.put(ek, (e)!!.value)
                    }
                }
                (cp)!!.manual = true
                (cp)!!.refreshId()
                return cp
            }
            if ("policygroup".equals(norm((f)!!.protocol))) {
                var gp: Profile? = Profile()
                (gp)!!.protocol = "policygroup"
                (gp)!!.name = if ((trim((f)!!.name))!!.isEmpty())
                    "Policy group" else trim((f)!!.name)
                fun gput(k: String, v: String?) {
                    if ((trim(v))!!.isNotEmpty()) {
                        ((gp)!!.params)!!.put(k, trim(v))
                    }
                }
                gput("policyGroupType", (f)!!.policyGroupType)
                gput("policyGroupFilter", (f)!!.policyGroupFilter)
                gput("policyGroupSubscriptionId",
                    (f)!!.policyGroupSubscriptionId)
                gput("policyGroupFallbackTag",
                    (f)!!.policyGroupFallback)
                for (e in (((f)!!.extraParams)!!.entries)!!) {
                    var ek: String? = (e)!!.key
                    if (!((gp)!!.params)!!.containsKey(ek)
                            && !internalOnlyKey(
                                (ek)!!.lowercase(Locale.ROOT))) {
                        ((gp)!!.params)!!.put(ek, (e)!!.value)
                    }
                }
                (gp)!!.manual = true
                (gp)!!.refreshId()
                return gp
            }
            var link: String? = buildInternal(f, true)
            if ((link)!!.isEmpty()) {
                return null
            }
            var found: MutableList<Profile?>? = Profile.parseImport(link)
            if ((found)!!.isEmpty()) {
                return null
            }
            // v3.03 audit: an unconnectable profile must still be
            // saveable/repairable through the editor; connectability
            // gates connecting, not editing. (MainActivity still
            // gates its save sheet on isConnectable — outside this
            // file, reported to the owner.)
            var p: Profile? = (found)!!.`get`(0)
            if ("custom".equals(norm((f)!!.protocol))) {
                __loop11@ for (k in arrayOf("customKind", "customVariant")) {
                    var old: String? = trim(((f)!!.extraParams)!!.getOrDefault(k, ""))
                    if ((!((old)!!.isEmpty()) && ((p)!!.`param`(k))!!.isEmpty())) {
                        ((p)!!.params)!!.put(k, old)
                    }
                }
                var oldMin: String? = trim(((f)!!.extraParams)!!.getOrDefault("coreMinVersion", ""))
                if ((!((oldMin)!!.isEmpty()) && (compareVersion(oldMin, (p)!!.`param`("coreMinVersion")) > 0))) {
                    ((p)!!.params)!!.put("coreMinVersion", oldMin)
                }
                (p)!!.refreshId()
            }
            // v2.92 audit: detour hop lives in extraParams (never in
            // the built link); restore it into params or a rename-only
            // edit silently dialed direct. _dup_param likewise.
            __loop11d@ for (e in (((f)!!.extraParams)!!.entries)!!) {
                var ek: String? = (e)!!.key
                if (((ek)!!.startsWith("detour_") || "_dup_param".equals(ek))) {
                    ((p)!!.params)!!.put(ek, (e)!!.value)
                }
            }
            // Consent markers likewise live only in extraParams
            // (never in the built link) and were lost on edit
            // restore (audit v3.02 qa): a rename-only edit
            // dropped user_allow_insecure / user_dns_outside.
            // Restore truthy markers under canonical keys;
            // scan_fresh is NOT restored (one-shot permission).
            __loop11e@ for (e in (((f)!!.extraParams)!!.entries)!!) {
                var lk: String? = ((e)!!.key)!!.lowercase(java.util.Locale.ROOT)
                    .replace('-', '_')
                if (!AetherEngine.truthy((e)!!.value)) continue@__loop11e
                if (lk == "user_allow_insecure" || lk == "userallowinsecure") {
                    ((p)!!.params)!!.put("user_allow_insecure", "1")
                } else if (lk == "user_dns_outside" || lk == "userdnsoutside") {
                    ((p)!!.params)!!.put("user_dns_outside", "1")
                }
            }
            // JSON outbound params must not sit in rawLink
            // (share would leak them verbatim).
            if (!(((p)!!.param("customOutbound") ?: "").isEmpty())
                    || !(((p)!!.param("echOutbound") ?: "").isEmpty())) {
                (p)!!.rawLink = ""
            }
            (p)!!.refreshId()
            (p)!!.manual = true
            (p)!!.subscriptionId = ""
            (p)!!.subscription = ""
            (p)!!.pingMs = (-(2)).toLong()
            (p)!!.tcpPingMs = (-(2)).toLong()
            (p)!!.lastPingKind = ""
            return p
        }
        /**
             * Legacy simple builder kept for compatibility: credential is the
             * protocol credential and params a raw query string.
             */
        @JvmStatic fun buildLink(proto: String?, name: String?, address: String?, port: String?, credential: String?, params: String?): String? {
            var f: ManualProfile.Fields? = ManualProfile.Fields()
            (f)!!.protocol = (if ((proto == null)) "" else proto)
            (f)!!.name = (if ((name == null)) "" else name)
            (f)!!.address = (if ((address == null)) "" else address)
            (f)!!.port = (if ((port == null)) "" else port)
            var cred: String? = exact(credential)
            when (norm((f)!!.protocol)) {
                "vmess", "vless" -> {
                    (f)!!.uuid = cred
                }
                "wireguard" -> {
                    (f)!!.privateKey = cred
                }
                "socks", "http" -> {
                    var colon: Int = (cred)!!.indexOf(':')
                    if ((colon >= 0)) {
                        (f)!!.username = (cred)!!.substring(0, colon)
                        (f)!!.password = (cred)!!.substring((colon + 1))
                    } else {
                        (f)!!.username = cred
                    }
                }
                "shadowsocks" -> {
                    var colon: Int = (cred)!!.indexOf(':')
                    if ((colon < 0)) {
                        return ""
                    }
                    (f)!!.method = (cred)!!.substring(0, colon)
                    (f)!!.password = (cred)!!.substring((colon + 1))
                }
                else -> {
                    (f)!!.password = cred
                }
            }
            var link: String? = build(f)
            if ((link)!!.isEmpty()) {
                return ""
            }
            var extra: String = (if ((params == null)) "" else (params)!!.trim { it <= ' ' })
            if ((extra)!!.startsWith("?")) {
                extra = (extra)!!.substring(1)
            }
            if (((extra)!!.isEmpty() || (norm((f)!!.protocol))!!.equals("vmess"))) {
                return link
            }
            var hash: Int = (link)!!.indexOf('#')
            var head: String? = (if ((hash >= 0)) (link)!!.substring(0, hash) else link)
            var tail: String? = (if ((hash >= 0)) (link)!!.substring(hash) else "")
            return (((head + ((if ((head)!!.contains("?")) "&" else "?"))) + extra) + tail)
        }
        /** Internal/consent/insecure-alias keys never export. */
        private @JvmStatic fun internalOnlyKey(lk: String?): Boolean {
            if (lk == null) return true
            var n: String? = (lk)!!.replace('-', '_')
            return (lk)!!.startsWith("detour_") || (lk)!!.startsWith("clash_")
                || n == "_dup_param" || n == "allowinsecure" || n == "allow_insecure"
                || n == "insecure" || n == "skipcertverify" || n == "skip_cert_verify"
                || n == "insecureskipverify" || n == "tlsinsecure" || n == "tls_insecure"
                || n == "user_allow_insecure" || n == "user_dns_outside"
                || n == "scan_fresh"
                || n == "chainmemberids"
                || n == "chainmembersmissing"
        }

    }
}
