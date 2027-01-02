package com.ali.icyng

import java.util.ArrayList
import java.util.Arrays
import java.util.Comparator
import java.util.HashSet
import java.util.Locale

/**
 * Xray JSON config generator for IcyNG (pure Java).
 *
 * Xray outbound/inbound/routing/DNS wiring behavior in this file was
 * adapted from PattNG (GPL-3.0) and integrated with IcyNG's security,
 * Serverless/MITM, hev TUN and feature-removal rules. See NOTICES.md.
 *
 * Verified against official Project X docs for the bundled core line
 * (AndroidLibXrayLite / Xray-core 26.12.30, flat outbound settings):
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
open class XrayConfig {
    /** Manual join only: the platform join is API 26+; minSdk is 24 (audit v3.04). */
    open class Options {
        @JvmField var iranBypass: Boolean = true
        // Iranian sites/apps direct by default (owner)
        @JvmField var blockAds: Boolean = false
        @JvmField var blockAdult: Boolean = false
        // +18 sites (owner toggle)
        @JvmField var blockQuic: Boolean = true // R3-44
        @JvmField var lanBypass: Boolean = true
        // geoip:private -> direct (v1 behavior)
        @JvmField var dnsServer: String? = "https://8.8.8.8/dns-query" // R3-28
        // remote DNS (video)
        @JvmField var vpnDns: String? = "8.8.8.8" // R3-28
        // TUN/VPN DNS (video)
        /** plain | doh | tcp — applied when dnsServer is a bare IP/host. */
        @JvmField var dnsMode: String? = "plain"
        @JvmField var ipv6: Boolean = true
        @JvmField var mtu: Int = 1500
        // video default
        @JvmField var proxyOnly: Boolean = false
        // no TUN; SOCKS+HTTP loopback only
        @JvmField var noInbounds: Boolean = false
        // probe configs: no local listeners
        @JvmField var socksPort: Int = 10808
        /** Live engine session ports (qa v3.03 F1): custom/
         *  user inbounds must never collide with the random
         *  Aether SOCKS port. */
        @JvmField var reservedPorts: IntArray = intArrayOf()
        @JvmField var httpPort: Int = 10809
        /** Allow LAN: SOCKS/HTTP inbounds on 0.0.0.0; proxy username+password required (validate() rejects empty). */
        @JvmField var lanShare: Boolean = false
        // default OFF
        @JvmField var lanSocksPort: Int = 10810
        @JvmField var lanHttpPort: Int = 10811
        @JvmField var customRules: MutableList<Routing.Rule?>? = ArrayList<Routing.Rule?>()
        /** Optional first hop; main outbound dials through it (dialerProxy). */
        @JvmField var chainProfile: Profile? = null
        /** chainProfileId set but profile gone: fail, never
                 *  silently connect without the hop (v2.35). */
        @JvmField var chainMissing: Boolean = false
        /** Balancer pool; empty = single outbound. Main profile is fallback. */
        @JvmField var pool: MutableList<Profile?>? = ArrayList<Profile?>()
        /** ProxyChain members resolved from the selected
         *  proxychain profile's chainMemberIds, in stored
         *  order (first stored = final direct hop, last
         *  stored = entry/exit outbound). Store.options()
         *  fills this; a caller probing an unselected chain
         *  must fill it (and chainMembersMissing) itself. */
        @JvmField var chainMembers: MutableList<Profile?>? = ArrayList<Profile?>()
        /** A chainMemberIds entry did not resolve to a
         *  stored profile: build fails closed, never dials
         *  a shortened chain. */
        @JvmField var chainMembersMissing: Boolean = false
        /** Policy-group strategy: "" | leastPing | leastLoad
                 *  | roundRobin | random | first | sticky (single-exit). */
        @JvmField var balancerStrategy: String? = ""
        @JvmField var antiDpi: AntiDpi? = AntiDpi()
        // Advanced core settings (row 162) + split DNS (row 140)
        @JvmField var logLevel: String? = "warning"
        // debug|info|warning|error|none
        @JvmField var sniffingEnabled: Boolean = true
        @JvmField var sniffingRouteOnly: Boolean = false
        @JvmField var domainStrategy: String? = "AsIs"
        // AsIs|IPIfNonMatch|IPOnDemand
        @JvmField var fakeDns: Boolean = true
        // video default
        /** Split DNS entries: "domain:example.com,geosite:ir=1.1.1.1" */
        @JvmField var splitDns: MutableList<String?>? = ArrayList<String?>()
        @JvmField var probeUrl: String? = "https://www.gstatic.com/generate_204" // R3-13
        @JvmField var probeIntervalSec: Int = 30
        /** Aether Other settings: DNS inside tunnel (default) or direct. */
        @JvmField var dnsInsideTunnel: Boolean = true
        @JvmField var preferIpv6: Boolean = false
        @JvmField var localDns: Boolean = true
        // video default
        @JvmField var directDns: String? = "localhost"
        // video default
        @JvmField var dnsParallel: Boolean = false
        @JvmField var dnsServeStale: Boolean = false
        @JvmField var dnsHosts: String? = ""
        // "host=ip,host2=ip2"
        @JvmField var localProxy: Boolean = true
        @JvmField var httpProxyVpn: Boolean = false
        @JvmField var proxyUser: String? = ""
        @JvmField var proxyPass: String? = ""
        /** Loopback inbound credentials for THIS session (audit
                 *  v2.44A): the service always sets them (user proxy
                 *  credentials when configured, else an ephemeral pair),
                 *  so any other app on the device cannot ride the
                 *  loopback SOCKS/HTTP proxy unauthenticated and bypass
                 *  per-app rules. If a builder caller supplies none
                 *  while inbounds will open, build() generates an
                 *  ephemeral pair into these fields -- it never emits
                 *  a noauth loopback SOCKS inbound. */
        @JvmField var loopbackUser: String? = ""
        @JvmField var loopbackPass: String? = ""
        /** Credentials for the engine SOCKS hop (engine inbound
                 *  users); empty for engines without auth support. */
        @JvmField var engineSocksUser: String? = ""
        @JvmField var engineSocksPass: String? = ""
        /** Authenticated EngineSocksGateway port for the Aether/Psiphon
                 *  engine hop (v2.95); 0 = no gateway session live, chain
                 *  hop falls back to the engine session port. Set by the
                 *  service only after the gateway really started. */
        @JvmField var engineSocksPort: Int = 0
        @JvmField var socksUdp: Boolean = true
        @JvmField var observatoryType: String? = "leastPing"
        // leastPing|leastLoad
        @JvmField var observatoryIntervalSec: Int = 180
        // leastPing 3m (video)
        @JvmField var leastLoadIntervalSec: Int = 300
        // 5m (video)
        @JvmField var leastLoadMethod: String? = "HEAD"
        @JvmField var leastLoadSampling: Int = 2
        @JvmField var leastLoadTimeoutSec: Int = 30
        @JvmField var dnsValidateRegion: Boolean = false
        // video: off
        @JvmField var hysteriaHopInterval: Int = 30
        // global port hopping (video)
        /** Aether Other settings sockopt targetStrategy ("" = unset). */
        @JvmField var targetStrategy: String? = ""
        /** R3-36: "1" = resolve outbound server domains into
                 *  dns.hosts before start (+ sockopt UseIP /
                 *  happyEyeballs); anything else = off. */
        @JvmField var outboundResolveMethod: String? = "0"
        /** Internal: chain/exit hops use only their own stored
         *  targetStrategy (AsIs when unset), never the main global. */
        @JvmField var suppressGlobalTargetStrategy: Boolean = false
        /** Android package-name -> UID resolver for process rules.
         *  Null in pure-JVM contexts: process rules then fail closed
         *  (the whole rule is omitted, never widened). */
        @JvmField var processUidResolver: ((String) -> Int?)? = null
        /** TUN IPv4 interface address (user setting vpnIfaceAddr);
                 *  custom-config source guards must judge against THIS
                 *  address, not only the default (v2.43). */
        @JvmField var tunAddrV4: String? = "172.19.0.1"
        /** Hev TUN (vc32800): TUN fd feeds hev-socks5-tunnel,
         *  which dials the authenticated loopback SOCKS inbound;
         *  the core config then has no tun-in inbound. Default
         *  off: the core-managed TUN stays the proven path. */
        @JvmField var hevTun: Boolean = false
        @JvmField var hevLogLevel: String? = "warn"
        @JvmField var hevTcpTimeoutSec: Int = 300
        @JvmField var hevUdpTimeoutSec: Int = 60
    }
    companion object {
        internal @JvmStatic fun joinCsv(sep: String?, parts: MutableList<String?>?): String? {
            var sb: StringBuilder? = StringBuilder()
            __loop1@ for (part in (parts)!!) {
                if (((sb)!!.length > 0)) {
                    (sb)!!.append(sep)
                }
                (sb)!!.append(part)
            }
            return (sb)!!.toString()
        }
        internal @JvmStatic fun esc(s: String?): String? {
            if ((s == null)) {
                return ""
            }
            var sb: StringBuilder? = StringBuilder()
            var i____loop2: Int = 0
            __loop2@ while ((i____loop2 < (s)!!.length)) {
                var c: Char = (s)!![i____loop2]
                when (c) {
                    '"' -> {
                        (sb)!!.append("\\\"")
                    }
                    '\\' -> {
                        (sb)!!.append("\\\\")
                    }
                    '\n' -> {
                        (sb)!!.append("\\n")
                    }
                    '\r' -> {
                        (sb)!!.append("\\r")
                    }
                    '\t' -> {
                        (sb)!!.append("\\t")
                    }
                    else -> {
                        if (((c).toInt() < 0x20)) {
                            (sb)!!.append(java.lang.String.format("\\u%04x", (c).toInt()))
                        } else {
                            (sb)!!.append(c)
                        }
                    }
                }
                i____loop2++
            }
            return (sb)!!.toString()
        }
        internal @JvmStatic fun q(s: String?): String? {
            return (("\"" + esc(s)) + "\"")
        }
        internal @JvmStatic fun strArray(items: MutableList<String?>?): String? {
            var sb: StringBuilder? = StringBuilder("[")
            var i____loop3: Int = 0
            __loop3@ while ((i____loop3 < (items)!!.size)) {
                if ((i____loop3 > 0)) {
                    (sb)!!.append(",")
                }
                (sb)!!.append(q((items)!!.`get`(i____loop3)))
                i____loop3++
            }
            return ((sb)!!.append("]"))!!.toString()
        }
        internal @JvmStatic fun splitCsv(s: String?): MutableList<String?>? {
            var `out`: MutableList<String?>? = ArrayList<String?>()
            if ((s == null)) {
                return `out`
            }
            __loop4@ for (part in (java.util.regex.Pattern.compile(",").split((s)!!))!!) {
                var t: String = (part)!!.trim { it <= ' ' }
                if (!((t)!!.isEmpty())) {
                    (`out`)!!.add(t)
                }
            }
            return `out`
        }
        /** Normalize a sockopt target/domain strategy. AsIs means
         *  emit nothing; legacy ForceIP is ForceIPv4v6. */
        internal @JvmStatic fun normalizedTargetStrategy(raw: String?): String {
            var v: String = (raw ?: "").trim { it <= ' ' }
            return when (v) {
                "", "AsIs" -> ""
                "ForceIP" -> "ForceIPv4v6"
                "UseIP", "UseIPv4", "UseIPv6", "ForceIPv4",
                "ForceIPv6", "ForceIPv4v6", "ForceIPv6v4" -> v
                else -> throw IllegalArgumentException(
                    "bad targetStrategy: " + v)
            }
        }
        internal @JvmStatic fun effectiveTargetStrategy(
                p: Profile?, o: XrayConfig.Options?,
                defaultTargetStrategy: String = ""): String {
            var stored: String = ((p)!!.param("targetStrategy"))!!
                .trim { it <= ' ' }
            var target: String = if (stored.isNotEmpty()) {
                normalizedTargetStrategy(stored)
            } else if (!((o)!!.suppressGlobalTargetStrategy)
                    && !(((o)!!.targetStrategy ?: "")
                        .trim { it <= ' ' }.isEmpty())) {
                normalizedTargetStrategy((o)!!.targetStrategy)
            } else {
                normalizedTargetStrategy(defaultTargetStrategy)
            }
            if (!((o)!!.ipv6) && target.startsWith("ForceIPv6")) {
                target = "ForceIPv4"
            }
            return target
        }
        /** Shared sockopt for every non-engine outbound. Returns
         *  ,"sockopt":{...} or "" when nothing is needed. */
        internal @JvmStatic fun sockoptJson(
                p: Profile?, dialerTag: String?,
                o: XrayConfig.Options?,
                defaultTargetStrategy: String = "",
                dialModeOverride: String? = null,
                includeTcpUserTimeout: Boolean = true): String {
            if (!(((p)!!.paramAny("sockoptInterface", "interface"))!!
                        .trim { it <= ' ' }.isEmpty())
                    || !(((p)!!.param("mark"))!!
                        .trim { it <= ' ' }.isEmpty())
                    || !(((p)!!.param("tproxy"))!!
                        .trim { it <= ' ' }.isEmpty())) {
                throw IllegalArgumentException(
                    "unsupported sockopt mark/interface/tproxy")
            }
            var parts: MutableList<String?> = ArrayList<String?>()
            if (!((dialerTag ?: "").isEmpty())) {
                parts.add("\"dialerProxy\":" + q(dialerTag))
            }
            var dialMode: String = (dialModeOverride
                ?: ((p)!!.dialMode() ?: "")).trim { it <= ' ' }
            if (dialMode.isNotEmpty()) {
                if (!(AntiDpi.isValidDialMode(dialMode))) {
                    throw IllegalArgumentException(
                        "bad sockopt dialMode: " + dialMode)
                }
                parts.add("\"dialMode\":" + q(dialMode))
            }
            var target: String = effectiveTargetStrategy(
                p, o, defaultTargetStrategy)
            // R3-36: resolved hosts are dialed by IP; an explicit
            // targetStrategy (profile AsIs/value or global) wins.
            var resolveOn36: Boolean = "1".equals(
                ((o)!!.outboundResolveMethod ?: "").trim { it <= ' ' })
            if (target.isEmpty() && resolveOn36
                    && ((p)!!.param("targetStrategy"))!!
                        .trim { it <= ' ' }.isEmpty()
                    && (((o)!!.targetStrategy ?: "")
                        .trim { it <= ' ' }.isEmpty()
                        || (o)!!.suppressGlobalTargetStrategy)) {
                target = "UseIP"
            }
            if (target.isNotEmpty()) {
                parts.add("\"domainStrategy\":" + q(target))
            }
            var timeoutRaw: String = ((p)!!.param("tcpUserTimeout"))!!
                .trim { it <= ' ' }
            var timeout: Int = Profile.parseInt(timeoutRaw)
            if (timeoutRaw.isNotEmpty()
                    && (timeout < 0 || timeout > 3600000
                        || !(timeoutRaw.matches(Regex("[0-9]+"))))) {
                throw IllegalArgumentException(
                    "bad sockopt tcpUserTimeout")
            }
            if (timeout > 0 && includeTcpUserTimeout) {
                parts.add("\"tcpUserTimeout\":" + timeout)
            }
            for (sk in arrayOf("tcpKeepAliveInterval",
                    "tcpKeepAliveIdle")) {
                var raw: String = ((p)!!.paramAny(sk,
                    "sockopt" + sk.replaceFirstChar {
                        it.uppercase() }))!!.trim { it <= ' ' }
                var sv: Int = Profile.parseInt(raw)
                if (raw.isNotEmpty()
                        && (sv <= 0 || sv > 86400
                            || !(raw.matches(Regex("[0-9]+"))))) {
                    throw IllegalArgumentException(
                        "bad sockopt " + sk)
                }
                if (sv > 0) parts.add("\"" + sk + "\":" + sv)
            }
            var mptcp: String = ((p)!!.paramAny("tcpMptcp",
                "sockoptTcpMptcp"))!!.trim { it <= ' ' }
                .lowercase(Locale.ROOT)
            if (mptcp.equals("true") || mptcp.equals("1")) {
                parts.add("\"tcpMptcp\":true")
            } else if (mptcp.isNotEmpty()
                    && !(mptcp.equals("false"))
                    && !(mptcp.equals("0"))) {
                throw IllegalArgumentException(
                    "bad sockopt tcpMptcp")
            }
            var heRaw: String = ((p)!!.param("happyEyeballs"))!!
                .trim { it <= ' ' }
            var heExplicit: Boolean = heRaw.isNotEmpty()
                || ((p)!!.paramAny("heTryDelayMs", "heInterleave",
                    "heMaxConcurrentTry", "hePrioritizeIPv6"))!!
                    .trim { it <= ' ' }.isNotEmpty()
                || AetherEngine.truthy((p)!!.paramAny(
                    "resolveAddress", "resolveDomain",
                    "outboundResolve"))
                || resolveOn36
            if (heRaw.isNotEmpty()) {
                var heObj: Any? = null
                try { heObj = MiniJson.parse(heRaw) }
                catch (e: Exception) {
                    throw IllegalArgumentException(
                        "bad sockopt happyEyeballs")
                }
                if (!((heObj is MutableMap<*, *>))) {
                    throw IllegalArgumentException(
                        "bad sockopt happyEyeballs")
                }
                for (heEntry in (((heObj as MutableMap<*, *>?)
                        )!!.entries)!!) {
                    var heKey: String? =
                        java.lang.String.valueOf((heEntry)!!.key)
                    var heValue: Any? = (heEntry)!!.value
                    if (("prioritizeIPv6").equals(heKey)) {
                        if (!((heValue is Boolean))) {
                            throw IllegalArgumentException(
                                "bad sockopt happyEyeballs")
                        }
                    } else if (java.util.Arrays.asList(
                            "tryDelayMs", "interleave",
                            "maxConcurrentTry").contains(heKey)) {
                        var heCap: Double = when (heKey) {
                            "tryDelayMs" -> 10000.0
                            "interleave" -> 16.0
                            else -> 64.0
                        }
                        if (!((heValue is Number))
                                || (((heValue as Number?))!!.toDouble()
                                    != Math.floor(((heValue as Number?))!!
                                        .toDouble()))
                                || (((heValue as Number?))!!.toDouble() < 0)
                                || (((heValue as Number?))!!.toDouble()
                                    > heCap)) {
                            throw IllegalArgumentException(
                                "bad sockopt happyEyeballs")
                        }
                    }
                }
                parts.add("\"happyEyeballs\":"
                    + MiniJson.stringify(heObj))
            } else if (resolveOn36
                    && ((p)!!.paramAny("heTryDelayMs", "heInterleave",
                        "heMaxConcurrentTry", "hePrioritizeIPv6"))!!
                        .trim { it <= ' ' }.isEmpty()
                    && !(AetherEngine.truthy((p)!!.paramAny(
                        "resolveAddress", "resolveDomain",
                        "outboundResolve")))) {
                // R3-36 pinned happyEyeballs.
                parts.add("\"happyEyeballs\":{\"prioritizeIPv6\":"
                    + (o)!!.preferIpv6 + ",\"interleave\":2}")
            } else if (heExplicit) {
                var heDelay: Int = Profile.parseInt(
                    (p)!!.param("heTryDelayMs"))
                if (heDelay < 0 || heDelay > 10000) heDelay = 150
                var heInter: Int = Profile.parseInt(
                    (p)!!.param("heInterleave"))
                if (heInter < 1 || heInter > 16) heInter = 2
                var heMax: Int = Profile.parseInt(
                    (p)!!.param("heMaxConcurrentTry"))
                if (heMax < 1 || heMax > 64) heMax = 8
                var hePrio: String = ((p)!!.param(
                    "hePrioritizeIPv6"))!!.trim { it <= ' ' }
                var hePrioV: Boolean = if (hePrio.isEmpty())
                    (o)!!.preferIpv6
                    else ("true".equals(hePrio, true)
                        || "1".equals(hePrio))
                parts.add("\"happyEyeballs\":{\"tryDelayMs\":"
                    + heDelay + ",\"prioritizeIPv6\":" + hePrioV
                    + ",\"interleave\":" + heInter
                    + ",\"maxConcurrentTry\":" + heMax + "}")
            }
            return if (parts.isEmpty()) ""
                else ",\"sockopt\":{" + parts.joinToString(",") + "}"
        }
        /** Package/process values -> UID strings. Null means the
         *  rule has a process condition that cannot be honored and
         *  the whole rule must be omitted (never widened). */
        internal @JvmStatic fun processRuleValues(
                processes: MutableList<String?>?,
                resolver: ((String) -> Int?)?): MutableList<String?>? {
            var wanted: MutableList<String?> = ArrayList<String?>()
            for (raw in (processes ?: ArrayList<String?>())) {
                var v: String = (raw ?: "").trim { it <= ' ' }
                if (v.isNotEmpty() && !(wanted.contains(v))) {
                    wanted.add(v)
                }
            }
            if (wanted.isEmpty()) return ArrayList<String?>()
            var out: MutableList<String?> = ArrayList<String?>()
            for (v in wanted) {
                var uid: Int? = if ((v)!!.matches(Regex("[0-9]+"))) {
                    try { java.lang.Integer.parseInt(v) }
                    catch (e: Exception) { null }
                } else if (resolver != null) {
                    try { resolver(v!!) } catch (e: Exception) { null }
                } else null
                if (uid == null || uid < 0) return null
                var text: String = uid.toString()
                if (!(out.contains(text))) out.add(text)
            }
            return if (out.isEmpty()) null else out
        }
        internal @JvmStatic fun filterIpv6IfNeeded(
                values: MutableList<String?>?,
                ipv6Enabled: Boolean): MutableList<String?> {
            var out: MutableList<String?> = ArrayList<String?>()
            for (raw in (values ?: ArrayList<String?>())) {
                var v: String = (raw ?: "").trim { it <= ' ' }
                if (v.isEmpty()) continue
                if (ipv6Enabled
                        || Routing.expandIpv6(
                            v.substringBefore('/')) == null) {
                    out.add(v)
                }
            }
            return out
        }
        /** Full config with TUN inbound (unless proxyOnly) + loopback SOCKS/HTTP. */
        @JvmStatic fun build(p: Profile?, o: XrayConfig.Options?): String? {
            return build(p, o, true)
        }
        /** Close the unauthenticated-loopback path at the builder:
         *  when inbounds will open and no session loopback pair was
         *  supplied, generate an ephemeral pair into the Options
         *  (the service normally sets its own before building, and
         *  internal probes authenticate with that pair). Half a
         *  pair is left for validatePorts to reject, and probe
         *  configs (noInbounds) open no listener to protect. */
        internal @JvmStatic fun ensureLoopbackCreds(o: XrayConfig.Options?) {
            if (o == null || o.noInbounds) return
            if (Health.loopbackCredsUsable(o.loopbackUser, o.loopbackPass)) return
            val hasUser = !o.loopbackUser.isNullOrEmpty()
            val hasPass = !o.loopbackPass.isNullOrEmpty()
            if (hasUser != hasPass) return // validatePorts rejects
            o.loopbackUser = "icyng"
            o.loopbackPass = Health.ephemeralLoopbackPass()
        }
        // clamp+validate inside (v2.79)
        /** Named port validation: range + no collisions between the
             *  local SOCKS/HTTP and LAN inbounds that will actually open. */
        @JvmStatic fun validatePorts(o: XrayConfig.Options?) {
            var seen: MutableMap<Int?, String?>? = java.util.HashMap<Int?, String?>()
            // Probe/noInbounds opens no listener (audit v2.74):
            // demanding valid/reserved inbound ports there made
            // ping fail for a config that would never bind them.
            var ports: Array<Array<Any?>>? = arrayOf(arrayOf((o)!!.socksPort, "socksPort", !((o)!!.noInbounds)), arrayOf((o)!!.httpPort, "httpPort", (!((o)!!.noInbounds) && (((o)!!.localProxy || (o)!!.httpProxyVpn)))), arrayOf((o)!!.lanSocksPort, "lanSocksPort", (!((o)!!.noInbounds) && (o)!!.lanShare)), arrayOf((o)!!.lanHttpPort, "lanHttpPort", (!((o)!!.noInbounds) && (o)!!.lanShare)))
            __loop5@ for (e in (ports)!!) {
                if (!((java.lang.Boolean.TRUE)!!.equals((e)!![2]))) {
                    continue@__loop5
                }
                var port: Int = ((((e)!![0]) as Int?))!!
                if (((port < 1) || (port > 65535))) {
                    throw IllegalArgumentException(((("invalid port " + (e)!![1]) + "=") + port))
                }
                // Engine SOCKS ports (Aether 1819,
                // Psiphon 1821) must never collide with user inbounds.
                if ((((port == 1819) || (port == 1820)) || (port == 1821))
                    || ((o)!!.reservedPorts != null && (o)!!.reservedPorts.contains(port))) {
                    throw IllegalArgumentException((((("port conflict: " + (e)!![1]) + "=") + port) + " is reserved for the internal engine"))
                }
                var prev: String? = (seen)!!.put(port, (((e)!![1]) as String?))
                if ((prev != null)) {
                    throw IllegalArgumentException(((((("port conflict: " + prev) + " and ") + (e)!![1]) + " both ") + port))
                }
            }
            var hasUser: Boolean = (((o)!!.proxyUser != null) && !(((o)!!.proxyUser)!!.isEmpty()))
            var hasPass: Boolean = (((o)!!.proxyPass != null) && !(((o)!!.proxyPass)!!.isEmpty()))
            if ((hasUser != hasPass)) {
                throw IllegalArgumentException("proxy username and password must both be set")
            }
            // SOCKS5 creds are length-prefixed bytes
            // (batch5-25): >255 bytes or edge whitespace
            // breaks auth silently.
            for (cred5 in listOf((o)!!.proxyUser, (o)!!.proxyPass)) {
                if (cred5 != null && cred5.isNotEmpty()
                    && (cred5.toByteArray(Charsets.UTF_8).size > 255
                        || cred5 != cred5.trim())) {
                    throw IllegalArgumentException(
                        "proxy credential too long or padded")
                }
            }
            if ((((o)!!.lanShare && !((o)!!.noInbounds)) && ((!(hasUser) || !(hasPass))))) {
                throw IllegalArgumentException("LAN sharing requires proxy username and password")
            }
            var hasLoopUser: Boolean = (((o)!!.loopbackUser != null) && !(((o)!!.loopbackUser)!!.isEmpty()))
            var hasLoopPass: Boolean = (((o)!!.loopbackPass != null) && !(((o)!!.loopbackPass)!!.isEmpty()))
            if ((hasLoopUser != hasLoopPass)) {
                throw IllegalArgumentException("loopback username and password must both be set")
            }
            var hasEngUser: Boolean = (((o)!!.engineSocksUser != null) && !(((o)!!.engineSocksUser)!!.isEmpty()))
            var hasEngPass: Boolean = (((o)!!.engineSocksPass != null) && !(((o)!!.engineSocksPass)!!.isEmpty()))
            if ((hasEngUser != hasEngPass)) {
                throw IllegalArgumentException("engine socks username and password must both be set")
            }
        }
        /** Config without TUN (for measureOutboundDelay probes). */
        @JvmStatic fun buildProbe(p: Profile?, o: XrayConfig.Options?): String? {
            return buildProbe(p, o, ((p != null) && (p)!!.userAllowInsecure()))
        }
        /** Probe with explicit user consent for the MAIN profile
             *  only (reaudit P1-1): consent is per profile.id, so it
             *  must never spread to chain/proxychain members. Callers
             *  stamp each member's own user_allow_insecure from that
             *  member's toggle (MainActivity probe paths do); a member
             *  without its own consent is stripped here, fail-closed. */
        @JvmStatic fun buildProbe(p: Profile?, o: XrayConfig.Options?, userConsent: Boolean): String? {
            var copy: XrayConfig.Options? = shallowCopy(o)
            // Policy-group probe needs its member pool (unselected
            // groups included); every other probe clears pool and
            // global balancer so only the profile outbound is measured.
            if ((p == null) || !("policygroup".equals((p)!!.protocol))) {
                (copy)!!.pool = ArrayList<Profile?>()
                (copy)!!.balancerStrategy = ""
            }
            (copy)!!.lanShare = false
            (copy)!!.localProxy = false
            (copy)!!.httpProxyVpn = false
            // Probe must not open unauthenticated local listeners on the
            // session ports (audit v2.27); measureOutboundDelay needs
            // only the outbound.
            (copy)!!.noInbounds = true
            // Minimal probe (owner: ping was abnormally high): no geo
            // rules/FakeDNS/sniffing/split-DNS in a delay measure; the
            // outbound alone is measured, domain sent to the server.
            (copy)!!.fakeDns = false
            (copy)!!.iranBypass = false
            (copy)!!.blockAds = false
            (copy)!!.blockAdult = false
            (copy)!!.customRules = ArrayList<Routing.Rule?>()
            (copy)!!.sniffingEnabled = false
            (copy)!!.splitDns = ArrayList<String?>()
            (copy)!!.localDns = false
            (copy)!!.directDns = ""
            (copy)!!.dnsValidateRegion = false
            (copy)!!.domainStrategy = "AsIs"
            (copy)!!.targetStrategy = ""
            (copy)!!.suppressGlobalTargetStrategy = false
            (copy)!!.lanBypass = false
            (copy)!!.blockQuic = false
            // Reference audit: v2rayNG removes mux for delay probe.
            var probeProfile: Profile? = p
            if (p != null && (!(((p)!!.`param`("mux"))!!.isEmpty())
                    || !(((p)!!.`param`("targetStrategy"))!!.isEmpty()))) {
                probeProfile = (p)!!.copy()
                if (!("xdrive".equals(((p)!!.`param`("type"))!!
                        .trim { it <= ' ' }, true))) {
                    ((probeProfile)!!.params)!!.remove("mux")
                }
                ((probeProfile)!!.params)!!.remove("targetStrategy")
            }
            if (((copy)!!.chainProfile != null)
                && (!((((copy)!!.chainProfile)!!.`param`("mux"))!!.isEmpty())
                    || !((((copy)!!.chainProfile)!!.`param`("targetStrategy"))!!.isEmpty()))) {
                var chainNoMux: Profile? = ((copy)!!.chainProfile)!!.copy()
                if (!("xdrive".equals((((copy)!!.chainProfile)!!.`param`("type"))!!
                        .trim { it <= ' ' }, true))) {
                    ((chainNoMux)!!.params)!!.remove("mux")
                }
                ((chainNoMux)!!.params)!!.remove("targetStrategy")
                (copy)!!.chainProfile = chainNoMux
            }
            if (userConsent && p != null && !(p)!!.hasValidPin()
                    && !(p)!!.userAllowInsecure()) {
                var mainCopy: Profile? = (probeProfile ?: p)!!.copy()
                ((mainCopy)!!.params)!!.put("user_allow_insecure", "1")
                probeProfile = mainCopy
            }
            if ((copy)!!.chainProfile != null) {
                var chain: Profile? = ((copy)!!.chainProfile)!!.copy()
                if (!((chain)!!.userAllowInsecure())
                        || (chain)!!.hasValidPin()) {
                    (chain)!!.stripUserAllowInsecure()
                }
                (copy)!!.chainProfile = chain
            }
            if (!(((copy)!!.chainMembers) ?: ArrayList()).isEmpty()) {
                var probeMembers: MutableList<Profile?> =
                    ArrayList()
                for (member in ((copy)!!.chainMembers)!!) {
                    var mp: Profile? = member
                    if (mp != null) {
                        mp = (mp)!!.copy()
                        if (!("xdrive".equals(((mp)!!.`param`("type"))!!
                                .trim { it <= ' ' }, true))) {
                            ((mp)!!.params)!!.remove("mux")
                        }
                        ((mp)!!.params)!!.remove("targetStrategy")
                        // Only this member's own consent survives;
                        // the main profile's never spreads (P1-1).
                        if (!((mp)!!.userAllowInsecure())
                                || (mp)!!.hasValidPin()) {
                            (mp)!!.stripUserAllowInsecure()
                        }
                    }
                    probeMembers.add(mp)
                }
                (copy)!!.chainMembers = probeMembers
            }
            if (!(((copy)!!.pool) ?: ArrayList()).isEmpty()) {
                var probePool: MutableList<Profile?> = ArrayList()
                for (member in ((copy)!!.pool)!!) {
                    var mp: Profile? = member
                    if (mp != null) {
                        mp = (mp)!!.copy()
                        if (!("xdrive".equals(((mp)!!.`param`("type"))!!
                                .trim { it <= ' ' }, true))) {
                            ((mp)!!.params)!!.remove("mux")
                        }
                        ((mp)!!.params)!!.remove("targetStrategy")
                    }
                    probePool.add(mp)
                }
                (copy)!!.pool = probePool
            }
            return build(probeProfile, copy, false)
        }
        internal @JvmStatic fun shallowCopy(o: XrayConfig.Options?): XrayConfig.Options? {
            var c: XrayConfig.Options? = XrayConfig.Options()
            (c)!!.iranBypass = (o)!!.iranBypass
            (c)!!.blockAds = (o)!!.blockAds
            (c)!!.blockAdult = (o)!!.blockAdult
            (c)!!.blockQuic = (o)!!.blockQuic
            (c)!!.lanBypass = (o)!!.lanBypass
            (c)!!.dnsServer = (o)!!.dnsServer
            (c)!!.dnsMode = (o)!!.dnsMode
            (c)!!.ipv6 = (o)!!.ipv6
            (c)!!.mtu = (o)!!.mtu
            (c)!!.proxyOnly = (o)!!.proxyOnly
            (c)!!.socksPort = (o)!!.socksPort
            (c)!!.reservedPorts = ((o)!!.reservedPorts ?: intArrayOf()).copyOf()
            (c)!!.httpPort = (o)!!.httpPort
            (c)!!.lanShare = (o)!!.lanShare
            (c)!!.lanSocksPort = (o)!!.lanSocksPort
            (c)!!.lanHttpPort = (o)!!.lanHttpPort
            (c)!!.customRules = (o)!!.customRules
            (c)!!.chainProfile = (o)!!.chainProfile
            (c)!!.dnsInsideTunnel = (o)!!.dnsInsideTunnel
            (c)!!.preferIpv6 = (o)!!.preferIpv6
            (c)!!.localDns = (o)!!.localDns
            (c)!!.directDns = (o)!!.directDns
            (c)!!.dnsParallel = (o)!!.dnsParallel
            (c)!!.dnsServeStale = (o)!!.dnsServeStale
            (c)!!.dnsHosts = (o)!!.dnsHosts
            (c)!!.localProxy = (o)!!.localProxy
            (c)!!.httpProxyVpn = (o)!!.httpProxyVpn
            (c)!!.proxyUser = (o)!!.proxyUser
            (c)!!.proxyPass = (o)!!.proxyPass
            (c)!!.loopbackUser = (o)!!.loopbackUser
            (c)!!.loopbackPass = (o)!!.loopbackPass
            (c)!!.engineSocksUser = (o)!!.engineSocksUser
            (c)!!.engineSocksPass = (o)!!.engineSocksPass
            (c)!!.engineSocksPort = (o)!!.engineSocksPort
            (c)!!.socksUdp = (o)!!.socksUdp
            (c)!!.hevTun = (o)!!.hevTun
            (c)!!.hevLogLevel = (o)!!.hevLogLevel
            (c)!!.hevTcpTimeoutSec = (o)!!.hevTcpTimeoutSec
            (c)!!.hevUdpTimeoutSec = (o)!!.hevUdpTimeoutSec
            (c)!!.observatoryType = (o)!!.observatoryType
            (c)!!.observatoryIntervalSec = (o)!!.observatoryIntervalSec
            (c)!!.targetStrategy = (o)!!.targetStrategy
            (c)!!.outboundResolveMethod = (o)!!.outboundResolveMethod // R3-36
            (c)!!.suppressGlobalTargetStrategy = (o)!!.suppressGlobalTargetStrategy
            (c)!!.processUidResolver = (o)!!.processUidResolver
            (c)!!.tunAddrV4 = (o)!!.tunAddrV4
            (c)!!.vpnDns = (o)!!.vpnDns
            (c)!!.dnsValidateRegion = (o)!!.dnsValidateRegion
            (c)!!.leastLoadIntervalSec = (o)!!.leastLoadIntervalSec
            (c)!!.leastLoadMethod = (o)!!.leastLoadMethod
            (c)!!.leastLoadSampling = (o)!!.leastLoadSampling
            (c)!!.leastLoadTimeoutSec = (o)!!.leastLoadTimeoutSec
            (c)!!.hysteriaHopInterval = (o)!!.hysteriaHopInterval
            (c)!!.pool = (o)!!.pool
            (c)!!.balancerStrategy = (o)!!.balancerStrategy
            (c)!!.chainMissing = (o)!!.chainMissing
            (c)!!.chainMembers = (o)!!.chainMembers
            (c)!!.chainMembersMissing = (o)!!.chainMembersMissing
            (c)!!.noInbounds = (o)!!.noInbounds
            (c)!!.antiDpi = (o)!!.antiDpi
            (c)!!.logLevel = (o)!!.logLevel
            (c)!!.sniffingEnabled = (o)!!.sniffingEnabled
            (c)!!.sniffingRouteOnly = (o)!!.sniffingRouteOnly
            (c)!!.domainStrategy = (o)!!.domainStrategy
            (c)!!.fakeDns = (o)!!.fakeDns
            (c)!!.splitDns = (o)!!.splitDns
            (c)!!.probeUrl = (o)!!.probeUrl
            (c)!!.probeIntervalSec = (o)!!.probeIntervalSec
            return c
        }
        /**
             * Custom full Xray config (Serverless/MITM style): keep the
             * config's own outbounds/routing/dns/inbounds, add our TUN
             * inbound (and loopback SOCKS when absent) so traffic really
             * enters it. Nothing is rewritten or faked.
             */
        /** v2.92 audit: Go encoding/json matches keys case-insensitively
         *  (last wins), so "Protocol":"freedom" / "Listen":"0.0.0.0" /
         *  "Certificates" bypassed every exact-key guard. Reject any
         *  object with case-duplicate keys or a case-variant of a known
         *  schema key (Serverless lowercase finalmask/dialmode allowed). */
        internal @JvmStatic fun rejectCaseVariantKeys(node: Any?) {
            var known: MutableSet<String?>? = java.util.HashSet<String?>(java.util.Arrays.asList("outbounds","inbounds","routing","dns","protocol","tag","settings","streamSettings","listen","port","rules","outboundTag","balancerTag","inboundTag","domain","ip","network","source","sourcePort","certificates","usage","certificate","certificateFile","tlsSettings","realitySettings","sockopt","finalMask","dialMode","servers","address","hosts","balancers","selector","fallbackTag","accounts","user","pass","password","method","flow","security","serverName","allowInsecure","insecure","skipCertVerify","redirect","domainStrategy","queryStrategy","nonIPQuery","userLevel","udp","tcpSettings","wsSettings","grpcSettings","xhttpSettings","httpupgradeSettings","httpSettings","xdriveSettings","service","secrets","extra","headers","path","host","serviceName","publicKey","shortId","spiderX","fingerprint","alpn","vnext","users","id","alterId","encryption","level","email","detour","proxySettings","remarks","log","api","metrics","reverse","observatory","burstObservatory","policy","stats","fakedns","sniffing","enabled","destOverride","routeOnly","domainMatcher","type","mode","key","name","value","mtu","nameStrategy","allocate","strategy","concurrency","refresh","timeout","subjectSelector","pingConfig","destination","probeUrl","probeInterval","leastLoad","expected","baselines","tolerance","maxRTT","direct","block","proxy","chain","dialerProxy","tcpUserTimeout","tcpKeepAliveInterval","tcpKeepAliveIdle","tcpMptcp","tcpNoDelay","tproxy","mark","interface","happyEyeballs","tryDelayMs","prioritizeIPv6","interleave","maxConcurrentTry","fragment","noise","packets","lengths","delays","maxSplit","settings2","serverNames","allowInsecure2","disableSystemRoot","enableSessionResumption","pinnedPeerCertSha256","verifyPeerCertByName","echConfigList","curvePreferences","cipherSuites","sessionResumption","verifyName","pcs","spx","pqv","pbk","sid","vcn","decoySni","browserDialer","targetStrategy","mux","concurrency2","xudpConcurrency","xudpProxyUDP443","finalmask","dialmode"))
            rejectCaseVariantKeys(node, known)
        }
        private @JvmStatic fun rejectCaseVariantKeys(node: Any?, known: MutableSet<String?>?) {
            if ((node is MutableMap<*, *>)) {
                var seen: MutableMap<String?, String?>? = java.util.HashMap<String?, String?>()
                for (e in (((node) as MutableMap<*, *>?))!!.entries) {
                    var k: String? = java.lang.String.valueOf((e)!!.key)
                    var lk: String? = (k)!!.lowercase(Locale.ROOT)
                    var prev: String? = (seen)!!.put(lk, k)
                    if ((prev != null) && !(prev)!!.equals(k)) {
                        throw IllegalArgumentException(("custom config case-variant key: " + k))
                    }
                    if (!((known)!!.contains((k)!!))) {
                        for (kk in (known)!!) {
                            if ((kk)!!.equals(k, true)) {
                                throw IllegalArgumentException(("custom config case-variant key: " + k))
                            }
                        }
                    }
                    rejectCaseVariantKeys((e)!!.value, known)
                }
            } else if ((node is MutableList<*>)) {
                for (v in (((node) as MutableList<Any?>?))!!) {
                    rejectCaseVariantKeys(v, known)
                }
            }
        }
        /** Canonical custom-config outbound protocol (v3.04
         *  audit): trim/lowercase + allowlist; unknown, absent or
         *  non-string is an explicit error. Serverless/MITM
         *  protocols (freedom/direct/block/dns/...) are in the list. */
        @JvmStatic fun canonicalCustomProtocol(v: Any?): String? {
            if (v !is String) {
                throw IllegalArgumentException("custom config outbound protocol missing")
            }
            var p: String = (v as String).trim { it <= ' ' }.lowercase(Locale.ROOT)
            if (!java.util.Arrays.asList("freedom", "direct", "blackhole", "block", "dns", "loopback", "null", "vless", "vmess", "trojan", "shadowsocks", "socks", "http", "wireguard", "hysteria", "masque").contains(p)) {
                throw IllegalArgumentException("custom config unknown outbound protocol: " + p)
            }
            return p
        }
        internal @JvmStatic fun uniqueTag(cfg: MutableMap<String?, Any?>?, base: String?): String? {
            var taken: MutableSet<String?>? = java.util.HashSet<String?>()
            var obs: Any? = (cfg)!!.`get`("outbounds")
            if ((obs is MutableList<*>)) {
                for (ob in (((obs) as MutableList<Any?>?))!!) {
                    if ((ob is MutableMap<*, *>)) {
                        (taken)!!.add(java.lang.String.valueOf((((ob) as MutableMap<*, *>?))!!.`get`("tag")))
                    }
                }
            }
            if (!((taken)!!.contains((base)!!))) return base
            var i: Int = 2
            while ((taken)!!.contains(((base + "-icyng") + i))) i++
            return ((base + "-icyng") + i)
        }
        // Xray-core v26.12.22 removed nested outbound settings
        // (settings.vnext / settings.servers); the flat form is
        // required. Custom configs still carrying the nested
        // form are flattened here instead of crashing the core
        // at startup. Multiple nested entries have no flat
        // equivalent and fail explicitly.
        internal @JvmStatic fun flattenNestedOutboundSettings(cfg: MutableMap<String?, Any?>?) {
            var obs: Any? = (cfg)!!.`get`("outbounds")
            if (obs !is MutableList<*>) return
            for (ob in (obs as MutableList<*>)) {
                if (ob !is MutableMap<*, *>) continue
                var om: MutableMap<String?, Any?>? = ob as MutableMap<String?, Any?>
                var st: Any? = (om)!!.`get`("settings")
                if (st !is MutableMap<*, *>) continue
                var sm: MutableMap<String?, Any?>? = st as MutableMap<String?, Any?>
                for (key in arrayOf("vnext", "servers")) {
                    var nested: Any? = (sm)!!.`get`(key)
                    if (nested == null) continue
                    if (nested !is MutableList<*> || (nested as MutableList<*>).size != 1
                        || (nested as MutableList<*>)[0] !is MutableMap<*, *>) {
                        throw IllegalArgumentException(
                            "custom config nested outbound settings." + key +
                            " unsupported by Xray-core v26.12.22+ (pinned v26.12.30); use flat settings")
                    }
                    var first: MutableMap<String?, Any?>? =
                        (nested as MutableList<*>)[0] as MutableMap<String?, Any?>
                    for ((k, v) in (first)!!) {
                        if (!((sm)!!.containsKey(k))) (sm)!!.put(k, v)
                    }
                    (sm)!!.remove(key)
                }
            }
        }
        /** Structural MITM tunnel inbound (reaudit P2-21): TLS
             *  with exactly the user's issue mycert pair. Any other
             *  tunnel inbound is an unauthenticated fixed-destination
             *  relay on loopback and is dropped like dokodemo-door. */
        internal @JvmStatic fun isMitmTunnelInbound(im: MutableMap<String?, Any?>?): Boolean {
            var ss: Any? = ciGet(im, "streamSettings")
            if (!(ss is MutableMap<*, *>)) return false
            var sec: Any? = ciGet(ss as MutableMap<*, *>, "security")
            if (!"tls".equals(java.lang.String.valueOf(sec), true)) return false
            var tls: Any? = ciGet(ss as MutableMap<*, *>, "tlsSettings")
            var certs: Any? = if (tls is MutableMap<*, *>)
                ciGet(tls as MutableMap<*, *>, "certificates") else null
            if (!(certs is MutableList<*>)) return false
            for (c in (certs as MutableList<*>)) {
                if (!(c is MutableMap<*, *>)) continue
                var cm = c as MutableMap<*, *>
                if ("issue".equals(java.lang.String.valueOf(
                        ciGet(cm, "usage")), true)
                        && "mycert.crt".equals(java.lang.String
                            .valueOf(ciGet(cm, "certificateFile")))
                        && "mycert.key".equals(java.lang.String
                            .valueOf(ciGet(cm, "keyFile")))
                        && ciGet(cm, "certificate") == null
                        && ciGet(cm, "key") == null) return true
            }
            return false
        }
        internal @JvmStatic fun buildCustom(p: Profile?, o: XrayConfig.Options?, withTun: Boolean): String? {
            var cfg: MutableMap<String?, Any?>? = null
            try {
                cfg = MiniJson.parseObject((p)!!.`param`("rawConfig"))
            } catch (e: Exception) {
                throw IllegalArgumentException("custom config is not valid JSON")
            }
            rejectCaseVariantKeys(cfg)
            // Process rules carry package names in storage; the
            // core matches UIDs. Convert with the Android resolver;
            // numeric UIDs stay. If any value cannot be resolved,
            // omit that whole rule rather than widening it.
            run {
                var routingObj: Any? = (cfg)!!.get("routing")
                if (routingObj is MutableMap<*, *>) {
                    var rulesObj: Any? = (routingObj as MutableMap<*, *>).get("rules")
                    if (rulesObj is MutableList<*>) {
                        var keptRules: MutableList<Any?> = ArrayList<Any?>()
                        for (ruleObj in (rulesObj as MutableList<*>)) {
                            if (ruleObj is MutableMap<*, *>) {
                                var rm: MutableMap<String?, Any?>? =
                                    ruleObj as MutableMap<String?, Any?>?
                                var proc: Any? = (rm)!!.get("process")
                                if (proc != null) {
                                    var values: MutableList<String?> =
                                        ArrayList<String?>()
                                    if (proc is MutableList<*>) {
                                        for (v in (proc as MutableList<*>)) {
                                            values.add(java.lang.String.valueOf(v))
                                        }
                                    } else {
                                        values.addAll(splitCsv(
                                            java.lang.String.valueOf(proc))!!)
                                    }
                                    var uids: MutableList<String?>? =
                                        processRuleValues(values,
                                            (o)!!.processUidResolver)
                                    if (uids == null) {
                                        continue
                                    }
                                    if (uids.isEmpty()) {
                                        (rm)!!.remove("process")
                                    } else {
                                        (rm)!!.put("process",
                                            ArrayList<Any?>(uids))
                                    }
                                }
                            }
                            keptRules.add(ruleObj)
                        }
                        (routingObj as MutableMap<String?, Any?>)
                            .put("rules", keptRules)
                    }
                }
            }
            // Canonicalize + allowlist every outbound protocol up
            // front (v3.04 audit): " Freedom " / "VLESS" must mean
            // the same to every guard below, and a non-object
            // outbound or unknown protocol fails explicitly.
            run {
                var obs0: Any? = (cfg)!!.`get`("outbounds")
                if (obs0 is MutableList<*>) {
                    for (ob0 in (obs0 as MutableList<*>)) {
                        if (ob0 !is MutableMap<*, *>) {
                            throw IllegalArgumentException("custom config outbound not an object")
                        }
                        var om0: MutableMap<String?, Any?>? = ob0 as MutableMap<String?, Any?>
                        (om0)!!.put("protocol", canonicalCustomProtocol((om0)!!.`get`("protocol")))
                    }
                }
            }
            // Current Xray removed allowInsecure: imported insecure
            // keys are stripped everywhere. With the user's own
            // consent, an unpinned true value fails explicitly and
            // points at pcs/vcn instead of crashing the core or
            // silently weakening verification. The same pass
            // normalizes legacy mux/proxySettings/finalRules,
            // headers.Host, fingerprint none, network gun and
            // XHTTP brutal for the current core API.
            normalizeCurrentCoreCustomConfig(cfg, (p)!!.userAllowInsecure())
            // Custom routing rule port/network values reach the
            // core as-is: an invalid port spec is a core startup
            // error ("invalid port"), and an unknown network
            // silently becomes Network_Unknown and never matches.
            // Reject both explicitly before the core sees them.
            run {
                var routingRulesObj: Any? = (cfg)!!.get("routing")
                if ((routingRulesObj is MutableMap<*, *>)) {
                    var ruleListObj: Any? =
                        ((routingRulesObj as MutableMap<*, *>?))!!.get("rules")
                    if ((ruleListObj is MutableList<*>)) {
                        for (ruleEntry in ((ruleListObj as MutableList<*>?))!!) {
                            if ((ruleEntry is MutableMap<*, *>)) {
                                var ruleMap: MutableMap<*, *>? =
                                    ruleEntry as MutableMap<*, *>?
                                for (portKey in arrayOf("port", "sourcePort", "localPort", "vlessRoute", "userLevel")) {
                                    var portValue: Any? = (ruleMap)!!.get(portKey)
                                    if (((portValue != null)
                                        && !(java.lang.String.valueOf(portValue).trim { it <= ' ' }).isEmpty()
                                        && !(validRoutingPortSpec(portValue)))) {
                                        throw IllegalArgumentException(
                                            "custom config routing rule invalid " + portKey + ": " + portValue)
                                    }
                                }
                                var networkValue: Any? = (ruleMap)!!.get("network")
                                if ((networkValue != null)) {
                                    var networkParts: MutableList<String?>? =
                                        if ((networkValue is MutableList<*>)) {
                                            var parts: MutableList<String?>? = ArrayList<String?>()
                                            for (networkPart in ((networkValue as MutableList<*>?))!!) {
                                                (parts)!!.add(java.lang.String.valueOf(networkPart))
                                            }
                                            parts
                                        } else {
                                            java.util.Arrays.asList(
                                                *java.util.regex.Pattern.compile(",").split(
                                                    java.lang.String.valueOf(networkValue), -(1)))
                                        }
                                    for (networkPart in (networkParts)!!) {
                                        var networkName: String =
                                            ((networkPart)!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT)
                                        if (((!(networkName)!!.isEmpty())
                                            && !(java.util.Arrays.asList("tcp", "udp", "unix")).contains(networkName))) {
                                            throw IllegalArgumentException(
                                                "custom config routing rule unknown network: " + networkName)
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            // Embedded CA with usage verify/issue is a trust anchor that
            // bypasses the allowInsecure strip (audit v2.25): remove it.
            // MITM's own user certificate lives in Asset files, not here.
            stripVerifyCertificates(cfg)
            validateCustomSockopt(cfg, null)
            normalizeLegacyFreedomDnsCustom(cfg)
            rejectCatchAllDirect(cfg, o)
            sanitizeCustomDns(cfg, o)
            // Imported config must not expose core services (audit
            // v2.23): api/metrics can bind non-loopback, reverse opens
            // tunnels back. None are needed for MITM/Serverless.
            (cfg)!!.remove("api")
            (cfg)!!.remove("metrics")
            (cfg)!!.remove("reverse")
            // Imported log file paths / observatory probes write or
            // dial outside the tunnel (audit v2.39).
            (cfg)!!.remove("log")
            (cfg)!!.remove("observatory")
            (cfg)!!.remove("burstObservatory")
            normalizeRemovedCustomCoreConfig(cfg)
            rejectPrivateCustomOutbounds(cfg)
            flattenNestedOutboundSettings(cfg)
            var obs: Any? = ciGet(cfg, "outbounds")
            if ((!((obs is MutableList<*>)) || (((obs) as MutableList<*>?))!!.isEmpty())) {
                throw IllegalArgumentException("custom config has no outbounds")
            }
            // Xray's default outbound is the first one. A plain
            // freedom/blackhole first outbound (no dialMode/finalMask
            // frag mechanism like Serverless/MITM) would send TUN
            // traffic direct/blocked while the probe still succeeds
            // and the app claims Connected (audit v2.23).
            // Duplicate outbound tags make rule/DNS targets ambiguous
            // (v2.84): reject instead of routing to the first match.
            var obTags: MutableSet<String?>? = java.util.HashSet<String?>()
            var customProxyTag: String? = ""
            var fragTag: String? = ""
            var mechTag: String? = ""
            // Untagged proxy/frag outbound (reaudit P3-47): give it
            // a unique tag up front, else no catch-all rule can
            // target it and unmatched traffic falls through to the
            // default (possibly direct/block) outbound.
            run {
                var existingTags: MutableSet<String?> =
                    java.util.HashSet<String?>()
                for (ob0 in (((obs) as MutableList<*>?))!!) {
                    if (ob0 is MutableMap<*, *>) {
                        var t0: Any? = ((ob0) as MutableMap<*, *>? )!!.get("tag")
                        if (t0 != null) existingTags.add(
                            java.lang.String.valueOf(t0).trim { it <= ' ' })
                    }
                }
                var synthTag: String = "icyng-proxy"
                var synthN: Int = 2
                while (existingTags.contains(synthTag)) {
                    synthTag = "icyng-proxy-" + (synthN++)
                }
                for (ob0 in (((obs) as MutableList<*>?))!!) {
                    if (!(ob0 is MutableMap<*, *>)) continue
                    var om0 = ob0 as MutableMap<String?, Any?>
                    var t0: String = java.lang.String.valueOf(
                        om0.get("tag")).trim { it <= ' ' }
                    if (t0.isNotEmpty() && !"null".equals(t0)) continue
                    var pr0: String = java.lang.String.valueOf(
                        om0.get("protocol"))
                    if (isBlockOutbound(om0)
                            || "dns".equals(pr0, true)) continue
                    if (!isDirectProto(pr0) || hasRealFragOrOob(om0)) {
                        om0.put("tag", synthTag)
                        break
                    }
                }
            }
            __loop6@ for (ob in (((obs) as MutableList<*>?))!!) {
                if (!((ob is MutableMap<*, *>))) {
                    continue@__loop6
                }
                var om: MutableMap<*, *>? = ((ob) as MutableMap<*, *>?)
                var t: Any? = (om)!!.`get`("tag")
                var tag: String = (if ((t == null)) "" else (java.lang.String.valueOf(t))!!.trim { it <= ' ' })
                if ((!((tag)!!.isEmpty()) && !((obTags)!!.add(tag)))) {
                    throw IllegalArgumentException(("custom config duplicate outbound tag: " + tag))
                }
                var proto: String? = java.lang.String.valueOf((om)!!.`get`("protocol"))
                // dns outbound is not a proxy target (v2.85).
                if ((((tag)!!.isEmpty() || isBlockOutbound(om)) || "dns".equals(proto, true))) {
                    continue@__loop6
                }
                // Prefer a real proxy, then real frag/oob, then any
                // frag mechanism: Serverless tcp-direct (merge only)
                // must not become the catch-all/DNS target (v2.85).
                if (!(isDirectProto(proto))) {
                    if ((customProxyTag)!!.isEmpty()) {
                        customProxyTag = tag
                    }
                } else if (hasRealFragOrOob(om)) {
                    if ((fragTag)!!.isEmpty()) {
                        fragTag = tag
                    }
                } else if (hasFragMech(om)) {
                    if ((mechTag)!!.isEmpty()) {
                        mechTag = tag
                    }
                }
            }
            // v2.88: merge-only is plain direct; never catch-all.
            if ((customProxyTag)!!.isEmpty()) {
                customProxyTag = fragTag
            }
            // v2.92 audit: merge-only freedom with no proxy/real frag
            // became default outbound + DNS upstream (all-direct fake
            // Connected). Companions are valid only beside a mechanism.
            if ((customProxyTag)!!.isEmpty()) {
                var hasProxyProto: Boolean = false
                for (ob2 in (((obs) as MutableList<Any?>?))!!) {
                    if ((ob2 is MutableMap<*, *>)) {
                        var pr: String? = (java.lang.String.valueOf((((ob2) as MutableMap<*, *>?))!!.`get`("protocol")))!!.lowercase(Locale.ROOT)
                        if (!((pr)!!.equals("freedom") || (pr)!!.equals("direct") || (pr)!!.equals("block") || (pr)!!.equals("blackhole") || (pr)!!.equals("dns") || (pr)!!.equals("loopback") || (pr)!!.equals("null") || (pr)!!.isEmpty())) {
                            hasProxyProto = true
                        }
                        // MITM tls-repack sole outbound: merge finalmask
                        // + TLS + public pinned redirect is mechanism.
                        if (isDirectProto(pr) && hasFragMech(((ob2) as MutableMap<*, *>?))) {
                            var ssR: Any? = ciGet(((ob2) as MutableMap<*, *>?), "streamSettings")
                            var secR: String? = (if ((ssR is MutableMap<*, *>)) java.lang.String.valueOf(ciGet(((ssR) as MutableMap<*, *>?), "security")) else "")
                            var stR: Any? = (((ob2) as MutableMap<*, *>?))!!.`get`("settings")
                            var redR: String? = (if ((stR is MutableMap<*, *>)) java.lang.String.valueOf((((stR) as MutableMap<*, *>?))!!.`get`("redirect")) else "")
                            if ("tls".equals(secR, true) && validDirectRedirect(cfg, redR)) hasProxyProto = true
                        }
                    }
                }
                if (!(hasProxyProto)) {
                    throw IllegalArgumentException("custom config has no proxy or frag outbound (routes all traffic direct)")
                }
            }
            var firstOb: Any? = (((obs) as MutableList<*>?))!!.`get`(0)
            if ((firstOb is MutableMap<*, *>)) {
                var fo: MutableMap<*, *>? = ((firstOb) as MutableMap<*, *>?)
                var fproto: String? = java.lang.String.valueOf((fo)!!.`get`("protocol"))
                var fragMech: Boolean = hasFragMech(fo)
                // Serverless v68: first outbound is block by design
                // and explicit routing rules carry traffic; only a
                // config without routing rules would blackhole.
                var routing0: Any? = (cfg)!!.`get`("routing")
                var hasRules: Boolean = (((routing0 is MutableMap<*, *>) && ((((routing0) as MutableMap<*, *>?))!!.`get`("rules") is MutableList<*>)) && !(((((((routing0) as MutableMap<*, *>?))!!.`get`("rules")) as MutableList<*>?))!!.isEmpty()))
                if (((isBlockOutbound(fo) && !(hasRules)) || ((isDirectProto(fproto) && !(fragMech) && !(isBlockOutbound(fo))) && !(hasRules)))) {
                    throw IllegalArgumentException((("custom config default outbound is " + fproto) + " (traffic would not enter the proxy)"))
                }
            }
            var inbounds: MutableList<Any?>? = java.util.ArrayList<Any?>()
            var ins: Any? = (cfg)!!.`get`("inbounds")
            if (((ins is MutableList<*>) && !((o)!!.noInbounds))) {
                (inbounds)!!.addAll((((ins) as MutableList<Any?>?))!!)
            }
            var hasSocks: Boolean = false
            var tunnelCount: Int = 0
            var seenTags: MutableSet<String?>? = java.util.HashSet<String?>()
            var seenPortSpecs: MutableList<Any?>? = java.util.ArrayList<Any?>()
            var keptInbounds: MutableList<Any?>? = java.util.ArrayList<Any?>()
            var generalInboundTags: MutableSet<String?>? = java.util.HashSet<String?>(java.util.Arrays.asList("mixed-in", "mixed", "tun-in", "socks-in", "in"))
            __loop7@ for (`in` in (inbounds)!!) {
                if (!((`in` is MutableMap<*, *>))) {
                    // Non-map inbound is a broken config, not a
                    // pass-through (v3.02): fail with a clear error
                    // instead of an invalid core config.
                    throw IllegalArgumentException("custom config inbound not an object")
                }
                if ((keptInbounds)!!.size >= 16) {
                    throw IllegalArgumentException("custom config too many inbounds")
                }
                var im: MutableMap<String?, Any?>? = ((`in`) as MutableMap<String?, Any?>?)
                // Normalize protocol spelling (v3.02): "Mixed" /
                // " Tunnel " must not silently drop MITM/Serverless.
                var proto: String? = java.lang.String.valueOf((im)!!.`get`("protocol")).trim().lowercase(java.util.Locale.ROOT)
                (im)!!.put("protocol", proto)
                // An imported tun inbound duplicates ours (same tag,
                // core refuses to start); ours is the real one.
                if ("tun".equals(proto)) {
                    continue@__loop7
                }
                // Whitelist: non-proxy inbounds (dokodemo-door, vless
                // inbound, ...) would remain unauthenticated loopback
                // services from an imported config (audit v2.45).
                // tunnel stays ONLY as structural MITM tls-decrypt
                // (P2-21); a generic tunnel relay is dropped.
                if ((((!("socks".equals(proto)) && !("http".equals(proto))) && !("mixed".equals(proto))) && !("tunnel".equals(proto)))) {
                    continue@__loop7
                }
                if ("tunnel".equals(proto)
                        && !isMitmTunnelInbound(im)) {
                    continue@__loop7
                }
                // MITM/Serverless ship a "mixed" inbound on 10808;
                // adding our own SOCKS on the same port would break
                // the core start, so mixed counts as the local proxy.
                // Imported inbound without listen binds 0.0.0.0 in
                // Xray (audit v2.18): force loopback; LAN sharing is
                // our explicit option only.
                (im)!!.put("listen", "127.0.0.1")
                if ("tunnel".equals(proto)) {
                    // MITM ships h1+h2 decrypt inbounds; more, or a
                    // port range of relays, is out of scope (P2-21).
                    tunnelCount++
                    if (tunnelCount > 2) {
                        throw IllegalArgumentException(
                            "custom config too many tunnel inbounds")
                    }
                    var tPort: Any? = (im)!!.get("port")
                    var tPortOk: Boolean = when (tPort) {
                        is Number -> tPort.toDouble() ==
                            Math.floor(tPort.toDouble())
                            && tPort.toLong() in 1..65535
                        is String -> tPort.trim { it <= ' ' }
                            .toLongOrNull()?.let { it in 1..65535 }
                            ?: false
                        else -> false
                    }
                    if (!tPortOk) {
                        throw IllegalArgumentException(
                            "custom config tunnel port invalid: " + tPort)
                    }
                    // Unauthenticated fixed-destination relay: its
                    // target must never be private/loopback (v2.48).
                    var stObj2: Any? = (im)!!.`get`("settings")
                    if ((stObj2 is MutableMap<*, *>)) {
                        var addr: Any? = (((stObj2) as MutableMap<*, *>?))!!.`get`("address")
                        if (((addr != null) && isUnsafeDnsHost(dnsHostOf(java.lang.String.valueOf(addr))))) {
                            throw IllegalArgumentException("custom config tunnel target private")
                        }
                    }
                }
                // Imported socks/http/mixed inbounds (MITM/Serverless
                // mixed on 10808) get the session loopback credentials
                // too: forced loopback alone still let every app on
                // the device use the proxy unauthenticated (v2.44A).
                if ((("socks".equals(proto) || "http".equals(proto)) || "mixed".equals(proto))) {
                    // Fail closed: an imported proxy inbound is never
                    // kept unauthenticated (or with its shipped
                    // accounts) just because no session pair was set;
                    // build() generates one, so reaching here without
                    // a usable pair is a programming error.
                    if (!Health.loopbackCredsUsable((o)!!.loopbackUser, (o)!!.loopbackPass)) {
                        throw IllegalArgumentException("loopback proxy credentials required")
                    }
                    var stObj: Any? = (im)!!.`get`("settings")
                    var settings: MutableMap<String?, Any?>? = (if ((stObj is MutableMap<*, *>)) ((stObj) as MutableMap<String?, Any?>?) else java.util.LinkedHashMap<String?, Any?>())
                    if (!("http".equals(proto))) {
                        (settings)!!.put("auth", "password")
                        // UDP relay bind follows settings.ip
                        // (v3.02): imported 0.0.0.0 would expose
                        // the relay beyond loopback.
                        (settings)!!.put("ip", "127.0.0.1")
                    } else {
                        (settings)!!.put("allowTransparent", false)
                    }
                    // Imported accounts are REPLACED, not kept: MITM/
                    // Serverless configs ship known/default credentials
                    // and retaining them beside the session account let
                    // any app use the loopback proxy (audit v2.45).
                    var accounts: MutableList<Any?>? = java.util.ArrayList<Any?>()
                    var account: MutableMap<String?, Any?>? = java.util.LinkedHashMap<String?, Any?>()
                    (account)!!.put("user", (o)!!.loopbackUser)
                    (account)!!.put("pass", (o)!!.loopbackPass)
                    (accounts)!!.add(account)
                    (settings)!!.put("accounts", accounts)
                    (im)!!.put("settings", settings)
                }
                var port: Any? = (im)!!.`get`("port")
                if (!(validPortSpec(port))) {
                    throw IllegalArgumentException(("custom config inbound port invalid: " + port))
                }
                // Duplicate/conflicting imported ports and reserved
                // engine ports fail here, not at core start (v2.74).
                __loop8@ for (prev in (seenPortSpecs)!!) {
                    // Overlap if either spec covers a port of other:
                    // check endpoints via covers on single values.
                    if (portSpecsOverlap(prev, port)) {
                        throw IllegalArgumentException(((("custom config inbound ports overlap: " + prev) + " / ") + port))
                    }
                }
                (seenPortSpecs)!!.add(port)
                __loop9@ for (reserved in intArrayOf(1819, 1820, 1821) + ((o)!!.reservedPorts ?: intArrayOf())) {
                    if (portSpecCovers(port, reserved)) {
                        throw IllegalArgumentException(("custom config inbound port reserved: " + port))
                    }
                }
                if ((((o)!!.httpProxyVpn && portSpecCovers(port, (o)!!.httpPort)) && (!(("http".equals(proto) && portSpecCovers(port, (o)!!.socksPort)))))) {
                    throw IllegalArgumentException(("custom config inbound port conflicts with " + "the HTTP proxy port"))
                }
                if (((o)!!.lanShare && ((portSpecCovers(port, (o)!!.lanSocksPort) || portSpecCovers(port, (o)!!.lanHttpPort))))) {
                    throw IllegalArgumentException(("custom config inbound port conflicts with " + "the LAN proxy port"))
                }
                // A port RANGE covering the session SOCKS port is
                // already listening there (audit v2.29): count it as
                // the local proxy instead of double-binding, and a
                // non-proxy inbound on that port is an explicit error.
                if (portSpecCovers(port, (o)!!.socksPort)) {
                    if (("socks".equals(proto) || "mixed".equals(proto))) {
                        hasSocks = true
                    } else if (!((o)!!.noInbounds)) {
                        throw IllegalArgumentException(("custom config inbound port conflicts with " + "the local proxy port"))
                    }
                }
                // Unique tags: ours (tun-in/socks-in/socks-lan/http-lan)
                // and duplicates among imported inbounds get renamed,
                // never silently duplicated.
                var tag: String? = java.lang.String.valueOf((im)!!.`get`("tag"))
                if (((((((((((tag)!!.equals("null") || (tag)!!.isEmpty()) || (tag)!!.equals("tun-in")) || (tag)!!.equals("socks-lan")) || (tag)!!.equals("http-lan")) || (tag)!!.equals("http-vpn")) || (tag)!!.equals("http-in")) || (tag)!!.equals("dns-in")) || ((tag)!!.equals("socks-in") && !(hasSocks))) || (seenTags)!!.contains((tag)!!))) {
                    var base: String? = ("imported-" + ((if (((tag)!!.equals("null") || (tag)!!.isEmpty())) proto else tag)))
                    var renamed: String? = base
                    var n: Int = 2
                    __loop10@ while ((seenTags)!!.contains((renamed)!!)) {
                        renamed = ((base + "-") + (n++))
                    }
                    (im)!!.put("tag", renamed)
                    tag = renamed
                }
                (seenTags)!!.add(tag)
                if ((("socks".equals(proto) || "http".equals(proto)) || "mixed".equals(proto))) {
                    (generalInboundTags)!!.add(tag)
                }
                (keptInbounds)!!.add(im)
            }
            inbounds = keptInbounds
            // R3-11: the custom config's own fakedns pool and
            // inbound destOverride entries are kept verbatim;
            // stripping them while sanitizeCustomDns kept the
            // fakedns DNS server left fake IPs unmapped.
            if ((withTun && !((o)!!.proxyOnly) && !((o)!!.hevTun))) {
                var tun: MutableMap<String?, Any?>? = java.util.LinkedHashMap<String?, Any?>()
                (tun)!!.put("tag", "tun-in")
                (tun)!!.put("protocol", "tun")
                var settings: MutableMap<String?, Any?>? = java.util.LinkedHashMap<String?, Any?>()
                (settings)!!.put("name", "icyng")
                (settings)!!.put("mtu", ((o)!!.mtu).toLong())
                (tun)!!.put("settings", settings)
                var sniff: MutableMap<String?, Any?>? = java.util.LinkedHashMap<String?, Any?>()
                // R3-11/R3-30: destOverride follows the user's
                // sniffing/block toggles (empty when all off);
                // "fakedns" is added only when the custom DNS
                // itself carries a fakedns server.
                var customFake: Boolean = customDnsHasFakeDns(cfg)
                var dest: MutableList<String?> = ArrayList<String?>()
                if (((o)!!.sniffingEnabled || (o)!!.blockAds) || (o)!!.blockAdult) {
                    dest.addAll(listOf("http", "tls", "quic"))
                }
                if (customFake) dest.add(0, "fakedns")
                (sniff)!!.put("enabled", !((dest)!!.isEmpty()))
                (sniff)!!.put("destOverride", dest)
                // Serverless: routeOnly=false broke its ip rules
                // (v2.89); that exception stays explicit and
                // limited to that kind, the rest is the user's
                // sniffingRouteOnly setting.
                (sniff)!!.put("routeOnly",
                    if ((p)!!.isCustomKind("serverless")) true else (o)!!.sniffingRouteOnly)
                (tun)!!.put("sniffing", sniff)
                (inbounds)!!.add(0, tun)
            }
            if ((!(hasSocks) && !((o)!!.noInbounds))) {
                var socks: MutableMap<String?, Any?>? = java.util.LinkedHashMap<String?, Any?>()
                (socks)!!.put("tag", "socks-in")
                (socks)!!.put("protocol", "socks")
                (socks)!!.put("listen", "127.0.0.1")
                (socks)!!.put("port", ((o)!!.socksPort).toLong())
                var settings: MutableMap<String?, Any?>? = java.util.LinkedHashMap<String?, Any?>()
                (settings)!!.put("udp", ((o)!!.socksUdp || (o)!!.hevTun))
                // Never noauth: build() ensures a session pair.
                if (!Health.loopbackCredsUsable((o)!!.loopbackUser, (o)!!.loopbackPass)) {
                    throw IllegalArgumentException("loopback proxy credentials required")
                }
                (settings)!!.put("auth", "password")
                var account: MutableMap<String?, Any?>? = java.util.LinkedHashMap<String?, Any?>()
                (account)!!.put("user", (o)!!.loopbackUser)
                (account)!!.put("pass", (o)!!.loopbackPass)
                (settings)!!.put("accounts", java.util.Collections.singletonList(account))
                (socks)!!.put("settings", settings)
                (inbounds)!!.add(socks)
            }
            // LAN share must work for MITM/Serverless too, not silently
            // do nothing while validatePorts demands credentials
            // (audit v2.29). Same authenticated inbounds as normal.
            if (((o)!!.httpProxyVpn && !((o)!!.noInbounds))) {
                // http-vpn requires the session credentials like
                // http-in: no unauthenticated inbound is emitted
                // (ProxyInfo cannot carry credentials, so it is
                // no longer advertised; TUN routing untouched).
                var vpnOpt: XrayConfig.Options? = shallowCopy(o)
                (vpnOpt)!!.fakeDns = false
                (inbounds)!!.add(MiniJson.parseObject(httpInbound("http-vpn", "127.0.0.1", (o)!!.httpPort, vpnOpt, false, false)))
            }
            if (((o)!!.lanShare && !((o)!!.noInbounds))) {
                var lanOpts: XrayConfig.Options? = shallowCopy(o)
                (lanOpts)!!.fakeDns = false
                (inbounds)!!.add(MiniJson.parseObject(socksInbound("socks-lan", "0.0.0.0", (o)!!.lanSocksPort, lanOpts, true)))
                (inbounds)!!.add(MiniJson.parseObject(httpInbound("http-lan", "0.0.0.0", (o)!!.lanHttpPort, lanOpts, true, false)))
            }
            (cfg)!!.put("inbounds", inbounds)
            // Routing rules written for the config's own mixed inbound
            // must also match our TUN/SOCKS inbounds, else TUN traffic
            // bypasses frag/oob rules. Add our tags to any rule that
            // references an existing inbound tag.
            var routing: Any? = (cfg)!!.`get`("routing")
            if ((routing is MutableMap<*, *>)) {
                var rules: Any? = (((routing) as MutableMap<*, *>?))!!.`get`("rules")
                if ((rules is MutableList<*>)) {
                    __loop11@ for (r in (((rules) as MutableList<*>?))!!) {
                        if (!((r is MutableMap<*, *>))) {
                            continue@__loop11
                        }
                        var rule: MutableMap<String?, Any?>? = ((r) as MutableMap<String?, Any?>?)
                        var tags: Any? = (rule)!!.`get`("inboundTag")
                        // Only rules scoped to a general inbound get
                        // TUN/SOCKS tags (v2.78); dns-in/tunnel/LAN-only
                        // rules keep their exact scope.
                        var tagStrs: MutableList<String?>? = strList(tags)
                        var general: Boolean = false
                        __loop12@ for (ts in (tagStrs)!!) {
                            if ((generalInboundTags)!!.contains((ts)!!)) {
                                general = true
                                break@__loop12
                            }
                        }
                        if (!(general)) {
                            continue@__loop11
                        }
                        if ((tags is String)) {
                            var list: MutableList<Any?>? = java.util.ArrayList<Any?>()
                            (list)!!.add(tags)
                            // Proxy-only: no tun-in exists; scope
                            // to real general inbounds (qa v3.02).
                            if ((withTun && !((o)!!.proxyOnly) && !((o)!!.hevTun))) (list)!!.add("tun-in")
                            (list)!!.add("socks-in")
                            if (((o)!!.lanShare && !((o)!!.noInbounds))) {
                                (list)!!.add("socks-lan")
                                (list)!!.add("http-lan")
                            }
                            (rule)!!.put("inboundTag", list)
                        } else if ((tags is MutableList<*>)) {
                            var list: MutableList<Any?>? = ((tags) as MutableList<Any?>?)
                            if ((withTun && !((o)!!.proxyOnly) && !((o)!!.hevTun)) && !((list)!!.contains("tun-in"))) {
                                (list)!!.add("tun-in")
                            }
                            if (!((list)!!.contains("socks-in"))) {
                                (list)!!.add("socks-in")
                            }
                            if (((o)!!.lanShare && !((o)!!.noInbounds))) {
                                if (!((list)!!.contains("socks-lan"))) {
                                    (list)!!.add("socks-lan")
                                }
                                if (!((list)!!.contains("http-lan"))) {
                                    (list)!!.add("http-lan")
                                }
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
            if ((o)!!.iranBypass) {
                injectIranDirect(cfg)
            }
            // User rules + Block-QUIC on custom too (v2.82); ads/adult
            // injected after prepend ahead of these and still win.
            injectCustomUserRules(cfg, o)
            // Ads/adult prepend last so they win over Iran-direct;
            // ads on custom/MITM too (v2.79, was display-only there).
            if ((o)!!.blockAds) {
                injectGeositeBlock(cfg, "geosite:category-ads-all", "block-ads")
            }
            if ((o)!!.blockAdult) {
                injectAdultBlock(cfg)
            }
            // Port-53 from TUN/proxy inbounds goes to the DNS
            // module, same as the normal build (audit v2.76):
            // without it custom/MITM queries rode the default
            // outbound as plain UDP and FakeDNS never applied.
            if ((o)!!.dnsInsideTunnel) {
                injectCustomDns53(cfg, inbounds, o)
            }
            injectCustomPrivateBlock(cfg, inbounds)
            injectDnsUpstreamRule(cfg)
            // Catch-all TUN/SOCKS coverage (v2.84): unmatched traffic
            // must enter the proxy/frag outbound, never fall through
            // to a plain direct/block default outbound. Earlier rules
            // (incl. Serverless UDP->block) still win.
            if ((!((customProxyTag)!!.isEmpty()) && !((o)!!.noInbounds))) {
                var routing1: Any? = (cfg)!!.`get`("routing")
                var routingMap: MutableMap<String?, Any?>? = (if ((routing1 is MutableMap<*, *>)) ((routing1) as MutableMap<String?, Any?>?) else java.util.LinkedHashMap<String?, Any?>())
                var rules1: Any? = (routingMap)!!.`get`("rules")
                var ruleList: MutableList<Any?>? = (if ((rules1 is MutableList<*>)) ((rules1) as MutableList<Any?>?) else java.util.ArrayList<Any?>())
                var catchAll: MutableMap<String?, Any?>? = java.util.LinkedHashMap<String?, Any?>()
                (catchAll)!!.put("type", "field")
                // All general inbounds actually present (v2.85):
                // probe/exit traffic via the Serverless mixed 10808
                // inbound must not fall through to the default block
                // outbound when no domain rule matches.
                var catchTags: MutableList<String?>? = java.util.ArrayList<String?>(java.util.Arrays.asList("tun-in", "socks-in"))
                __loop13@ for (`in` in (inbounds)!!) {
                    if (!((`in` is MutableMap<*, *>))) {
                        continue@__loop13
                    }
                    var im: MutableMap<*, *>? = ((`in`) as MutableMap<*, *>?)
                    var iproto: String? = java.lang.String.valueOf((im)!!.`get`("protocol"))
                    if (((!("socks".equals(iproto)) && !("http".equals(iproto))) && !("mixed".equals(iproto)))) {
                        continue@__loop13
                    }
                    var itag: String? = java.lang.String.valueOf((im)!!.`get`("tag"))
                    if (((!((itag)!!.isEmpty()) && !("null".equals(itag))) && !((catchTags)!!.contains((itag)!!)))) {
                        (catchTags)!!.add(itag)
                    }
                }
                (catchAll)!!.put("inboundTag", catchTags)
                (catchAll)!!.put("outboundTag", customProxyTag)
                // Reference audit: insert only before the FINAL
                // port-all block. Inserting before the first
                // universal (UDP/QUIC) block shadowed the
                // reference frag/cloudflare/x/try and MITM
                // redirect-out rules that follow it.
                // v2.95: custom frag/repack outbounds are TCP;
                // unmatched UDP must fall to the reference
                // block, never into a TCP-only outbound.
                // Row 39: tcp-only scope only when target cannot carry
                // UDP; UDP-capable proxy gets tcp,udp so unmatched UDP
                // does not fall to block/direct.
                var catchNet: String? = "tcp"
                try {
                    var obsAny39: Any? = (cfg)!!.get("outbounds")
                    if (obsAny39 is MutableList<*>) {
                        for (obAny39 in (obsAny39 as MutableList<*>)) {
                            if (obAny39 is MutableMap<*, *>) {
                                var ob39: MutableMap<*, *>? = obAny39 as MutableMap<*, *>
                                if ((customProxyTag)!!.equals(java.lang.String.valueOf((ob39)!!.get("tag")))) {
                                    var proto39: String = (java.lang.String.valueOf((ob39)!!.get("protocol"))!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT)
                                    var ss39: Any? = (ob39)!!.get("streamSettings")
                                    var net39: String = if (ss39 is MutableMap<*, *>) (java.lang.String.valueOf(((ss39 as MutableMap<*, *>))!!.get("network"))!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT) else ""
                                    var udpCap39: Boolean = (java.util.Arrays.asList("vless","vmess","trojan","shadowsocks","wireguard","hysteria","hysteria2","socks"))!!.contains(proto39) && !(java.util.Arrays.asList("ws","websocket","grpc","xhttp","splithttp","httpupgrade"))!!.contains(net39)
                                    if (udpCap39) catchNet = "tcp,udp"
                                }
                            }
                        }
                    }
                } catch (ignored39: Throwable) { }
                (catchAll)!!.put("network", catchNet)
                var insertAt: Int = (ruleList)!!.size
                var udpBlockAt: Int = -1
                var i____loop14: Int = 0
                __loop14@ while ((i____loop14 < (ruleList)!!.size)) {
                    var rr: Any? = (ruleList)!!.`get`(i____loop14)
                    if (rr is MutableMap<*, *>) {
                        var rm: MutableMap<*, *>? = ((rr) as MutableMap<*, *>? )
                        var ot: String? = java.lang.String.valueOf((rm)!!.`get`("outboundTag"))
                        if ((ot)!!.equals("block") || (ot)!!.equals("blackhole")) {
                            var net: String = ((java.lang.String.valueOf((rm)!!.`get`("network")))!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT)
                            if (portSpecCoversAll((rm)!!.`get`("port"))) {
                                insertAt = i____loop14
                            } else if ((net)!!.equals("udp")
                                && ((strList((rm)!!.`get`("ip")))!!.stream())!!.anyMatch(XrayConfig::ipMatcherUniversal)
                                && udpBlockAt < 0) {
                                udpBlockAt = i____loop14
                            }
                        }
                    }
                    i____loop14++
                }
                if (insertAt == (ruleList)!!.size && udpBlockAt >= 0) {
                    insertAt = udpBlockAt
                    (catchAll)!!.put("network", catchNet)
                }
                (ruleList)!!.add(insertAt, catchAll)
                (routingMap)!!.put("rules", ruleList)
                (cfg)!!.put("routing", routingMap)
            }
            // Real traffic stats for custom configs too.
            if (!((cfg)!!.containsKey("stats"))) {
                (cfg)!!.put("stats", java.util.LinkedHashMap<String?, Any?>())
            }
            run {
                var pol: Any? = (cfg)!!.`get`("policy")
                var policy: MutableMap<String?, Any?>? = (if ((pol is MutableMap<*, *>)) ((pol) as MutableMap<String?, Any?>?) else java.util.LinkedHashMap<String?, Any?>())
                var sys: Any? = (policy)!!.`get`("system")
                var system: MutableMap<String?, Any?>? = (if ((sys is MutableMap<*, *>)) ((sys) as MutableMap<String?, Any?>?) else java.util.LinkedHashMap<String?, Any?>())
                (system)!!.put("statsOutboundUplink", java.lang.Boolean.TRUE)
                (system)!!.put("statsOutboundDownlink", java.lang.Boolean.TRUE)
                (policy)!!.put("system", system)
                (cfg)!!.put("policy", policy)
            }
            return MiniJson.stringify(cfg)
        }
        /** True when raw JSON carries a VALID pinnedPeerCertSha256
             *  anywhere. An invalid pin string must not defeat the user's
             *  allowInsecure consent (audit v2.28, same rule as ping). */
        internal @JvmStatic fun rawHasValidPin(node: Any?): Boolean {
            if ((node is MutableMap<*, *>)) {
                var m: MutableMap<*, *>? = ((node) as MutableMap<*, *>?)
                var pin: Any? = (m)!!.`get`("pinnedPeerCertSha256")
                if (((pin != null) && Profile.validPin(java.lang.String.valueOf(pin)))) {
                    return true
                }
                __loop15@ for (v in ((m)!!.values)!!) {
                    if (rawHasValidPin(v)) {
                        return true
                    }
                }
            } else if ((node is MutableList<*>)) {
                __loop16@ for (v in (((node) as MutableList<*>?))!!) {
                    if (rawHasValidPin(v)) {
                        return true
                    }
                }
            }
            return false
        }
        /** Real frag mechanism: non-empty dialMode/finalMask value.
             *  An empty dialMode string is not a frag mechanism and must
             *  not exempt a plain freedom outbound (audit v2.28). */
        /** New core protocol names: direct=freedom, block=blackhole
             *  (Serverless v68). Both spellings must be recognised or
             *  duplicate-tag outbounds break core start (v2.81). */
        internal @JvmStatic fun isDirectProto(p: String?): Boolean {
            // v303-28: Go JSON is case-insensitive; guards must be too.
            var v: String = (p ?: "").trim { it <= ' ' }.lowercase(Locale.ROOT)
            return ("freedom".equals(v) || "direct".equals(v))
        }
        internal @JvmStatic fun isBlockProto(p: String?): Boolean {
            var v: String = (p ?: "").trim { it <= ' ' }.lowercase(Locale.ROOT)
            return ("blackhole".equals(v) || "block".equals(v))
        }
        /** Modern block outbound: protocol direct plus an
             *  unconditional firewall block rule. Legacy
             *  blackhole/block spellings still count. */
        internal @JvmStatic fun isBlockOutbound(m: MutableMap<*, *>?): Boolean {
            if (m == null) return false
            var proto: String? = java.lang.String.valueOf((m)!!.`get`("protocol"))
            if (isBlockProto(proto)) return true
            if (!(isDirectProto(proto))) return false
            var settings: MutableMap<String?, Any?>? = coreApiMap((m)!!.`get`("settings"))
            if (settings == null) return false
            var fw: Any? = (settings)!!.`get`("firewall")
            if (fw !is MutableList<*>) return false
            for (r in (fw as MutableList<*>)) {
                var rm: MutableMap<String?, Any?>? = coreApiMap(r)
                if (rm != null && "block".equals(java.lang.String.valueOf((rm)!!.`get`("action")).trim { it <= ' ' }, true)) return true
            }
            return false
        }
        internal @JvmStatic fun blockSettings(): MutableMap<String?, Any?>? {
            var rule: MutableMap<String?, Any?>? = java.util.LinkedHashMap<String?, Any?>()
            (rule)!!.put("action", "block")
            var fw: MutableList<Any?>? = java.util.ArrayList<Any?>()
            (fw)!!.add(rule)
            var st: MutableMap<String?, Any?>? = java.util.LinkedHashMap<String?, Any?>()
            (st)!!.put("firewall", fw)
            return st
        }
        internal @JvmStatic fun ciGet(m: MutableMap<*, *>?, key: String?): Any? {
            if ((m == null)) {
                return null
            }
            var v: Any? = (m)!!.`get`(key)
            if ((v != null)) {
                return v
            }
            __loop17@ for (e in ((m)!!.entries)!!) {
                if ((key)!!.equals(java.lang.String.valueOf((e)!!.key), true)) {
                    return (e)!!.value
                }
            }
            return null
        }
        internal @JvmStatic fun dialModeMech(dm: Any?): Boolean {
            if ((dm == null)) {
                return false
            }
            var d: String = (java.lang.String.valueOf(dm))!!.trim { it <= ' ' }
            return (((!((d)!!.isEmpty()) && !((d)!!.equals("none", true))) && !((d)!!.equals("normal", true))) && AntiDpi.isValidDialMode(d))
        }
        internal @JvmStatic fun hasFragMech(outbound: MutableMap<*, *>?): Boolean {
            return fragMech(outbound, false)
        }
        /** Real frag/oob mechanism: finalmask fragment/noise/oob
             *  entry, or a valid oob/ttl/decoy dialMode. Keys are
             *  case-insensitive (Serverless v68 ships lowercase
             *  finalmask/dialmode; v2.88 oob was rejected as
             *  routes-all-direct because the guard missed it).
             *  Merge-only finalmask is plain direct. */
        internal @JvmStatic fun hasRealFragOrOob(outbound: MutableMap<*, *>?): Boolean {
            return fragMech(outbound, true)
        }
        internal @JvmStatic fun fragMech(outbound: MutableMap<*, *>?, realOnly: Boolean): Boolean {
            var ss: Any? = ciGet(outbound, "streamSettings")
            var sm: MutableMap<*, *>? = (if ((ss is MutableMap<*, *>)) ((ss) as MutableMap<*, *>?) else null)
            if ((sm != null)) {
                var fm: Any? = ciGet(sm, "finalMask")
                if ((fm is MutableMap<*, *>)) {
                    __loop18@ for (dir in arrayOf("tcp", "udp")) {
                        if ((realOnly && (dir)!!.equals("udp"))) {
                            continue@__loop18
                        }
                        var entries: Any? = ciGet(((fm) as MutableMap<*, *>?), dir)
                        if ((entries is MutableList<*>)) {
                            __loop19@ for (e in (((entries) as MutableList<*>?))!!) {
                                if ((e is MutableMap<*, *>)) {
                                    var ty: String = ((java.lang.String.valueOf(ciGet(((e) as MutableMap<*, *>?), "type")))!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT)
                                    if (realOnly) {
                                        if ((((((ty)!!.equals("fragment") || (ty)!!.equals("noise")) || (ty)!!.equals("oob")) || (ty)!!.equals("ttl")) || (ty)!!.startsWith("decoy"))) {
                                            return true
                                        }
                                    } else if ((!((ty)!!.isEmpty()) && !((ty)!!.equals("null")))) {
                                        return true
                                    }
                                }
                            }
                        }
                    }
                }
                var sock: Any? = ciGet(sm, "sockopt")
                if (((sock is MutableMap<*, *>) && dialModeMech(ciGet(((sock) as MutableMap<*, *>?), "dialMode")))) {
                    return true
                }
            }
            var st: Any? = ciGet(outbound, "settings")
            if ((st is MutableMap<*, *>)) {
                var stm: MutableMap<*, *>? = ((st) as MutableMap<*, *>?)
                // Freedom settings.fragment/noise (Serverless fragA/B
                // local outbound) is the real mechanism, not plain.
                __loop20@ for (k in arrayOf("fragment", "noise")) {
                    var v: Any? = ciGet(stm, k)
                    if (((v is MutableMap<*, *>) && !((((v) as MutableMap<*, *>?))!!.isEmpty()))) {
                        return true
                    }
                    if (((v is MutableList<*>) && !((((v) as MutableList<*>?))!!.isEmpty()))) {
                        return true
                    }
                }
            }
            return false
        }
        /** True when a port spec (number, "443, 53", "50-60") covers p. */
        /** Custom inbound port spec must be a real port or range
             *  (audit v2.74): 0/99999/"abc"/reversed ranges reached the
             *  core and failed late, or bound unexpectedly. */
        /** Routing-rule port spec: number or comma list of ports
             *  and ranges, each 1..65535, no expanded-count cap. */
        internal @JvmStatic fun validRoutingPortSpec(spec: Any?): Boolean {
            if ((spec == null)) {
                return false
            }
            if ((spec is Number)) {
                var d: Double = (((spec) as Number?))!!.toDouble()
                return (((d == Math.floor(d)) && (d >= (1).toDouble())) && (d <= (65535).toDouble()))
            }
            var s: String = (java.lang.String.valueOf(spec))!!.trim { it <= ' ' }
            if ((s)!!.isEmpty()) {
                return false
            }
            for (part in (java.util.regex.Pattern.compile(",").split((s)!!, -(1)))!!) {
                var t: String = (part)!!.trim { it <= ' ' }
                if ((t)!!.isEmpty()) {
                    return false
                }
                var dash: Int = (t)!!.indexOf('-', 1)
                try {
                    if ((dash > 0)) {
                        var lo: Int = java.lang.Integer.parseInt(((t)!!.substring(0, dash))!!.trim { it <= ' ' })
                        var hi: Int = java.lang.Integer.parseInt(((t)!!.substring((dash + 1)))!!.trim { it <= ' ' })
                        if ((((lo < 0) || (hi > 65535)) || (lo > hi))) { // 0-65535 catch-all (Serverless/MITM reference rules)
                            return false
                        }
                    } else {
                        var v: Int = java.lang.Integer.parseInt(t)
                        if (((v < 1) || (v > 65535))) {
                            return false
                        }
                    }
                } catch (e: NumberFormatException) {
                    return false
                }
            }
            return true
        }
        internal @JvmStatic fun validPortSpec(spec: Any?): Boolean {
            if ((spec == null)) {
                return false
            }
            if ((spec is Number)) {
                var d: Double = (((spec) as Number?))!!.toDouble()
                return (((d == Math.floor(d)) && (d >= (1).toDouble())) && (d <= (65535).toDouble()))
            }
            var s: String = (java.lang.String.valueOf(spec))!!.trim { it <= ' ' }
            if ((s)!!.isEmpty()) {
                return false
            }
            var totalPorts302: Int = 0
            __loop21@ for (part in (java.util.regex.Pattern.compile(",").split((s)!!, -(1)))!!) {
                var t: String = (part)!!.trim { it <= ' ' }
                if ((t)!!.isEmpty()) {
                    return false
                }
                var dash: Int = (t)!!.indexOf('-', 1)
                try {
                    if ((dash > 0)) {
                        var lo: Int = java.lang.Integer.parseInt(((t)!!.substring(0, dash))!!.trim { it <= ' ' })
                        var hi: Int = java.lang.Integer.parseInt(((t)!!.substring((dash + 1)))!!.trim { it <= ' ' })
                        if ((((lo < 0) || (hi > 65535)) || (lo > hi))) { // 0-65535 catch-all (Serverless/MITM reference rules)
                            return false
                        }
                        // Expanded-port cap (v3.02): a huge range
                        // must not make the core open thousands
                        // of listeners.
                        totalPorts302 += hi - lo + 1
                        if (totalPorts302 > 64) return false
                    } else {
                        var v: Int = java.lang.Integer.parseInt(t)
                        if (((v < 1) || (v > 65535))) {
                            return false
                        }
                        totalPorts302 += 1
                        if (totalPorts302 > 64) return false
                    }
                } catch (e: NumberFormatException) {
                    return false
                }
            }
            return true
        }
        internal @JvmStatic fun portSpecsOverlap(a: Any?, b: Any?): Boolean {
            // Expand endpoints only: ranges overlap iff an endpoint
            // of one lies in the other (valid specs only).
            __loop22@ for (p in (portSpecEndpoints(a))!!) {
                if (portSpecCovers(b, (p)!!)) {
                    return true
                }
            }
            __loop23@ for (p in (portSpecEndpoints(b))!!) {
                if (portSpecCovers(a, (p)!!)) {
                    return true
                }
            }
            return false
        }
        internal @JvmStatic fun portSpecEndpoints(spec: Any?): MutableList<Int?>? {
            var `out`: MutableList<Int?>? = java.util.ArrayList<Int?>()
            if ((spec is Number)) {
                (`out`)!!.add((((spec) as Number?))!!.toInt())
                return `out`
            }
            __loop24@ for (part in (java.util.regex.Pattern.compile(",").split((java.lang.String.valueOf(spec))!!))!!) {
                var t: String = (part)!!.trim { it <= ' ' }
                if ((t)!!.isEmpty()) {
                    continue@__loop24
                }
                var dash: Int = (t)!!.indexOf('-', 1)
                try {
                    if ((dash > 0)) {
                        (`out`)!!.add(java.lang.Integer.parseInt(((t)!!.substring(0, dash))!!.trim { it <= ' ' }))
                        (`out`)!!.add(java.lang.Integer.parseInt(((t)!!.substring((dash + 1)))!!.trim { it <= ' ' }))
                    } else {
                        (`out`)!!.add(java.lang.Integer.parseInt(t))
                    }
                } catch (ignored: NumberFormatException) {
                }
            }
            return `out`
        }
        internal @JvmStatic fun portSpecCovers(spec: Any?, p: Int): Boolean {
            if ((spec == null)) {
                return false
            }
            if ((spec is Number)) {
                return ((((spec) as Number?))!!.toInt() == p)
            }
            __loop25@ for (part in (java.util.regex.Pattern.compile(",").split((java.lang.String.valueOf(spec))!!))!!) {
                var t: String = (part)!!.trim { it <= ' ' }
                if ((t)!!.isEmpty()) {
                    continue@__loop25
                }
                var dash: Int = (t)!!.indexOf('-', 1)
                try {
                    if ((dash > 0)) {
                        var lo: Int = java.lang.Integer.parseInt(((t)!!.substring(0, dash))!!.trim { it <= ' ' })
                        var hi: Int = java.lang.Integer.parseInt(((t)!!.substring((dash + 1)))!!.trim { it <= ' ' })
                        if (((p >= Math.min(lo, hi)) && (p <= Math.max(lo, hi)))) {
                            return true
                        }
                    } else if ((java.lang.Integer.parseInt(t) == p)) {
                        return true
                    }
                } catch (ignored: NumberFormatException) {
                }
            }
            return false
        }
        /** Exact port-spec coverage of 1..65535, except possibly 53
             *  (pre-empted by the core DNS rule). The old 1/443/65535
             *  probe called "1,443,65535-65535" universal (audit v2.42). */
        internal @JvmStatic fun portSpecCoversAll(spec: Any?): Boolean {
            if ((spec == null)) {
                return false
            }
            var iv: MutableList<IntArray?>? = java.util.ArrayList<IntArray?>()
            __loop26@ for (part in (java.util.regex.Pattern.compile(",").split((java.lang.String.valueOf(spec))!!))!!) {
                var t: String = (part)!!.trim { it <= ' ' }
                if ((t)!!.isEmpty()) {
                    continue@__loop26
                }
                var dash: Int = (t)!!.indexOf('-', 1)
                try {
                    var lo: Int = (if ((dash > 0)) java.lang.Integer.parseInt(((t)!!.substring(0, dash))!!.trim { it <= ' ' }) else java.lang.Integer.parseInt(t))
                    var hi: Int = (if ((dash > 0)) java.lang.Integer.parseInt(((t)!!.substring((dash + 1)))!!.trim { it <= ' ' }) else lo)
                    if ((hi < lo)) {
                        var tmp: Int = lo
                        lo = hi
                        hi = tmp
                    }
                    lo = Math.max(1, lo)
                    hi = Math.min(65535, hi)
                    if ((lo <= hi)) {
                        (iv)!!.add(intArrayOf(lo, hi))
                    }
                } catch (ignored: NumberFormatException) {
                }
            }
            return Routing.portIntervalsCoverAll(iv)
        }
        /** Universal domain matcher (entry already lower-cased):
             *  matches (nearly) every domain, so beside a scoped matcher
             *  in the same OR-ed list it still excludes nothing. */
        internal @JvmStatic fun domainMatcherUniversal(d: String?): Boolean {
            if ((((((((((((d)!!.equals("regexp:.*") || (d)!!.equals("regexp:.+")) || (d)!!.equals("regexp:^.*\$")) || (d)!!.equals("regexp:^.+ \$".replace(" ", ""))) || (d)!!.equals("keyword:")) || (d)!!.equals("domain:")) || (d)!!.equals("domain:*")) || (d)!!.equals("full:")) || (d)!!.equals("geosite:")) || (d)!!.equals("geosite:all")) || (d)!!.equals("regexp:"))) {
                return true
            }
            // regexp:. / keyword:. match (nearly) every domain;
            // probe a regexp against sample domains instead of
            // enumerating spellings (audit v2.29).
            if (((d)!!.startsWith("keyword:") && ((((d)!!.substring(8))!!.trim { it <= ' ' })!!.length <= 1))) {
                return true
            }
            if ((d)!!.startsWith("regexp:")) {
                try {
                    var pat: java.util.regex.Pattern? = java.util.regex.Pattern.compile((d)!!.substring(7))
                    return (((((pat)!!.matcher("example.com"))!!.find() && ((pat)!!.matcher("a.b"))!!.find()) && ((pat)!!.matcher("x.y"))!!.find()) && ((pat)!!.matcher("foo.bar.baz"))!!.find())
                } catch (ignored: Exception) {
                    return false
                }
            }
            return false
        }
        internal @JvmStatic fun ipMatcherUniversal(ip: String?): Boolean {
            return ((((ip)!!.equals("0.0.0.0/0") || (ip)!!.equals("::/0")) || (ip)!!.equals("geoip:")) || (ip)!!.equals("geoip:all"))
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
        internal @JvmStatic fun addrListCoversTun(addrs: MutableList<String?>?): Boolean {
            return addrListCoversTun(addrs, "172.19.0.1")
        }
        internal @JvmStatic fun addrListCoversTun(addrs: MutableList<String?>?, tunAddrV4: String?): Boolean {
            var tunV4: String = (if (((tunAddrV4 != null) && Routing.isIpv4Literal((tunAddrV4)!!.trim { it <= ' ' }))) (tunAddrV4)!!.trim { it <= ' ' } else "172.19.0.1")
            __loop27@ for (raw in (addrs)!!) {
                var m: String = ((raw)!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT)
                if ((((m)!!.equals("geoip:all") || (m)!!.equals("geoip:private")) || (m)!!.equals("geoip:"))) {
                    return true
                }
                if ((m)!!.startsWith("geoip:")) {
                    continue@__loop27
                }
                var slash: Int = (m)!!.indexOf('/')
                var addr: String? = (if ((slash >= 0)) (m)!!.substring(0, slash) else m)
                var zone: Int = (addr)!!.indexOf('%')
                if ((zone >= 0)) {
                    addr = (addr)!!.substring(0, zone)
                }
                var v6: Boolean = (addr)!!.contains(":")
                var bits: Int = (if (v6) 128 else 32)
                var prefix: Int = bits
                if ((slash >= 0)) {
                    try {
                        prefix = java.lang.Integer.parseInt((m)!!.substring((slash + 1)))
                    } catch (e: NumberFormatException) {
                        continue@__loop27
                    }
                }
                if (((prefix < 0) || (prefix > bits))) {
                    continue@__loop27
                }
                var base: java.math.BigInteger? = Routing.parseIpBig(addr, v6)
                var tun: java.math.BigInteger? = Routing.parseIpBig((if (v6) "fdfe:dcba:9876::1" else tunV4), v6)
                if (((base == null) || (tun == null))) {
                    continue@__loop27
                }
                var size: java.math.BigInteger? = java.math.BigInteger.ONE.shiftLeft((bits - prefix))
                if (((base)!!.divide(size))!!.equals((tun)!!.divide(size))) {
                    return true
                }
            }
            return false
        }
        /** True for a freedom/direct redirect that cannot reach
             *  LAN/loopback: "host:port" (port 0 = keep original, as in
             *  Serverless *.redirect:0) where host is a public IP literal
             *  or is pinned in dns.hosts to public IP literals only.
             *  A bare hostname is rejected: it could resolve private. */
        internal @JvmStatic fun validDirectRedirect(cfg: MutableMap<String?, Any?>?, redirect: String?): Boolean {
            var r: String = ((redirect)!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT)
            var host: String? = null
            var portStr: String? = null
            if ((r)!!.startsWith("[")) {
                var close: Int = (r)!!.indexOf(']')
                if ((((close < 0) || ((close + 1) >= (r)!!.length)) || ((r)!![(close + 1)] != ':'))) {
                    return false
                }
                host = (r)!!.substring(1, close)
                portStr = (r)!!.substring((close + 2))
            } else {
                var colon: Int = (r)!!.lastIndexOf(':')
                if ((colon <= 0)) {
                    return false
                }
                host = (r)!!.substring(0, colon)
                portStr = (r)!!.substring((colon + 1))
            }
            if (!((portStr)!!.matches(Regex("[0-9]{1,5}")))) {
                return false
            }
            var port: Int = java.lang.Integer.parseInt(portStr)
            if ((port > 65535)) {
                return false
            }
            __loop28@ while ((host)!!.endsWith(".")) {
                host = (host)!!.substring(0, ((host)!!.length - 1))
            }
            if (((host)!!.isEmpty() || isUnsafeDnsHost(host))) {
                return false
            }
            // Reference audit: only *.redirect:0 pinned, or
            // public IP literal with port 0.
            if (Routing.isIpLiteral(host)) {
                return port == 0
            }
            if (port != 0 || !((host)!!.endsWith(".redirect"))) {
                return false
            }
            var dns: Any? = (cfg)!!.`get`("dns")
            if (!((dns is MutableMap<*, *>))) {
                return false
            }
            var hosts: Any? = (((dns) as MutableMap<*, *>?))!!.`get`("hosts")
            if (!((hosts is MutableMap<*, *>))) {
                return false
            }
            var pinned: Any? = null
            __loop29@ for (e in ((((hosts) as MutableMap<*, *>?))!!.entries)!!) {
                var k: String = ((java.lang.String.valueOf((e)!!.key))!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT)
                __loop30@ while ((k)!!.endsWith(".")) {
                    k = (k)!!.substring(0, ((k)!!.length - 1))
                }
                if ((k)!!.equals(host)) {
                    pinned = (e)!!.value
                    break@__loop29
                }
            }
            if ((pinned == null)) {
                return false
            }
            var addrs: MutableList<Any?>? = java.util.ArrayList<Any?>()
            if ((pinned is MutableList<*>)) {
                (addrs)!!.addAll((((pinned) as MutableList<*>?))!!)
            } else {
                (addrs)!!.add(pinned)
            }
            if ((addrs)!!.isEmpty()) {
                return false
            }
            __loop31@ for (a in (addrs)!!) {
                if (!((a is String))) {
                    return false
                }
                var ip: String = (((a) as String?))!!.trim { it <= ' ' }
                if ((!(Routing.isIpLiteral(ip)) || isUnsafeDnsHost(ip))) {
                    return false
                }
            }
            return true
        }
        /** MITM targeted exemption (v2.95): redirect to loopback
             *  only when the port is this config's own tunnel
             *  (tls-decrypt) inbound. Any other loopback/private
             *  redirect stays rejected; Serverless guard untouched. */
        internal @JvmStatic fun mitmLoopbackRedirect(cfg: MutableMap<String?, Any?>?, redirect: String?): Boolean {
            var r: String = ((redirect)!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT)
            var host: String? = null
            var portStr: String? = null
            if ((r)!!.startsWith("[")) {
                var close: Int = (r)!!.indexOf(']')
                if ((((close < 0) || ((close + 1) >= (r)!!.length)) || ((r)!![(close + 1)] != ':'))) return false
                host = (r)!!.substring(1, close); portStr = (r)!!.substring((close + 2))
            } else {
                var colon: Int = (r)!!.lastIndexOf(':')
                if ((colon <= 0)) return false
                host = (r)!!.substring(0, colon); portStr = (r)!!.substring((colon + 1))
            }
            if (!(((host)!!.equals("127.0.0.1") || (host)!!.equals("::1")) || (host)!!.equals("localhost"))) return false
            var port: Int = (portStr)!!.toIntOrNull() ?: return false
            if (((port < 1) || (port > 65535))) return false
            var ins: Any? = (cfg)!!.`get`("inbounds")
            if (!((ins is MutableList<*>))) return false
            __loop295mitm@ for (`in` in (((ins) as MutableList<Any?>?))!!) {
                if (!((`in` is MutableMap<*, *>))) continue@__loop295mitm
                var im: MutableMap<*, *>? = ((`in`) as MutableMap<*, *>?)
                if (!("tunnel".equals(java.lang.String.valueOf(ciGet(im, "protocol")), true))) continue@__loop295mitm
                var ip: Any? = ciGet(im, "port")
                var iport: Int = (if ((ip is Number)) (((ip) as Number?))!!.toInt() else (java.lang.String.valueOf(ip))!!.trim { it <= ' ' }.toIntOrNull() ?: -1)
                if ((iport == port)) return true
            }
            return false
        }
        /** MITM tls-repack merge-only (v2.95): allowed only with
             *  security=tls and a public pinned redirect. */
        internal @JvmStatic fun mitmTlsRepack(cfg: MutableMap<String?, Any?>?, m: MutableMap<*, *>?, redirect: String?): Boolean {
            var ss: Any? = ciGet(m, "streamSettings")
            if (!((ss is MutableMap<*, *>))) return false
            var sec: String = ((java.lang.String.valueOf(ciGet(((ss) as MutableMap<*, *>?), "security")))!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT)
            return ((sec)!!.equals("tls") && validDirectRedirect(cfg, redirect))
        }
        /** Custom dns/socks/http outbounds to private/loopback dial
             *  direct/LAN while Connected is claimed (audit v2.39). */
        internal @JvmStatic fun rejectPrivateCustomOutbounds(cfg: MutableMap<String?, Any?>?) {
            var obs: Any? = (cfg)!!.`get`("outbounds")
            if (!((obs is MutableList<*>))) {
                return
            }
            // v2.93: Serverless *-try redirect outbounds are
            // merge-only finalmask with a no-response fallback to
            // the real frag/oob outbound. Requiring real frag on
            // the SAME outbound rejected all three real profiles
            // (fragA/fragB/oob) at build, before any traffic.
            // MITM (root diagnosis A7): redirect-out-* dials the
            // config's own tls-decrypt tunnel inbound on loopback.
            // Exempt exactly that: loopback + a port that is a
            // tunnel inbound of THIS config. Any other loopback
            // redirect stays rejected.
            var byTag293: MutableMap<String?, MutableMap<*, *>?>? = java.util.HashMap<String?, MutableMap<*, *>?>()
            __loop293a@ for (ob0 in (((obs) as MutableList<Any?>?))!!) {
                if ((ob0 is MutableMap<*, *>)) {
                    var m0: MutableMap<*, *>? = ((ob0) as MutableMap<*, *>? )
                    (byTag293)!!.put(java.lang.String.valueOf((m0)!!.`get`("tag")), m0)
                }
            }
            __loop32@ for (ob in (((obs) as MutableList<Any?>?))!!) {
                if (!((ob is MutableMap<*, *>))) {
                    continue@__loop32
                }
                var m: MutableMap<*, *>? = ((ob) as MutableMap<*, *>?)
                var proto: String? = (java.lang.String.valueOf((m)!!.`get`("protocol")))!!.lowercase(Locale.ROOT)
                if ((proto)!!.equals("loopback")) {
                    throw IllegalArgumentException("custom config loopback outbound")
                }
                var settings: Any? = (m)!!.`get`("settings")
                if (!((settings is MutableMap<*, *>))) {
                    continue@__loop32
                }
                var st: MutableMap<*, *>? = ((settings) as MutableMap<*, *>?)
                if ((proto)!!.equals("loopback")) {
                    throw IllegalArgumentException("custom config loopback outbound")
                } else if (isDirectProto(proto)) {
                    // redirect to a LAN/loopback target silently sends
                    // TUN traffic there (audit v2.48), but the official
                    // Serverless v68 profiles (fragA/fragB/oob) redirect
                    // to *.redirect:0 names pinned in dns.hosts to
                    // public IPs — blanket rejection broke all three
                    // at core-init (owner report v2.83). Allow only a
                    // public IP literal, or a host pinned in the
                    // (already sanitized) dns.hosts to public IPs only.
                    var redirect: Any? = (st)!!.`get`("redirect")
                    var redirectMech: Boolean = hasRealFragOrOob(m)
                    if (!(redirectMech) && hasFragMech(m)) {
                        var ss293: Any? = ciGet(m, "streamSettings")
                        var sock293: Any? = (if ((ss293 is MutableMap<*, *>)) ciGet(((ss293) as MutableMap<*, *>?), "sockopt") else null)
                        var fb293: Any? = (if ((sock293 is MutableMap<*, *>)) ciGet(((sock293) as MutableMap<*, *>?), "fallback") else null)
                        var fbTag293: String? = (if ((fb293 is MutableMap<*, *>)) java.lang.String.valueOf(ciGet(((fb293) as MutableMap<*, *>?), "noResponseFallbackDialerProxy")) else "")
                        var fbOb293: MutableMap<*, *>? = (byTag293)!!.`get`(fbTag293)
                        if (((fbOb293 != null) && hasRealFragOrOob(fbOb293))) {
                            redirectMech = true
                        }
                    }
                    var redirectStr: String = (if (redirect == null) "" else (java.lang.String.valueOf(redirect))!!.trim { it <= ' ' })
                    // Reference audit (MITM): redirect-out-h11/h211
                    // point at this config's own loopback tunnel
                    // inbounds. Allow exactly 127.0.0.1:<port>
                    // when a loopback tunnel inbound owns it.
                    var mitmTunnel: Boolean = false
                    var rm293: java.util.regex.Matcher? = (java.util.regex.Pattern.compile("^127\\.0\\.0\\.1:(\\d{1,5})$"))!!.matcher(redirectStr)
                    if ((rm293)!!.matches()) {
                        var rPort: Int = java.lang.Integer.parseInt((rm293)!!.group(1))
                        var ibs293: Any? = (cfg)!!.`get`("inbounds")
                        if (ibs293 is MutableList<*>) {
                            __loop293b@ for (ib293 in (((ibs293) as MutableList<Any?>?))!!) {
                                if (!((ib293 is MutableMap<*, *>))) continue@__loop293b
                                var im293: MutableMap<*, *>? = ((ib293) as MutableMap<*, *>? )
                                var listen293: String = (java.lang.String.valueOf((im293)!!.`get`("listen")))!!.trim { it <= ' ' }
                                var port293: Any? = (im293)!!.`get`("port")
                                var portNum293: Int = (if (port293 is Number) ((port293) as Number).toInt() else -1)
                                if (("tunnel".equals(java.lang.String.valueOf((im293)!!.`get`("protocol")), true)
                                    && (listen293)!!.equals("127.0.0.1") && portNum293 == rPort)) {
                                    mitmTunnel = true
                                    break@__loop293b
                                }
                            }
                        }
                    }
                    // Intersection with the v2.95 helpers: loopback
                    // only to this config's own tunnel port, and
                    // the stricter qa-fixed3 listen==127.0.0.1 /
                    // exact-127.0.0.1 spelling above still wins
                    // over ::1/localhost spellings.
                    mitmTunnel = (mitmTunnel && mitmLoopbackRedirect(cfg, redirectStr))
                    var ssMitm: Any? = ciGet(m, "streamSettings")
                    var secMitm: String? = (if ((ssMitm is MutableMap<*, *>)) java.lang.String.valueOf(ciGet(((ssMitm) as MutableMap<*, *>?), "security")) else "")
                    var mitmRepack: Boolean = ((hasFragMech(m) && "tls".equals(secMitm, true) && validDirectRedirect(cfg, redirectStr)) && mitmTlsRepack(cfg, m, redirectStr))
                    if ((!((redirectStr)!!.isEmpty())) && !(mitmTunnel) && !(mitmRepack)
                        && !((redirectMech && validDirectRedirect(cfg, redirectStr)))) {
                        throw IllegalArgumentException("custom config direct redirect")
                    }
                } else if ((proto)!!.equals("dns")) {
                    var addr: Any? = (st)!!.`get`("address")
                    if (((addr != null) && isUnsafeDnsHost(dnsHostOf(java.lang.String.valueOf(addr))))) {
                        throw IllegalArgumentException("custom config dns outbound is private")
                    }
                } else if (((proto)!!.equals("socks") || (proto)!!.equals("http"))) {
                    var directAddr: Any? = (st)!!.`get`("address")
                    if (((directAddr != null) && isUnsafeDnsHost(dnsHostOf(java.lang.String.valueOf(directAddr))))) {
                        throw IllegalArgumentException((("custom config " + proto) + " outbound is private"))
                    }
                    var servers: Any? = (st)!!.`get`("servers")
                    if ((servers is MutableList<*>)) {
                        __loop33@ for (sv in (((servers) as MutableList<Any?>?))!!) {
                            if (!((sv is MutableMap<*, *>))) {
                                continue@__loop33
                            }
                            var addr: Any? = (((sv) as MutableMap<*, *>?))!!.`get`("address")
                            if (((addr != null) && isUnsafeDnsHost(dnsHostOf(java.lang.String.valueOf(addr))))) {
                                throw IllegalArgumentException((("custom config " + proto) + " outbound is private"))
                            }
                        }
                    }
                }
            }
        }
        internal @JvmStatic fun ciRemove(m: MutableMap<*, *>?,
                key: String?) {
            if (m == null || key == null) return
            var mm: MutableMap<String?, Any?>? =
                ((m) as MutableMap<String?, Any?>?)
            var it: MutableIterator<String?>? =
                ((mm)!!.keys)!!.iterator()
            while ((it)!!.hasNext()) {
                var k: String? = (it)!!.next()
                if (k != null && key.equals(k, true)) (it)!!.remove()
            }
        }
        internal @JvmStatic fun ciHas(m: MutableMap<*, *>?,
                key: String?): Boolean = ciGet(m, key) != null
        internal @JvmStatic fun coreApi2Map(node: Any?): MutableMap<String?, Any?>? {
            return if (node is MutableMap<*, *>) (node as MutableMap<String?, Any?>?) else null
        }
        internal @JvmStatic fun normalizeRemovedCustomCoreNode(node: Any?) {
            var m: MutableMap<String?, Any?>? = coreApi2Map(node)
            if (m != null) {
                var network: String = java.lang.String.valueOf((m)!!.`get`("network")).trim { it <= ' ' }.lowercase(Locale.ROOT)
                if ((network)!!.equals("http") || (network)!!.equals("quic")) {
                    throw IllegalArgumentException("custom config transport removed in current Xray: " + network + " (use xhttp)")
                }
                var security: String = java.lang.String.valueOf((m)!!.`get`("security")).trim { it <= ' ' }.lowercase(Locale.ROOT)
                if ((security)!!.equals("xtls")) {
                    throw IllegalArgumentException("custom config legacy XTLS removed in current Xray (use xtls-rprx-vision with TLS or REALITY)")
                }
                if ((m)!!.containsKey("blockDelay")) {
                    var bd: Any? = (m)!!.remove("blockDelay")
                    if (!((m)!!.containsKey("delay"))) (m)!!.put("delay", bd)
                }
                if ((m)!!.containsKey("targetStrategy")) {
                    var ts: Any? = (m)!!.remove("targetStrategy")
                    var ss: MutableMap<String?, Any?>? = coreApi2Map((m)!!.`get`("streamSettings"))
                    var sock: MutableMap<String?, Any?>? = if (ss == null) coreApi2Map((m)!!.`get`("sockopt")) else coreApi2Map((ss)!!.`get`("sockopt"))
                    if (sock == null && ss != null) {
                        sock = java.util.LinkedHashMap<String?, Any?>()
                        (ss)!!.put("sockopt", sock)
                    }
                    if (sock != null && !((sock)!!.containsKey("domainStrategy"))) {
                        (sock)!!.put("domainStrategy", ts)
                    } else if (sock == null) {
                        (m)!!.put("domainStrategy", ts)
                    }
                }
                for (v in java.util.ArrayList((m)!!.values)) normalizeRemovedCustomCoreNode(v)
                return
            }
            if (node is MutableList<*>) {
                for (v in (node as MutableList<*>)) normalizeRemovedCustomCoreNode(v)
            }
        }
        internal @JvmStatic fun normalizeRemovedCustomCoreConfig(cfg: MutableMap<String?, Any?>?) {
            if ((cfg)!!.containsKey("transport")) {
                throw IllegalArgumentException("custom config global transport removed in current Xray (use streamSettings in inbounds and outbounds)")
            }
            normalizeRemovedCustomCoreNode(cfg)
        }
        internal @JvmStatic fun wsPathWithEarlyData(p: Profile?): String? {
            var path: String? = (p)!!.`param`("path", "/")
            var ed: String? = (p)!!.paramAny("earlyData", "maxEarlyData", "max-early-data")
            var edN: Long = 0
            try { edN = java.lang.Long.parseLong((ed)!!.trim { it <= ' ' }) } catch (ignored: Exception) { }
            if (edN > 0) {
                var edh: String = ((p)!!.paramAny("earlyDataHeaderName", "early-data-header-name"))!!.trim { it <= ' ' }
                if (!((edh)!!.isEmpty()) && !((edh)!!.equals("Sec-WebSocket-Protocol", true))) {
                    throw IllegalArgumentException("websocket earlyDataHeaderName unsupported by current Xray: " + edh)
                }
                if (!((path)!!.contains("ed="))) {
                    path = ((path)!! + (if ((path)!!.contains("?")) "&ed=" else "?ed=") + Math.min(edN, 65536L))
                }
            }
            return path
        }
        internal @JvmStatic fun stripVerifyCertificates(node: Any?) {
            stripVerifyCertificates(node, false)
        }
        internal @JvmStatic fun stripVerifyCertificates(node: Any?, inTunnel: Boolean) {
            if ((node is MutableMap<*, *>)) {
                var m: MutableMap<String?, Any?>? = ((node) as MutableMap<String?, Any?>?)
                var tunnel295: Boolean = (inTunnel || "tunnel".equals(java.lang.String.valueOf((m)!!.`get`("protocol")), true))
                var certs: Any? = ciGet(m, "certificates")
                if ((certs is MutableList<*>)) {
                    var kept: MutableList<Any?>? = java.util.ArrayList<Any?>()
                    __loop34@ for (c in (((certs) as MutableList<Any?>?))!!) {
                        var usage: String? = (if ((c is MutableMap<*, *>)) java.lang.String.valueOf(ciGet(((c) as MutableMap<*, *>?), "usage")) else "")
                        var fileRef: Boolean = ((c is MutableMap<*, *>) && ((ciGet(((c) as MutableMap<*, *>?), "certificateFile") != null) || (ciGet(((c) as MutableMap<*, *>?), "keyFile") != null)))
                        // MITM personal CA: keep exactly the user's
                        // mycert.crt/mycert.key issue pair, and only
                        // inside a tunnel inbound (v2.95); strip
                        // every other trust anchor, embedded certs
                        // included (qa-fixed3 exactness wins).
                        var mitmCert: Boolean = false
                        if ((tunnel295 && (c is MutableMap<*, *>))) {
                            var cm293: MutableMap<*, *>? = ((c) as MutableMap<*, *>? )
                            mitmCert = ("issue".equals(usage, true)
                                && "mycert.crt".equals(java.lang.String.valueOf(ciGet(cm293, "certificateFile")))
                                && "mycert.key".equals(java.lang.String.valueOf(ciGet(cm293, "keyFile")))
                                && !((cm293)!!.containsKey("certificate"))
                                && (ciGet(cm293, "certificate") == null))
                        }
                        if (mitmCert) {
                            // Exact rebuild (qa v3.02): extra
                            // fields never ride along.
                            var exact: MutableMap<String?, Any?>? = java.util.LinkedHashMap<String?, Any?>()
                            (exact)!!.put("usage", "issue")
                            (exact)!!.put("certificateFile", "mycert.crt")
                            (exact)!!.put("keyFile", "mycert.key")
                            (kept)!!.add(exact)
                        } else if ((!(fileRef) && !("verify".equals(usage, true))) && !("issue".equals(usage, true))) {
                            (kept)!!.add(c)
                        }
                    }
                    ciRemove(m, "certificates")
                    if (!((kept)!!.isEmpty())) {
                        (m)!!.put("certificates", kept)
                    }
                }
                __loop35@ for (v in ((m)!!.values)!!) {
                    stripVerifyCertificates(v, tunnel295)
                }
            } else if ((node is MutableList<*>)) {
                __loop36@ for (v in (((node) as MutableList<Any?>?))!!) {
                    stripVerifyCertificates(v, inTunnel)
                }
            }
        }
        /** Current Xray: freedom singular noise is removed, ipsBlocked
         *  is silently dropped, freedom domainStrategy/targetStrategy
         *  is deprecated-migrated to sockopt, DNS outbound legacy
         *  nonIPQuery/blockTypes is deprecated and errors when mixed
         *  with rules, REALITY serverNames/shortIds non-empty errors,
         *  and XDrive service "Google Drive" is deprecated. Normalize
         *  custom configs to the current forms with the same meaning;
         *  fragment/noises/proxyProtocol still apply in the core and
         *  stay untouched (Serverless/MITM mechanism). */
        internal @JvmStatic fun legacyDnsRules(mode: String?, blockTypes: Any?): MutableList<Any?>? {
            var m: String = (if ((mode == null || (mode)!!.isEmpty())) "reject" else (mode)!!.trim { it <= ' ' }.lowercase(Locale.ROOT))
            if (!java.util.Arrays.asList("reject", "drop", "skip").contains(m)) {
                throw IllegalArgumentException("custom config dns nonIPQuery unsupported by current Xray: " + m)
            }
            var rules: MutableList<Any?>? = java.util.ArrayList<Any?>()
            if (blockTypes is MutableList<*> && !((blockTypes as MutableList<*>)).isEmpty()) {
                var qTypes: MutableList<Any?>? = java.util.ArrayList<Any?>()
                for (v in (blockTypes as MutableList<*>)) {
                    var n: Long = -1
                    if (v is Number) n = (v as Number).toLong()
                    if (n < 0 || n > 65535) {
                        throw IllegalArgumentException("custom config dns blockTypes qType out of range: " + v)
                    }
                    // PortList drops bare 0; never emit "0".
                    if (n > 0) (qTypes)!!.add(n.toInt())
                }
                if (!((qTypes)!!.isEmpty())) {
                    var blockRule: MutableMap<String?, Any?>? = java.util.LinkedHashMap<String?, Any?>()
                    (blockRule)!!.put("action", if (("reject").equals(m)) "return" else "drop")
                    if (("reject").equals(m)) (blockRule)!!.put("rCode", 5)
                    (blockRule)!!.put("qType", (qTypes)!!.joinToString(","))
                    (rules)!!.add(blockRule)
                }
            } else if (blockTypes != null && !(blockTypes is MutableList<*>)) {
                throw IllegalArgumentException("custom config dns blockTypes must be a list")
            }
            var hijackRule: MutableMap<String?, Any?>? = java.util.LinkedHashMap<String?, Any?>()
            (hijackRule)!!.put("action", "hijack")
            (hijackRule)!!.put("qType", "1,28") // core: string only, array dies at config parse
            (rules)!!.add(hijackRule)
            var finalRule: MutableMap<String?, Any?>? = java.util.LinkedHashMap<String?, Any?>()
            // Legacy "skip" meant non-IP queries went direct;
            // that leaks outside the tunnel, so it blocks like
            // reject now (P2-22).
            (finalRule)!!.put("action", if (("drop").equals(m)) "drop" else "return")
            if (!("drop").equals(m)) (finalRule)!!.put("rCode", 5)
            (rules)!!.add(finalRule)
            return rules
        }
        /** qType value -> core-accepted string form. */
        internal @JvmStatic fun normalizeQType(v: Any?): String {
            var parts: MutableList<Int> = ArrayList()
            fun addOne(x: Any?) {
                var n: Long = when (x) {
                    is Number -> {
                        if (x.toDouble() != x.toLong().toDouble())
                            throw IllegalArgumentException(
                                "custom config qType invalid: " + x)
                        x.toLong()
                    }
                    is String -> x.trim { it <= ' ' }
                        .toLongOrNull()
                        ?: throw IllegalArgumentException(
                            "custom config qType invalid: " + x)
                    else -> throw IllegalArgumentException(
                        "custom config qType invalid: " + x)
                }
                if (n < 1 || n > 65535) {
                    throw IllegalArgumentException(
                        "custom config qType out of range: " + x)
                }
                if (!parts.contains(n.toInt())) parts.add(n.toInt())
            }
            when (v) {
                is MutableList<*> -> {
                    if (v.isEmpty()) throw IllegalArgumentException(
                        "custom config qType invalid: empty")
                    for (x in v) addOne(x)
                }
                is String -> {
                    if (v.trim { it <= ' ' }.isEmpty())
                        throw IllegalArgumentException(
                            "custom config qType invalid: empty")
                    for (x in v.split(",")) addOne(x)
                }
                else -> addOne(v)
            }
            return parts.joinToString(",")
        }
        internal @JvmStatic fun normalizeLegacyNode(node: Any?) {
            if (node is MutableMap<*, *>) {
                var m: MutableMap<String?, Any?>? = ((node) as MutableMap<String?, Any?>?)
                if (("Google Drive").equals(java.lang.String.valueOf((m)!!.`get`("service")))) {
                    (m)!!.put("service", "google-drive")
                }
                // Imported dns-out qType array (table 7): the
                // core accepts a number or "1,28" string only;
                // an array dies at config parse. Normalize any
                // qType in the custom tree, reject invalid
                // values explicitly instead of emitting them.
                var qKey: String? = null
                for (k in (m)!!.keys) {
                    if (k != null && "qtype".equals(k, true)) {
                        qKey = k; break
                    }
                }
                if (qKey != null) {
                    (m)!!.put(qKey, normalizeQType((m)!!.get(qKey)))
                }
                var rs: Any? = (m)!!.`get`("realitySettings")
                if (rs is MutableMap<*, *>) {
                    var r: MutableMap<String?, Any?>? = ((rs) as MutableMap<String?, Any?>?)
                    for (pair in java.util.Arrays.asList(java.util.Arrays.asList("serverNames", "serverName"), java.util.Arrays.asList("shortIds", "shortId"))) {
                        var plural: String? = (pair as MutableList<String?>?)!!.`get`(0)
                        var singular: String? = (pair as MutableList<String?>?)!!.`get`(1)
                        if ((r)!!.containsKey(plural)) {
                            var v: Any? = (r)!!.remove(plural)
                            if (v is MutableList<*> && !((v as MutableList<*>)).isEmpty()) {
                                if (((v as MutableList<*>)).size > 1) {
                                    throw IllegalArgumentException("custom config reality " + plural + " unsupported by current Xray (use single " + singular + ")")
                                }
                                if (!((r)!!.containsKey(singular))) {
                                    (r)!!.put(singular, ((v as MutableList<*>))!!.`get`(0))
                                }
                            }
                        }
                    }
                }
                for (v in java.util.ArrayList((m)!!.values)) normalizeLegacyNode(v)
                return
            }
            if (node is MutableList<*>) {
                for (v in (node as MutableList<*>)) normalizeLegacyNode(v)
            }
        }
        internal @JvmStatic fun normalizeLegacyFreedomDnsCustom(cfg: MutableMap<String?, Any?>?) {
            normalizeLegacyNode(cfg)
            var obs: Any? = (cfg)!!.`get`("outbounds")
            if (!(obs is MutableList<*>)) return
            for (ob in (obs as MutableList<*>)) {
                if (!(ob is MutableMap<*, *>)) continue
                var om: MutableMap<String?, Any?>? = ((ob) as MutableMap<String?, Any?>?)
                var proto: String = java.lang.String.valueOf((om)!!.`get`("protocol")).trim { it <= ' ' }.lowercase(Locale.ROOT)
                var st: Any? = (om)!!.`get`("settings")
                if (!(st is MutableMap<*, *>)) continue
                var settings: MutableMap<String?, Any?>? = ((st) as MutableMap<String?, Any?>?)
                if (("dns").equals(proto)) {
                    if ((settings)!!.containsKey("nonIPQuery") || (settings)!!.containsKey("blockTypes")) {
                        if ((settings)!!.containsKey("rules")) {
                            throw IllegalArgumentException("custom config dns legacy nonIPQuery/blockTypes cannot be mixed with rules in current Xray")
                        }
                        var mode: Any? = (settings)!!.remove("nonIPQuery")
                        var blockTypes: Any? = (settings)!!.remove("blockTypes")
                        (settings)!!.put("rules", legacyDnsRules(if (mode == null) null else java.lang.String.valueOf(mode), blockTypes))
                    }
                } else if (("freedom").equals(proto) || ("direct").equals(proto)) {
                    if ((settings)!!.containsKey("noise")) {
                        var noise: Any? = (settings)!!.remove("noise")
                        var noises: Any? = (settings)!!.`get`("noises")
                        if (noises is MutableList<*>) {
                            var merged: MutableList<Any?>? = java.util.ArrayList<Any?>()
                            (merged)!!.add(noise)
                            (merged)!!.addAll((noises as MutableList<Any?>?)!!)
                            (settings)!!.put("noises", merged)
                        } else {
                            (settings)!!.put("noises", java.util.Arrays.asList(noise))
                        }
                    }
                    if ((settings)!!.containsKey("ipsBlocked")) {
                        var ips: Any? = (settings)!!.remove("ipsBlocked")
                        var ipList: MutableList<Any?>? = java.util.ArrayList<Any?>()
                        if (ips is MutableList<*>) (ipList)!!.addAll((ips as MutableList<Any?>?)!!) else if (ips != null) (ipList)!!.add(ips)
                        if (!((ipList)!!.isEmpty())) {
                            var blockRule: MutableMap<String?, Any?>? = java.util.LinkedHashMap<String?, Any?>()
                            (blockRule)!!.put("action", "block")
                            (blockRule)!!.put("ip", ipList)
                            var firewall: Any? = (settings)!!.`get`("firewall")
                            var merged: MutableList<Any?>? = java.util.ArrayList<Any?>()
                            (merged)!!.add(blockRule)
                            if (firewall is MutableList<*>) (merged)!!.addAll((firewall as MutableList<Any?>?)!!)
                            (settings)!!.put("firewall", merged)
                        }
                    }
                    var strategy: Any? = null
                    if ((settings)!!.containsKey("targetStrategy")) strategy = (settings)!!.remove("targetStrategy")
                    if ((settings)!!.containsKey("domainStrategy")) {
                        var ds: Any? = (settings)!!.remove("domainStrategy")
                        if (strategy == null) strategy = ds
                    }
                    if (strategy != null && !java.lang.String.valueOf(strategy).trim { it <= ' ' }.isEmpty()) {
                        var ss: Any? = (om)!!.`get`("streamSettings")
                        var stream: MutableMap<String?, Any?>? = if (ss is MutableMap<*, *>) ((ss) as MutableMap<String?, Any?>?) else java.util.LinkedHashMap<String?, Any?>()
                        if (!(ss is MutableMap<*, *>)) (om)!!.put("streamSettings", stream)
                        var so: Any? = (stream)!!.`get`("sockopt")
                        var sock: MutableMap<String?, Any?>? = if (so is MutableMap<*, *>) ((so) as MutableMap<String?, Any?>?) else java.util.LinkedHashMap<String?, Any?>()
                        if (!(so is MutableMap<*, *>)) (stream)!!.put("sockopt", sock)
                        if (!((sock)!!.containsKey("domainStrategy"))) (sock)!!.put("domainStrategy", strategy)
                    }
                }
            }
        }
        /** A routing rule sending everything to a freedom outbound makes
             *  TUN traffic direct while Connected is claimed. Reject it;
             *  scoped direct rules (geoip:ir, LAN, specific domains) stay.
             *  Structural check (audit v2.26): a frag exemption needs a real
             *  finalMask/dialMode field, and a global matcher rejects even
             *  when scoped matchers sit next to it. */
        internal @JvmStatic fun rejectCatchAllDirect(cfg: MutableMap<String?, Any?>?) {
            rejectCatchAllDirect(cfg, XrayConfig.Options())
        }
        internal @JvmStatic fun rejectCatchAllDirect(cfg: MutableMap<String?, Any?>?, o: XrayConfig.Options?) {
            var tunV4: String? = (if ((o == null)) "172.19.0.1" else (o)!!.tunAddrV4)
            var freedomTags: MutableSet<String?>? = java.util.HashSet<String?>()
            var balancers: MutableMap<String?, MutableList<String?>?>? = java.util.HashMap<String?, MutableList<String?>?>()
            var obs: Any? = (cfg)!!.`get`("outbounds")
            var anyRealFrag: Boolean = false
            if ((obs is MutableList<*>)) {
                __loop37@ for (ob in (((obs) as MutableList<Any?>?))!!) {
                    if (((ob is MutableMap<*, *>) && hasRealFragOrOob(((ob) as MutableMap<*, *>?)))) {
                        anyRealFrag = true
                    }
                }
            }
            if ((obs is MutableList<*>)) {
                __loop38@ for (ob in (((obs) as MutableList<Any?>?))!!) {
                    if (!((ob is MutableMap<*, *>))) {
                        continue@__loop38
                    }
                    var m: MutableMap<*, *>? = ((ob) as MutableMap<*, *>?)
                    if (!(isDirectProto(java.lang.String.valueOf((m)!!.`get`("protocol")))) || isBlockOutbound(m)) {
                        continue@__loop38
                    }
                    var frag: Boolean = hasRealFragOrOob(m)
                    // merge-only is plain direct
                    // Serverless v68 companions local/direct-dns are
                    // part of frag/oob mechanism (phone log v2.88:
                    // guard rejected all three at core-init).
                    var tagLc: String = ((java.lang.String.valueOf((m)!!.`get`("tag")))!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT)
                    // v2.90: tag alone must not exempt plain direct;
                    // companions only beside a real frag/oob outbound.
                    // v2.90 phone v2.89: real Serverless companions
                    // tcp-direct (merge) / udp-direct are plain
                    // freedom to the guard and their unscoped rules
                    // union to all-direct at core-init. Beside a
                    // real frag/oob outbound they are mechanism,
                    // not a fake tunnel; without frag, still reject.
                    if ((anyRealFrag && ((((((tagLc)!!.equals("local") || (tagLc)!!.equals("direct-dns")) || (tagLc)!!.equals("domestic-dns")) || (tagLc)!!.equals("tcp-direct")) || (tagLc)!!.equals("udp-direct"))))) {
                        frag = true
                    }
                    if (!(frag)) {
                        var tag: Any? = (m)!!.`get`("tag")
                        (freedomTags)!!.add((if ((tag == null)) "" else java.lang.String.valueOf(tag)))
                    }
                }
            }
            // dialerProxy/proxySettings chain ending at plain freedom
            // dials the proxy outbound direct while Connected is
            // claimed; routing rules never see it (audit v2.32).
            // Frag freedom (real MITM/Serverless) stays exempt.
            if ((obs is MutableList<*>)) {
                var byTag: MutableMap<String?, MutableMap<*, *>?>? = java.util.HashMap<String?, MutableMap<*, *>?>()
                __loop39@ for (ob in (((obs) as MutableList<Any?>?))!!) {
                    if (!((ob is MutableMap<*, *>))) {
                        continue@__loop39
                    }
                    var m: MutableMap<*, *>? = ((ob) as MutableMap<*, *>?)
                    var tag: Any? = (m)!!.`get`("tag")
                    (byTag)!!.put((if ((tag == null)) "" else java.lang.String.valueOf(tag)), m)
                }
                __loop40@ for (start in ((byTag)!!.values)!!) {
                    var seen: MutableSet<String?>? = java.util.HashSet<String?>()
                    var cur: MutableMap<*, *>? = start
                    __loop41@ while (true) {
                        var hop: String? = dialerHopTag(cur)
                        if ((hop == null)) {
                            break@__loop41
                        }
                        if (!((seen)!!.add(hop))) {
                            throw IllegalArgumentException("custom config dialerProxy cycle")
                        }
                        var next: MutableMap<*, *>? = (byTag)!!.`get`(hop)
                        if ((next == null)) {
                            throw IllegalArgumentException("custom config dialerProxy tag missing")
                        }
                        var nextTag: String = ((java.lang.String.valueOf((next)!!.`get`("tag")))!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT)
                        var `companion`: Boolean = (anyRealFrag && ((((((nextTag)!!.equals("local") || (nextTag)!!.equals("direct-dns")) || (nextTag)!!.equals("domestic-dns")) || (nextTag)!!.equals("tcp-direct")) || (nextTag)!!.equals("udp-direct"))))
                        if (((isDirectProto(java.lang.String.valueOf((next)!!.`get`("protocol"))) && !(hasRealFragOrOob(next))) && !(`companion`))) {
                            throw IllegalArgumentException(("custom config dials direct via " + "dialerProxy"))
                        }
                        cur = next
                    }
                }
            }
            var routing: Any? = (cfg)!!.`get`("routing")
            if (!((routing is MutableMap<*, *>))) {
                return
            }
            var bals: Any? = (((routing) as MutableMap<*, *>?))!!.`get`("balancers")
            if ((bals is MutableList<*>)) {
                __loop42@ for (b in (((bals) as MutableList<Any?>?))!!) {
                    if (!((b is MutableMap<*, *>))) {
                        continue@__loop42
                    }
                    var bm: MutableMap<*, *>? = ((b) as MutableMap<*, *>?)
                    var sel: Any? = (bm)!!.`get`("selector")
                    var sels: MutableList<String?>? = java.util.ArrayList<String?>()
                    if ((sel is MutableList<*>)) {
                        __loop43@ for (s in (((sel) as MutableList<Any?>?))!!) {
                            (sels)!!.add(java.lang.String.valueOf(s))
                        }
                    }
                    // fallbackTag to plain freedom: when every proxy
                    // member is dead, TUN traffic goes direct while
                    // Connected is claimed (audit v2.30).
                    var fb: Any? = (bm)!!.`get`("fallbackTag")
                    if (((fb != null) && (freedomTags)!!.contains((java.lang.String.valueOf(fb))!!))) {
                        throw IllegalArgumentException("custom config balancer falls back direct")
                    }
                    (balancers)!!.put(java.lang.String.valueOf((bm)!!.`get`("tag")), sels)
                }
            }
            var rules: Any? = (((routing) as MutableMap<*, *>?))!!.`get`("rules")
            if (!((rules is MutableList<*>))) {
                return
            }
            // Split-CIDR across SEPARATE freedom rules is still a
            // catch-all in union (audit v2.29): collect every ip/source
            // entry routed to freedom before judging single rules.
            var freedomIpsTcp: MutableSet<String?>? = java.util.HashSet<String?>()
            var freedomIpsUdp: MutableSet<String?>? = java.util.HashSet<String?>()
            // Split port ranges across freedom rules union to
            // all-direct too (audit v2.38), incl. via balancerTag.
            var freedomPortsTcp: BooleanArray? = BooleanArray(65536)
            var freedomPortsUdp: BooleanArray? = BooleanArray(65536)
            __loop44@ for (r in (((rules) as MutableList<Any?>?))!!) {
                if (!((r is MutableMap<*, *>))) {
                    continue@__loop44
                }
                var rule: MutableMap<*, *>? = ((r) as MutableMap<*, *>?)
                var toFreedom: Boolean = false
                var tag0: Any? = (rule)!!.`get`("outboundTag")
                if (((tag0 != null) && (freedomTags)!!.contains((java.lang.String.valueOf(tag0))!!))) {
                    toFreedom = true
                }
                var bal0: Any? = (rule)!!.`get`("balancerTag")
                if (((bal0 != null) && (balancers)!!.containsKey(java.lang.String.valueOf(bal0)))) {
                    __loop45@ for (sel in ((balancers)!!.`get`(java.lang.String.valueOf(bal0)))!!) {
                        __loop46@ for (ft in (freedomTags)!!) {
                            if ((ft)!!.startsWith((sel)!!)) {
                                toFreedom = true
                            }
                        }
                    }
                }
                // v2.92 audit: companion exemption beside a decoy frag
                // accepted a truly unscoped catch-all to tcp-direct.
                // Network/domain/ip/port/inbound-scoped companion rules
                // (real Serverless) stay; both-network unscoped rejects.
                if (!(toFreedom)) {
                    var ctag: String = (if ((tag0 == null)) "" else ((java.lang.String.valueOf(tag0))!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT))
                    if (((ctag)!!.equals("tcp-direct") || (ctag)!!.equals("udp-direct") || (ctag)!!.equals("local") || (ctag)!!.equals("direct-dns") || (ctag)!!.equals("domestic-dns")) && (rule)!!.`get`("network") == null && (rule)!!.`get`("domain") == null && (rule)!!.`get`("ip") == null && (rule)!!.`get`("port") == null && (rule)!!.`get`("protocol") == null) {
                        var inTags: MutableList<String?>? = strList((rule)!!.`get`("inboundTag"))
                        var generalIn: Boolean = (inTags)!!.isEmpty()
                        for (it2 in (inTags)!!) {
                            if (((it2)!!.equals("tun-in") || (it2)!!.equals("socks-in") || (it2)!!.equals("mixed-in"))) generalIn = true
                        }
                        if (generalIn) {
                            throw IllegalArgumentException("custom config routes all traffic direct")
                        }
                    }
                    continue@__loop44
                }
                // Per-network: Serverless routes UDP direct by
                // design while TCP rides frag; only both-network
                // all-direct is a fake tunnel (v2.81).
                // Only unscoped rules count toward the port union:
                // a domain/ip-scoped direct rule excludes traffic.
                // Matcher lists are OR-ed, so a category is scoped
                // only when it is non-empty AND no entry is universal:
                // regexp:.* beside domain:example.com, geoip:all
                // beside geoip:ir, CIDR halves, and a source list
                // containing the TUN address (or all sources) exclude
                // nothing, so split port halves behind them still
                // union to all-direct (audit v2.42).
                var scoped: Boolean = false
                var otherScoped: Boolean = false
                var domains: MutableList<String?>? = strList((rule)!!.`get`("domain"))
                if (!((domains)!!.isEmpty())) {
                    var anyUniversal: Boolean = false
                    __loop47@ for (d in (domains)!!) {
                        if (domainMatcherUniversal(d)) {
                            anyUniversal = true
                        }
                    }
                    if (!(anyUniversal)) {
                        scoped = true
                        otherScoped = true
                    }
                }
                var ips: MutableList<String?>? = strList((rule)!!.`get`("ip"))
                if (!((ips)!!.isEmpty())) {
                    var anyUniversal: Boolean = false
                    __loop48@ for (i in (ips)!!) {
                        if (ipMatcherUniversal(i)) {
                            anyUniversal = true
                        }
                    }
                    if ((!(anyUniversal) && !(cidrUnionCoversAll(java.util.HashSet<String?>(ips))))) {
                        scoped = true
                    }
                }
                var sources: MutableList<String?>? = strList((rule)!!.`get`("source"))
                if ((!((sources)!!.isEmpty()) && !(addrListCoversTun(sources, tunV4)))) {
                    scoped = true
                    otherScoped = true
                }
                if (!((strList((rule)!!.`get`("user")))!!.isEmpty())) {
                    scoped = true
                    otherScoped = true
                }
                // inboundTag-scoped (e.g. Serverless domestic-dns ->
                // tcp-direct merge) is not a user-traffic catch-all,
                // unless it names a general inbound.
                var inTags: MutableList<String?>? = strList((rule)!!.`get`("inboundTag"))
                if (!((inTags)!!.isEmpty())) {
                    var general: Boolean = false
                    __loop49@ for (tag in (inTags)!!) {
                        var lt: String? = (tag)!!.lowercase(Locale.ROOT)
                        if (((((lt)!!.contains("tun") || (lt)!!.contains("socks")) || (lt)!!.contains("mixed")) || (lt)!!.contains("http-in"))) {
                            general = true
                        }
                    }
                    if (!(general)) {
                        scoped = true
                        otherScoped = true
                    }
                }
                if (((rule)!!.containsKey("localPort") && !(portSpecCoversAll((rule)!!.`get`("localPort"))))) {
                    scoped = true
                    otherScoped = true
                }
                if (((rule)!!.containsKey("sourcePort") && !(portSpecCoversAll((rule)!!.`get`("sourcePort"))))) {
                    scoped = true
                    otherScoped = true
                }
                var localIps: MutableList<String?>? = strList((rule)!!.`get`("localIP"))
                if ((!((localIps)!!.isEmpty()) && !(addrListCoversTun(localIps, tunV4)))) {
                    scoped = true
                    otherScoped = true
                }
                var vlessRoute: String = (java.lang.String.valueOf((rule)!!.`get`("vlessRoute")))!!.trim { it <= ' ' }
                if ((!((vlessRoute)!!.isEmpty()) && !("null".equals(vlessRoute)))) {
                    scoped = true
                    otherScoped = true
                }
                var protos: MutableList<String?>? = strList((rule)!!.`get`("protocol"))
                if ((!((protos)!!.isEmpty()) && (!((((protos)!!.contains("http") && (protos)!!.contains("tls")) && (protos)!!.contains("quic")))))) {
                    scoped = true
                    otherScoped = true
                }
                if ((((rule)!!.`get`("attrs") is MutableMap<*, *>) && !(((((rule)!!.`get`("attrs")) as MutableMap<*, *>?))!!.isEmpty()))) {
                    scoped = true
                    otherScoped = true
                }
                // CIDR union: ip-scoped rules still union across
                // rules (split /1+/1), but inbound/domain/other
                // scoped rules are not user catch-all.
                // Port-scoped rules cannot route ALL traffic: real
                // Serverless tcp-fragment-tls-try port 443 with
                // universal ip was unioned into all-direct and
                // rejected all three at core-init (phone v2.90).
                var portScoped: Boolean = ((rule)!!.containsKey("port") && !(portSpecCoversAll((rule)!!.`get`("port"))))
                if ((!(otherScoped) && !(portScoped))) {
                    var net0: String? = (if (((rule)!!.`get`("network") == null)) "" else (java.lang.String.valueOf((rule)!!.`get`("network")))!!.lowercase(Locale.ROOT))
                    if (((net0)!!.isEmpty() || (net0)!!.contains("tcp"))) {
                        (freedomIpsTcp)!!.addAll((strList((rule)!!.`get`("ip")))!!)
                    }
                    if (((net0)!!.isEmpty() || (net0)!!.contains("udp"))) {
                        (freedomIpsUdp)!!.addAll((strList((rule)!!.`get`("ip")))!!)
                    }
                }
                if (scoped) {
                    continue@__loop44
                }
                // v2.88: CIDR union only from unscoped rules.
                // Inbound-scoped domestic-dns -> tcp-direct merge
                // with universal ip is not user catch-all; counting
                // it rejected real Serverless oob at core-init.
                var net0: String? = (if (((rule)!!.`get`("network") == null)) "" else (java.lang.String.valueOf((rule)!!.`get`("network")))!!.lowercase(Locale.ROOT))
                if ((!(portScoped) && (((net0)!!.isEmpty() || (net0)!!.contains("tcp"))))) {
                    (freedomIpsTcp)!!.addAll((strList((rule)!!.`get`("ip")))!!)
                }
                if ((!(portScoped) && (((net0)!!.isEmpty() || (net0)!!.contains("udp"))))) {
                    (freedomIpsUdp)!!.addAll((strList((rule)!!.`get`("ip")))!!)
                }
                var netObj: Any? = (rule)!!.`get`("network")
                var net: String = (if ((netObj == null)) "" else ((java.lang.String.valueOf(netObj))!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT))
                var tcp: Boolean = ((net)!!.isEmpty() || (net)!!.contains("tcp"))
                var udp: Boolean = ((net)!!.isEmpty() || (net)!!.contains("udp"))
                if (!((rule)!!.containsKey("port"))) {
                    if (tcp) {
                        java.util.Arrays.fill(freedomPortsTcp, true)
                    }
                    if (udp) {
                        java.util.Arrays.fill(freedomPortsUdp, true)
                    }
                    continue@__loop44
                }
                __loop50@ for (part in (java.util.regex.Pattern.compile(",").split((java.lang.String.valueOf((rule)!!.`get`("port")))!!))!!) {
                    var t: String = (part)!!.trim { it <= ' ' }
                    var dash: Int = (t)!!.indexOf('-', 1)
                    try {
                        var lo: Int = (if ((dash > 0)) java.lang.Integer.parseInt(((t)!!.substring(0, dash))!!.trim { it <= ' ' }) else java.lang.Integer.parseInt(t))
                        var hi: Int = (if ((dash > 0)) java.lang.Integer.parseInt(((t)!!.substring((dash + 1)))!!.trim { it <= ' ' }) else lo)
                        lo = Math.max(1, Math.min(lo, hi))
                        hi = Math.min(65535, Math.max(lo, hi))
                        var x____loop51: Int = lo
                        __loop51@ while ((x____loop51 <= hi)) {
                            if (tcp) {
                                (freedomPortsTcp)!![x____loop51] = true
                            }
                            if (udp) {
                                (freedomPortsUdp)!![x____loop51] = true
                            }
                            x____loop51++
                        }
                    } catch (ignored: NumberFormatException) {
                    }
                }
            }
            if (cidrUnionCoversAll(freedomIpsTcp)) {
                throw IllegalArgumentException("custom config routes all traffic direct")
            }
            var allTcp: Boolean = true
            var allUdp: Boolean = true
            var x____loop52: Int = 1
            __loop52@ while ((x____loop52 <= 65535)) {
                if (((x____loop52 != 53) && !((freedomPortsTcp)!![x____loop52]))) {
                    allTcp = false
                }
                if (((x____loop52 != 53) && !((freedomPortsUdp)!![x____loop52]))) {
                    allUdp = false
                }
                x____loop52++
            }
            if (allTcp) {
                throw IllegalArgumentException("custom config routes all traffic direct")
            }
            __loop53@ for (r in (((rules) as MutableList<Any?>?))!!) {
                if (!((r is MutableMap<*, *>))) {
                    continue@__loop53
                }
                var rule: MutableMap<*, *>? = ((r) as MutableMap<*, *>?)
                var toFreedom: Boolean = false
                var tag: Any? = (rule)!!.`get`("outboundTag")
                if (((tag != null) && (freedomTags)!!.contains((java.lang.String.valueOf(tag))!!))) {
                    toFreedom = true
                }
                var bal: Any? = (rule)!!.`get`("balancerTag")
                if (((bal != null) && (balancers)!!.containsKey(java.lang.String.valueOf(bal)))) {
                    __loop54@ for (sel in ((balancers)!!.`get`(java.lang.String.valueOf(bal)))!!) {
                        __loop55@ for (ft in (freedomTags)!!) {
                            if ((ft)!!.startsWith((sel)!!)) {
                                toFreedom = true
                            }
                        }
                    }
                }
                if (!(toFreedom)) {
                    continue@__loop53
                }
                // DNS must never route direct in a custom config: a
                // scoped port-53 freedom rule leaks every query while
                // Connected is claimed (audit v2.27).
                if (portSpecCovers((rule)!!.`get`("port"), 53)) {
                    throw IllegalArgumentException("custom config routes DNS direct")
                }
                var net1: String? = (if (((rule)!!.`get`("network") == null)) "" else (java.lang.String.valueOf((rule)!!.`get`("network")))!!.lowercase(Locale.ROOT))
                var inboundScoped: Boolean = false
                var it1: MutableList<String?>? = strList((rule)!!.`get`("inboundTag"))
                if (!((it1)!!.isEmpty())) {
                    inboundScoped = true
                    __loop56@ for (tg in (it1)!!) {
                        var lt: String? = (tg)!!.lowercase(Locale.ROOT)
                        if (((((lt)!!.contains("tun") || (lt)!!.contains("socks")) || (lt)!!.contains("mixed")) || (lt)!!.contains("http-in"))) {
                            inboundScoped = false
                        }
                    }
                }
                if (((!(inboundScoped) && isGlobalRule(rule, tunV4)) && (((net1)!!.isEmpty() || (net1)!!.contains("tcp"))))) {
                    throw IllegalArgumentException("custom config routes all traffic direct")
                }
            }
        }
        /** dialerProxy (streamSettings.sockopt) or proxySettings.tag
             *  of one outbound map, or null when it dials itself. */
        private @JvmStatic fun dialerHopTag(ob: MutableMap<*, *>?): String? {
            var ps: Any? = (ob)!!.`get`("proxySettings")
            if ((ps is MutableMap<*, *>)) {
                var t: Any? = (((ps) as MutableMap<*, *>?))!!.`get`("tag")
                if (((t != null) && !((java.lang.String.valueOf(t))!!.isEmpty()))) {
                    return java.lang.String.valueOf(t)
                }
            }
            var ss: Any? = (ob)!!.`get`("streamSettings")
            if ((ss is MutableMap<*, *>)) {
                var so: Any? = (((ss) as MutableMap<*, *>?))!!.`get`("sockopt")
                if ((so is MutableMap<*, *>)) {
                    var t: Any? = (((so) as MutableMap<*, *>?))!!.`get`("dialerProxy")
                    if (((t != null) && !((java.lang.String.valueOf(t))!!.isEmpty()))) {
                        return java.lang.String.valueOf(t)
                    }
                }
            }
            return null
        }
        private @JvmStatic fun strList(v: Any?): MutableList<String?>? {
            var `out`: MutableList<String?>? = java.util.ArrayList<String?>()
            if ((v is MutableList<*>)) {
                __loop57@ for (x in (((v) as MutableList<Any?>?))!!) {
                    (`out`)!!.add(((java.lang.String.valueOf(x))!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT))
                }
            } else if ((v != null)) {
                (`out`)!!.add(((java.lang.String.valueOf(v))!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT))
            }
            return `out`
        }
        /** True when a set of CIDRs unions to the whole IPv4 or IPv6
             *  space (any split: /1 halves, four /2, ...). Interval merge
             *  on the first 32 bits for v6 (prefix <= 32 decides coverage
             *  of the top bits; longer prefixes never cover all). */
        internal @JvmStatic fun cidrUnionCoversAll(cidrs: MutableSet<String?>?): Boolean {
            return (cidrFamilyCoversAll(cidrs, false) || cidrFamilyCoversAll(cidrs, true))
        }
        private @JvmStatic fun cidrFamilyCoversAll(cidrs: MutableSet<String?>?, v6: Boolean): Boolean {
            var iv: MutableList<LongArray?>? = java.util.ArrayList<LongArray?>()
            __loop58@ for (c in (cidrs)!!) {
                var s: String = ((c)!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT)
                var slash: Int = (s)!!.lastIndexOf('/')
                if ((slash < 0)) {
                    continue@__loop58
                }
                var prefix: Int = 0
                try {
                    prefix = java.lang.Integer.parseInt((s)!!.substring((slash + 1)))
                } catch (e: Exception) {
                    continue@__loop58
                }
                var addr: String? = (s)!!.substring(0, slash)
                var base: Long = 0L
                if (v6) {
                    if (!((addr)!!.contains(":"))) {
                        continue@__loop58
                    }
                    if ((prefix > 32)) {
                        continue@__loop58
                    }
                    var g: IntArray? = Routing.expandIpv6(addr)
                    if ((g == null)) {
                        continue@__loop58
                    }
                    base = ((((g)!![0]).toLong() shl 16) or ((g)!![1]).toLong())
                } else {
                    if ((addr)!!.contains(":")) {
                        continue@__loop58
                    }
                    if ((prefix > 32)) {
                        continue@__loop58
                    }
                    base = Routing.ipv4ToLong(addr)
                    if ((base < (0).toLong())) {
                        continue@__loop58
                    }
                }
                if ((prefix < 0)) {
                    continue@__loop58
                }
                var size: Long = (1L shl (32 - prefix))
                base = (base and ((size - 1)).inv())
                (iv)!!.add(longArrayOf(base, (base + size)))
            }
            if ((iv)!!.isEmpty()) {
                return false
            }
            (iv)!!.sortWith(java.util.Comparator.comparingLong({ a -> (a)!![0] }))
            var covered: Long = (0).toLong()
            __loop59@ for (a in (iv)!!) {
                if (((a)!![0] > covered)) {
                    return false
                }
                covered = Math.max(covered, (a)!![1])
                if ((covered >= (1L shl 32))) {
                    return true
                }
            }
            return (covered >= (1L shl 32))
        }
        /** True when a field rule can match (nearly) all TUN traffic. */
        internal @JvmStatic fun isGlobalRule(rule: MutableMap<*, *>?): Boolean {
            return isGlobalRule(rule, "172.19.0.1")
        }
        internal @JvmStatic fun isGlobalRule(rule: MutableMap<*, *>?, tunV4: String?): Boolean {
            // Matcher categories are AND-ed: a port/protocol/domain
            // restriction scopes the rule even with universal ip.
            // Real Serverless try-rule port 443 + 0.0.0.0/0 is not
            // all-traffic direct (phone v2.90, all three rejected).
            if (((rule)!!.containsKey("port") && !(portSpecCoversAll((rule)!!.`get`("port"))))) {
                return false
            }
            var doms0: MutableList<String?>? = strList((rule)!!.`get`("domain"))
            if ((!((doms0)!!.isEmpty()) && ((doms0)!!.stream())!!.noneMatch(XrayConfig::domainMatcherUniversal))) {
                return false
            }
            var ips: MutableList<String?>? = strList((rule)!!.`get`("ip"))
            var ipUniversal: Boolean = (((ips)!!.stream())!!.anyMatch(XrayConfig::ipMatcherUniversal) || cidrUnionCoversAll(java.util.HashSet<String?>(ips)))
            if ((!((ips)!!.isEmpty()) && !(ipUniversal))) {
                return false
            }
            var protos0: MutableList<String?>? = strList((rule)!!.`get`("protocol"))
            if ((!((protos0)!!.isEmpty()) && (!((((protos0)!!.contains("http") && (protos0)!!.contains("tls")) && (protos0)!!.contains("quic")))))) {
                return false
            }
            // A universal domain/ip matcher rejects even beside scoped
            // matchers in the same OR-ed list (audit v2.26/v2.42).
            __loop60@ for (d in (doms0)!!) {
                if (domainMatcherUniversal(d)) {
                    return true
                }
            }
            if (ipUniversal) {
                return true
            }
            // A matcher only scopes the rule when it can actually
            // exclude TUN traffic: source 0.0.0.0/0, source containing
            // the TUN address (every TUN packet carries it), or
            // sourcePort covering every port excludes nothing
            // (audits v2.29, v2.42). The same holds for localIP.
            // Matcher VALUES must actually exclude traffic (audit
            // v2.30): localPort 1-65535 and the web protocol set
            // http+tls+quic exclude nothing. Empty matcher lists
            // exclude nothing (audit v2.38).
            var domains: MutableList<String?>? = strList((rule)!!.`get`("domain"))
            var sources: MutableList<String?>? = strList((rule)!!.`get`("source"))
            var localIps: MutableList<String?>? = strList((rule)!!.`get`("localIP"))
            var protos: MutableList<String?>? = strList((rule)!!.`get`("protocol"))
            var protoScoped: Boolean = (!((protos)!!.isEmpty()) && (!((((protos)!!.contains("http") && (protos)!!.contains("tls")) && (protos)!!.contains("quic")))))
            var vlessRoute: String = (java.lang.String.valueOf((rule)!!.`get`("vlessRoute")))!!.trim { it <= ' ' }
            var inTags: MutableList<String?>? = strList((rule)!!.`get`("inboundTag"))
            var inboundScoped: Boolean = (!((inTags)!!.isEmpty()) && ((inTags)!!.stream())!!.noneMatch({ tag -> ((((tag)!!.contains("tun") || (tag)!!.contains("socks")) || (tag)!!.contains("mixed")) || (tag)!!.contains("http-in")) }))
            var scoped: Boolean = ((((((((((inboundScoped || !((domains)!!.isEmpty())) || !((ips)!!.isEmpty())) || protoScoped) || !((strList((rule)!!.`get`("user")))!!.isEmpty())) || (((rule)!!.`get`("attrs") is MutableMap<*, *>) && !(((((rule)!!.`get`("attrs")) as MutableMap<*, *>?))!!.isEmpty()))) || (!((localIps)!!.isEmpty()) && !(addrListCoversTun(localIps, tunV4)))) || ((rule)!!.containsKey("localPort") && !(portSpecCoversAll((rule)!!.`get`("localPort"))))) || (!((vlessRoute)!!.isEmpty()) && !("null".equals(vlessRoute)))) || (!((sources)!!.isEmpty()) && !(addrListCoversTun(sources, tunV4)))) || ((rule)!!.containsKey("sourcePort") && !(portSpecCoversAll((rule)!!.`get`("sourcePort")))))
            var network: String = ((java.lang.String.valueOf((rule)!!.`get`("network")))!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT)
            var fullPort: Boolean = portSpecCoversAll((rule)!!.`get`("port"))
            var bothNet: Boolean = ((network)!!.isEmpty() || ((network)!!.contains("tcp") && (network)!!.contains("udp")))
            if (scoped) {
                return false
            }
            // No scoping matcher: global when it covers all ports, or
            // when port is absent entirely (network-only, source-TUN
            // and inboundTag-only rules match everything on the TUN).
            return ((fullPort && bothNet) || !((rule)!!.containsKey("port")))
        }
        /** Host part of a DNS server entry in any common spelling. */
        internal @JvmStatic fun dnsHostOf(addr: String?): String? {
            var a: String = (if ((addr == null)) "" else ((addr)!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT))
            var scheme: Int = (a)!!.indexOf("://")
            if ((scheme >= 0)) {
                a = (a)!!.substring((scheme + 3))
            }
            var slash: Int = (a)!!.indexOf('/')
            if ((slash >= 0)) {
                a = (a)!!.substring(0, slash)
            }
            var at: Int = (a)!!.lastIndexOf('@')
            if ((at >= 0)) {
                a = (a)!!.substring((at + 1))
            }
            if ((a)!!.startsWith("[")) {
                var close: Int = (a)!!.indexOf(']')
                return (if ((close > 0)) (a)!!.substring(1, close) else a)
            }
            var colon: Int = (a)!!.lastIndexOf(':')
            if (((colon > 0) && ((a)!!.indexOf(':') == colon))) {
                a = (a)!!.substring(0, colon)
            }
            return a
        }
        internal @JvmStatic fun isUnsafeDnsHost(host: String?): Boolean {
            var h: String = (if ((host == null)) "" else ((host)!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT))
            __loop61@ while ((h)!!.endsWith(".")) {
                h = (h)!!.substring(0, ((h)!!.length - 1))
            }
            if (((((h)!!.equals("localhost") || (h)!!.endsWith(".localhost")) || (h)!!.equals("0.0.0.0")) || (h)!!.equals("::"))) {
                return true
            }
            if (Routing.privateLiteralHost(h)) {
                return true
            }
            // ULA/link-local forms isPrivateIp's prefix check can miss
            // (e.g. fe80::1%zone, fd00:ec2::253 covered, fc00::/7).
            var bare: String? = (java.util.regex.Pattern.compile("%").split((h)!!))!![0]
            return (((((bare)!!.startsWith("fe8") || (bare)!!.startsWith("fe9")) || (bare)!!.startsWith("fea")) || (bare)!!.startsWith("feb")) || Routing.isPrivateIp(bare))
        }
        /** Custom-config DNS pointing at localhost/plain local resolver
             *  leaks queries outside the tunnel; replace unsafe entries with
             *  the chosen tunnel DNS. DoH/remote entries stay (MITM/Serverless).
             *  Missing dns section gets the tunnel DNS injected so the core
             *  never falls back to the system resolver (audit v2.26). */
        /** R3-11: does the custom config's DNS carry a fakedns
             *  server (string entry or object address)? */
        internal @JvmStatic fun customDnsHasFakeDns(cfg: MutableMap<String?, Any?>?): Boolean {
            val dns = (cfg)!!.get("dns") as? MutableMap<*, *> ?: return false
            val servers = dns.get("servers") as? MutableList<*> ?: return false
            return servers.any { srv ->
                val addr = if (srv is MutableMap<*, *>) srv.get("address") else srv
                "fakedns".equals(java.lang.String.valueOf(addr), true)
            }
        }
        internal @JvmStatic fun sanitizeCustomDns(cfg: MutableMap<String?, Any?>?, o: XrayConfig.Options?) {
            var dns: Any? = (cfg)!!.`get`("dns")
            if (!((dns is MutableMap<*, *>))) {
                var dm: MutableMap<String?, Any?>? = java.util.LinkedHashMap<String?, Any?>()
                (dm)!!.put("servers", java.util.Collections.singletonList(normalizeDns((o)!!.dnsServer, (o)!!.dnsMode)))
                (dm)!!.put("disableFallbackIfMatch", true)
                (dm)!!.put("tag", "dns-in")
                (cfg)!!.put("dns", dm)
                return
            }
            var dm: MutableMap<String?, Any?>? = ((dns) as MutableMap<String?, Any?>?)
            // Preserve config dns tag (Serverless local/domestic):
            // forcing dns-in broke its per-server rules (v2.89).
            var dnsTag0: Any? = (dm)!!.`get`("tag")
            var dnsTagUsed: Boolean = false
            if ((dnsTag0 != null)) {
                var rt0: Any? = (cfg)!!.`get`("routing")
                var rules0: Any? = (if ((rt0 is MutableMap<*, *>)) (((rt0) as MutableMap<*, *>?))!!.`get`("rules") else null)
                if ((rules0 is MutableList<*>)) {
                    __loop62@ for (rr in (((rules0) as MutableList<*>?))!!) {
                        if ((rr is MutableMap<*, *>)) {
                            __loop63@ for (it in (strList((((rr) as MutableMap<*, *>?))!!.`get`("inboundTag")))!!) {
                                if ((it)!!.equals(java.lang.String.valueOf(dnsTag0), true)) {
                                    dnsTagUsed = true
                                }
                            }
                        }
                    }
                }
                var srvs0: Any? = (dm)!!.`get`("servers")
                if ((srvs0 is MutableList<*>)) {
                    __loop64@ for (sv in (((srvs0) as MutableList<*>?))!!) {
                        if (((sv is MutableMap<*, *>) && ((((sv) as MutableMap<*, *>?))!!.`get`("tag") != null))) {
                            dnsTagUsed = true
                        }
                    }
                }
            }
            if (!(dnsTagUsed)) {
                (dm)!!.put("tag", "dns-in")
            }
            var servers: Any? = (dm)!!.`get`("servers")
            if ((servers is MutableList<*>)) {
                var `out`: MutableList<Any?>? = java.util.ArrayList<Any?>()
                __loop65@ for (srv in (((servers) as MutableList<Any?>?))!!) {
                    var addr: String? = (if ((srv is MutableMap<*, *>)) java.lang.String.valueOf((((srv) as MutableMap<*, *>?))!!.`get`("address")) else java.lang.String.valueOf(srv))
                    var srvTag: String = if (srv is MutableMap<*, *>) java.lang.String.valueOf((((srv) as MutableMap<*, *>?))!!.`get`("tag")).trim { it <= ' ' }.lowercase(Locale.ROOT) else ""
                    var srvDomains: Any? = if (srv is MutableMap<*, *>) (((srv) as MutableMap<*, *>?))!!.`get`("domains") else null
                    var irOnlyDomains: Boolean = srvDomains is MutableList<*> && !(srvDomains).isEmpty() && (srvDomains).all { d ->
                        var dl: String = java.lang.String.valueOf(d).trim().lowercase(Locale.ROOT)
                        dl == "geosite:category-ir" || dl == "domain:.ir" || dl.endsWith(".ir")
                    }
                    var taggedLocal: Boolean = (o)!!.iranBypass && srv is MutableMap<*, *>
                        && (((srv) as MutableMap<*, *>?))!!.containsKey("tag")
                        && (irOnlyDomains || srvTag == "domestic-dns" || srvTag == "direct-dns")
                        && (addr)!!.equals("localhost", true)
                    if ((taggedLocal || !(isUnsafeDnsHost(dnsHostOf(addr))))) {
                        (`out`)!!.add(srv)
                    } else if ((srv is MutableMap<*, *>)) {
                        var copy: MutableMap<String?, Any?>? = java.util.LinkedHashMap<String?, Any?>(((srv) as MutableMap<String?, Any?>?))
                        (copy)!!.put("address", normalizeDns((o)!!.dnsServer, (o)!!.dnsMode))
                        (`out`)!!.add(copy)
                    } else {
                        (`out`)!!.add(normalizeDns((o)!!.dnsServer, (o)!!.dnsMode))
                    }
                }
                if ((`out`)!!.isEmpty()) {
                    (`out`)!!.add(normalizeDns((o)!!.dnsServer, (o)!!.dnsMode))
                }
                (dm)!!.put("servers", `out`)
            } else {
                (dm)!!.put("servers", java.util.Collections.singletonList(normalizeDns((o)!!.dnsServer, (o)!!.dnsMode)))
            }
            (dm)!!.put("disableFallbackIfMatch", true)
            var hosts: Any? = (dm)!!.`get`("hosts")
            if ((hosts is MutableMap<*, *>)) {
                var hm: MutableMap<String?, Any?>? = ((hosts) as MutableMap<String?, Any?>?)
                __loop66@ for (e in java.util.ArrayList((hm)!!.entries)) {
                    var v: Any? = (e)!!.value
                    // Type-safe (audit v2.45): only canonical IP
                    // literal strings survive; numbers/maps/null and
                    // private/numeric spellings are dropped.
                    if ((v is MutableList<*>)) {
                        var kept: MutableList<Any?>? = java.util.ArrayList<Any?>()
                        __loop67@ for (x in (((v) as MutableList<Any?>?))!!) {
                            if ((((x is String) && Routing.isIpLiteral((((x) as String?))!!.trim { it <= ' ' })) && !(isUnsafeDnsHost((((x) as String?))!!.trim { it <= ' ' })))) {
                                (kept)!!.add((((x) as String?))!!.trim { it <= ' ' })
                            }
                        }
                        if ((kept)!!.isEmpty()) {
                            (hm)!!.remove((e)!!.key)
                        } else {
                            (hm)!!.put((e)!!.key, kept)
                        }
                    } else if (((!((v is String)) || !(Routing.isIpLiteral((((v) as String?))!!.trim { it <= ' ' }))) || isUnsafeDnsHost((((v) as String?))!!.trim { it <= ' ' }))) {
                        (hm)!!.remove((e)!!.key)
                    }
                }
            }
        }
        /** Tag of the custom config's real proxy outbound: first
             *  non-block, non-plain-direct outbound (frag direct counts,
             *  it is the Serverless/MITM mechanism). "" when none. */
        internal @JvmStatic fun customProxyTag(cfg: MutableMap<String?, Any?>?): String? {
            var obs: Any? = (cfg)!!.`get`("outbounds")
            if (!((obs is MutableList<*>))) {
                return ""
            }
            var fallback: String? = ""
            __loop68@ for (ob in (((obs) as MutableList<Any?>?))!!) {
                if (!((ob is MutableMap<*, *>))) {
                    continue@__loop68
                }
                var m: MutableMap<String?, Any?>? = ((ob) as MutableMap<String?, Any?>?)
                var proto: String? = java.lang.String.valueOf((m)!!.`get`("protocol"))
                if ((isBlockOutbound(m) || "dns".equals(proto, true))) {
                    continue@__loop68
                }
                var tag: Any? = (m)!!.`get`("tag")
                if ((((tag == null) || (java.lang.String.valueOf(tag))!!.isEmpty()) || "null".equals(java.lang.String.valueOf(tag)))) {
                    // Never duplicate an existing "proxy" tag
                    // (v3.04 audit).
                    tag = uniqueTag(cfg, "proxy")
                    (m)!!.put("tag", tag)
                }
                if ((fallback)!!.isEmpty()) {
                    fallback = java.lang.String.valueOf(tag)
                }
                if ((isDirectProto(proto) && !(hasRealFragOrOob(m)))) {
                    continue@__loop68
                }
                return java.lang.String.valueOf(tag)
            }
            return fallback
        }
        /** Existing outbound tag for proto kind, else append one. */
        internal @JvmStatic fun ensureOutboundTag(cfg: MutableMap<String?, Any?>?, block: Boolean): String? {
            var obs: Any? = (cfg)!!.`get`("outbounds")
            if (!((obs is MutableList<*>))) {
                return ""
            }
            __loop69@ for (ob in (((obs) as MutableList<Any?>?))!!) {
                if (!((ob is MutableMap<*, *>))) {
                    continue@__loop69
                }
                var m: MutableMap<String?, Any?>? = ((ob) as MutableMap<String?, Any?>?)
                var proto: String? = java.lang.String.valueOf((m)!!.`get`("protocol"))
                if ((if (block) isBlockOutbound(m) else (isDirectProto(proto) && !(hasFragMech(m)) && !(isBlockOutbound(m))))) {
                    var tag: Any? = (m)!!.`get`("tag")
                    if ((((tag == null) || (java.lang.String.valueOf(tag))!!.isEmpty()) || "null".equals(java.lang.String.valueOf(tag)))) {
                        tag = uniqueTag(cfg, (if (block) "block" else "direct"))
                        (m)!!.put("tag", tag)
                    }
                    return java.lang.String.valueOf(tag)
                }
            }
            var tag: String? = uniqueTag(cfg, (if (block) "block" else "direct"))
            var ob: MutableMap<String?, Any?>? = java.util.LinkedHashMap<String?, Any?>()
            (ob)!!.put("tag", tag)
            (ob)!!.put("protocol", "direct")
            (ob)!!.put("settings", (if (block) blockSettings() else java.util.LinkedHashMap<String?, Any?>()))
            (((obs) as MutableList<Any?>?))!!.add(ob)
            return tag
        }
        /** Block-QUIC + user custom rules on custom/Serverless/MITM
             *  builds too (v2.82: both were silently dead there). Rules
             *  are prepended; callers inject ads/adult/DNS after, so
             *  those still win. */
        internal @JvmStatic fun injectCustomUserRules(cfg: MutableMap<String?, Any?>?, o: XrayConfig.Options?) {
            var mine: MutableList<Any?>? = java.util.ArrayList<Any?>()
            // Scope to general inbounds that really exist in the
            // built config (v3.03 audit): tun-in-only user rules
            // were dead in proxy-only mode (no TUN inbound), and an
            // unscoped QUIC block also hit dns-in upstream. Tunnel/
            // dns inbounds keep their exact scope and are excluded.
            var scopeTags: MutableList<Any?>? = java.util.ArrayList<Any?>()
            var cfgIns: Any? = (cfg)!!.`get`("inbounds")
            if ((cfgIns is MutableList<*>)) {
                for (`in` in ((cfgIns) as MutableList<*>? )!!) {
                    if (!((`in` is MutableMap<*, *>))) continue
                    var im: MutableMap<*, *>? = ((`in`) as MutableMap<*, *>? )
                    var iproto: String? = java.lang.String.valueOf((im)!!.`get`("protocol"))
                    if (((!("tun".equals(iproto)) && !("socks".equals(iproto))) && !("http".equals(iproto))) && !("mixed".equals(iproto))) continue
                    var itag: String? = java.lang.String.valueOf((im)!!.`get`("tag"))
                    if (((!((itag)!!.isEmpty()) && !("null".equals(itag))) && !((scopeTags)!!.contains((itag)!!)))) {
                        (scopeTags)!!.add(itag)
                    }
                }
            }
            if ((scopeTags)!!.isEmpty()) {
                (scopeTags)!!.add("tun-in")
                (scopeTags)!!.add("socks-in")
            }
            if ((o)!!.blockQuic) {
                var r: MutableMap<String?, Any?>? = java.util.LinkedHashMap<String?, Any?>()
                (r)!!.put("type", "field")
                (r)!!.put("inboundTag", java.util.ArrayList<Any?>(scopeTags))
                (r)!!.put("network", "udp")
                (r)!!.put("port", "443")
                (r)!!.put("outboundTag", ensureOutboundTag(cfg, true))
                (mine)!!.add(r)
            }
            if (((o)!!.customRules != null)) {
                __loop70@ for (rule in ((o)!!.customRules)!!) {
                    if ((!((rule)!!.enabled) || (rule)!!.isEmpty())) {
                        continue@__loop70
                    }
                    var tag: String? = (if ((Routing.ACTION_BLOCK)!!.equals((rule)!!.action)) ensureOutboundTag(cfg, true) else (if ((Routing.ACTION_DIRECT)!!.equals((rule)!!.action)) ensureOutboundTag(cfg, false) else customProxyTag(cfg)))
                    if ((tag)!!.isEmpty()) {
                        continue@__loop70
                    }
                    var r: MutableMap<String?, Any?>? = java.util.LinkedHashMap<String?, Any?>()
                    (r)!!.put("type", "field")
                    (r)!!.put("inboundTag", java.util.ArrayList<Any?>(scopeTags))
                    if (!(((rule)!!.domains)!!.isEmpty())) {
                        (r)!!.put("domain", normalizeDomains((rule)!!.domains))
                    }
                    if (!(((rule)!!.ips)!!.isEmpty())) {
                        (r)!!.put("ip", java.util.ArrayList<Any?>((rule)!!.ips))
                    }
                    // Row 16: user custom geoip rules on the custom
                    // path get IPIfNonMatch too (normal path ruleJson
                    // already does), else geoip only matches literal
                    // IPs under a global AsIs strategy.
                    if (((rule)!!.ips)!!.any { x -> x != null && x.startsWith("geoip:") }) {
                        (r)!!.put("domainStrategy", "IPIfNonMatch")
                    }
                    if (!((((rule)!!.ports)!!.trim { it <= ' ' })!!.isEmpty())) {
                        (r)!!.put("port", ((rule)!!.ports)!!.trim { it <= ' ' })
                    }
                    if (!((((rule)!!.network)!!.trim { it <= ' ' })!!.isEmpty())) {
                        (r)!!.put("network", ((rule)!!.network)!!.trim { it <= ' ' })
                    }
                    var processValues: MutableList<String?>? =
                        processRuleValues((rule)!!.processes,
                            (o)!!.processUidResolver)
                    if (processValues == null) {
                        continue@__loop70
                    }
                    if (!(processValues.isEmpty())) {
                        (r)!!.put("process",
                            ArrayList<Any?>(processValues))
                    }
                    if (!(((rule)!!.protocols)!!.isEmpty())) {
                        (r)!!.put("protocol",
                            ArrayList<Any?>((rule)!!.protocols))
                    }
                    (r)!!.put("outboundTag", tag)
                    (mine)!!.add(r)
                }
            }
            if ((mine)!!.isEmpty()) {
                return
            }
            var routing: Any? = (cfg)!!.`get`("routing")
            var rt: MutableMap<String?, Any?>? = (if ((routing is MutableMap<*, *>)) ((routing) as MutableMap<String?, Any?>?) else java.util.LinkedHashMap<String?, Any?>())
            (cfg)!!.put("routing", rt)
            var rulesObj: Any? = (rt)!!.`get`("rules")
            var rules: MutableList<Any?>? = (if ((rulesObj is MutableList<*>)) ((rulesObj) as MutableList<Any?>?) else java.util.ArrayList<Any?>())
            (rules)!!.addAll(0, mine)
            (rt)!!.put("rules", rules)
        }
        internal @JvmStatic fun injectDnsUpstreamRule(cfg: MutableMap<String?, Any?>?) {
            var obs: Any? = (cfg)!!.`get`("outbounds")
            if ((!((obs is MutableList<*>)) || (((obs) as MutableList<Any?>?))!!.isEmpty())) {
                return
            }
            // v2.82: never target a block outbound (Serverless v68
            // first outbound is block by design; dns-in -> block
            // blackholed all core DNS) or a plain direct outbound.
            var chosen: MutableMap<String?, Any?>? = null
            var frag: MutableMap<String?, Any?>? = null
            var mech: MutableMap<String?, Any?>? = null
            var fallback: MutableMap<String?, Any?>? = null
            __loop71@ for (ob in (((obs) as MutableList<Any?>?))!!) {
                if (!((ob is MutableMap<*, *>))) {
                    continue@__loop71
                }
                var m: MutableMap<String?, Any?>? = ((ob) as MutableMap<String?, Any?>?)
                var proto: String? = java.lang.String.valueOf((m)!!.`get`("protocol"))
                // dns outbound must not become the dns-in target.
                if ((isBlockOutbound(m) || "dns".equals(proto, true))) {
                    continue@__loop71
                }
                if ((fallback == null)) {
                    fallback = m
                }
                // Prefer real proxy / real frag-oob over merge-only
                // direct (Serverless tcp-direct) for core DNS (v2.85).
                if (!(isDirectProto(proto))) {
                    if ((chosen == null)) {
                        chosen = m
                    }
                } else if (hasRealFragOrOob(m)) {
                    if ((frag == null)) {
                        frag = m
                    }
                } else if (hasFragMech(m)) {
                    if ((mech == null)) {
                        mech = m
                    }
                }
            }
            if ((chosen == null)) {
                chosen = frag
            }
            // v2.92 audit: merge-only/plain freedom never DNS upstream.
            if ((chosen == null)) {
                return
            }
            if ((chosen == null)) {
                return
            }
            var tag: Any? = (chosen)!!.`get`("tag")
            if ((((tag == null) || (java.lang.String.valueOf(tag))!!.isEmpty()) || "null".equals(java.lang.String.valueOf(tag)))) {
                tag = uniqueTag(cfg, "proxy")
                (chosen)!!.put("tag", tag)
            }
            var routing: Any? = (cfg)!!.`get`("routing")
            var rt: MutableMap<String?, Any?>? = (if ((routing is MutableMap<*, *>)) ((routing) as MutableMap<String?, Any?>?) else java.util.LinkedHashMap<String?, Any?>())
            (cfg)!!.put("routing", rt)
            var rulesObj: Any? = (rt)!!.`get`("rules")
            var rules: MutableList<Any?>? = (if ((rulesObj is MutableList<*>)) ((rulesObj) as MutableList<Any?>?) else java.util.ArrayList<Any?>())
            // Serverless per-server DNS rules already route tagged
            // servers; prepending dns-in->frag broke them (v2.89).
            var dnsTags: MutableSet<String?>? = java.util.HashSet<String?>()
            var dnsObj: Any? = (cfg)!!.`get`("dns")
            if ((dnsObj is MutableMap<*, *>)) {
                var dm2: MutableMap<*, *>? = ((dnsObj) as MutableMap<*, *>?)
                if ((((dm2)!!.`get`("tag") != null) && !("dns-in".equals(java.lang.String.valueOf((dm2)!!.`get`("tag")))))) {
                    (dnsTags)!!.add(java.lang.String.valueOf((dm2)!!.`get`("tag")))
                }
                var srvs: Any? = (dm2)!!.`get`("servers")
                if ((srvs is MutableList<*>)) {
                    __loop72@ for (sv in (((srvs) as MutableList<*>?))!!) {
                        if (((sv is MutableMap<*, *>) && ((((sv) as MutableMap<*, *>?))!!.`get`("tag") != null))) {
                            (dnsTags)!!.add(java.lang.String.valueOf((((sv) as MutableMap<*, *>?))!!.`get`("tag")))
                        }
                    }
                }
            }
            // v2.90: every DNS tag needs its own upstream rule;
            // previously one routed tag left the rest to default.
            var routedDns: MutableSet<String?>? = java.util.HashSet<String?>()
            __loop73@ for (rr in (rules)!!) {
                if (!((rr is MutableMap<*, *>))) {
                    continue@__loop73
                }
                var rm: MutableMap<*, *>? = ((rr) as MutableMap<*, *>?)
                // A scoped rule (domain/ip/port) is not the DNS
                // upstream rule; only a pure inboundTag rule counts.
                if ((((rm)!!.containsKey("domain") || (rm)!!.containsKey("ip")) || (rm)!!.containsKey("port"))) {
                    continue@__loop73
                }
                var toProxy: Boolean = java.lang.String.valueOf(tag) == java.lang.String.valueOf((rm)!!.`get`("outboundTag"))
                __loop74@ for (it in (strList((rm)!!.`get`("inboundTag")))!!) {
                    if ((it)!!.equals("dns-in", true) && !toProxy) continue@__loop74
                    if ((it)!!.equals("dns-in", true)
                            && ((rm)!!.containsKey("network") || (rm)!!.containsKey("source")
                                || (rm)!!.containsKey("sourcePort"))) continue@__loop74
                    (routedDns)!!.add((it)!!.lowercase(Locale.ROOT))
                }
            }
            var missingDns: MutableList<String?>? = java.util.ArrayList<String?>()
            if ((dnsTags)!!.isEmpty()) {
                if (!((routedDns)!!.contains("dns-in"))) {
                    (missingDns)!!.add("dns-in")
                }
            } else {
                __loop75@ for (dt in java.util.TreeSet(dnsTags)) {
                    if (!((routedDns)!!.contains(((dt)!!.lowercase(Locale.ROOT))!!))) {
                        (missingDns)!!.add(dt)
                    }
                }
            }
            var i____loop76: Int = ((missingDns)!!.size - 1)
            __loop76@ while ((i____loop76 >= 0)) {
                var dnsRule: MutableMap<String?, Any?>? = java.util.LinkedHashMap<String?, Any?>()
                (dnsRule)!!.put("type", "field")
                (dnsRule)!!.put("inboundTag", java.util.Collections.singletonList((missingDns)!!.`get`(i____loop76)))
                (dnsRule)!!.put("outboundTag", java.lang.String.valueOf(tag))
                (rules)!!.add(0, dnsRule)
                i____loop76--
            }
            (rt)!!.put("rules", rules)
        }
        /** Ensure a dns outbound exists and prepend a port-53
             *  rule for TUN/proxy inbounds targeting it. An existing
             *  dns-protocol outbound (any tag) is reused; a tag named
             *  dns-out with another protocol is never hijacked. */
        internal @JvmStatic fun injectCustomDns53(cfg: MutableMap<String?, Any?>?, inbounds: MutableList<Any?>?, o: XrayConfig.Options?) {
            var obs: Any? = (cfg)!!.`get`("outbounds")
            if (!((obs is MutableList<*>))) {
                return
            }
            var outbounds: MutableList<Any?>? = ((obs) as MutableList<Any?>?)
            var dnsTag: String? = ""
            var tagTaken: Boolean = false
            __loop77@ for (ob in (outbounds)!!) {
                if (!((ob is MutableMap<*, *>))) {
                    continue@__loop77
                }
                var m: MutableMap<*, *>? = ((ob) as MutableMap<*, *>?)
                var tag: String? = java.lang.String.valueOf((m)!!.`get`("tag"))
                if ("dns-out".equals(tag) || "dns-out-icyng".equals(tag)) {
                    tagTaken = true
                }
                var dnsSettings: Any? = (m)!!.`get`("settings")
                var dnsAddr: Any? = if (dnsSettings is MutableMap<*, *>) ((dnsSettings) as MutableMap<*, *>? )!!.`get`("address") else null
                if ("dns".equals(java.lang.String.valueOf((m)!!.`get`("protocol")))
                        && (dnsAddr == null || java.lang.String.valueOf(dnsAddr).trim { it <= ' ' }.isEmpty())
                        && !((tag)!!.isEmpty()) && !("null".equals(tag))) {
                    dnsTag = tag
                }
            }
            if ((dnsTag)!!.isEmpty()) {
                dnsTag = uniqueTag(cfg, (if (tagTaken) "dns-out-icyng2" else "dns-out"))
                var dnsOut: MutableMap<String?, Any?>? = java.util.LinkedHashMap<String?, Any?>()
                (dnsOut)!!.put("tag", dnsTag)
                (dnsOut)!!.put("protocol", "dns")
                var settings: MutableMap<String?, Any?>? = java.util.LinkedHashMap<String?, Any?>()
                var dnsRules: MutableList<Any?>? = java.util.ArrayList<Any?>()
                var hijackRule: MutableMap<String?, Any?>? = java.util.LinkedHashMap<String?, Any?>()
                (hijackRule)!!.put("action", "hijack")
                (hijackRule)!!.put("qType", "1,28") // core: string only, array dies at config parse
                (dnsRules)!!.add(hijackRule)
                var directRule: MutableMap<String?, Any?>? = java.util.LinkedHashMap<String?, Any?>()
                // Non-A/AAAA: block, never direct (P2-22).
                (directRule)!!.put("action", "return")
                (directRule)!!.put("rCode", 5)
                (dnsRules)!!.add(directRule)
                (settings)!!.put("rules", dnsRules)
                (dnsOut)!!.put("settings", settings)
                (outbounds)!!.add(dnsOut)
            }
            // Only inbounds that really exist in the built config
            // (a mixed 10808 config has no socks-in to reference).
            var tags: MutableList<Any?>? = java.util.ArrayList<Any?>()
            __loop78@ for (`in` in (inbounds)!!) {
                if (!((`in` is MutableMap<*, *>))) {
                    continue@__loop78
                }
                var tag: String? = java.lang.String.valueOf((((`in`) as MutableMap<*, *>?))!!.`get`("tag"))
                if ((((!((tag)!!.isEmpty()) && !("null".equals(tag))) && !("dns-in".equals(tag))) && !((tags)!!.contains((tag)!!)))) {
                    (tags)!!.add(tag)
                }
            }
            var routing: Any? = (cfg)!!.`get`("routing")
            var rt: MutableMap<String?, Any?>? = (if ((routing is MutableMap<*, *>)) ((routing) as MutableMap<String?, Any?>?) else java.util.LinkedHashMap<String?, Any?>())
            (cfg)!!.put("routing", rt)
            var rulesObj: Any? = (rt)!!.`get`("rules")
            var rules: MutableList<Any?>? = (if ((rulesObj is MutableList<*>)) ((rulesObj) as MutableList<Any?>?) else java.util.ArrayList<Any?>())
            var rule: MutableMap<String?, Any?>? = java.util.LinkedHashMap<String?, Any?>()
            (rule)!!.put("type", "field")
            (rule)!!.put("inboundTag", tags)
            (rule)!!.put("port", "53")
            (rule)!!.put("outboundTag", dnsTag)
            (rules)!!.add(0, rule)
            (rt)!!.put("rules", rules)
        }
        /** LAN/loopback proxy clients of a custom MITM/Serverless
             *  config must not reach the home LAN (SSRF), same rule the
             *  normal build got in v2.32 (audit v2.33). TUN keeps the
             *  user's LAN-direct choice; dns-in is not a proxy inbound. */
        internal @JvmStatic fun injectCustomPrivateBlock(cfg: MutableMap<String?, Any?>?, inbounds: MutableList<Any?>?) {
            var proxyTags: MutableList<Any?>? = java.util.ArrayList<Any?>()
            __loop79@ for (`in` in (inbounds)!!) {
                if (!((`in` is MutableMap<*, *>))) {
                    continue@__loop79
                }
                var tag: String? = java.lang.String.valueOf((((`in`) as MutableMap<*, *>?))!!.`get`("tag"))
                if ((((!((tag)!!.isEmpty()) && !("null".equals(tag))) && !("tun-in".equals(tag))) && !((proxyTags)!!.contains((tag)!!)))) {
                    (proxyTags)!!.add(tag)
                }
            }
            if ((proxyTags)!!.isEmpty()) {
                return
            }
            var obs: Any? = (cfg)!!.`get`("outbounds")
            var privateBlockTag: String? = "block"
            if ((obs is MutableList<*>)) {
                var hasBlock: Boolean = false
                __loop80@ for (ob in (((obs) as MutableList<Any?>?))!!) {
                    if ((((ob is MutableMap<*, *>) && "block".equals(java.lang.String.valueOf((((ob) as MutableMap<*, *>?))!!.`get`("tag")))) && isBlockOutbound(((ob) as MutableMap<*, *>?)))) {
                        hasBlock = true
                    }
                }
                if (!(hasBlock)) {
                    privateBlockTag = uniqueTag(cfg, "block")
                    var block: MutableMap<String?, Any?>? = java.util.LinkedHashMap<String?, Any?>()
                    (block)!!.put("tag", privateBlockTag)
                    (block)!!.put("protocol", "direct")
                    (block)!!.put("settings", blockSettings())
                    (((obs) as MutableList<Any?>?))!!.add(block)
                }
            }
            var routing: Any? = (cfg)!!.`get`("routing")
            var rt: MutableMap<String?, Any?>? = (if ((routing is MutableMap<*, *>)) ((routing) as MutableMap<String?, Any?>?) else java.util.LinkedHashMap<String?, Any?>())
            (cfg)!!.put("routing", rt)
            var rulesObj: Any? = (rt)!!.`get`("rules")
            var rules: MutableList<Any?>? = (if ((rulesObj is MutableList<*>)) ((rulesObj) as MutableList<Any?>?) else java.util.ArrayList<Any?>())
            var rule: MutableMap<String?, Any?>? = java.util.LinkedHashMap<String?, Any?>()
            (rule)!!.put("type", "field")
            (rule)!!.put("inboundTag", proxyTags)
            (rule)!!.put("ip", java.util.Collections.singletonList("geoip:private"))
            (rule)!!.put("domainStrategy", "IPIfNonMatch")
            (rule)!!.put("outboundTag", privateBlockTag)
            // First here; injectDnsUpstreamRule then prepends dns-in,
            // so upstream DNS still rides the proxy ahead of this.
            (rules)!!.add(0, rule)
            (rt)!!.put("rules", rules)
        }
        /** +18 block for custom configs too (owner toggle): prepend a
             *  geosite:category-porn -> blackhole rule so it wins over the
             *  config's own direct/proxy rules and Iran-direct. */
        internal @JvmStatic fun injectAdultBlock(cfg: MutableMap<String?, Any?>?) {
            injectGeositeBlock(cfg, "geosite:category-porn", "block-adult")
        }
        internal @JvmStatic fun injectGeositeBlock(cfg: MutableMap<String?, Any?>?, category: String?, newTag: String?) {
            var obs: Any? = (cfg)!!.`get`("outbounds")
            var blockTag: String? = null
            if ((obs is MutableList<*>)) {
                var untaggedBlock: MutableMap<String?, Any?>? = null
                __loop81@ for (ob in (((obs) as MutableList<Any?>?))!!) {
                    if (((ob is MutableMap<*, *>) && isBlockOutbound(((ob) as MutableMap<*, *>?)))) {
                        blockTag = java.lang.String.valueOf((((ob) as MutableMap<*, *>?))!!.`get`("tag"))
                        if ((((blockTag == null) || (blockTag)!!.isEmpty()) || "null".equals(blockTag))) {
                            untaggedBlock = ((ob) as MutableMap<String?, Any?>?)
                        }
                        break@__loop81
                    }
                }
                if ((((blockTag == null) || (blockTag)!!.isEmpty()) || "null".equals(blockTag))) {
                    blockTag = uniqueTag(cfg, newTag)
                    if ((untaggedBlock != null)) {
                        (untaggedBlock)!!.put("tag", blockTag)
                    } else {
                    var block: MutableMap<String?, Any?>? = java.util.LinkedHashMap<String?, Any?>()
                    (block)!!.put("tag", blockTag)
                    (block)!!.put("protocol", "direct")
                    (block)!!.put("settings", blockSettings())
                    (((obs) as MutableList<Any?>?))!!.add(block)
                    }
                }
            }
            if ((blockTag == null)) {
                return
            }
            var routing: Any? = (cfg)!!.`get`("routing")
            var rt: MutableMap<String?, Any?>? = null
            if ((routing is MutableMap<*, *>)) {
                rt = ((routing) as MutableMap<String?, Any?>?)
            } else {
                rt = java.util.LinkedHashMap<String?, Any?>()
                (cfg)!!.put("routing", rt)
            }
            var rulesObj: Any? = (rt)!!.`get`("rules")
            var rules: MutableList<Any?>? = (if ((rulesObj is MutableList<*>)) ((rulesObj) as MutableList<Any?>?) else java.util.ArrayList<Any?>())
            __loop82@ for (r in (rules)!!) {
                if (((((r is MutableMap<*, *>) && unscopedRule(cfg, ((r) as MutableMap<*, *>?))) && (strList((((r) as MutableMap<*, *>?))!!.`get`("domain")))!!.contains((category)!!)) && (blockTag)!!.equals(java.lang.String.valueOf((((r) as MutableMap<*, *>?))!!.`get`("outboundTag"))))) {
                    (rt)!!.put("rules", rules)
                    return
                }
            }
            // already blocked, no duplicate
            var rule: MutableMap<String?, Any?>? = java.util.LinkedHashMap<String?, Any?>()
            (rule)!!.put("type", "field")
            (rule)!!.put("domain", java.util.Collections.singletonList(category))
            (rule)!!.put("outboundTag", blockTag)
            (rules)!!.add(0, rule)
            (rt)!!.put("rules", rules)
        }
        /** Rule applies to all traffic (no port/network/inbound
             *  restriction), so it can stand in for an injected rule. */
        internal @JvmStatic fun unscopedRule(r: MutableMap<*, *>?): Boolean {
            return unscopedRule(null, r)
        }
        /** Rule stands in for an injected rule only when it is
         *  unscoped or scoped to ALL general inbounds that really
         *  exist in cfg (tun/socks/http/mixed). A socks-in-only
         *  rule no longer suppresses injection for TUN/HTTP
         *  traffic (v3.04 audit). With no inbounds in cfg, the
         *  canonical general tags are the coverage bar. */
        internal @JvmStatic fun unscopedRule(cfg: MutableMap<String?, Any?>?, r: MutableMap<*, *>?): Boolean {
            __loop83@ for (k in arrayOf("port", "network", "source", "sourcePort", "user")) {
                if (((r)!!.`get`(k) != null)) {
                    return false
                }
            }
            var tags: MutableList<String?>? = strList((r)!!.`get`("inboundTag"))
            if ((tags)!!.isEmpty()) return true
            var general: MutableSet<String?>? = java.util.HashSet<String?>()
            var ins: Any? = if (cfg == null) null else (cfg)!!.`get`("inbounds")
            if (ins is MutableList<*>) {
                for (inAny in (ins as MutableList<*>)) {
                    if (inAny !is MutableMap<*, *>) continue
                    var im: MutableMap<*, *> = inAny as MutableMap<*, *>
                    var proto: String = java.lang.String.valueOf(im.`get`("protocol")).trim { it <= ' ' }.lowercase(Locale.ROOT)
                    if (java.util.Arrays.asList("tun", "socks", "http", "mixed").contains(proto)) {
                        var t: Any? = im.`get`("tag")
                        if (t != null && !java.lang.String.valueOf(t).trim { it <= ' ' }.isEmpty()) {
                            (general)!!.add(java.lang.String.valueOf(t).trim { it <= ' ' })
                        }
                    }
                }
            }
            if ((general)!!.isEmpty()) {
                general = java.util.HashSet<String?>(java.util.Arrays.asList("tun-in", "socks-in", "http-in", "mixed-in"))
            }
            return (tags)!!.containsAll(general)
        }
        internal @JvmStatic fun injectIranDirect(cfg: MutableMap<String?, Any?>?) {
            var obs: Any? = (cfg)!!.`get`("outbounds")
            var hasDirect: Boolean = false
            if ((obs is MutableList<*>)) {
                __loop84@ for (ob in (((obs) as MutableList<Any?>?))!!) {
                    if ((((ob is MutableMap<*, *>) && "direct".equals(java.lang.String.valueOf((((ob) as MutableMap<*, *>?))!!.`get`("tag")))) && isDirectProto(java.lang.String.valueOf((((ob) as MutableMap<*, *>?))!!.`get`("protocol"))) && !(isBlockOutbound(((ob) as MutableMap<*, *>?))))) {
                        hasDirect = true
                    }
                }
                if (!(hasDirect)) {
                    // Duplicate-tag guard (v2.78): a non-freedom
                    // outbound already tagged direct is renamed so
                    // the injected freedom direct is unambiguous.
                    __loop85@ for (ob in (((obs) as MutableList<Any?>?))!!) {
                        if (((ob is MutableMap<*, *>) && "direct".equals(java.lang.String.valueOf((((ob) as MutableMap<*, *>?))!!.`get`("tag"))))) {
                            (((ob) as MutableMap<String?, Any?>?))!!.put("tag", uniqueTag(cfg, "direct-custom-icyng"))
                        }
                    }
                    var direct: MutableMap<String?, Any?>? = java.util.LinkedHashMap<String?, Any?>()
                    (direct)!!.put("tag", "direct")
                    (direct)!!.put("protocol", "direct")
                    (direct)!!.put("settings", java.util.LinkedHashMap<String?, Any?>())
                    var sock: MutableMap<String?, Any?>? = java.util.LinkedHashMap<String?, Any?>()
                    (sock)!!.put("domainStrategy", "UseIP")
                    var dss: MutableMap<String?, Any?>? = java.util.LinkedHashMap<String?, Any?>()
                    (dss)!!.put("sockopt", sock)
                    (direct)!!.put("streamSettings", dss)
                    (((obs) as MutableList<Any?>?))!!.add(direct)
                }
            }
            var routing: Any? = (cfg)!!.`get`("routing")
            var rt: MutableMap<String?, Any?>? = null
            if ((routing is MutableMap<*, *>)) {
                rt = ((routing) as MutableMap<String?, Any?>?)
            } else {
                rt = java.util.LinkedHashMap<String?, Any?>()
                (cfg)!!.put("routing", rt)
            }
            var rulesObj: Any? = (rt)!!.`get`("rules")
            var rules: MutableList<Any?>? = (if ((rulesObj is MutableList<*>)) ((rulesObj) as MutableList<Any?>?) else java.util.ArrayList<Any?>())
            // Only a real direct rule for both matchers counts; the
            // strings inside a block/proxy rule must not skip injection.
            var hasDom: Boolean = false
            var hasIp: Boolean = false
            __loop86@ for (r in (rules)!!) {
                if (!((r is MutableMap<*, *>))) {
                    continue@__loop86
                }
                var rm: MutableMap<*, *>? = ((r) as MutableMap<*, *>?)
                if (!("direct".equals(java.lang.String.valueOf((rm)!!.`get`("outboundTag"))))) {
                    continue@__loop86
                }
                if (!(unscopedRule(cfg, rm))) {
                    continue@__loop86
                }
                // Row 16: dedup only when existing rules actually
                // work for domains (both domain matchers, no AND
                // ip/domain condition, and an IPIfNonMatch/
                // IPOnDemand strategy on the rule or routing).
                var doms16: MutableList<String?>? = strList((rm)!!.`get`("domain"))
                var ips16: MutableList<String?>? = strList((rm)!!.`get`("ip"))
                if (((doms16)!!.contains("geosite:category-ir") && (doms16)!!.contains("domain:.ir")) && ((rm)!!.`get`("ip") == null)) {
                    hasDom = true
                }
                var strat16: String? = java.lang.String.valueOf((rm)!!.`get`("domainStrategy"))
                var rtStrat16: String? = java.lang.String.valueOf((rt)!!.`get`("domainStrategy"))
                if (((ips16)!!.contains("geoip:ir") && ((rm)!!.`get`("domain") == null)) && ((strat16)!!.equals("IPIfNonMatch") || (strat16)!!.equals("IPOnDemand") || (rtStrat16)!!.equals("IPIfNonMatch") || (rtStrat16)!!.equals("IPOnDemand"))) {
                    hasIp = true
                }
            }
            if ((hasDom && hasIp)) {
                (rt)!!.put("rules", rules)
                return
            }
            var dom: MutableMap<String?, Any?>? = java.util.LinkedHashMap<String?, Any?>()
            (dom)!!.put("type", "field")
            (dom)!!.put("domain", java.util.Arrays.asList("geosite:category-ir", "domain:.ir", "full:ir"))
            (dom)!!.put("outboundTag", "direct")
            var ip: MutableMap<String?, Any?>? = java.util.LinkedHashMap<String?, Any?>()
            (ip)!!.put("type", "field")
            (ip)!!.put("ip", java.util.Arrays.asList("geoip:ir"))
            (ip)!!.put("domainStrategy", "IPIfNonMatch")
            (ip)!!.put("outboundTag", "direct")
            (rules)!!.add(0, ip)
            (rules)!!.add(0, dom)
            (rt)!!.put("rules", rules)
        }
        /** Next port at/after {@code port} (wrapping 1024..65535) that
             *  is neither reserved nor equal to any of {@code others}. */
        internal @JvmStatic fun freePort(port: Int, reserved: MutableSet<Int?>?, vararg others: Int): Int {
            var taken: MutableSet<Int?>? = java.util.HashSet<Int?>(reserved)
            __loop87@ for (p in (others)!!) {
                (taken)!!.add(p)
            }
            var candidate: Int = (if (((port < 1024) || (port > 65535))) 1024 else port)
            __loop88@ while ((taken)!!.contains(candidate)) {
                candidate = (if ((candidate >= 65535)) 1024 else (candidate + 1))
            }
            return candidate
        }
        /** Clamp stored options into usable ranges instead of failing
             *  the connect (and retrying) on a value an old version saved.
             *  Mutates and returns the same Options for chaining in tests. */
        @JvmStatic fun effectiveHttpProxyVpn(enabled: Boolean, sdkInt: Int, proxyOnly: Boolean): Boolean {
            return ((enabled && (sdkInt >= 29)) && !(proxyOnly))
        }
        @JvmStatic fun clampOptions(o: XrayConfig.Options?): XrayConfig.Options? {
            if ((o == null)) {
                return XrayConfig.Options()
            }
            if ((((o)!!.mtu < 576) || ((o)!!.mtu > 9000))) {
                (o)!!.mtu = 1500
            }
            if ((((o)!!.tunAddrV4 == null) || !(Routing.isValidTunAddrV4(((o)!!.tunAddrV4)!!.trim { it <= ' ' })))) {
                (o)!!.tunAddrV4 = "172.19.0.1"
            } else {
                (o)!!.tunAddrV4 = ((o)!!.tunAddrV4)!!.trim { it <= ' ' }
            }
            if (((((((o)!!.socksPort < 1024) || ((o)!!.socksPort > 65535)) || ((o)!!.socksPort == 1819)) || ((o)!!.socksPort == 1820)) || ((o)!!.socksPort == 1821))) {
                (o)!!.socksPort = 10808
            }
            if (((((((o)!!.httpPort < 1024) || ((o)!!.httpPort > 65535)) || ((o)!!.httpPort == 1819)) || ((o)!!.httpPort == 1820)) || ((o)!!.httpPort == 1821))) {
                (o)!!.httpPort = 10809
            }
            // All four inbound ports: in range, never on the reserved
            // engine ports (1819/1820/1821), never colliding with each
            // other — otherwise validatePorts() throws at connect time
            // and the user is stuck with a setting the clamp accepted.
            // Collisions move deterministically to the next free port.
            var usedPorts: MutableSet<Int?>? = java.util.HashSet<Int?>(java.util.Arrays.asList(1819, 1820, 1821))
            (o)!!.httpPort = freePort((o)!!.httpPort, usedPorts, (o)!!.socksPort)
            if ((((o)!!.lanSocksPort < 1024) || ((o)!!.lanSocksPort > 65535))) {
                (o)!!.lanSocksPort = 10810
            }
            if ((((o)!!.lanHttpPort < 1024) || ((o)!!.lanHttpPort > 65535))) {
                (o)!!.lanHttpPort = 10811
            }
            (o)!!.lanSocksPort = freePort((o)!!.lanSocksPort, usedPorts, (o)!!.socksPort, (o)!!.httpPort)
            (o)!!.lanHttpPort = freePort((o)!!.lanHttpPort, usedPorts, (o)!!.socksPort, (o)!!.httpPort, (o)!!.lanSocksPort)
            if ((((o)!!.observatoryIntervalSec < 5) || ((o)!!.observatoryIntervalSec > 3600))) {
                (o)!!.observatoryIntervalSec = 180
            }
            if ((((o)!!.probeIntervalSec < 5) || ((o)!!.probeIntervalSec > 3600))) {
                (o)!!.probeIntervalSec = 30
            }
            if ((((o)!!.dnsServer == null) || (((o)!!.dnsServer)!!.trim { it <= ' ' })!!.isEmpty())) {
                (o)!!.dnsServer = "https://8.8.8.8/dns-query" // R3-28
            }
            if ((((o)!!.vpnDns == null) || (((o)!!.vpnDns)!!.trim { it <= ' ' })!!.isEmpty())) {
                (o)!!.vpnDns = "8.8.8.8" // R3-28
            } else {
                (o)!!.vpnDns = ((o)!!.vpnDns)!!.trim { it <= ' ' }
            }
            if ((((o)!!.leastLoadIntervalSec < 5) || ((o)!!.leastLoadIntervalSec > 3600))) {
                (o)!!.leastLoadIntervalSec = 300
            }
            if ((!("HEAD".equals((o)!!.leastLoadMethod)) && !("GET".equals((o)!!.leastLoadMethod)))) {
                (o)!!.leastLoadMethod = "HEAD"
            }
            if ((((o)!!.leastLoadSampling < 1) || ((o)!!.leastLoadSampling > 10))) {
                (o)!!.leastLoadSampling = 2
            }
            if ((((o)!!.leastLoadTimeoutSec < 1) || ((o)!!.leastLoadTimeoutSec > 300))) {
                (o)!!.leastLoadTimeoutSec = 30
            }
            if ((((o)!!.hysteriaHopInterval < 5) || ((o)!!.hysteriaHopInterval > 3600))) {
                (o)!!.hysteriaHopInterval = 30
            }
            // probeUrl reaches observatory/burstObservatory
            // verbatim; a stored non-HTTP(S) value makes every
            // probe fail silently. Reset to the default.
            run {
                var probeOk: Boolean = false
                try {
                    var probeUri: java.net.URI? = java.net.URI(((o)!!.probeUrl)!!.trim { it <= ' ' })
                    var probeScheme: String? = ((probeUri)!!.getScheme())!!.lowercase(Locale.ROOT)
                    probeOk = ((("https").equals(probeScheme) || ("http").equals(probeScheme))
                        && ((probeUri)!!.getHost() != null)
                        && !(((probeUri)!!.getHost())!!.isEmpty()))
                } catch (e: Exception) {
                    probeOk = false
                }
                if (!(probeOk)) {
                    (o)!!.probeUrl = "https://www.gstatic.com/generate_204" // R3-13
                } else {
                    (o)!!.probeUrl = ((o)!!.probeUrl)!!.trim { it <= ' ' }
                }
            }
            if (((o)!!.dnsMode == null)) {
                (o)!!.dnsMode = "plain"
            }
            var dm: String = (((o)!!.dnsMode)!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT)
            (o)!!.dnsMode = (if (((dm)!!.equals("doh") || (dm)!!.equals("tcp"))) dm else "plain")
            if (((o)!!.directDns == null)) {
                (o)!!.directDns = ""
            }
            if (((o)!!.dnsHosts == null)) {
                (o)!!.dnsHosts = ""
            }
            if (((o)!!.balancerStrategy == null)) {
                (o)!!.balancerStrategy = ""
            }
            if (!((java.util.Arrays.asList("", "leastPing", "leastLoad", "roundRobin", "random", "first", "sticky"))!!.contains(((o)!!.balancerStrategy)!!))) {
                (o)!!.balancerStrategy = ""
            }
            if (((o)!!.customRules == null)) {
                (o)!!.customRules = ArrayList<Routing.Rule?>()
            }
            if (((o)!!.pool == null)) {
                (o)!!.pool = ArrayList<Profile?>()
            }
            if (((o)!!.splitDns == null)) {
                (o)!!.splitDns = ArrayList<String?>()
            }
            if (((o)!!.antiDpi == null)) {
                (o)!!.antiDpi = AntiDpi()
            }
            return o
        }
        // ---- Current-core (Xray v26.12.30) API normalization ----
        internal @JvmStatic fun coreApiMap(node: Any?): MutableMap<String?, Any?>? {
            return if (node is MutableMap<*, *>) node as MutableMap<String?, Any?>? else null
        }
        internal @JvmStatic fun coreApiTruthy(v: Any?): Boolean {
            if (v is Boolean) return v
            var s: String = java.lang.String.valueOf(v).trim { it <= ' ' }.lowercase(Locale.ROOT)
            return "true".equals(s) || "1".equals(s)
        }
        internal @JvmStatic fun coreApiInt(v: Any?, fallback: Int): Int {
            if (v is Number) return v.toInt()
            try {
                return java.lang.Integer.parseInt(java.lang.String.valueOf(v).trim { it <= ' ' })
            } catch (e: Exception) {
                return fallback
            }
        }
        internal @JvmStatic fun hasUnpinnedInsecure(node: Any?): Boolean {
            var m: MutableMap<String?, Any?>? = coreApiMap(node)
            if (m != null) {
                var tls: MutableMap<String?, Any?>? = coreApiMap((m)!!.`get`("tlsSettings"))
                if (tls != null) {
                    var pin: Any? = (tls)!!.`get`("pinnedPeerCertSha256")
                    var pinned: Boolean = pin != null && Profile.validPin(java.lang.String.valueOf(pin))
                    if (!(pinned)) {
                        for (e in (tls)!!.entries) {
                            var lk: String? = java.lang.String.valueOf((e)!!.key).lowercase(Locale.ROOT).replace("-", "").replace("_", "")
                            if (((lk)!!.equals("allowinsecure") || (lk)!!.equals("insecure") || (lk)!!.equals("skipcertverify") || (lk)!!.equals("insecureskipverify") || (lk)!!.equals("tlsinsecure")) && coreApiTruthy((e)!!.value)) return true
                        }
                    }
                }
                for (v in (m)!!.values) if (hasUnpinnedInsecure(v)) return true
                return false
            }
            if (node is MutableList<*>) {
                for (v in (node as MutableList<*>)) if (hasUnpinnedInsecure(v)) return true
            }
            return false
        }
        internal @JvmStatic fun liftHostHeader(m: MutableMap<String?, Any?>?) {
            var headers: MutableMap<String?, Any?>? = coreApiMap((m)!!.`get`("headers"))
            if (headers == null) return
            var hostKeys: MutableList<String?>? = java.util.ArrayList<String?>()
            var lifted: String? = ""
            for (e in (headers)!!.entries) {
                if ("host".equals(java.lang.String.valueOf((e)!!.key), true)) {
                    (hostKeys)!!.add((e)!!.key)
                    if ((lifted)!!.isEmpty()) lifted = java.lang.String.valueOf((e)!!.value)
                }
            }
            for (k in (hostKeys)!!) (headers)!!.remove(k)
            var cur: Any? = (m)!!.`get`("host")
            if ((cur == null || java.lang.String.valueOf(cur).trim { it <= ' ' }.isEmpty()) && !(lifted)!!.isEmpty()) {
                (m)!!.put("host", lifted)
            }
        }
        internal @JvmStatic fun normalizeCurrentCoreNode(node: Any?, keyName: String?) {
            var m: MutableMap<String?, Any?>? = coreApiMap(node)
            if (m != null) {
                var network: Any? = (m)!!.`get`("network")
                if (network != null && "gun".equals(java.lang.String.valueOf(network).trim { it <= ' ' }, true)) {
                    (m)!!.put("network", "grpc")
                }
                if ((m)!!.containsKey("fingerprint")) {
                    var fp: String = java.lang.String.valueOf((m)!!.`get`("fingerprint")).trim { it <= ' ' }.lowercase(Locale.ROOT)
                    if ("realitySettings".equals(keyName)) {
                        if ((fp)!!.isEmpty() || (fp)!!.equals("none")) {
                            (m)!!.put("fingerprint", "chrome")
                        } else if ((fp)!!.equals("unsafe") || (fp)!!.equals("hellogolang")) {
                            throw IllegalArgumentException("reality fingerprint unsupported by current Xray: " + fp)
                        }
                    } else if ((fp)!!.equals("none")) {
                        (m)!!.remove("fingerprint")
                    }
                }
                if ((m)!!.containsKey("finalRules")) {
                    var fr: Any? = (m)!!.remove("finalRules")
                    if (!((m)!!.containsKey("firewall"))) (m)!!.put("firewall", fr)
                }
                var net: String = java.lang.String.valueOf((m)!!.`get`("network")).trim { it <= ' ' }.lowercase(Locale.ROOT)
                if ((net)!!.equals("xhttp") || (net)!!.equals("splithttp")) {
                    for (fmKey in arrayOf("finalmask", "finalMask")) {
                        var fm: MutableMap<String?, Any?>? = coreApiMap((m)!!.`get`(fmKey))
                        var qp: MutableMap<String?, Any?>? = if (fm == null) null else coreApiMap((fm)!!.`get`("quicParams"))
                        if (qp != null && "brutal".equals(java.lang.String.valueOf((qp)!!.`get`("congestion")).trim { it <= ' ' }, true)) {
                            (qp)!!.put("congestion", "bbr")
                        }
                    }
                }
                for (e in java.util.ArrayList((m)!!.entries)) {
                    var k: String? = java.lang.String.valueOf((e)!!.key)
                    var v: Any? = (e)!!.value
                    var vm: MutableMap<String?, Any?>? = coreApiMap(v)
                    if (vm != null && ((k)!!.equals("wsSettings") || (k)!!.equals("httpupgradeSettings") || (k)!!.equals("xhttpSettings"))) {
                        liftHostHeader(vm)
                        if ((k)!!.equals("xhttpSettings")) {
                            var extra: MutableMap<String?, Any?>? = coreApiMap((vm)!!.`get`("extra"))
                            if (extra != null) {
                                var headers: MutableMap<String?, Any?>? = coreApiMap((extra)!!.`get`("headers"))
                                if (headers != null) {
                                    var tmp: MutableMap<String?, Any?>? = java.util.LinkedHashMap<String?, Any?>()
                                    (tmp)!!.put("headers", headers)
                                    var curHost: Any? = (vm)!!.`get`("host")
                                    if (curHost != null) (tmp)!!.put("host", curHost)
                                    liftHostHeader(tmp)
                                    var newHost: Any? = (tmp)!!.`get`("host")
                                    if (newHost != null && !(java.lang.String.valueOf(newHost).trim { it <= ' ' }.isEmpty())) {
                                        (vm)!!.put("host", newHost)
                                    }
                                }
                            }
                        }
                    }
                    normalizeCurrentCoreNode(v, k)
                }
                return
            }
            if (node is MutableList<*>) {
                for (v in (node as MutableList<*>)) normalizeCurrentCoreNode(v, keyName)
            }
        }
        internal @JvmStatic fun normalizeCurrentCoreOutbounds(cfg: MutableMap<String?, Any?>?) {
            var obs: Any? = (cfg)!!.`get`("outbounds")
            if (obs !is MutableList<*>) return
            for (ob in (obs as MutableList<*>)) {
                var om: MutableMap<String?, Any?>? = coreApiMap(ob)
                if (om == null) continue
                var proto: String = java.lang.String.valueOf((om)!!.`get`("protocol")).trim { it <= ' ' }.lowercase(Locale.ROOT)
                var mux: MutableMap<String?, Any?>? = coreApiMap((om)!!.remove("mux"))
                if (mux != null && coreApiTruthy((mux)!!.`get`("enabled")) && ((proto)!!.equals("vless") || (proto)!!.equals("vmess"))) {
                    var settings: MutableMap<String?, Any?>? = coreApiMap((om)!!.`get`("settings"))
                    if (settings != null && !((settings)!!.containsKey("multiplex"))) {
                        var conc: Int = coreApiInt((mux)!!.`get`("concurrency"), 8)
                        if (conc <= 0) conc = 8
                        if (conc > 1024) conc = 1024
                        var mp: MutableMap<String?, Any?>? = java.util.LinkedHashMap<String?, Any?>()
                        (mp)!!.put("maxInnerConns", conc)
                        var xudp: Int = coreApiInt((mux)!!.`get`("xudpConcurrency"), 0)
                        if (xudp > 0) (mp)!!.put("xudpMaxInnerConns", Math.min(1024, xudp))
                        var x443: String = java.lang.String.valueOf((mux)!!.`get`("xudpProxyUDP443")).trim { it <= ' ' }.lowercase(Locale.ROOT)
                        if ((x443)!!.equals("allow") || (x443)!!.equals("skip") || (x443)!!.equals("reject")) {
                            (mp)!!.put("xudpProxyUDP443", x443)
                        } else if (!((x443)!!.isEmpty()) && !((x443)!!.equals("null"))) {
                            throw IllegalArgumentException("bad xudpProxyUDP443: " + x443)
                        }
                        (settings)!!.put("multiplex", mp)
                    }
                }
                var proxy: MutableMap<String?, Any?>? = coreApiMap((om)!!.remove("proxySettings"))
                if (proxy != null) {
                    var tag: String = java.lang.String.valueOf((proxy)!!.`get`("tag")).trim { it <= ' ' }
                    if (!((tag)!!.isEmpty()) && !((tag)!!.equals("null"))) {
                        var ss: MutableMap<String?, Any?>? = coreApiMap((om)!!.`get`("streamSettings"))
                        if (ss == null) {
                            ss = java.util.LinkedHashMap<String?, Any?>()
                            (om)!!.put("streamSettings", ss)
                        }
                        var sock: MutableMap<String?, Any?>? = coreApiMap((ss)!!.`get`("sockopt"))
                        if (sock == null) {
                            sock = java.util.LinkedHashMap<String?, Any?>()
                            (ss)!!.put("sockopt", sock)
                        }
                        var cur: Any? = (sock)!!.`get`("dialerProxy")
                        if (cur != null && !((tag)!!.equals(java.lang.String.valueOf(cur).trim { it <= ' ' }))) {
                            throw IllegalArgumentException("custom config proxySettings conflicts with streamSettings.sockopt.dialerProxy")
                        }
                        (sock)!!.put("dialerProxy", tag)
                    }
                }
            }
        }
        internal @JvmStatic fun normalizeCurrentCoreCustomConfig(cfg: MutableMap<String?, Any?>?, consent: Boolean) {
            if (consent && hasUnpinnedInsecure(cfg)) {
                throw IllegalArgumentException("allowInsecure removed in current Xray; use pinnedPeerCertSha256 (pcs) or verifyPeerCertByName (vcn)")
            }
            stripInsecureKeys(cfg)
            normalizeCurrentCoreNode(cfg, null)
            normalizeCurrentCoreOutbounds(cfg)
        }
        internal @JvmStatic fun validateCustomSockopt(node: Any?, keyName: String?) {
            if ((node is MutableMap<*, *>)) {
                var m: MutableMap<String?, Any?>? = ((node) as MutableMap<String?, Any?>?)
                if (("sockopt").equals(keyName)) {
                    // tcpNoDelay is not a current Xray sockopt field;
                    // generated configs drop it, custom configs must
                    // not pass it to the core either.
                    (m)!!.remove("tcpNoDelay")
                    var ts: Any? = (m)!!.remove("targetStrategy")
                    if (ts != null && !((m)!!.containsKey("domainStrategy"))) {
                        (m)!!.put("domainStrategy", ts)
                    }
                    var ds: Any? = (m)!!.get("domainStrategy")
                    if ((ds != null)) {
                        var dsv: String = java.lang.String.valueOf(ds).trim { it <= ' ' }
                        // Serverless templates ship legacy "ForceIP";
                        // AsIs means emit no domainStrategy at all.
                        var normalizedDs: String = try {
                            normalizedTargetStrategy(dsv)
                        } catch (e: IllegalArgumentException) {
                            throw IllegalArgumentException("custom config sockopt domainStrategy unsupported by current Xray: " + dsv)
                        }
                        if (normalizedDs.isEmpty()) {
                            (m)!!.remove("domainStrategy")
                        } else {
                            (m)!!.put("domainStrategy", normalizedDs)
                        }
                    }
                    for (sk in arrayOf("tcpUserTimeout", "tcpKeepAliveInterval", "tcpKeepAliveIdle")) {
                        var sv: Any? = (m)!!.get(sk)
                        if ((sv != null) && (!((sv is Number))
                                || (((sv as Number?))!!.toDouble() != Math.floor(((sv as Number?))!!.toDouble()))
                                || (((sv as Number?))!!.toDouble() < 0)
                                || (((sv as Number?))!!.toDouble() > 4294967295.0))) {
                            throw IllegalArgumentException("custom config sockopt bad " + sk)
                        }
                    }
                    var mptcp: Any? = (m)!!.get("tcpMptcp")
                    if ((mptcp != null) && !((mptcp is Boolean))) {
                        throw IllegalArgumentException("custom config sockopt bad tcpMptcp")
                    }
                    var he: Any? = (m)!!.get("happyEyeballs")
                    if ((he != null)) {
                        if (!((he is MutableMap<*, *>))) {
                            throw IllegalArgumentException("custom config sockopt happyEyeballs unsupported by current Xray")
                        }
                        for (heEntry in (((he as MutableMap<*, *>?))!!.entries)!!) {
                            var heKey: String? = java.lang.String.valueOf((heEntry)!!.key)
                            var heValue: Any? = (heEntry)!!.value
                            if ((("prioritizeIPv6").equals(heKey) && !((heValue is Boolean)))
                                    || (java.util.Arrays.asList("tryDelayMs", "interleave", "maxConcurrentTry").contains(heKey)
                                        && (!((heValue is Number))
                                            || (((heValue as Number?))!!.toDouble() != Math.floor(((heValue as Number?))!!.toDouble()))
                                            || (((heValue as Number?))!!.toDouble() < 0)
                                            || (((heValue as Number?))!!.toDouble() > 4294967295.0)))) {
                                throw IllegalArgumentException("custom config sockopt happyEyeballs unsupported by current Xray")
                            }
                        }
                    }
                }
                for (e in java.util.ArrayList((m)!!.entries)) {
                    validateCustomSockopt((e)!!.value, java.lang.String.valueOf((e)!!.key))
                }
                return
            }
            if (node is MutableList<*>) {
                for (v in (node as MutableList<*>)) validateCustomSockopt(v, keyName)
            }
        }
        internal @JvmStatic fun stripInsecureKeys(node: Any?) {
            if ((node is MutableMap<*, *>)) {
                var m: MutableMap<String?, Any?>? = ((node) as MutableMap<String?, Any?>?)
                var it: MutableIterator<String?>? = ((m)!!.keys)!!.iterator()
                __loop89@ while ((it)!!.hasNext()) {
                    var k: String? = (it)!!.next()
                    var lk: String? = (((k)!!.lowercase(Locale.ROOT))!!.replace("-", ""))!!.replace("_", "")
                    if (((((((lk)!!.equals("allowinsecure") || (lk)!!.equals("insecure")) || (lk)!!.equals("skipcertverify")) || (lk)!!.equals("insecureskipverify")) || (lk)!!.equals("tlsinsecure")) || (lk)!!.equals("userallowinsecure"))) {
                        (it)!!.remove()
                    }
                }
                __loop90@ for (v in ((m)!!.values)!!) {
                    stripInsecureKeys(v)
                }
            } else if ((node is MutableList<*>)) {
                __loop91@ for (v in (((node) as MutableList<Any?>?))!!) {
                    stripInsecureKeys(v)
                }
            }
        }
        /** Consent given: a valid pin still wins inside its own
             *  tlsSettings, but must not defeat consented
             *  allowInsecure on other outbounds (audit v3.02). */
        internal @JvmStatic fun stripInsecureWherePinned(node: Any?) {
            if ((node is MutableMap<*, *>)) {
                var m: MutableMap<String?, Any?>? = ((node) as MutableMap<String?, Any?>?)
                var pin: Any? = (m)!!.get("pinnedPeerCertSha256")
                if (((pin != null) && Profile.validPin(java.lang.String.valueOf(pin)))) {
                    stripInsecureKeys(m)
                    return
                }
                for (v in ((m)!!.values)!!) {
                    stripInsecureWherePinned(v)
                }
            } else if ((node is MutableList<*>)) {
                for (v in (((node) as MutableList<Any?>?))!!) {
                    stripInsecureWherePinned(v)
                }
            }
        }
        internal @JvmStatic fun build(p: Profile?, o: XrayConfig.Options?, withTun: Boolean): String? {
            var o = o
            if ((p == null)) {
                throw IllegalArgumentException("no profile")
            }
            // Every path (incl. buildSocksHop for Aether)
            // validates ports + LAN credentials: LAN share without
            // credentials must never open a no-auth LAN proxy (audit v2.24).
            o = clampOptions(o)
            // Loopback SOCKS/HTTP must never open unauthenticated,
            // even for a builder caller that set no session pair.
            ensureLoopbackCreds(o)
            // repair collisions first (v2.79)
            validatePorts(o)
            if (!((Routing.validateAll((o)!!.customRules))!!.isEmpty())) {
                throw IllegalArgumentException("routing rules route all traffic direct")
            }
            if ("custom".equals((p)!!.protocol)) {
                return buildCustom(p, o, withTun)
            }
            // User routing rules whose UNION is catch-all direct
            // (split ports, CIDR halves x tcp/udp, regexp:.* beside a
            // scoped matcher) must never reach the core, even when
            // each rule passed single-rule validation in the UI and
            // the backup decode disable has not run yet (audit v2.42).
            var useTun: Boolean = (withTun && !((o)!!.proxyOnly))
            var singleProfile: Profile? = p
            var proxychainHops: MutableList<Profile?>? = null
            var pool: MutableList<Profile?>? = effectivePool(p, o)
            if ("policygroup".equals((p)!!.protocol)) {
                // Members come from Options.pool (all stored
                // profiles when a balancer strategy is set;
                // Store.options wiring is the integrator hook
                // for the no-global-strategy case).
                var members: MutableList<Profile?> =
                    policyGroupMembers(p, (o)!!.pool)
                if (members.isEmpty()) {
                    throw IllegalArgumentException(
                        "unsupported:policy-group-empty")
                }
                o = shallowCopy(o)
                (o)!!.balancerStrategy =
                    (p)!!.policyGroupStrategy()
                (o)!!.pool = members
                pool = members
                singleProfile = members.get(0)
            }
            if ("proxychain".equals((p)!!.protocol)) {
                // Independent multi-member chain profile.
                // Members arrive resolved in Options.chainMembers
                // in stored order; the last stored member is
                // the entry/exit outbound ("proxy"), the rest
                // dial in dropLast(1).reversed() order so the
                // first stored member is the final direct hop.
                var missParam: String = ((p)!!.param(
                    "chainMembersMissing") ?: "")
                    .trim { it <= ' ' }
                if ((o)!!.chainMembersMissing
                        || (missParam.isNotEmpty()
                            && !"0".equals(missParam)
                            && !"false".equals(missParam, true))) {
                    throw IllegalArgumentException(
                        "unsupported:proxychain-member-missing")
                }
                var members: MutableList<Profile?> = ArrayList()
                for (member in ((o)!!.chainMembers
                        ?: ArrayList())) {
                    if (member == null) {
                        throw IllegalArgumentException(
                            "unsupported:proxychain-member-missing")
                    }
                    members.add(member)
                }
                // Unsupported member protocols are named
                // before the identity check, so a hysteria-v1
                // (or removed/custom) member is reported as
                // itself, not as a generic mismatch.
                for (member in members) {
                    var mp: String = ((member)!!.protocol ?: "")
                        .trim { it <= ' ' }
                        .lowercase(Locale.ROOT)
                    when {
                        Profile.isRemovedProtocol(mp) ->
                            throw IllegalArgumentException(
                                "unsupported:proxychain-member-removed")
                        "hysteria".equals(mp) ->
                            throw IllegalArgumentException(
                                "unsupported:proxychain-member-hysteria-v1")
                        mp in listOf("custom",
                                "customoutbound",
                                "policygroup", "proxychain") ->
                            throw IllegalArgumentException(
                                "unsupported:proxychain-member-" + mp)
                    }
                }
                var wantedIds: MutableList<String?> =
                    (p)!!.chainMemberIds()
                // Exact identity AND order (finding 15): an
                // empty stored list never adopts caller members,
                // and stale/wrong Options.chainMembers cannot
                // silently build a different chain.
                if (wantedIds.isEmpty() || members.map { it?.id } != wantedIds) {
                    throw IllegalArgumentException(
                        "unsupported:proxychain-member-mismatch")
                }
                if (members.size < 2) {
                    throw IllegalArgumentException(
                        "unsupported:proxychain-members")
                }
                var seenMemberIds: MutableSet<String?> = HashSet()
                var aetherMembers: Int = 0
                var hysteria1Members: Int = 0
                for (member in members) {
                    var mProto: String = ((member)!!.protocol
                        ?: "").trim { it <= ' ' }
                        .lowercase(Locale.ROOT)
                    if ((p)!!.id != null
                            && ((p)!!.id)!!.equals((member)!!.id)) {
                        throw IllegalArgumentException(
                            "unsupported:proxychain-member-self")
                    }
                    if (!seenMemberIds.add((member)!!.id)) {
                        throw IllegalArgumentException(
                            "unsupported:proxychain-duplicate")
                    }
                    when {
                        Profile.isRemovedProtocol(mProto) ->
                            throw IllegalArgumentException(
                                "unsupported:proxychain-member-removed")
                        // Hysteria v1 member rides its extra
                        // engine gateway SOCKS hop (service
                        // starts it before TUN), like Aether.
                        "hysteria".equals(mProto) ->
                            hysteria1Members++
                        mProto in listOf("custom",
                                "customoutbound",
                                "policygroup", "proxychain") ->
                            throw IllegalArgumentException(
                                "unsupported:proxychain-member-"
                                    + mProto)
                        "aether".equals(mProto) ->
                            aetherMembers++
                    }
                }
                if (aetherMembers > 1) {
                    throw IllegalArgumentException(
                        "unsupported:proxychain-aether")
                }
                if (hysteria1Members > 1) {
                    throw IllegalArgumentException(
                        "unsupported:proxychain-hysteria-v1")
                }
                // Engine dials its server directly, so it is
                // only correct as the first stored member
                // (final direct hop); elsewhere the gateway
                // hop would dial loopback via the next hop
                // while the engine bypasses the chain.
                if (hysteria1Members == 1 &&
                        !"hysteria".equals(
                            ((members.get(0))!!.protocol ?: "")
                                .trim { it <= ' ' }
                                .lowercase(Locale.ROOT))) {
                    throw IllegalArgumentException(
                        "unsupported:proxychain-hysteria-v1-position")
                }
                // Aether ENGINE member dials its server directly
                // (reaudit P1-2): only correct as first stored
                // member (final direct hop). Elsewhere (incl. the
                // exit slot) the gateway hop bypasses the hops
                // before it. Enrolled wg/masque Aether emits a
                // real outbound with dialerProxy and may sit
                // anywhere in the chain.
                for ((idxA, memberA) in members.withIndex()) {
                    if (idxA == 0) continue
                    if ("aether".equals(((memberA)!!.protocol ?: "")
                            .trim { it <= ' ' }
                            .lowercase(Locale.ROOT))
                            && needsAetherEngine(memberA)) {
                        throw IllegalArgumentException(
                            "unsupported:proxychain-aether-position")
                    }
                }
                singleProfile = members.get(members.size - 1)
                proxychainHops = ArrayList()
                var hopIdx304: Int = members.size - 2
                while (hopIdx304 >= 0) {
                    (proxychainHops)!!.add(
                        members.get(hopIdx304))
                    hopIdx304--
                }
                // A chain is a single exit, never a balancer
                // pool member set.
                o = shallowCopy(o)
                (o)!!.balancerStrategy = ""
                (o)!!.pool = ArrayList<Profile?>()
                ((o)!!.pool)!!.add(singleProfile)
                pool = (o)!!.pool
            }
            // "first" and "sticky" are single-exit modes: the selected
            // station stays the exit until it actually fails (health
            // monitor + failover), so the exit IP never rotates mid-session.
            var singleExit: Boolean = ("first".equals((o)!!.balancerStrategy) || "sticky".equals((o)!!.balancerStrategy))
            var balancer: Boolean = ((((pool)!!.size > 1) && !(((o)!!.balancerStrategy)!!.isEmpty())) && !(singleExit))
            if ((balancer && !((java.util.Arrays.asList("leastPing", "leastLoad", "roundRobin", "random"))!!.contains(((o)!!.balancerStrategy)!!)))) {
                throw IllegalArgumentException(("unknown balancer strategy: " + (o)!!.balancerStrategy))
            }
            var sb: StringBuilder? = StringBuilder()
            var lvl: String? = (if ((java.util.Arrays.asList("debug", "info", "warning", "error", "none"))!!.contains(((o)!!.logLevel)!!)) (o)!!.logLevel else "warning")
            (((sb)!!.append("{\"log\":{\"loglevel\":"))!!.append(q(lvl)))!!.append("},")
            (sb)!!.append("\"stats\":{},")
            // No artificial speed limit anywhere (Ali): policy carries no
            // rate cap. bufferSize is KiB per connection in Xray, so
            // the old 2048 meant 2MiB per connection (row 32); omit it
            // and keep the core default instead of guessing a size.
            // batch9-24: UDP idle timeout in policy
            // R3-42: level 0 has no connIdle (long idle
            // connections are not reaped at 300s); dns-out runs
            // at level 12 with connIdle 12 so idle DNS state is
            // collected. uplinkOnly/downlinkOnly 0 = no cap.
            (sb)!!.append(("\"policy\":{\"levels\":{\"0\":{\"uplinkOnly\":0,\"downlinkOnly\":0}," + "\"12\":{\"connIdle\":12,\"uplinkOnly\":0,\"downlinkOnly\":0}}," + "\"system\":{\"statsOutboundUplink\":true,\"statsOutboundDownlink\":true}},"))
            // DNS through tunnel: core DNS module, upstream routed via proxy.
            (sb)!!.append("\"dns\":{\"servers\":[")
            if (((o)!!.fakeDns && (o)!!.localDns)) {
                // R3-29: domain-scoped fakedns server (routing
                // domains, blocked excluded); no explicit pool
                // block, the core default pool applies.
                (sb)!!.append("{\"address\":\"fakedns\",\"domains\":")
                    .append(strArray(fakeDnsDomains(o))).append("},")
            }
            var firstDns: Boolean = true
            __loop92@ for (entry in ((o)!!.splitDns)!!) {
                var eq: Int = (entry)!!.lastIndexOf('=')
                if ((eq <= 0)
                        || ((entry)!!.substring(eq + 1))
                            .trim { it <= ' ' }.isEmpty()
                        || splitCsv(((entry)!!.substring(0, eq))
                            .trim { it <= ' ' })!!.isEmpty()) {
                    throw IllegalArgumentException(
                        "bad split DNS entry: " + entry)
                }
                if (!(firstDns)) {
                    (sb)!!.append(",")
                }
                firstDns = false
                (((((sb)!!.append("{\"address\":"))!!.append(q(normalizeDns(((entry)!!.substring((eq + 1)))!!.trim { it <= ' ' }, (o)!!.dnsMode))))!!.append(",\"domains\":"))!!.append(strArray(splitCsv(((entry)!!.substring(0, eq))!!.trim { it <= ' ' }))))!!.append(",\"skipFallback\":true}")
            }
            // R3-31: one scoped DNS server per custom routing
            // rule with domains: direct rules resolve via the
            // domestic/direct DNS (skipFallback + finalQuery,
            // tagged direct-dns so its upstream rides the
            // existing direct-dns routing rule), proxy/other
            // rules via the remote DNS (finalQuery); blocked
            // rules get no server. The main server below stays
            // the general fallback. Preset-Iran scoped entry
            // (scopedDnsEntry) is separate and not duplicated.
            for (rule in ((o)!!.customRules ?: ArrayList<Routing.Rule?>())) {
                if (rule == null || !(rule)!!.enabled ||
                    ((rule)!!.domains)!!.isEmpty()) continue
                val domains = normalizeDomains((rule)!!.domains)
                when ((rule)!!.action) {
                    Routing.ACTION_BLOCK -> Unit
                    Routing.ACTION_DIRECT -> {
                        if (!firstDns) (sb)!!.append(",")
                        firstDns = false
                        val addr = if ("localhost".equals((o)!!.directDns, true))
                            "localhost" else normalizeDns((o)!!.directDns, (o)!!.dnsMode)
                        (sb)!!.append("{\"address\":").append(q(addr))
                            .append(",\"domains\":").append(strArray(domains))
                            .append(",\"skipFallback\":true,\"finalQuery\":true")
                            .append(",\"tag\":\"direct-dns\"}")
                    }
                    else -> {
                        if (!firstDns) (sb)!!.append(",")
                        firstDns = false
                        (sb)!!.append("{\"address\":")
                            .append(q(normalizeDns((o)!!.dnsServer, (o)!!.dnsMode)))
                            .append(",\"domains\":").append(strArray(domains))
                            .append(",\"finalQuery\":true}")
                    }
                }
            }
            if (!(firstDns)) {
                (sb)!!.append(",")
            }
            var mainDns: String? = normalizeDns(
                (o)!!.dnsServer, (o)!!.dnsMode)
            (sb)!!.append(q(mainDns))
            // R3-28: no automatic 1.0.0.1/1.1.1.1 fallback is
            // appended behind the chosen main DNS.
            // Second DNS is DOMAIN-SCOPED, never a silent fallback for
            // every query: directDns only answers Iranian/direct domains
            // and localDns only local names. As a plain second list entry
            // either would receive (and leak) arbitrary tunnel DNS.
            var direct: String? = scopedDnsEntry(o)
            if (!((direct)!!.isEmpty())) {
                ((sb)!!.append(","))!!.append(direct)
            }
            var local: String? = localDnsEntry(o)
            if (!((local)!!.isEmpty())) {
                ((sb)!!.append(","))!!.append(local)
            }
            (sb)!!.append("],")
            ((((((sb)!!.append("\"queryStrategy\":\""))!!.append((if (!((o)!!.ipv6)) "UseIPv4" else if ((o)!!.preferIpv6) "UseIPv6" else "UseIP") /* batch9-16: ipv6 off wins over prefer */))!!.append("\",\"enableParallelQuery\":"))!!.append((o)!!.dnsParallel))!!.append(",\"serveStale\":"))!!.append((o)!!.dnsServeStale)
            // R3-29: a domain-matched scoped server is final.
            (sb)!!.append(",\"disableFallbackIfMatch\":true")
            run {
                // Validate stored pairs at emission (audit v2.45):
                // invalid IPs/hosts from old prefs/backup are dropped
                // and no empty "hosts":{} is emitted.
                var hostsSb: StringBuilder? = StringBuilder()
                var seenHosts: MutableSet<String?>? = java.util.HashSet<String?>()
                __loop93@ for (pair in (java.util.regex.Pattern.compile(",").split(((o)!!.dnsHosts)!!))!!) {
                    if (((pair)!!.trim { it <= ' ' }).isEmpty()) {
                        continue@__loop93
                    }
                    var eq: Int = (pair)!!.indexOf('=')
                    if ((eq <= 0)) {
                        throw IllegalArgumentException(
                            "bad DNS hosts entry: " + pair)
                    }
                    var host: String = (((pair)!!.substring(0, eq))!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT)
                    var ip: String = ((pair)!!.substring((eq + 1)))!!.trim { it <= ' ' }
                    if ((!((host)!!.matches(Regex("[a-z0-9._-]+")))
                            || !(Routing.isIpLiteral(ip)))) {
                        throw IllegalArgumentException(
                            "bad DNS hosts entry: " + pair)
                    }
                    if (!((seenHosts)!!.add(host))) {
                        continue@__loop93
                    }
                    if (((hostsSb)!!.length > 0)) {
                        (hostsSb)!!.append(",")
                    }
                    (((hostsSb)!!.append(q(host)))!!.append(":"))!!.append(q(ip))
                }
                // R3-36: with outboundResolveMethod="1", resolve
                // each outbound server domain (main, pool, chain
                // profile, chain members) into dns.hosts before
                // start; user hosts entries win, IP literals are
                // skipped, and a failed resolve never kills the
                // profile. SNI/REALITY serverName is untouched.
                if ("1".equals(((o)!!.outboundResolveMethod ?: "").trim { it <= ' ' })) {
                    var resolveProfiles: MutableList<Profile?> = ArrayList<Profile?>()
                    resolveProfiles.add(p)
                    resolveProfiles.addAll(((o)!!.pool ?: ArrayList<Profile?>()))
                    if ((o)!!.chainProfile != null) {
                        resolveProfiles.add((o)!!.chainProfile)
                    }
                    resolveProfiles.addAll(((o)!!.chainMembers ?: ArrayList<Profile?>()))
                    for (rp in resolveProfiles) {
                        if (rp == null) continue
                        var host: String = ((rp)!!.address ?: "")
                            .trim { it <= ' ' }.lowercase(Locale.ROOT)
                        if ((host)!!.startsWith("[") && (host)!!.endsWith("]")) {
                            host = (host)!!.substring(1, (host)!!.length - 1)
                        }
                        if ((host)!!.isEmpty() || Routing.isIpLiteral(host)
                                || !((host)!!.matches(Regex("[a-z0-9._-]+")))
                                || (seenHosts)!!.contains(host)) {
                            continue
                        }
                        try {
                            val ips = java.net.InetAddress.getAllByName(host)
                                .map { it.hostAddress }
                                .filter { it != null && Routing.isIpLiteral(it) }
                                .distinct()
                            if (ips.isNotEmpty()) {
                                (seenHosts)!!.add(host)
                                if (((hostsSb)!!.length > 0)) {
                                    (hostsSb)!!.append(",")
                                }
                                ((hostsSb)!!.append(q(host)))!!.append(":")
                                if (ips.size == 1) {
                                    (hostsSb)!!.append(q(ips.get(0)))
                                } else {
                                    (hostsSb)!!.append(strArray(
                                        ArrayList<String?>(ips)))
                                }
                            }
                        } catch (e: Exception) {
                            // Resolve failure keeps the profile.
                        }
                    }
                }
                if (((hostsSb)!!.length > 0)) {
                    (((sb)!!.append(",\"hosts\":{"))!!.append(hostsSb))!!.append("}")
                }
            }
            (sb)!!.append(",\"tag\":\"dns-in\"},")
            // R3-29: no explicit fakedns pool block; the core
            // default pool (198.18.0.0/15 + fc00::/18) applies.
            // batch2-26: leastLoad balancer is fed by burstObservatory only;
            // selecting the strategy must emit it regardless of the
            // separate observatoryType setting, else the balancer
            // gets plain observatory data it cannot use.
            if ((balancer && "leastLoad".equals((o)!!.balancerStrategy))) {
                // burstObservatory with the video leastLoad details:
                // interval 5m, HEAD, sampling 2, timeout 30s.
                (((((((((((sb)!!.append("\"burstObservatory\":{\"subjectSelector\":[\"proxy-\"],\"pingConfig\":{\"destination\":"))!!.append(q((o)!!.probeUrl)))!!.append(",\"httpMethod\":"))!!.append(q((o)!!.leastLoadMethod)))!!.append(",\"interval\":\""))!!.append((o)!!.leastLoadIntervalSec))!!.append("s\",\"sampling\":"))!!.append((o)!!.leastLoadSampling))!!.append(",\"timeout\":\""))!!.append((o)!!.leastLoadTimeoutSec))!!.append("s\"}},")
            } else if (balancer
                    && "leastPing".equals((o)!!.balancerStrategy)) {
                (((((sb)!!.append("\"observatory\":{\"subjectSelector\":[\"proxy-\"],\"probeUrl\":"))!!.append(q((o)!!.probeUrl)))!!.append(",\"probeInterval\":\""))!!.append(Math.max(5, (o)!!.observatoryIntervalSec)))!!.append("s\",\"enableConcurrency\":true},")
            }
            // Inbounds
            var inboundTags: MutableList<String?>? = ArrayList<String?>()
            (sb)!!.append("\"inbounds\":[")
            var firstIn: Boolean = true
            if ((useTun && !((o)!!.hevTun))) {
                // FakeDNS answers are unusable without the fakedns
                // destOverride mapping (and sniffing): apps got
                // 198.18.x.x, connections failed, probe still claimed
                // Connected (audit v2.29).
                ((((((sb)!!.append("{\"tag\":\"tun-in\",\"protocol\":\"tun\",\"settings\":{\"name\":\"icyng\",\"mtu\":"))!!.append((o)!!.mtu))!!.append("},"))!!.append("\"sniffing\":"))!!.append(sniffingJson(o)))!!.append("}")
                (inboundTags)!!.add("tun-in")
                firstIn = false
            }
            if (!((o)!!.noInbounds)) {
                // Internal loopback SOCKS always: the service probes
                // through it before claiming Connected, so removing it
                // (localProxy=false) made every connect fail (audit
                // v2.23). localProxy=false now only drops the HTTP
                // inbound; SOCKS stays loopback-only.
                if (!(firstIn)) {
                    (sb)!!.append(",")
                }
                (sb)!!.append(socksInbound("socks-in", "127.0.0.1", (o)!!.socksPort, o, false))
                (inboundTags)!!.add("socks-in")
                firstIn = false
                if ((o)!!.httpProxyVpn) {
                    // Separate unauthenticated loopback inbound for
                    // VpnService ProxyInfo (no credentials possible);
                    // only when httpProxyVpn, never LAN. Authenticated
                    // http-in is not weakened/duplicated on same port.
                    ((sb)!!.append(","))!!.append(httpInbound("http-vpn", "127.0.0.1", (o)!!.httpPort, o, false, true))
                    (inboundTags)!!.add("http-vpn")
                } else if ((o)!!.localProxy) {
                    ((sb)!!.append(","))!!.append(httpInbound("http-in", "127.0.0.1", (o)!!.httpPort, o, false, false))
                    (inboundTags)!!.add("http-in")
                }
            }
            if (((o)!!.lanShare && !((o)!!.noInbounds))) {
                if (!(firstIn)) {
                    (sb)!!.append(",")
                }
                (sb)!!.append(socksInbound("socks-lan", "0.0.0.0", (o)!!.lanSocksPort, o, true))
                (inboundTags)!!.add("socks-lan")
                ((sb)!!.append(","))!!.append(httpInbound("http-lan", "0.0.0.0", (o)!!.lanHttpPort, o, true, false))
                (inboundTags)!!.add("http-lan")
                firstIn = false
            }
            (sb)!!.append("],")
            // Outbounds
            (sb)!!.append("\"outbounds\":[")
            // Imported detour chain (row 36) applies when the user did not
            // pick an explicit first hop; explicit chain wins.
            // Detour applies in balancer mode too: every pool member
            // dials through the same hop instead of silently dialing
            // direct (audit v2.30).
            // Full multi-hop chain (v3.04 audit): the main
            // outbound dials chain, chain dials chain-2, ... .
            // An explicit chainProfile follows the profile's own
            // detour hops (exit -> detour -> engine hop).
            var chainHops: MutableList<Profile?>? = ArrayList<Profile?>()
            (chainHops)!!.addAll(((p)!!.detourChainProfiles())!!)
            if (proxychainHops != null) {
                // Exit member's own detour dials first, then
                // each chain hop followed by its detours, in
                // dropLast(1).reversed() dial order.
                (chainHops)!!.addAll(
                    ((singleProfile)!!.detourChainProfiles())!!)
                for (hop in proxychainHops) {
                    (chainHops)!!.add(hop)
                    (chainHops)!!.addAll(
                        ((hop)!!.detourChainProfiles())!!)
                }
            }
            if ((o)!!.chainProfile != null) {
                (chainHops)!!.add((o)!!.chainProfile)
                (chainHops)!!.addAll((((o)!!.chainProfile)!!.detourChainProfiles())!!)
            }
            if ((chainHops)!!.size > 8) {
                throw IllegalArgumentException(
                    if (proxychainHops != null)
                        "unsupported:proxychain-depth"
                    else "unsupported:detour depth>8")
            }
            var dialerTag: String? = (if (!(chainHops)!!.isEmpty()) "chain" else "")
            if (balancer) {
                var i____loop94: Int = 0
                __loop94@ while ((i____loop94 < (pool)!!.size)) {
                    if ((i____loop94 > 0)) {
                        (sb)!!.append(",")
                    }
                    (sb)!!.append(outbound((pool)!!.`get`(i____loop94), ("proxy-" + i____loop94), dialerTag, o))
                    i____loop94++
                }
            } else if (proxychainHops != null) {
                // An Aether exit member becomes its live
                // engine SOCKS hop dialing through the chain;
                // other members emit their plain outbound.
                (sb)!!.append(chainHopOutbound(singleProfile,
                    "proxy", dialerTag, o, false))
            } else {
                (sb)!!.append(outbound(singleProfile, "proxy", dialerTag, o))
            }
            run {
                var hopIdx: Int = 0
                for (hop in (chainHops)!!) {
                    hopIdx++
                    var hopTag: String? = if (hopIdx == 1) "chain" else "chain-" + hopIdx
                    var nextTag: String? = if (hopIdx < (chainHops)!!.size) "chain-" + (hopIdx + 1) else ""
                    ((sb)!!.append(","))!!.append(chainHopOutbound(hop, hopTag, nextTag, o))
                }
            }
            run {
                var echProfiles: MutableList<Profile?> = ArrayList()
                if (balancer) {
                    echProfiles.addAll((pool)!!)
                } else {
                    echProfiles.add(singleProfile)
                }
                echProfiles.addAll(chainHops)
                for (echJson in echOutboundJsons(echProfiles)) {
                    ((sb)!!.append(",")).append(echJson)
                }
            }
            (sb)!!.append(",{\"tag\":\"direct\",\"protocol\":\"direct\",\"settings\":{},\"streamSettings\":{\"sockopt\":{\"domainStrategy\":\"UseIP\"}}}")
            (sb)!!.append(",{\"tag\":\"block\",\"protocol\":\"direct\",\"settings\":{\"firewall\":[{\"action\":\"block\"}]}}")
            // Non-A/AAAA queries are blocked (return REFUSED),
            // never sent direct outside the tunnel (P2-22).
            (sb)!!.append(",{\"tag\":\"dns-out\",\"protocol\":\"dns\",\"settings\":{\"userLevel\":12," +
                "\"rules\":[{\"action\":\"hijack\",\"qType\":\"1,28\"}," +
                "{\"action\":\"return\",\"rCode\":5}]}}")
            (sb)!!.append("],")
            // Routing
            var dstrat: String? = (if ((java.util.Arrays.asList("AsIs", "IPIfNonMatch", "IPOnDemand"))!!.contains(((o)!!.domainStrategy)!!)) (o)!!.domainStrategy else "AsIs") // R3-25
            (((sb)!!.append("\"routing\":{\"domainStrategy\":"))!!.append(q(dstrat)))!!.append(",\"rules\":[")
            var rules: MutableList<String?>? = ArrayList<String?>()
            (rules)!!.add((((("{\"type\":\"field\",\"inboundTag\":" + strArray(inboundTags)) + ",\"port\":\"53\",\"outboundTag\":\"") + ((if ((o)!!.dnsInsideTunnel) "dns-out" else "direct"))) + "\"}"))
            // Upstream DNS queries from the dns module must ride the
            // tunnel, never a later custom/preset direct rule (audit
            // v2.26). Scoped direct/local DNS entries are chosen by the
            // dns module itself; their upstream still goes via proxy
            // unless the user turned dns-inside-tunnel off.
            // v2.92 audit: scoped direct/local DNS upstream goes
            // direct, not through the proxy exit.
            if (!((scopedDnsEntry(o))!!.isEmpty())) {
                (rules)!!.add("{\"type\":\"field\",\"inboundTag\":[\"direct-dns\"],\"outboundTag\":\"direct\"}")
            }
            if (!((localDnsEntry(o))!!.isEmpty())) {
                (rules)!!.add("{\"type\":\"field\",\"inboundTag\":[\"local-dns\"],\"outboundTag\":\"direct\"}")
            }
            if ((o)!!.dnsInsideTunnel) {
                (rules)!!.add((if (balancer) "{\"type\":\"field\",\"inboundTag\":[\"dns-in\"],\"balancerTag\":\"pool\"}" else "{\"type\":\"field\",\"inboundTag\":[\"dns-in\"],\"outboundTag\":\"proxy\"}"))
            } else {
                // DNS outside tunnel (v2.78): the DNS module upstream
                // goes direct too, not via proxy/custom block.
                (rules)!!.add("{\"type\":\"field\",\"inboundTag\":[\"dns-in\"],\"outboundTag\":\"direct\"}")
            }
            // Non-DNS UDP block only when the user turned SOCKS
            // UDP off (vc32800): the engine gateway relays UDP
            // ASSOCIATE and Hev dials UDP through socks-in, so
            // UDP-capable paths keep socksUdp=true and no rule.
            // DNS/53 already matched above.
            if (!((o)!!.socksUdp)) {
                (rules)!!.add((("{\"type\":\"field\",\"inboundTag\":" + strArray(inboundTags)) + ",\"network\":\"udp\",\"outboundTag\":\"block\"}"))
            }
            // LAN guests and local apps on the loopback/LAN proxy
            // inbounds must never reach the home LAN through the
            // phone (SSRF to router/NAS, audit v2.32). TUN traffic
            // keeps the user's LAN-direct choice.
            var proxyInbounds: MutableList<String?>? = ArrayList<String?>()
            __loop95@ for (t in (inboundTags)!!) {
                if (!("tun-in".equals(t))) {
                    (proxyInbounds)!!.add(t)
                }
            }
            if (!((proxyInbounds)!!.isEmpty())) {
                (rules)!!.add(((("{\"type\":\"field\",\"inboundTag\":" + strArray(proxyInbounds)) + ",\"ip\":[\"geoip:private\"],\"domainStrategy\":\"IPIfNonMatch\",") + "\"outboundTag\":\"block\"}"))
            }
            // Stale FakeDNS pool IPs must never fall into LAN-direct
            // via geoip:private (v2.77): proxy them before any
            // custom/preset direct rule.
            // QUIC block first (v2.81): FakeDNS pool rule matched
            // udp/443 to 198.18.x.x before block, defeating it when
            // sniffing could not recover the domain.
            if ((o)!!.blockQuic) {
                (rules)!!.add(ruleJson(Routing.presetBlockQuic(), balancer))
            }
            if ((o)!!.fakeDns) {
                // R3-29: both FakeDNS pool families ride the
                // proxy, before custom/preset direct rules.
                (rules)!!.add((if (balancer)
                    "{\"type\":\"field\",\"ip\":[\"198.18.0.0/15\",\"fc00::/18\"],\"balancerTag\":\"pool\"}"
                    else
                    "{\"type\":\"field\",\"ip\":[\"198.18.0.0/15\",\"fc00::/18\"],\"outboundTag\":\"proxy\"}"))
            }
            // Adult/ads block before user custom rules: a custom
            // direct/proxy rule must not bypass the block (v2.63).
            if ((o)!!.blockAdult) {
                (rules)!!.add(ruleJson(Routing.presetAdultBlock(), balancer))
            }
            if ((o)!!.blockAds) {
                (rules)!!.add(ruleJson(Routing.presetAdsBlock(), balancer))
            }
            if (((o)!!.customRules != null)) {
                __loop96@ for (r in ((o)!!.customRules)!!) {
                    if (((r)!!.enabled && !((r)!!.isEmpty()))) {
                        // Direct custom rules are for the phone's TUN
                        // traffic; unscoped they also sent LAN/loopback
                        // proxy clients direct, bypassing the tunnel
                        // (audit v2.35). Proxy-only mode has no TUN
                        // inbound, so keep them unscoped there.
                        var directRule: Boolean = (Routing.ACTION_DIRECT)!!.equals((r)!!.action)
                        // batch2-20: custom rules cover LAN/loopback
                        // inbounds too (proxy/block unscoped); direct
                        // rules stay TUN/loopback-scoped (audit v2.35).
                        // Proxy-only (v2.81): direct rules scope to
                        // loopback inbounds only, never LAN guests.
                        var scopedRule: String? = if (directRule && !((r)!!.appliesToAllApps)) ruleJson(r, balancer, (if (useTun) java.util.Arrays.asList((if ((o)!!.hevTun) "socks-in" else "tun-in")) else java.util.Arrays.asList("socks-in", "http-in", "http-vpn")), (o)!!.processUidResolver) else ruleJson(r, balancer, inboundTags, (o)!!.processUidResolver)
                        if (scopedRule != null) (rules)!!.add(scopedRule)
                    }
                }
            }
            // Preset direct rules are for the phone's own TUN
            // traffic only; LAN/loopback proxy clients ride the
            // proxy (audit v2.32).
            // batch12-10: presets scope to loopback inbounds
            // in proxy-only mode (no tun-in there).
            if ((o)!!.iranBypass) {
                __loop97@ for (r in (Routing.presetIranDirectRules())!!) {
                    (rules)!!.add(ruleJson(r, balancer, (if (useTun) java.util.Arrays.asList((if ((o)!!.hevTun) "socks-in" else "tun-in")) else java.util.Arrays.asList("socks-in", "http-in", "http-vpn"))))
                }
            }
            if ((o)!!.lanBypass) {
                (rules)!!.add(ruleJson(Routing.presetLanDirect(), balancer, (if (useTun) java.util.Arrays.asList((if ((o)!!.hevTun) "socks-in" else "tun-in")) else java.util.Arrays.asList("socks-in", "http-in", "http-vpn"))))
            }
            var finalRule: String? = (if (balancer) (("{\"type\":\"field\",\"inboundTag\":" + strArray(inboundTags)) + ",\"balancerTag\":\"pool\"}") else (("{\"type\":\"field\",\"inboundTag\":" + strArray(inboundTags)) + ",\"outboundTag\":\"proxy\"}"))
            (rules)!!.add(finalRule)
            (sb)!!.append(joinCsv(",", rules))
            (sb)!!.append("]")
            if (balancer) {
                (((((sb)!!.append(",\"balancers\":[{\"tag\":\"pool\",\"selector\":[\"proxy-\"],"))!!.append("\"strategy\":{\"type\":"))!!.append(q((o)!!.balancerStrategy)))!!.append("}"))
                if ("leastPing".equals((o)!!.balancerStrategy)
                        || "leastLoad".equals((o)!!.balancerStrategy)) {
                    (sb)!!.append(",\"fallbackTag\":\"proxy-0\"")
                }
                (sb)!!.append("}]")
            }
            (sb)!!.append("}}")
            return (sb)!!.toString()
        }
        /** Policy-group members from candidates: connectable
         *  dialable profiles only (no group/custom/aether/
         *  hysteria-v1), subscription + regex filter honored,
         *  fallback (id or name) first, rest by ping, cap 50. */
        @JvmStatic fun policyGroupMembers(group: Profile?,
                candidates: MutableList<Profile?>?):
                MutableList<Profile?> {
            var out: MutableList<Profile?> = ArrayList()
            if (group == null || candidates == null) return out
            var subId: String = ((group)!!.param(
                "policyGroupSubscriptionId") ?: "").trim { it <= ' ' }
            if ("self".equals(subId)) {
                subId = ((group)!!.subscriptionId ?: "")
                    .trim { it <= ' ' }
                // Unresolved self (findings 16/36/37): empty
                // group subscriptionId is explicit empty pool,
                // never "no subscription filter" over all.
                if (subId.isEmpty()) return out
            }
            var filt: String = ((group)!!.param(
                "policyGroupFilter") ?: "").trim { it <= ' ' }
            var pattern: java.util.regex.Pattern? = null
            if (filt.isNotEmpty()) {
                pattern = try {
                    java.util.regex.Pattern.compile(filt)
                } catch (e: Exception) {
                    throw IllegalArgumentException(
                        "unsupported:policy-group-filter")
                }
            }
            var seen: MutableSet<String?> = HashSet()
            for (cand in candidates) {
                if (cand == null) continue
                var proto: String = ((cand)!!.protocol ?: "")
                    .trim { it <= ' ' }.lowercase(Locale.ROOT)
                if (proto in listOf("policygroup", "proxychain",
                        "custom", "customoutbound",
                        "hysteria")
                        || Profile.isRemovedProtocol(proto)) {
                    continue
                }
                if (!((cand)!!.isConnectable())) continue
                if (needsAetherEngine(cand)) continue
                if (!(((cand)!!.param("detour_protocol") ?: "")
                        .trim { it <= ' ' }.isEmpty())) continue
                if (subId.isNotEmpty() && !subId.equals(
                        ((cand)!!.subscriptionId ?: "")
                            .trim { it <= ' ' })) continue
                if (pattern != null && !pattern.matcher(
                        (cand)!!.name ?: "").find()) continue
                if (!seen.add((cand)!!.id)) continue
                if ("aether".equals(proto)) {
                    var aetherKey: String = "aether:" +
                        ((cand)!!.param("protocol")) + "|" +
                        ((cand)!!.address) + "|" + ((cand)!!.port) +
                        "|" + ((cand)!!.paramAny("privateKey",
                            "secretKey")) + "|" +
                        ((cand)!!.param("publicKey")) + "|" +
                        ((cand)!!.paramAny("address",
                            "warpAddress"))
                    if (!seen.add(aetherKey)) continue
                }
                out.add(cand)
            }
            var fallback: String = ((group)!!.paramAny(
                "policyGroupFallbackTag", "policyGroupFallback") ?: "")
                .trim { it <= ' ' }
            if ("leastPing".equals((group)!!.policyGroupStrategy())) {
                out.sortWith(Comparator.comparingLong({ cand ->
                    if (((cand)!!.pingMs < 0)) java.lang.Long.MAX_VALUE
                    else (cand)!!.pingMs
                }))
            }
            if (fallback.isNotEmpty()) {
                var idx: Int = out.indexOfFirst {
                    fallback.equals((it)!!.id)
                        || fallback.equals((it)!!.name)
                }
                // Finding 36: a stated fallback that is absent
                // or filtered out is explicit, never silently
                // ignored.
                if (idx < 0) {
                    throw IllegalArgumentException(
                        "unsupported:policy-group-fallback-missing")
                }
                if (idx > 0) {
                    var fb: Profile? = out.removeAt(idx)
                    out.add(0, fb)
                }
            }
            if (out.size > 50) {
                return ArrayList(out.subList(0, 50))
            }
            return out
        }
        /** Deterministic ECH outbound tag for a raw JSON. */
        internal @JvmStatic fun echOutboundTag(raw: String?):
                String {
            return "ech-" + (Profile.sha256Hex(
                (raw ?: "").trim { it <= ' ' }) ?: "")
                .substring(0, 8)
        }
        /** Raw-outbound sockopt/dialer guard (finding 14). */
        internal @JvmStatic fun rejectRawOutboundSockopt(
                node: Any?) {
            if (node is MutableMap<*, *>) {
                var m = node as MutableMap<String?, Any?>
                for (e in ArrayList(m.entries)) {
                    var k = java.lang.String.valueOf(e.key)
                    if ("proxySettings".equals(k, true) ||
                            "echSockopt".equals(k, true) ||
                            "dialerProxy".equals(k, true)) {
                        throw IllegalArgumentException(
                            "custom outbound " + k +
                                " unsupported")
                    }
                    if ("sockopt".equals(k, true) &&
                            e.value is MutableMap<*, *>) {
                        var so = e.value as MutableMap<String?, Any?>
                        for (bad in listOf("mark", "interface",
                                "tproxy", "dialerProxy")) {
                            if (so.keys.any {
                                    bad.equals(it, true) }) {
                                throw IllegalArgumentException(
                                    "custom outbound sockopt " +
                                        bad + " unsupported")
                            }
                        }
                    }
                    rejectRawOutboundSockopt(e.value)
                }
            } else if (node is MutableList<*>) {
                for (v in node) rejectRawOutboundSockopt(v)
            }
        }
        /** Validated raw outbound JSON with forced tag and
         *  insecure-consent policy applied. */
        internal @JvmStatic fun rawOutboundJson(p: Profile?,
                raw: String?, tag: String?,
                dialerTag: String?): String {
            var m: MutableMap<String?, Any?> =
                Profile.validatedOutboundJson(raw)
            rejectCaseVariantKeys(m)
            stripVerifyCertificates(m)
            // Same guards as full custom config (finding 14):
            // sockopt mark/interface/tproxy, dangling
            // dialerProxy and private/loopback/LAN endpoints
            // are rejected on every raw outbound too.
            validateCustomSockopt(m, null)
            rejectRawOutboundSockopt(m)
            var wrap14: MutableMap<String?, Any?> = LinkedHashMap()
            wrap14.put("outbounds", arrayListOf<Any?>(m))
            rejectPrivateCustomOutbounds(wrap14)
            // allowInsecure is never emitted (removed in
            // current Xray); consented profiles carry a
            // pinnedPeerCertSha256 instead, which stays.
            stripInsecureKeys(m)
            (m)!!.put("tag", tag)
            (m)!!.put("protocol", canonicalCustomProtocol(
                (m)!!.get("protocol")))
            if (dialerTag != null
                    && dialerTag.trim { it <= ' ' }.isNotEmpty()) {
                var ss: Any? = (m)!!.get("streamSettings")
                var ssMap: MutableMap<String?, Any?> =
                    if (ss is MutableMap<*, *>)
                        ss as MutableMap<String?, Any?>
                        else LinkedHashMap()
                var sock: Any? = ssMap.get("sockopt")
                var sockMap: MutableMap<String?, Any?> =
                    if (sock is MutableMap<*, *>)
                        sock as MutableMap<String?, Any?>
                        else LinkedHashMap()
                var existing: String = MiniJson.str(sockMap,
                    "dialerProxy", "") ?: ""
                if (existing.isNotEmpty()
                        && !existing.equals(dialerTag)) {
                    throw IllegalArgumentException(
                        "custom outbound dialerProxy conflicts "
                            + "with chain hop")
                }
                sockMap.put("dialerProxy", dialerTag)
                ssMap.put("sockopt", sockMap)
                (m)!!.put("streamSettings", ssMap)
            }
            return MiniJson.stringify(m) ?: ""
        }
        /** Distinct ECH outbounds for the given profiles,
         *  as tagged outbound JSON strings. */
        internal @JvmStatic fun echOutboundJsons(
                profiles: MutableList<Profile?>?):
                MutableList<String?> {
            var out: MutableList<String?> = ArrayList()
            var seen: MutableSet<String?> = HashSet()
            for (p in (profiles ?: ArrayList())) {
                if (p == null) continue
                var raw: String = ((p)!!.param("echOutbound") ?: "")
                    .trim { it <= ' ' }
                if (raw.isEmpty()) continue
                var err: String = (p)!!.echOutboundError()
                if (!err.isEmpty()) {
                    throw IllegalArgumentException(
                        "unsupported:" + err)
                }
                if (!seen.add(raw)) continue
                out.add(rawOutboundJson(p, raw,
                    echOutboundTag(raw), ""))
            }
            return out
        }
        /** Policy-group pool (main first as fallback, then by ping). */
        internal @JvmStatic fun effectivePool(main: Profile?, o: XrayConfig.Options?): MutableList<Profile?>? {
            var pool: MutableList<Profile?>? = ArrayList<Profile?>()
            if (((o)!!.pool != null)) {
                __loop98@ for (p in ((o)!!.pool)!!) {
                    // Custom full configs cannot be a pool outbound;
                    // one MITM/Serverless in the list must not break
                    // connecting the main profile (audit v2.30).
                    if (((((((p != null) && (p)!!.isConnectable()) && !(needsEngine(p))) && !(Profile.isRemovedProtocol((p)!!.protocol))) && !("custom".equals((p)!!.protocol)) && !("proxychain".equals((p)!!.protocol)) && !("policygroup".equals((p)!!.protocol))) && (((p == main) || ((p)!!.`param`("detour_protocol"))!!.isEmpty())))) {
                        // A pool member's own detour cannot be dialed
                        // (one shared chain hop); including it would
                        // silently dial it direct (audit v2.35).
                        (pool)!!.add(p)
                    }
                }
            }
            if (((((pool)!!.isEmpty() || ((o)!!.balancerStrategy)!!.isEmpty()) || "first".equals((o)!!.balancerStrategy)) || "sticky".equals((o)!!.balancerStrategy))) {
                pool = ArrayList<Profile?>()
                (pool)!!.add(main)
                return pool
            }
            // Dedupe by id, main first (fallback), then by ping.
            var uniq: MutableList<Profile?>? = ArrayList<Profile?>()
            var seen: MutableSet<String?>? = HashSet<String?>()
            (uniq)!!.add(main)
            (seen)!!.add((main)!!.id)
            var rest: MutableList<Profile?>? = ArrayList<Profile?>()
            __loop99@ for (p in (pool)!!) {
                if ((seen)!!.add((p)!!.id)) {
                    (rest)!!.add(p)
                }
            }
            (rest)!!.sortWith(Comparator.comparingLong({ p -> (if (((p)!!.pingMs < 0)) java.lang.Long.MAX_VALUE else (p)!!.pingMs) }))
            // Cap the pool: 2000 observatory probes would drain
            // battery/data and bloat the config (v2.35).
            (uniq)!!.addAll(((rest)!!.subList(0, Math.min((rest)!!.size, 49)))!!)
            return uniq
        }
        internal @JvmStatic fun ruleJson(r: Routing.Rule?, balancer: Boolean): String? {
            return ruleJson(r, balancer, ((null) as String?))
        }
        internal @JvmStatic fun ruleJson(r: Routing.Rule?, balancer: Boolean, inboundTag: String?): String? {
            return ruleJson(r, balancer, (if ((inboundTag == null)) null else java.util.Collections.singletonList(inboundTag)))
        }
        internal @JvmStatic fun ruleJson(r: Routing.Rule?, balancer: Boolean, inboundTags: MutableList<String?>?,
                processUidResolver: ((String) -> Int?)? = null): String? {
            var processValues: MutableList<String?>? =
                processRuleValues((r)!!.processes, processUidResolver)
            if (processValues == null) return null
            var sb: StringBuilder? = StringBuilder("{\"type\":\"field\"")
            if (((inboundTags != null) && !((inboundTags)!!.isEmpty()))) {
                ((sb)!!.append(",\"inboundTag\":"))!!.append(strArray(inboundTags))
            }
            if (!(((r)!!.domains)!!.isEmpty())) {
                ((sb)!!.append(",\"domain\":"))!!.append(strArray(normalizeDomains((r)!!.domains)))
            }
            if (!(((r)!!.ips)!!.isEmpty())) {
                ((sb)!!.append(",\"ip\":"))!!.append(strArray((r)!!.ips))
                // geoip rules must match domain destinations too: with
                // routing domainStrategy AsIs a domain is never resolved,
                // so geoip:ir would only match literal IPs. Per-rule
                // IPIfNonMatch resolves only for this rule.
                __loop100@ for (ip in ((r)!!.ips)!!) {
                    if ((ip)!!.startsWith("geoip:")) {
                        (sb)!!.append(",\"domainStrategy\":\"IPIfNonMatch\"")
                        break@__loop100
                    }
                }
            }
            if (!(((r)!!.ports)!!.isEmpty())) {
                ((sb)!!.append(",\"port\":"))!!.append(q((r)!!.ports))
            }
            if (!(((r)!!.network)!!.isEmpty())) {
                ((sb)!!.append(",\"network\":"))!!.append(q((r)!!.network))
            }
            if (!(processValues.isEmpty())) {
                ((sb)!!.append(",\"process\":")).append(
                    strArray(processValues))
            }
            if (!(((r)!!.protocols)!!.isEmpty())) {
                ((sb)!!.append(",\"protocol\":")).append(
                    strArray((r)!!.protocols))
            }
            if ((Routing.ACTION_PROXY)!!.equals((r)!!.action)) {
                if (balancer) {
                    (sb)!!.append(",\"balancerTag\":\"pool\"")
                } else {
                    (sb)!!.append(",\"outboundTag\":\"proxy\"")
                }
            } else {
                ((sb)!!.append(",\"outboundTag\":"))!!.append(q((r)!!.action))
            }
            return ((sb)!!.append("}"))!!.toString()
        }
        internal @JvmStatic fun normalizeDomains(domains: MutableList<String?>?): MutableList<String?>? {
            var `out`: MutableList<String?>? = ArrayList<String?>()
            __loop101@ for (d in (domains)!!) {
                var m: String = (d)!!.trim { it <= ' ' }
                if ((((((m)!!.startsWith("geosite:") || (m)!!.startsWith("full:")) || (m)!!.startsWith("keyword:")) || (m)!!.startsWith("domain:")) || (m)!!.startsWith("regexp:"))) {
                    (`out`)!!.add(m)
                } else {
                    (`out`)!!.add(("domain:" + m))
                }
            }
            return `out`
        }
        /** R3-29: routing domains for the fakedns server:
             *  enabled custom rules plus the Iran-direct preset
             *  when iranBypass is on, blocked rules excluded,
             *  normalized and de-duplicated. */
        internal @JvmStatic fun fakeDnsDomains(o: XrayConfig.Options?): MutableList<String?>? {
            val out = mutableListOf<String?>()
            fun addRule(r: Routing.Rule?) {
                if (r == null || !(r)!!.enabled) return
                if (Routing.ACTION_BLOCK.equals((r)!!.action)) return
                for (d in ((r)!!.domains)!!) {
                    if (d == null || (d)!!.trim { it <= ' ' }.isEmpty()) continue
                    val nd = normalizeDomains(mutableListOf(d))!!.get(0)
                    if (!out.contains(nd)) out.add(nd)
                }
            }
            for (r in ((o)!!.customRules ?: ArrayList())) addRule(r)
            if ((o)!!.iranBypass) for (r in (Routing.presetIranDirectRules())!!) addRule(r)
            return out
        }
        /** R3-30: shared sniffing block for tun/socks/http.
             *  destOverride carries http/tls/quic only when
             *  sniffing or a domain block toggle is on, plus
             *  "fakedns" first when fakeDns is on; routeOnly is
             *  the user's setting even with fakeDns. */
        internal @JvmStatic fun sniffingJson(o: XrayConfig.Options?): String? {
            val dest = mutableListOf<String?>()
            if ((o)!!.sniffingEnabled || (o)!!.blockAds || (o)!!.blockAdult) {
                dest += listOf("http", "tls", "quic")
            }
            if ((o)!!.fakeDns) dest.add(0, "fakedns")
            val enabled = dest.isNotEmpty()
            return "{\"enabled\":" + enabled +
                   ",\"destOverride\":" + strArray(dest) +
                   ",\"routeOnly\":" + (o)!!.sniffingRouteOnly + "}"
        }
        internal @JvmStatic fun socksInbound(tag: String?, listen: String?, port: Int, o: XrayConfig.Options?, withAuth: Boolean): String? {
            // LAN inbounds use the user proxy credentials; loopback
            // inbounds use the session loopback credentials (audit
            // v2.44A). Internal probe/health/exit-IP authenticate
            // with the same pair (Health.httpsGetViaSocks), so auth
            // no longer breaks them as it did in audit v2.25.
            var user: String? = (if (withAuth) (o)!!.proxyUser else (o)!!.loopbackUser)
            var pass: String? = (if (withAuth) (o)!!.proxyPass else (o)!!.loopbackPass)
            // Fail closed: a SOCKS inbound (loopback or LAN) is
            // never emitted unauthenticated.
            if (!Health.loopbackCredsUsable(user, pass)) {
                throw IllegalArgumentException("socks inbound credentials required")
            }
            var auth: String? = (((("\"auth\":\"password\",\"accounts\":[{\"user\":" + q(user)) + ",\"pass\":") + q(pass)) + "}]")
            return "{\"tag\":" + q(tag) + ",\"protocol\":\"socks\",\"listen\":" + q(listen) + ",\"port\":" + port + ",\"settings\":{" + auth + ",\"udp\":" + ((o)!!.socksUdp || ((o)!!.hevTun && "127.0.0.1".equals(listen))) + "},\"sniffing\":" + sniffingJson(o) + "}"
        }
        internal @JvmStatic fun httpInbound(tag: String?, listen: String?, port: Int, o: XrayConfig.Options?, withAuth: Boolean, allowUnauthenticated: Boolean): String? {
            var user: String? = (if (withAuth) (o)!!.proxyUser else (o)!!.loopbackUser)
            var pass: String? = (if (withAuth) (o)!!.proxyPass else (o)!!.loopbackPass)
            // Only the loopback ProxyInfo inbound may be
            // unauthenticated (Android ProxyInfo carries no
            // credentials; random session port + SDK gate in the
            // service). Every other HTTP inbound fails closed.
            var loopbackOnly: Boolean = "127.0.0.1".equals(listen)
                || "::1".equals(listen)
            var unauthenticated: Boolean = allowUnauthenticated
                && loopbackOnly && !(withAuth)
            if (!(unauthenticated)
                    && !Health.loopbackCredsUsable(user, pass)) {
                throw IllegalArgumentException("http inbound credentials required")
            }
            var accounts: String? = if (unauthenticated) "{}" else "{\"accounts\":[{\"user\":" + q(user) + ",\"pass\":" + q(pass) + "}]}"
            return (((((((("{\"tag\":" + q(tag)) + ",\"protocol\":\"http\",\"listen\":") + q(listen)) + ",\"port\":") + port) + ",\"settings\":") + accounts) + ",\"sniffing\":" + sniffingJson(o) + "}")
        }
        /** Normalize a user DNS setting to a core DNS server string.
             *  DoT (tls://) is rejected: not in the core DNS docs. */
        @JvmStatic fun normalizeDns(server: String?, mode: String?): String? {
            var s: String = (if ((server == null)) "" else (server)!!.trim { it <= ' ' })
            if ((s)!!.isEmpty()) {
                s = "https://8.8.8.8/dns-query" // R3-28
            }
            var lower: String? = (s)!!.lowercase(Locale.ROOT)
            if (((lower)!!.startsWith("tls://") || (lower)!!.startsWith("dot://"))) {
                throw IllegalArgumentException("DNS-over-TLS is not supported by the Xray core DNS module; use DoH (https://) instead")
            }
            if ((lower)!!.startsWith("h2c://")) {
                // Cleartext and rejected by the core at
                // connect (batch4-30): refuse up front.
                throw IllegalArgumentException("h2c DNS is cleartext and unsupported; use https:// (DoH)")
            }
            if ((((lower)!!.startsWith("https://") || (lower)!!.startsWith("udp://")) || (lower)!!.startsWith("tcp://"))) {
                // batch9-22: DoH hostname bootstrap warning via hosts fallback handled by caller; keep as is
                return s
            }
            var m: String? = (if ((mode == null)) "plain" else (mode)!!.lowercase(Locale.ROOT))
            when (m) {
                "doh" -> {
                    return (("https://" + s) + "/dns-query")
                }
                "tcp" -> {
                    return ("tcp://" + s)
                }
                "dot" -> {
                    throw IllegalArgumentException("DNS-over-TLS is not supported by the Xray core DNS module; use DoH instead")
                }
                else -> {
                    return s
                }
            }
        }
        /** Direct DNS as a scoped server object (Iranian domains only,
             *  skipFallback so other domains never fall through to it), or
             *  "" when unset/same as the primary resolver. */
        internal @JvmStatic fun scopedDnsEntry(o: XrayConfig.Options?): String? {
            // Direct .ir DNS only when Iranian traffic itself goes
            // direct (audit v2.80): with iranBypass off the user
            // asked for everything through the tunnel, yet the
            // scoped localhost entry still leaked .ir queries to
            // the operator resolver.
            if (!((o)!!.iranBypass)) {
                return ""
            }
            if ((((o)!!.directDns == null) || (((o)!!.directDns)!!.trim { it <= ' ' })!!.isEmpty())) {
                return ""
            }
            var dd: String = (((o)!!.directDns)!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT)
            var addr: String? = (if ((((dd)!!.equals("localhost") || (dd)!!.equals("127.0.0.1")) || (dd)!!.equals("::1"))) ((o)!!.directDns)!!.trim { it <= ' ' } else normalizeDns((o)!!.directDns, (o)!!.dnsMode))
            if ((addr)!!.equals(normalizeDns((o)!!.dnsServer, (o)!!.dnsMode))) {
                return ""
            }
            return (((("{\"address\":" + q(addr)) + ",\"domains\":[\"geosite:category-ir\",\"domain:.ir\",\"full:ir\"]") + ((if ((o)!!.dnsValidateRegion) ",\"expectIPs\":[\"geoip:ir\"]" else ""))) + ",\"skipFallback\":true,\"tag\":\"direct-dns\"}")
        }
        /** Local/system DNS scoped to local names only. */
        internal @JvmStatic fun localDnsEntry(o: XrayConfig.Options?): String? {
            if (!((o)!!.localDns)) {
                return ""
            }
            return (("{\"address\":\"localhost\"" + ",\"domains\":[\"domain:local\",\"domain:lan\"") + ",\"domain:home.arpa\"],\"skipFallback\":true,\"tag\":\"local-dns\"}")
        }
        /** Back-compat: the effective second resolver address, or the
             *  primary when there is no distinct second resolver. */
        internal @JvmStatic fun secondaryDns(o: XrayConfig.Options?): String? {
            if ((((o)!!.directDns != null) && !((((o)!!.directDns)!!.trim { it <= ' ' })!!.isEmpty()))) {
                return normalizeDns((o)!!.directDns, (o)!!.dnsMode)
            }
            if ((o)!!.localDns) {
                return "localhost"
            }
            return normalizeDns((o)!!.dnsServer, (o)!!.dnsMode)
        }
        /** DNS address Android's TUN builder can take (IP literal only).
             *  A DoH/hostname primary cannot be a TUN DNS server, so the TUN
             *  falls back to 8.8.8.8 while the core still uses the chosen
             *  resolver for dns-out queries; callers must warn, not hide it. */
        @JvmStatic fun tunDnsServer(dnsServer: String?): String? {
            var s: String = (if ((dnsServer == null)) "" else (dnsServer)!!.trim { it <= ' ' })
            return (if (Routing.isIpLiteral(s)) s else "8.8.8.8") // R3-28
        }
        @JvmStatic fun tunDnsFallback(dnsServer: String?): Boolean {
            var s: String = (if ((dnsServer == null)) "" else (dnsServer)!!.trim { it <= ' ' })
            return !(Routing.isIpLiteral(s))
        }
        /** Settings-input validation: a DNS value the core would reject
             *  must be refused when typed, not saved and failed at connect. */
        @JvmStatic fun isValidDnsSetting(server: String?, mode: String?, allowEmpty: Boolean): Boolean {
            var s: String = (if ((server == null)) "" else (server)!!.trim { it <= ' ' })
            if ((s)!!.isEmpty()) {
                return allowEmpty
            }
            if (((s)!!.contains(" ") || ((s)!!.length > 512))) {
                return false
            }
            // Real parse (audit v2.50): garbage, cleartext http://,
            // userinfo, fragments and bad ports were saved and only
            // failed at connect time.
            var lower: String? = (s)!!.lowercase(Locale.ROOT)
            if ((lower)!!.startsWith("http://")) {
                return false
            }
            try {
                var norm: String? = normalizeDns(s, mode)
                var nlow: String? = (norm)!!.lowercase(Locale.ROOT)
                if ((nlow)!!.startsWith("https://")) {
                    var u: java.net.URI? = java.net.URI(norm)
                    return (((((u)!!.getHost() != null) && ((u)!!.getUserInfo() == null)) && ((u)!!.getFragment() == null)) && ((((u)!!.getPort() < 0) || (((u)!!.getPort() >= 1) && ((u)!!.getPort() <= 65535)))))
                }
                var hostPort: String? = norm
                __loop102@ for (pre in arrayOf("udp://", "tcp://")) {
                    if ((nlow)!!.startsWith((pre)!!)) {
                        hostPort = (norm)!!.substring((pre)!!.length)
                        break@__loop102
                    }
                }
                if ((((hostPort)!!.contains("/") || (hostPort)!!.contains("#")) || (hostPort)!!.contains("@"))) {
                    return false
                }
                var host: String? = hostPort
                if ((hostPort)!!.startsWith("[")) {
                    var close: Int = (hostPort)!!.indexOf(']')
                    if ((close < 0)) {
                        return false
                    }
                    host = (hostPort)!!.substring(1, close)
                    var rest: String? = (hostPort)!!.substring((close + 1))
                    if (!((rest)!!.isEmpty())) {
                        if (!((rest)!!.startsWith(":"))) {
                            return false
                        }
                        var port: Int = java.lang.Integer.parseInt((rest)!!.substring(1))
                        if (((port < 1) || (port > 65535))) {
                            return false
                        }
                    }
                    return (Routing.expandIpv6(host) != null)
                }
                var colon: Int = (hostPort)!!.lastIndexOf(':')
                if (((colon > 0) && ((hostPort)!!.indexOf(':') == colon))) {
                    host = (hostPort)!!.substring(0, colon)
                    var port: Int = java.lang.Integer.parseInt((hostPort)!!.substring((colon + 1)))
                    if (((port < 1) || (port > 65535))) {
                        return false
                    }
                }
                if ((host)!!.matches(Regex("[0-9.]+"))) {
                    return (Routing.ipv4ToLong(host) >= (0).toLong())
                }
                if (Routing.isIpLiteral(host)) {
                    return true
                }
                return (host)!!.matches(Regex("[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?"))
            } catch (e: Exception) {
                return false
            }
        }
        /** dnsHosts "host=ip,host2=ip2" — every pair must be usable. */
        @JvmStatic fun isValidDnsHosts(hosts: String?): Boolean {
            if (((hosts == null) || ((hosts)!!.trim { it <= ' ' })!!.isEmpty())) {
                return true
            }
            var seenHosts4: MutableSet<String> = HashSet()
            __loop103@ for (pair in (java.util.regex.Pattern.compile(",").split((hosts)!!))!!) {
                var p: String = (pair)!!.trim { it <= ' ' }
                if ((p)!!.isEmpty()) {
                    continue@__loop103
                }
                var eq: Int = (p)!!.indexOf('=')
                if ((eq <= 0)) {
                    return false
                }
                var host: String = ((p)!!.substring(0, eq))!!.trim { it <= ' ' }
                var ip: String = ((p)!!.substring((eq + 1)))!!.trim { it <= ' ' }
                if ((!((host)!!.matches(Regex("[A-Za-z0-9._-]+"))) || !(Routing.isIpLiteral(ip)))) {
                    return false
                }
                if (!seenHosts4.add((host)!!.lowercase(Locale.ROOT))) {
                    return false
                }
            }
            return true
        }
        /** Delta bytes {up,down} for one outbound tag from core stats
             *  ("tag,uplink,bytes;..."). Used for the real direct speed in
             *  notification/widget instead of a permanent placeholder. */
        @JvmStatic fun statsDeltaForTag(raw: String?, tag: String?): LongArray? {
            var `out`: LongArray? = LongArray(2)
            if (((raw == null) || (tag == null))) {
                return `out`
            }
            __loop104@ for (part in (java.util.regex.Pattern.compile(";").split((raw)!!))!!) {
                var f: Array<String?>? = java.util.regex.Pattern.compile(",").split((part)!!)
                if (((f)!!.size != 3)) {
                    continue@__loop104
                }
                if (!((tag)!!.equals(((f)!![0])!!.trim { it <= ' ' }, true))) {
                    continue@__loop104
                }
                var v: Long = 0L
                try {
                    v = java.lang.Long.parseLong(((f)!![2])!!.trim { it <= ' ' })
                } catch (e: NumberFormatException) {
                    continue@__loop104
                }
                if ((v < (0).toLong())) {
                    continue@__loop104
                }
                if ("uplink".equals(((f)!![1])!!.trim { it <= ' ' }, true)) {
                    (`out`)!![0] = ((`out`)!![0] + v)
                } else if ("downlink".equals(((f)!![1])!!.trim { it <= ' ' }, true)) {
                    (`out`)!![1] = ((`out`)!![1] + v)
                }
            }
            return `out`
        }
        /** Leak-relevant DNS/mode warnings as stable codes for UI/log. */
        @JvmStatic fun dnsWarnings(o: XrayConfig.Options?): MutableList<String?>? {
            var `out`: MutableList<String?>? = ArrayList<String?>()
            if ((o == null)) {
                return `out`
            }
            if ((o)!!.proxyOnly) {
                (`out`)!!.add("proxy-only-no-tun")
            }
            if (!((o)!!.dnsInsideTunnel)) {
                (`out`)!!.add("dns-outside-tunnel")
            }
            if ((o)!!.localDns) {
                (`out`)!!.add("local-dns-scoped")
            }
            if ((((o)!!.directDns != null) && !((((o)!!.directDns)!!.trim { it <= ' ' })!!.isEmpty()))) {
                (`out`)!!.add("direct-dns-scoped")
            }
            if (tunDnsFallback((o)!!.vpnDns)) {
                (`out`)!!.add("tun-dns-fallback")
            }
            return `out`
        }
        // -------------------------------------------------------------- outbounds
        internal @JvmStatic fun outbound(p: Profile?, tag: String?, dialerTag: String?, o: XrayConfig.Options?): String? {
            // Per-profile custom outbound replaces the
            // generated outbound (validated, fail closed).
            var customRaw: String = ((p)!!.param("customOutbound") ?: "")
                .trim { it <= ' ' }
            if (customRaw.isNotEmpty()
                    || "customoutbound".equals((p)!!.protocol)) {
                if (customRaw.isEmpty()) {
                    throw IllegalArgumentException(
                        "unsupported:custom-outbound")
                }
                return rawOutboundJson(p, customRaw, tag,
                    dialerTag)
            }
            if ("hysteria".equals((p)!!.protocol)) {
                // Engine profile: a bare Xray outbound cannot
                // dial it; the service runs Hysteria1Engine and
                // hops through its gateway SOCKS. Fail closed
                // here so no path silently dials it as hy2.
                throw IllegalArgumentException(
                    "unsupported:hysteria-v1-engine-hop")
            }
            if ("policygroup".equals((p)!!.protocol)) {
                throw IllegalArgumentException(
                    "unsupported:policy-group-empty")
            }
            if ("proxychain".equals((p)!!.protocol)) {
                // Only build() with resolved chainMembers
                // can emit a chain; a bare outbound cannot.
                throw IllegalArgumentException(
                    "unsupported:proxychain-members")
            }
            when ((p)!!.protocol) {
                "hysteria2" -> {
                    return hysteriaOutbound(p, tag, dialerTag, o)
                }
                "wireguard" -> {
                    return wireguardOutbound(p, tag, o, dialerTag)
                }
                "masque" -> {
                    return masqueOutbound(p, tag, dialerTag, o)
                }
                "aether" -> {
                    return aetherOutbound(p, tag, dialerTag, o)
                }
                "vless" -> {
                    return vlessOutbound(p, tag, dialerTag, o)
                }
                "vmess" -> {
                    return vmessOutbound(p, tag, dialerTag, o)
                }
                "trojan" -> {
                    return trojanOutbound(p, tag, dialerTag, o)
                }
                "shadowsocks" -> {
                    return shadowsocksOutbound(p, tag, dialerTag, o)
                }
                "socks" -> {
                    return socksHttpOutbound(p, tag, dialerTag, "socks", o)
                }
                "http" -> {
                    return socksHttpOutbound(p, tag, dialerTag, "http", o)
                }
                else -> {
                    throw IllegalArgumentException(("unsupported protocol: " + (p)!!.protocol))
                }
            }
        }
        /** Back-compat for tests/callers. */
        internal @JvmStatic fun outbound(p: Profile?): String? {
            return outbound(p, "proxy", "", XrayConfig.Options())
        }
        internal @JvmStatic fun streamSettings(p: Profile?, dialerTag: String?, o: XrayConfig.Options?): String? {
            // Control chars (incl. CRLF) in host/path/header values
            // must never reach the core's HTTP writer.
            for (e54 in ((p)!!.params)!!.entries) {
                var k54: String = (e54)!!.key ?: continue
                if (k54 == "host" || k54 == "path" || k54 == "authority"
                        || k54.startsWith("ws_header_")) {
                    var v54: String = (e54)!!.value ?: ""
                    if (v54.any { it.code < 0x20 || it.code == 0x7f }) {
                        throw IllegalArgumentException(
                            "control character in " + k54)
                    }
                }
            }
            // Local only (v3.03 audit): this used to round-trip via
            // p.params "_kcp_legacy_udp", mutating the shared
            // profile (and leaking the key when a later validation
            // threw before the remove).
            var kcpLegacyLocal: String? = ""
            var type: String = ((p)!!.paramAny("type", "network"))!!.trim { it <= ' ' }.lowercase(Locale.ROOT)
            // Empty transport (Aether/imported profiles) is raw TCP,
            // like PattNG; never "unsupported transport type: ".
            if ((type)!!.isEmpty() || "tcp".equals(type)) {
                type = "raw"
            }
            if ("websocket".equals(type)) {
                type = "ws"
            }
            if ("splithttp".equals(type)) {
                type = "xhttp"
            }
            if ("gun".equals(type)) {
                type = "grpc"
            }
            if ("http2".equals(type) || "http".equals(type)) {
                // "http" is the old Xray name of the h2
                // (httpSettings) transport.
                type = "h2"
            }
            var security: String = (((p)!!.`param`("security", (if ("trojan".equals((p)!!.protocol)) "tls" else "none")))!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT)
            // Unknown security emitted verbatim with no
            // tlsSettings (qa v3.04): only real values.
            if (!security!!.equals("none") && !security.equals("tls") && !security.equals("reality")) {
                throw IllegalArgumentException("unsupported security: " + security)
            }
            var sb: StringBuilder? = StringBuilder()
            ((sb)!!.append(",\"streamSettings\":{\"network\":"))!!.append(q(type))
            ((sb)!!.append(",\"security\":"))!!.append(q(security))
            var anti: AntiDpi? = ((o)!!.antiDpi)!!.mergedOver(AntiDpi.fromProfile(p))
            var antiIssues: MutableList<String?>? = (anti)!!.validate()
            if (!((antiIssues)!!.isEmpty())) {
                throw IllegalArgumentException(("anti-dpi: " + joinCsv(",", antiIssues)))
            }
            if ("tls".equals(security)) {
                ((sb)!!.append(",\"tlsSettings\":"))!!.append(tlsSettings(p, anti))
            }
            if ("reality".equals(security)) {
                if (!(java.util.Arrays.asList("raw", "xhttp", "grpc"))!!.contains(type)) {
                    throw IllegalArgumentException("unsupported:reality-transport")
                }
                ((sb)!!.append(",\"realitySettings\":"))!!.append(realitySettings(p))
            }
            when (type) {
                "raw" -> {
                    // headerType=http must not vanish (audit v2.73):
                    // emit rawSettings header + request host/path,
                    // reject unknown header types explicitly.
                    var ht: String = (((p)!!.paramAny("headerType", "header_type"))!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT)
                    if ((!((ht)!!.isEmpty()) && !((ht)!!.equals("none")))) {
                        if (!((ht)!!.equals("http"))) {
                            throw IllegalArgumentException(("unsupported raw headerType: " + ht))
                        }
                        (sb)!!.append(",\"rawSettings\":{\"header\":{\"type\":\"http\",\"request\":{")
                        var rawPaths: MutableList<String?>? =
                            splitCsv((p)!!.`param`("path", "/"))
                        if ((rawPaths)!!.isEmpty()) {
                            (rawPaths)!!.add("/")
                        }
                        ((sb)!!.append("\"path\":"))!!.append(
                            strArray(rawPaths))
                        var host: String? = (p)!!.`param`("host")
                        var rawHdrs: MutableList<String?>? = ArrayList<String?>()
                        var seenRaw: MutableSet<String?>? = java.util.HashSet<String?>()
                        if (!((host)!!.isEmpty())) {
                            (rawHdrs)!!.add(("\"Host\":"
                                + strArray(splitCsv(host))))
                            (seenRaw)!!.add("host")
                        }
                        for (e in ((p)!!.params)!!.entries) {
                            if (((e)!!.key)!!.startsWith("ws_header_")) {
                                var hn: String? = ((e)!!.key)!!.substring(10)
                                if ((((hn)!!.matches(Regex("[A-Za-z0-9-]+"))) && ((e)!!.value)!!.length <= 4096)
                                        && (seenRaw)!!.add(((hn)!!.lowercase(Locale.ROOT))!!)) {
                                    (rawHdrs)!!.add(((q(hn) + ":[") + q((e)!!.value) + "]"))
                                }
                            }
                        }
                        if (!((rawHdrs)!!.isEmpty())) {
                            ((sb)!!.append(",\"headers\":{"))!!.append(rawHdrs!!.joinToString(",") { it ?: "" })
                            (sb)!!.append("}")
                        }
                        (sb)!!.append("}}}")
                    }
                }
                "ws" -> {
                    ((sb)!!.append(",\"wsSettings\":{\"path\":"))!!.append(q(wsPathWithEarlyData(p)))
                    var host: String? = (p)!!.`param`("host")
                    if ((host)!!.isEmpty()) {
                        for (e in ((p)!!.params)!!.entries) {
                            if (((e)!!.key)!!.startsWith("ws_header_") && ((e)!!.key)!!.substring(10).equals("host", true)
                                    && ((e)!!.value)!!.length <= 4096) {
                                host = (e)!!.value
                                break
                            }
                        }
                    }
                    if (!((host)!!.isEmpty())) {
                        ((sb)!!.append(",\"host\":")).append(q(host))
                    }
                    var wsHdrs: MutableList<String?>? = ArrayList<String?>()
                    // Current Xray: Host is wsSettings.host, not a
                    // headers entry. Header names case-insensitive.
                    var seenHdrs: MutableSet<String?>? = java.util.HashSet<String?>()
                    (seenHdrs)!!.add("host")
                    for (e in ((p)!!.params)!!.entries) {
                        if (((e)!!.key)!!.startsWith("ws_header_")) {
                            var hn: String? = ((e)!!.key)!!.substring(10)
                            if ((((hn)!!.matches(Regex("[A-Za-z0-9-]+"))) && ((e)!!.value)!!.length <= 4096)
                                    && (seenHdrs)!!.add(((hn)!!.lowercase(Locale.ROOT))!!)) {
                                (wsHdrs)!!.add(((q(hn) + ":") + q((e)!!.value)))
                            }
                        }
                    }
                    if (!((wsHdrs)!!.isEmpty())) {
                        ((sb)!!.append(",\"headers\":{"))!!.append(wsHdrs!!.joinToString(",") { it ?: "" })
                        (sb)!!.append("}")
                    }
                    // batch7-26: current Xray reads WS early data
                    // from path ?ed=, not wsSettings fields.
                    (sb)!!.append("}")
                }
                "xhttp" -> {
                    var xhPath: String = ((p)!!.`param`("path", "/"))!!.trim { it <= ' ' }
                    if ((xhPath)!!.isEmpty()) xhPath = "/"
                    if (!(xhPath)!!.startsWith("/")) xhPath = "/" + xhPath
                    ((sb)!!.append(",\"xhttpSettings\":{\"path\":"))!!.append(q(xhPath))
                    var host: String? = (((p)!!.`param`("host"))!!.split(",")[0]).trim { it <= ' ' }
                    var extra: String? = (p)!!.`param`("extra")
                    // Some subscriptions put mode inside extra JSON;
                    // xhttpSettings.mode is top-level in Xray and
                    // extra.mode made core-init fail (owner report).
                    // Lift it out, validate, never emit it in extra.
                    var mode: String? = (p)!!.paramAny("mode", "xhttpMode")
                    var extraJson: String? = ""
                    if (!((extra)!!.isEmpty())) {
                        var em: MutableMap<String?, Any?>? = parseXhttpExtra(extra)
                        var emHeaders: MutableMap<String?, Any?>? = coreApiMap((em)!!.`get`("headers"))
                        if (emHeaders != null) {
                            var emTmp: MutableMap<String?, Any?>? = java.util.LinkedHashMap<String?, Any?>()
                            (emTmp)!!.put("headers", emHeaders)
                            if (!((host)!!.isEmpty())) (emTmp)!!.put("host", host)
                            liftHostHeader(emTmp)
                            var emHost: Any? = (emTmp)!!.`get`("host")
                            if (emHost != null && !(java.lang.String.valueOf(emHost).trim { it <= ' ' }.isEmpty())) {
                                host = java.lang.String.valueOf(emHost)
                            }
                        }
                        var emMode: Any? = (em)!!.remove("mode")
                        if (((mode)!!.isEmpty() && (emMode != null))) {
                            mode = java.lang.String.valueOf(emMode)
                        }
                        // Current Xray allows cookie/header uplink
                        // data and GET uplink only in packet-up mode;
                        // empty mode means auto in the core.
                        var effectiveMode: String = ((mode)!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT)
                        if ((effectiveMode)!!.isEmpty()) effectiveMode = "auto"
                        if (!("packet-up").equals(effectiveMode)) {
                            var uplinkPlacement: String = java.lang.String.valueOf((em)!!["uplinkDataPlacement"]).trim { it <= ' ' }
                            if (("cookie").equals(uplinkPlacement) || ("header").equals(uplinkPlacement)) {
                                throw IllegalArgumentException("xhttp uplinkDataPlacement can be " + uplinkPlacement + " only in packet-up mode")
                            }
                            var uplinkMethod: String = java.lang.String.valueOf((em)!!["uplinkHTTPMethod"]).trim { it <= ' ' }
                            if (("GET").equals(uplinkMethod, true)) {
                                throw IllegalArgumentException("xhttp uplinkHTTPMethod can be GET only in packet-up mode")
                            }
                        }
                        if (!((em)!!.isEmpty())) {
                            extraJson = validatedXhttpExtraMap(em)
                        }
                    }
                    if (!((host)!!.isEmpty())) {
                        ((sb)!!.append(",\"host\":")).append(q(host))
                    }
                    if (!((mode)!!.isEmpty())) {
                        var m: String = ((mode)!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT)
                        if ((((!((m)!!.equals("auto")) && !((m)!!.equals("packet-up"))) && !((m)!!.equals("stream-up"))) && !((m)!!.equals("stream-one")))) {
                            throw IllegalArgumentException(("xhttp mode not allowed: " + mode))
                        }
                        ((sb)!!.append(",\"mode\":"))!!.append(q(m))
                    }
                    if (!((extraJson)!!.isEmpty())) {
                        ((sb)!!.append(",\"extra\":"))!!.append(extraJson)
                    }
                    (sb)!!.append("}")
                }
                "grpc" -> {
                    ((sb)!!.append(",\"grpcSettings\":{\"serviceName\":"))!!.append(q((p)!!.`param`("serviceName", (p)!!.`param`("path"))))
                    var authority: String? = (p)!!.paramAny("authority", "host")
                    if (!((authority)!!.isEmpty())) {
                        ((sb)!!.append(",\"authority\":"))!!.append(q(authority))
                    }
                    if (AetherEngine.truthy((p)!!.`param`("multiMode")) || "multi".equals(((p)!!.`param`("mode"))!!.trim { it <= ' ' }, true)) {
                        (sb)!!.append(",\"multiMode\":true")
                    }
                    var idleT11: Int = Profile.parseInt((p)!!.paramAny("idle_timeout", "idleTimeout"))
                    ((sb)!!.append(",\"idle_timeout\":")).append(if (idleT11 > 0) Math.min(idleT11, 3600) else 60)
                    var healthT11: Int = Profile.parseInt((p)!!.paramAny("health_check_timeout", "healthCheckTimeout"))
                    ((sb)!!.append(",\"health_check_timeout\":")).append(if (healthT11 > 0) Math.min(healthT11, 3600) else 20)
                    (sb)!!.append("}")
                }
                "httpupgrade" -> {
                    ((sb)!!.append(",\"httpupgradeSettings\":{\"path\":"))!!.append(q((p)!!.`param`("path", "/")))
                    var host: String? = (p)!!.`param`("host")
                    if ((host)!!.isEmpty()) {
                        for (e in ((p)!!.params)!!.entries) {
                            if (((e)!!.key)!!.startsWith("ws_header_") && ((e)!!.key)!!.substring(10).equals("host", true)
                                    && ((e)!!.value)!!.length <= 4096) {
                                host = (e)!!.value
                                break
                            }
                        }
                    }
                    if (!((host)!!.isEmpty())) {
                        ((sb)!!.append(",\"host\":")).append(q(host))
                    }
                    // Current Xray rejects Host inside
                    // httpupgradeSettings.headers; host field only.
                    var upHdrs: MutableList<String?>? = ArrayList<String?>()
                    var seenUp: MutableSet<String?>? = java.util.HashSet<String?>()
                    (seenUp)!!.add("host")
                    for (e in ((p)!!.params)!!.entries) {
                        if (((e)!!.key)!!.startsWith("ws_header_")) {
                            var hn: String? = ((e)!!.key)!!.substring(10)
                            if ((((hn)!!.matches(Regex("[A-Za-z0-9-]+"))) && ((e)!!.value)!!.length <= 4096)
                                    && (seenUp)!!.add(((hn)!!.lowercase(Locale.ROOT))!!)) {
                                (upHdrs)!!.add(((q(hn) + ":") + q((e)!!.value)))
                            }
                        }
                    }
                    if (!((upHdrs)!!.isEmpty())) {
                        ((sb)!!.append(",\"headers\":{"))!!.append(upHdrs!!.joinToString(",") { it ?: "" })
                        (sb)!!.append("}")
                    }
                    (sb)!!.append("}")
                }
                "kcp", "mkcp" -> {
                    // seed/headerType are NOT kcpSettings fields in
                    // current Xray (dead field, silently ignored);
                    // they ride finalmask mkcp-legacy below (v2.96).
                    // mtu/tti are real kcpSettings, clamped to the
                    // core ranges (mtu 21..1460, tti 10..1000).
                    var kSeed: String? = (p)!!.`param`("seed")
                    var kHeader: String = ((p)!!.paramAny("headerType", "header_type"))!!.trim { it <= ' ' }.lowercase(Locale.ROOT)
                    if (!((kHeader)!!.isEmpty()) && !((kHeader)!!.equals("none"))
                        && !((java.util.Arrays.asList("dns", "srtp", "utp", "wechat", "wechat-video", "dtls", "wireguard"))!!.contains((kHeader)!!))) {
                        throw IllegalArgumentException(("unsupported kcp headerType: " + kHeader))
                    }
                    // Current Xray mkcp-legacy header is "wechat";
                    // links and older panels spell it wechat-video.
                    if (("wechat-video").equals(kHeader)) kHeader = "wechat"
                    (sb)!!.append(",\"kcpSettings\":{")
                    var kFirst: Boolean = true
                    var kMtu: Int = Profile.parseInt((p)!!.`param`("mtu"))
                    if ((kMtu > 0)) {
                        ((sb)!!.append("\"mtu\":")).append(Math.max(21, Math.min(1460, kMtu)))
                        kFirst = false
                    }
                    var kTti: Int = Profile.parseInt((p)!!.`param`("tti"))
                    if ((kTti > 0)) {
                        if (!(kFirst)) (sb)!!.append(",")
                        ((sb)!!.append("\"tti\":")).append(Math.max(10, Math.min(1000, kTti)))
                    }
                    (sb)!!.append("}")
                    if (!((kSeed)!!.isEmpty()) || (!((kHeader)!!.isEmpty()) && !((kHeader)!!.equals("none")))) {
                        var legacy: MutableList<Any?>? = java.util.ArrayList<Any?>()
                        if (!((kSeed)!!.isEmpty())) {
                            var seedObj: MutableMap<String?, Any?>? = java.util.LinkedHashMap<String?, Any?>()
                            (seedObj)!!.put("type", "mkcp-legacy")
                            var seedSet: MutableMap<String?, Any?>? = java.util.LinkedHashMap<String?, Any?>()
                            (seedSet)!!.put("value", kSeed)
                            (seedObj)!!.put("settings", seedSet)
                            (legacy)!!.add(seedObj)
                        }
                        if (!((kHeader)!!.isEmpty()) && !((kHeader)!!.equals("none"))) {
                            var headObj: MutableMap<String?, Any?>? = java.util.LinkedHashMap<String?, Any?>()
                            (headObj)!!.put("type", "mkcp-legacy")
                            var headSet: MutableMap<String?, Any?>? = java.util.LinkedHashMap<String?, Any?>()
                            (headSet)!!.put("header", kHeader)
                            var kHost: String? = (p)!!.`param`("host")
                            if ("dns".equals(kHeader)
                                    && !((kHost)!!.isEmpty())) {
                                (headSet)!!.put("value", kHost)
                            }
                            (headObj)!!.put("settings", headSet)
                            (legacy)!!.add(headObj)
                        }
                        kcpLegacyLocal = MiniJson.stringify(legacy)
                    }
                }
                "h2" -> {
                    // Public HTTP/2 transport: network h2 +
                    // httpSettings{host,path}. host is the classic
                    // Xray host list (comma-separated in links).
                    var h2Ht: String = (((p)!!.paramAny("headerType", "header_type"))!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT)
                    if (!((h2Ht)!!.isEmpty()) && !((h2Ht)!!.equals("none"))) {
                        throw IllegalArgumentException(("unsupported h2 headerType: " + h2Ht))
                    }
                    (sb)!!.append(",\"httpSettings\":{")
                    var h2Hosts: MutableList<String?>? = splitCsv((p)!!.`param`("host"))
                    if (!((h2Hosts)!!.isEmpty())) {
                        ((sb)!!.append("\"host\":")).append(strArray(h2Hosts))
                        (sb)!!.append(",")
                    }
                    ((sb)!!.append("\"path\":")).append(q((p)!!.`param`("path", "/")))
                    (sb)!!.append("}")
                }
                "xdrive" -> {
                    // xdrive transport: network xdrive +
                    // xdriveSettings{service,secrets,extra} from
                    // xdriveService/xdriveSecrets/xdriveExtra params.
                    var xdHt: String = (((p)!!.paramAny("headerType", "header_type"))!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT)
                    if (!((xdHt)!!.isEmpty()) && !((xdHt)!!.equals("none"))) {
                        throw IllegalArgumentException(("unsupported xdrive headerType: " + xdHt))
                    }
                    var xdService: String = ((p)!!.paramAny(
                        "xdriveService", "service"))!!.trim { it <= ' ' }
                    if ((xdService)!!.isEmpty()
                            || "Google Drive".equals(xdService, true)
                            || "google drive".equals(xdService, true)) {
                        xdService = "google-drive"
                    }
                    if (!((xdService)!!.matches(Regex("[A-Za-z0-9._-]{1,64}")))) {
                        throw IllegalArgumentException(("bad xdriveService: " + xdService))
                    }
                    var xdSecrets: MutableList<String?>? = ArrayList<String?>()
                    var xdSecretsRaw: String = ((p)!!.`param`("xdriveSecrets"))!!.trim { it <= ' ' }
                    if (!((xdSecretsRaw)!!.isEmpty())) {
                        if ((xdSecretsRaw)!!.startsWith("[")) {
                            var parsedSecrets: Any? = null
                            try { parsedSecrets = MiniJson.parse(xdSecretsRaw) } catch (e: Exception) {
                                throw IllegalArgumentException("bad xdriveSecrets")
                            }
                            if (!((parsedSecrets is MutableList<*>))) {
                                throw IllegalArgumentException("bad xdriveSecrets")
                            }
                            for (entry in ((parsedSecrets as MutableList<*>?))!!) {
                                if (!((entry is String)) || ((entry as String).trim { it <= ' ' }).isEmpty()) {
                                    throw IllegalArgumentException("bad xdriveSecrets")
                                }
                                (xdSecrets)!!.add(entry as String)
                            }
                        } else {
                            (xdSecrets)!!.addAll((splitCsv(xdSecretsRaw))!!)
                        }
                    }
                    if (((xdSecrets)!!.size > 64)) {
                        throw IllegalArgumentException("bad xdriveSecrets: too many")
                    }
                    for (secret in (xdSecrets)!!) {
                        if (((secret)!!.length > 4096)) {
                            throw IllegalArgumentException("bad xdriveSecrets: entry too long")
                        }
                    }
                    var xdSettings: MutableMap<String?, Any?>? = java.util.LinkedHashMap<String?, Any?>()
                    var xdExtraRaw: String = ((p)!!.`param`("xdriveExtra"))!!.trim { it <= ' ' }
                    if (!((xdExtraRaw)!!.isEmpty())) {
                        if (((xdExtraRaw)!!.length > 16384)) throw IllegalArgumentException("bad xdriveExtra: too long")
                        var xdExtra: MutableMap<String?, Any?>? = null
                        try {
                            xdExtra = MiniJson.parseObject(xdExtraRaw)
                        } catch (e: Exception) {
                            throw IllegalArgumentException("bad xdriveExtra")
                        }
                        var xdKeys: MutableSet<String?>? = java.util.HashSet<String?>(java.util.Arrays.asList("service", "remoteFolder", "secrets", "segmentBytes", "flushIntervalMs", "pollIntervalMs", "maxPollIntervalMs", "sessionTtlSeconds", "concurrency", "eagerWindowMs", "holeTimeoutMs", "template", "s3", "xmux"))
                        for (xe in ((xdExtra)!!.entries)!!) {
                            if (!((xdKeys)!!.contains((xe)!!.key))) throw IllegalArgumentException("bad xdriveExtra key: " + (xe)!!.key)
                            (xdSettings)!!.put((xe)!!.key, (xe)!!.value)
                        }
                    }
                    (xdSettings)!!.put("service", xdService)
                    var xdFolder: String = ((p)!!.paramAny(
                        "remoteFolder", "xdriveRemoteFolder"))!!
                        .trim { it <= ' ' }
                    if ((xdFolder)!!.isEmpty()) {
                        xdFolder = ((p)!!.`param`("path"))!!.trim { it <= ' ' }
                    }
                    if (xdFolder.length > 1024
                            || xdFolder.any {
                                it.code < 0x20 || it.code == 0x7f }) {
                        throw IllegalArgumentException(
                            "bad xdrive remoteFolder")
                    }
                    if (!((xdFolder)!!.isEmpty())) (xdSettings)!!.put("remoteFolder", xdFolder)
                    (xdSettings)!!.put("secrets", xdSecrets)
                    ((sb)!!.append(",\"xdriveSettings\":")).append(MiniJson.stringify(xdSettings))
                }
                else -> {
                    throw IllegalArgumentException(("unsupported transport type: " + type))
                }
            }
            var dialMode: String? = (anti)!!.buildDialMode()
            // batch7-27: fm alias + global fragment gate
            if ((!((dialMode)!!.isEmpty()) && (anti)!!.fragmentEnabled)) {
                throw IllegalArgumentException("dialMode (Decoy222/oob/ttl) cannot combine with fragment")
            }
            // Reference audit: v2rayNG links carry finalMask as "fm".
            var exitFinalMask: String? = validatedFinalMask((p)!!.paramAny("exit_finalmask", "exitFinalMask", "finalMask", "finalmask", "fm"))
            // The "empty" preset {} is no mask at all: it must not
            // block fragment or suppress it.
            if ("{}".equals(exitFinalMask)) {
                exitFinalMask = ""
            }
            if ((!((exitFinalMask)!!.isEmpty()) && (anti)!!.fragmentEnabled)) {
                throw IllegalArgumentException("exit-node finalMask cannot combine with fragment")
            }
            var kcpLegacy: String? = kcpLegacyLocal
            if (!((exitFinalMask)!!.isEmpty())) {
                // A valid manual finalMask replaces generated
                // KCP legacy masks; never merge both silently.
                ((sb)!!.append(",\"finalmask\":"))!!.append(exitFinalMask)
            } else if (!((kcpLegacy)!!.isEmpty())) {
                var fmMap: MutableMap<String?, Any?>? =
                    java.util.LinkedHashMap<String?, Any?>()
                var udpList: MutableList<Any?>? = java.util.ArrayList<Any?>()
                (udpList)!!.addAll(((MiniJson.parse(kcpLegacy)) as MutableList<Any?>?)!!)
                (fmMap)!!.put("udp", udpList)
                ((sb)!!.append(",\"finalmask\":"))!!.append(MiniJson.stringify(fmMap))
            } else if (false) {
                ((sb)!!.append(",\"finalmask\":"))!!.append(exitFinalMask)
            } else if ((((anti)!!.fragmentEnabled && !("kcp".equals(type))) && !("mkcp".equals(type)))) {
                (sb)!!.append(",\"finalmask\":{\"tcp\":[{\"type\":\"fragment\",\"settings\":{")
                ((sb)!!.append("\"packets\":"))!!.append(q((anti)!!.fragmentPackets))
                ((sb)!!.append(",\"lengths\":"))!!.append(strArray(splitCsv((anti)!!.fragmentLengths)))
                ((sb)!!.append(",\"delays\":"))!!.append(strArray(splitCsv((anti)!!.fragmentDelays)))
                if (!(((anti)!!.fragmentMaxSplit)!!.isEmpty())) {
                    ((sb)!!.append(",\"maxSplit\":"))!!.append(q((anti)!!.fragmentMaxSplit))
                }
                (sb)!!.append("}}]}")
            }
            (sb)!!.append(sockoptJson(p, dialerTag, o, "",
                dialMode,
                tcpUserTimeoutApplies(p, anti, type, security)))
            (sb)!!.append("}")
            return (sb)!!.toString()
        }
        private val XHTTP_EXTRA_KEYS: MutableSet<String?>? = HashSet<String?>(java.util.Arrays.asList("headers", "xPaddingBytes", "xPaddingObfsMode", "xPaddingKey", "xPaddingHeader", "xPaddingPlacement", "xPaddingMethod", "uplinkHTTPMethod", "sessionIDPlacement", "sessionIDKey", "sessionIDTable", "sessionIDLength", "seqPlacement", "seqKey", "uplinkDataPlacement", "uplinkDataKey", "uplinkChunkSize", "noGRPCHeader", "noSSEHeader", "scMaxEachPostBytes", "scMinPostsIntervalMs", "scMaxBufferedPosts", "scStreamUpServerSecs", "xmux"))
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
        @JvmStatic fun validatedFinalMask(raw: String?): String? {
            if (((raw == null) || ((raw)!!.trim { it <= ' ' })!!.isEmpty())) {
                return ""
            }
            var m: MutableMap<String?, Any?>? = null
            try {
                m = MiniJson.parseObject((raw)!!.trim { it <= ' ' })
            } catch (e: Exception) {
                throw IllegalArgumentException("exit-node finalMask is not a JSON object")
            }
            __loop105@ for (e in ((m)!!.entries)!!) {
                if ((("quicParams").equals((e)!!.key))) {
                    var qp: MutableMap<*, *>? = (e)!!.value as? MutableMap<*, *>
                    if (qp == null) throw IllegalArgumentException("exit-node finalMask quicParams must be an object")
                    for (qk in ((qp)!!.keys)!!) {
                        if (!java.util.Arrays.asList("congestion", "brutalUp", "brutalDown").contains(java.lang.String.valueOf(qk))) {
                            throw IllegalArgumentException(("exit-node finalMask quicParams key not allowed: " + qk))
                        }
                    }
                    var cong: String = java.lang.String.valueOf((qp)!!.get("congestion") ?: "").trim { it <= ' ' }.lowercase(Locale.ROOT)
                    if (!((cong)!!.isEmpty())
                            && !java.util.Arrays.asList("brutal", "reno", "bbr", "force-brutal").contains(cong)) {
                        throw IllegalArgumentException("exit-node finalMask quicParams congestion invalid")
                    }
                    for (rateKey in arrayOf("brutalUp", "brutalDown")) {
                        var rate: String = java.lang.String.valueOf((qp)!!.get(rateKey) ?: "").trim { it <= ' ' }
                        if (!((rate)!!.isEmpty()) && Profile.hy2RateMbps(rate) == null) {
                            throw IllegalArgumentException(("exit-node finalMask quicParams rate invalid: " + rateKey))
                        }
                    }
                    continue@__loop105
                }
                if ((!(((e)!!.key)!!.equals("tcp")) && !(((e)!!.key)!!.equals("udp")))) {
                    throw IllegalArgumentException(("exit-node finalMask key not allowed: " + (e)!!.key))
                }
                if (!(((e)!!.value is MutableList<*>))) {
                    throw IllegalArgumentException((("exit-node finalMask " + (e)!!.key) + " must be an array"))
                }
                var maskTypes: MutableSet<String?>? = if (("tcp").equals((e)!!.key))
                    java.util.HashSet<String?>(java.util.Arrays.asList("filter", "header-custom", "proxy-protocol", "fragment", "sudoku", "xmc", "merge")) // merge: patterniha fork mask (MITM), like dialMode
                else
                    java.util.HashSet<String?>(java.util.Arrays.asList("filter", "header-custom", "mkcp-legacy", "noise", "salamander", "sudoku", "xdns", "xicmp", "realm", "udphop", "turn"))
                for (mask in (((e)!!.value) as MutableList<*>? )!!) {
                    if (!((mask is MutableMap<*, *>))) {
                        throw IllegalArgumentException("exit-node finalMask mask must be an object")
                    }
                    var maskType: String = java.lang.String.valueOf(((mask as MutableMap<*, *>?))!!.`get`("type")).trim { it <= ' ' }.lowercase(Locale.ROOT)
                    if (!((maskTypes)!!.contains(maskType))) {
                        throw IllegalArgumentException("exit-node finalMask mask type unknown to current Xray: " + maskType)
                    }
                    var maskSettings: Any? = ((mask as MutableMap<*, *>?))!!.`get`("settings")
                    if ((maskSettings != null) && !(maskSettings is MutableMap<*, *>)) {
                        throw IllegalArgumentException("exit-node finalMask settings must be an object")
                    }
                    var ms: MutableMap<*, *>? = maskSettings as MutableMap<*, *>?
                    when (maskType) {
                        "fragment" -> {
                            var packets: String = java.lang.String.valueOf((ms)?.`get`("packets") ?: "tlshello")
                            if (!("tlshello".equals(packets)) && !(packets.matches(Regex("\\d+-\\d+")))) {
                                throw IllegalArgumentException("bad fragment packets")
                            }
                        }
                        "noise" -> {
                            var noiseList: Any? = (ms)?.`get`("noise")
                            if (!(noiseList is MutableList<*>) || ((noiseList as MutableList<*>)).isEmpty()) {
                                throw IllegalArgumentException("bad noise mask")
                            }
                            for (n in ((noiseList as MutableList<*>))) {
                                if (!(n is MutableMap<*, *>)) throw IllegalArgumentException("bad noise mask")
                                var nm: MutableMap<*, *>? = n as MutableMap<*, *>?
                                if ((java.lang.String.valueOf((nm)?.`get`("rand") ?: "")).trim { it <= ' ' }.isEmpty()) {
                                    throw IllegalArgumentException("bad noise mask")
                                }
                            }
                        }
                        "salamander" -> {
                            if ((java.lang.String.valueOf((ms)?.`get`("password") ?: "")).trim { it <= ' ' }.isEmpty()) {
                                throw IllegalArgumentException("salamander mask requires password")
                            }
                        }
                        "udphop" -> {
                            if ((java.lang.String.valueOf((ms)?.`get`("remotePorts") ?: "")).trim { it <= ' ' }.isEmpty()) {
                                throw IllegalArgumentException("udphop mask requires remotePorts")
                            }
                        }
                    }
                }
            }
            return MiniJson.stringify(m)
        }
        internal @JvmStatic fun parseXhttpExtra(extra: String?): MutableMap<String?, Any?>? {
            try {
                return MiniJson.parseObject((extra)!!.trim { it <= ' ' })
            } catch (e: Exception) {
                throw IllegalArgumentException("xhttp extra is not a JSON object")
            }
        }
        @JvmStatic fun validatedXhttpExtra(extra: String?): String? {
            return validatedXhttpExtraMap(parseXhttpExtra(extra))
        }
        // Typed XHTTP extra validation (v2.85): a wrong-typed value
        // (bool as string, negative/huge range, CRLF header) used to
        // pass as "ready" and only fail inside the core at connect.
        private val XHTTP_BOOL_KEYS: MutableSet<String?>? = HashSet<String?>(java.util.Arrays.asList("xPaddingObfsMode", "noGRPCHeader", "noSSEHeader"))
        private val XHTTP_RANGE_KEYS: MutableSet<String?>? = HashSet<String?>(java.util.Arrays.asList("xPaddingBytes", "uplinkChunkSize", "scMaxEachPostBytes", "scMinPostsIntervalMs", "scStreamUpServerSecs"))
        private val XHTTP_XMUX_KEYS: MutableSet<String?>? = HashSet<String?>(java.util.Arrays.asList("maxConcurrency", "maxConnections", "cMaxReuseTimes", "hMaxRequestTimes", "hMaxReusableSecs", "hKeepAlivePeriod"))
        // Reference audit: int64 in core, not range strings.
        private val XHTTP_INT_KEYS: MutableSet<String?>? = HashSet<String?>(java.util.Arrays.asList("scMaxBufferedPosts", "sessionIDLength"))
        private @JvmStatic fun validXhttpInt(v: Any?, cap: Long = 10000000L): Boolean {
            // batch7-31: numeric strings are accepted here and
            // emitted as numbers below, never as strings.
            if ((v is String)) {
                var sv: String = ((v) as String).trim { it <= ' ' }
                if (!(sv)!!.matches(Regex("[0-9]{1,8}"))) return false
                return java.lang.Long.parseLong(sv) <= cap
            }
            if (!((v is Number))) return false
            var d: Double = (((v) as Number?))!!.toDouble()
            return ((d == Math.floor(d)) && (d >= (0).toDouble()) && (d <= cap.toDouble()))
        }
        private @JvmStatic fun validXhttpRange(v: Any?, cap: Long = 10000000L): Boolean {
            if ((v is Number)) {
                var d: Double = (((v) as Number?))!!.toDouble()
                return (((d == Math.floor(d)) && (d >= (0).toDouble())) && (d <= (cap).toDouble()))
            }
            if (!((v is String))) {
                return false
            }
            var s: String = (((v) as String?))!!.trim { it <= ' ' }
            var parts: Array<String?>? = java.util.regex.Pattern.compile("-").split((s)!!, -(1))
            if ((((parts)!!.size < 1) || ((parts)!!.size > 2))) {
                return false
            }
            var prev: Long = (-(1)).toLong()
            __loop106@ for (part in (parts)!!) {
                if (!((part)!!.matches(Regex("[0-9]{1,8}")))) {
                    return false
                }
                var n: Long = java.lang.Long.parseLong(part)
                if (((n > cap) || (n < prev))) {
                    return false
                }
                prev = n
            }
            return true
        }
        private @JvmStatic fun cleanXhttpString(v: Any?, max: Int): Boolean {
            if (!((v is String))) {
                return false
            }
            var s: String? = ((v) as String?)
            if (((s)!!.length > max)) {
                return false
            }
            var i____loop107: Int = 0
            __loop107@ while ((i____loop107 < (s)!!.length)) {
                var c: Char = (s)!![i____loop107]
                if ((((c).toInt() < 0x20) || ((c).toInt() == 0x7f))) {
                    return false
                }
                i____loop107++
            }
            return true
        }
        private @JvmStatic fun xhttpRangeBounds(v: Any?): LongArray? {
            if (v == null) return null
            if (v is Number) {
                var n: Long = ((v as Number?)!!).toLong()
                return longArrayOf(n, n)
            }
            if (!(v is String)) return null
            var parts: Array<String?>? = java.util.regex.Pattern.compile("-").split(((v as String?)!!.trim { it <= ' ' })!!, -(1))
            if ((parts)!!.size == 1) {
                var n: Long = java.lang.Long.parseLong((parts)!![0])
                return longArrayOf(n, n)
            }
            if ((parts)!!.size == 2) {
                return longArrayOf(java.lang.Long.parseLong((parts)!![0]), java.lang.Long.parseLong((parts)!![1]))
            }
            return null
        }
        internal @JvmStatic fun validatedXhttpExtraMap(m: MutableMap<String?, Any?>?): String? {
            // v2.94: panels emit nulls and string booleans;
            // drop nulls, coerce "true"/"false" for bool keys.
            if (m != null) {
                var dropKeys: MutableList<String?>? = ArrayList<String?>()
                for (e in (m)!!.entries) {
                    if ((e)!!.value == null) (dropKeys)!!.add((e)!!.key)
                    else if (((XHTTP_BOOL_KEYS)!!.contains((e)!!.key)) && ((e)!!.value is String)) {
                        var sv: String = (((e)!!.value as String?)!!.trim { it <= ' ' })!!.lowercase(java.util.Locale.ROOT)
                        if ((sv)!!.equals("true")) (m)!!.put((e)!!.key, true)
                        else if ((sv)!!.equals("false")) (m)!!.put((e)!!.key, false)
                    }
                }
                for (k in (dropKeys)!!) (m)!!.remove(k)
                var hdrs: Any? = (m)!!["headers"]
                if (hdrs is MutableMap<*, *>) {
                    var hm: MutableMap<*, *>? = hdrs as MutableMap<*, *>?
                    var hDrop: MutableList<Any?>? = ArrayList<Any?>()
                    for (e in (hm)!!.entries) if ((e)!!.value == null || "host".equals(java.lang.String.valueOf((e)!!.key), true)) (hDrop)!!.add((e)!!.key)
                    for (k in (hDrop)!!) (hm)!!.remove(k)
                }
                var xm: Any? = (m)!!["xmux"]
                if (xm is MutableMap<*, *>) {
                    var xmm: MutableMap<*, *>? = xm as MutableMap<*, *>?
                    var xDrop: MutableList<Any?>? = ArrayList<Any?>()
                    for (e in (xmm)!!.entries) if ((e)!!.value == null) (xDrop)!!.add((e)!!.key)
                    for (k in (xDrop)!!) (xmm)!!.remove(k)
                }
            }
            // Old sessionPlacement/sessionKey are not Xray keys;
            // rename to sessionIDPlacement/sessionIDKey (v2.96).
            if ((m)!!.containsKey("sessionPlacement") && !(m)!!.containsKey("sessionIDPlacement")) {
                (m)!!.put("sessionIDPlacement", (m)!!.remove("sessionPlacement"))
            } else (m)!!.remove("sessionPlacement")
            if ((m)!!.containsKey("sessionKey") && !(m)!!.containsKey("sessionIDKey")) {
                (m)!!.put("sessionIDKey", (m)!!.remove("sessionKey"))
            } else (m)!!.remove("sessionKey")
            // Unknown keys are an explicit error, never silently
            // dropped (downloadSettings stays rejected: nested
            // outbound).
            for (k in ArrayList((m)!!.keys)) {
                if (!((XHTTP_EXTRA_KEYS)!!.contains(k))) {
                    throw IllegalArgumentException("xhttp extra key unsupported: " + k)
                }
            }
            __loop108@ for (e in ((m)!!.entries)!!) {
                var v: Any? = (e)!!.value
                var k: String? = (e)!!.key
                if ("headers".equals(k)) {
                    if (!((v is MutableMap<*, *>))) {
                        throw IllegalArgumentException("xhttp extra headers must be an object")
                    }
                    var h: MutableMap<*, *>? = ((v) as MutableMap<*, *>?)
                    if (((h)!!.size > 64)) {
                        throw IllegalArgumentException("xhttp extra headers too many")
                    }
                    __loop109@ for (he in ((h)!!.entries)!!) {
                        var name: String? = java.lang.String.valueOf((he)!!.key)
                        if (!((name)!!.matches(Regex("[!#\$%&'*+\\-.^_`|~0-9A-Za-z]{1,128}")))) {
                            throw IllegalArgumentException("xhttp extra header name invalid")
                        }
                        if (!(cleanXhttpString((he)!!.value, 4096))) {
                            throw IllegalArgumentException("xhttp extra header values must be clean strings")
                        }
                    }
                } else if ("xmux".equals(k)) {
                    if (!((v is MutableMap<*, *>))) {
                        throw IllegalArgumentException("xhttp extra xmux must be an object")
                    }
                    var x: MutableMap<String?, Any?>? = ((v) as MutableMap<String?, Any?>?)
                    for (xk in ArrayList((x)!!.keys)) {
                        if (!((XHTTP_XMUX_KEYS)!!.contains(xk))) {
                            throw IllegalArgumentException("xhttp extra xmux key unsupported: " + xk)
                        }
                    }
                    __loop110@ for (xe in ((x)!!.entries)!!) {
                        // Practical per-key caps (P3-45).
                        var xmuxCap: Long = when ((xe)!!.key) {
                            "maxConcurrency", "maxConnections" -> 1024L
                            "cMaxReuseTimes", "hMaxRequestTimes" -> 100000L
                            else -> 86400L
                        }
                        var xmuxOk: Boolean = (if ("hKeepAlivePeriod".equals((xe)!!.key))
                            validXhttpInt((xe)!!.value, xmuxCap)
                            else validXhttpRange((xe)!!.value, xmuxCap))
                        if (!(xmuxOk)) {
                            throw IllegalArgumentException(("xhttp extra xmux value invalid: " + (xe)!!.key))
                        }
                    }
                } else if ((XHTTP_BOOL_KEYS)!!.contains((k)!!)) {
                    if (!((v is Boolean))) {
                        throw IllegalArgumentException(("xhttp extra value must be boolean: " + k))
                    }
                } else if ((XHTTP_INT_KEYS)!!.contains((k)!!)) {
                    var intCap: Long = if ("sessionIDLength".equals(k))
                        256L else 10000L
                    if (!(validXhttpInt(v, intCap))) {
                        throw IllegalArgumentException(("xhttp extra value must be an integer: " + k))
                    }
                    if ((v is String)) {
                        // batch7-31: emit a number, not string
                        (m)!!.put(k, java.lang.Long.parseLong(
                            ((v as String).trim { it <= ' ' })))
                    }
                } else if ((XHTTP_RANGE_KEYS)!!.contains((k)!!)) {
                    var rangeCap: Long = when (k) {
                        "xPaddingBytes" -> 100000L
                        "scMinPostsIntervalMs" -> 60000L
                        "scStreamUpServerSecs" -> 3600L
                        else -> 10000000L
                    }
                    if (!(validXhttpRange(v, rangeCap))) {
                        throw IllegalArgumentException(("xhttp extra value must be a range: " + k))
                    }
                } else if (java.util.Arrays.asList("xPaddingPlacement", "xPaddingMethod", "uplinkDataPlacement", "sessionIDPlacement", "seqPlacement").contains(k)) {
                    // Current Xray rejects an unknown placement/
                    // method at core startup; a clean-string check
                    // alone let a typo through to that failure.
                    if (!(v is String)) {
                        throw IllegalArgumentException(("xhttp extra value must be a clean string: " + k))
                    }
                    var enumValue: String = ((v as String?)!!.trim { it <= ' ' })
                    var enumOk: Boolean = when (k) {
                        "xPaddingPlacement" -> java.util.Arrays.asList("", "cookie", "header", "query", "queryInHeader").contains(enumValue)
                        "xPaddingMethod" -> java.util.Arrays.asList("", "repeat-x", "tokenish").contains(enumValue)
                        "uplinkDataPlacement" -> java.util.Arrays.asList("", "auto", "body", "cookie", "header").contains(enumValue)
                        else -> java.util.Arrays.asList("", "path", "cookie", "header", "query").contains(enumValue)
                    }
                    if (!(enumOk)) {
                        throw IllegalArgumentException(("xhttp extra value unsupported by current Xray: " + k + "=" + enumValue))
                    }
                } else if (!(cleanXhttpString(v, 256))) {
                    throw IllegalArgumentException(("xhttp extra value must be a clean string: " + k))
                }
            }
            // Current Xray interaction rules the per-key checks
            // cannot see: a zero lower bound in a non-zero range,
            // and xmux maxConnections together with maxConcurrency.
            var paddingBounds: LongArray? = xhttpRangeBounds((m)!!["xPaddingBytes"])
            if (paddingBounds != null && ((paddingBounds)!![1] > (0).toLong()) && ((paddingBounds)!![0] <= (0).toLong())) {
                throw IllegalArgumentException("xhttp extra xPaddingBytes cannot be disabled")
            }
            var postBounds: LongArray? = xhttpRangeBounds((m)!!["scMaxEachPostBytes"])
            if (postBounds != null && ((postBounds)!![1] > (0).toLong()) && ((postBounds)!![0] <= (0).toLong())) {
                throw IllegalArgumentException("xhttp extra scMaxEachPostBytes must be greater than 0")
            }
            var xmuxMap: Any? = (m)!!["xmux"]
            if (xmuxMap is MutableMap<*, *>) {
                var connBounds: LongArray? = xhttpRangeBounds(((xmuxMap as MutableMap<String?, Any?>?)!!)["maxConnections"])
                var concBounds: LongArray? = xhttpRangeBounds(((xmuxMap as MutableMap<String?, Any?>?)!!)["maxConcurrency"])
                if (connBounds != null && concBounds != null
                        && ((connBounds)!![1] > (0).toLong()) && ((concBounds)!![1] > (0).toLong())) {
                    throw IllegalArgumentException("xhttp extra xmux maxConnections cannot be specified together with maxConcurrency")
                }
            }
            // Current Xray sessionIDTable interaction rules:
            // a non-empty table needs a positive sessionIDLength,
            // enough table^length room, and ASCII characters only.
            // Predefined table names expand in the core first.
            var sessionTable: Any? = (m)!!["sessionIDTable"]
            if (sessionTable is String && !(((sessionTable as String?)!!).isEmpty())) {
                var table: String? = sessionTable as String?
                var tableSize: Int = (table)!!.length
                if (("ALPHABET").equals(table) || ("alphabet").equals(table)) tableSize = 26
                else if (("Alphabet").equals(table)) tableSize = 52
                else if (("BASE36").equals(table) || ("base36").equals(table)) tableSize = 36
                else if (("Base62").equals(table)) tableSize = 62
                else if (("HEX").equals(table) || ("hex").equals(table)) tableSize = 16
                else if (("number").equals(table)) tableSize = 10
                var sessionLengthValue: Any? = (m)!!["sessionIDLength"]
                var sessionLength: Long = if (sessionLengthValue is Number) ((sessionLengthValue as Number?)!!).toLong() else 0
                if (sessionLength <= 0) {
                    throw IllegalArgumentException("xhttp extra sessionIDLength must be greater than 0 with sessionIDTable")
                }
                if (Math.pow(tableSize.toDouble(), sessionLength.toDouble()) < 2147483648.0) {
                    throw IllegalArgumentException("xhttp extra sessionIDTable or sessionIDLength is too small")
                }
                var tableIndex: Int = 0
                while (tableIndex < (table)!!.length) {
                    if (((table)!![tableIndex]).toInt() >= 0x80) {
                        throw IllegalArgumentException("xhttp extra sessionIDTable must contain only ASCII characters")
                    }
                    tableIndex++
                }
            }
            return MiniJson.stringify(m)
        }

        /** tcpUserTimeout only on real TCP connections (reference
         *  rule): never kcp, never xhttp/xdrive TLS with alpn h3
         *  alone; SOCKS/HTTP always. */
        internal @JvmStatic fun tcpUserTimeoutApplies(p: Profile?, anti: AntiDpi?, type: String?, security: String?): Boolean {
            if (java.util.Arrays.asList("socks", "http").contains((p)!!.protocol)) return true
            if (!java.util.Arrays.asList("vless", "vmess", "trojan", "shadowsocks").contains((p)!!.protocol)) return false
            if (("kcp").equals(type) || ("mkcp").equals(type)) return false
            if ((("xhttp").equals(type) || ("xdrive").equals(type)) && ("tls").equals(security)) {
                var alpn: String = (if (!(((anti)!!.alpn)!!.isEmpty())) (anti)!!.alpn else (p)!!.`param`("alpn"))!!.trim { it <= ' ' }
                if (("h3").equals(alpn)) return false
            }
            return true
        }
        /** HY2 udphop interval: single value or "lo-hi" range,
         *  minimum 5, emitted as a string. */
        internal @JvmStatic fun hopIntervalRange(raw: String?, fallback: Int): String? {
            var t: String = ((raw) ?: "").trim { it <= ' ' }
            if ((t)!!.isEmpty()) return java.lang.String.valueOf(if (fallback < 5) 30 else fallback)
            var parts: Array<String?>? = (t)!!.split("-".toRegex()).toTypedArray()
            if (((parts)!!.size == 1)) {
                var v: Int = Profile.parseInt((parts)!![0])
                return java.lang.String.valueOf(if (v < 5) 30 else v)
            }
            if (((parts)!!.size == 2)) {
                var lo: Int = Math.max(5, Profile.parseInt((parts)!![0]))
                var hi: Int = Math.max(lo, Profile.parseInt((parts)!![1]))
                return (java.lang.String.valueOf(lo) + "-" + hi)
            }
            throw IllegalArgumentException("bad hysteria2 hop interval: " + t)
        }
        /** Server address canonicalised at build time (IDN ->
         *  punycode) so stored/overridden addresses that bypassed
         *  import canonicalisation still dial correctly. */
        internal @JvmStatic fun serverAddress(p: Profile?): String? {
            var a: String = ((p)!!.address ?: "").trim { it <= ' ' }
            if ((a)!!.isEmpty()) return a
            if ((a)!!.startsWith("[") && (a)!!.endsWith("]")) {
                a = (a)!!.substring(1, (a)!!.length - 1)
            }
            var canon: String? = Profile.canonicalHost(a)
            if (canon == null) {
                throw IllegalArgumentException("bad server address: " + a)
            }
            return canon
        }
        /** WG peer endpoint "host:port" with the host canonicalised
         *  the same way; a bare host stays a bare host. */
        internal @JvmStatic fun endpointAddress(ep: String?): String? {
            var e: String = ((ep) ?: "").trim { it <= ' ' }
            if ((e)!!.isEmpty()) return e
            if ((e)!!.startsWith("[")) {
                var close: Int = (e)!!.indexOf(']')
                if (close < 0) throw IllegalArgumentException("bad server address: " + e)
                var host6: String? = Profile.canonicalHost((e)!!.substring(1, close))
                if (host6 == null) throw IllegalArgumentException("bad server address: " + e)
                return ("[" + host6 + "]" + (e)!!.substring(close + 1))
            }
            var colon: Int = (e)!!.lastIndexOf(':')
            if (colon > 0 && ((e)!!.substring(colon + 1)).matches(Regex("[0-9]{1,5}"))) {
                var host: String? = Profile.canonicalHost((e)!!.substring(0, colon))
                if (host == null) throw IllegalArgumentException("bad server address: " + e)
                return (host + (e)!!.substring(colon))
            }
            var canon: String? = Profile.canonicalHost(e)
            if (canon == null) throw IllegalArgumentException("bad server address: " + e)
            return canon
        }
        /** remoteDNS list: IP entries only (a hostname entry is an
         *  explicit error, never silently dropped); empty falls
         *  back to the valid vpnDns (WG) or the reference defaults,
         *  IPv6 entries filtered when IPv6 is off. */
        internal @JvmStatic fun remoteDnsList(p: Profile?, o: XrayConfig.Options?, raw: String?, useVpnDns: Boolean, label: String?): MutableList<String?>? {
            var dns: MutableList<String?>? = ArrayList<String?>()
            for (d in (splitCsv(raw))!!) {
                if (((Routing.ipv4ToLong(d) >= (0).toLong()) || (Routing.expandIpv6(d) != null))) {
                    if ((o)!!.ipv6 || !((d)!!.contains(":"))) (dns)!!.add(d)
                } else if (!((d)!!.trim { it <= ' ' }.isEmpty())) {
                    throw IllegalArgumentException(label + " dns must be an IP: " + d)
                }
            }
            if ((dns)!!.isEmpty() && useVpnDns) {
                var plain: String = (if (((o)!!.vpnDns == null)) "" else ((o)!!.vpnDns)!!.trim { it <= ' ' })
                if (((Routing.ipv4ToLong(plain) >= (0).toLong())
                        || (Routing.expandIpv6(plain) != null && (o)!!.ipv6))) {
                    (dns)!!.add(plain)
                }
            }
            if ((dns)!!.isEmpty()) {
                (dns)!!.add("1.1.1.1")
                (dns)!!.add("1.0.0.1")
                if ((o)!!.ipv6) {
                    (dns)!!.add("2606:4700:4700::1111")
                    (dns)!!.add("2606:4700:4700::1001")
                }
            }
            return dns
        }
        /** Mux outbound block from the editor mux field (concurrency). */
        internal @JvmStatic fun muxJson(p: Profile?, supported: Boolean = true): String? {
            var type: String = ((p)!!.paramAny("type", "network"))!!.trim { it <= ' ' }.lowercase(Locale.ROOT)
            var xdrive: Boolean = ("xdrive").equals(type)
                && java.util.Arrays.asList("vless", "vmess", "trojan", "shadowsocks", "socks", "http").contains((p)!!.protocol)
            var mux: String = ((p)!!.`param`("mux"))!!.trim { it <= ' ' }
            var muxOn: Boolean = xdrive || (Profile.parseInt(mux) > 0) || ("true".equals(mux, true))
            var xudpRaw: String = ((p)!!.paramAny("xudpConcurrency", "muxXudpConcurrency"))!!.trim { it <= ' ' }
            var xudp443: String = ((p)!!.paramAny("xudpProxyUDP443", "muxXudpProxyUDP443"))!!.trim { it <= ' ' }.lowercase(Locale.ROOT)
            var reuseRaw: String = ((p)!!.paramAny("muxMaxReuseTimes", "maxReuseTimes"))!!.trim { it <= ' ' }
            var xreuseRaw: String = ((p)!!.paramAny("muxXudpMaxReuseTimes", "xudpMaxReuseTimes"))!!.trim { it <= ' ' }
            if (!((xudp443)!!.isEmpty())
                    && !(java.util.Arrays.asList("allow", "skip", "reject").contains(xudp443))) {
                throw IllegalArgumentException(("bad xudpProxyUDP443: " + xudp443))
            }
            if (!((reuseRaw)!!.isEmpty())) {
                var reuseCheck: Int = Profile.parseInt(reuseRaw)
                if (reuseCheck < 0 || reuseCheck > 100000) throw IllegalArgumentException("bad muxMaxReuseTimes")
            }
            if (!((xreuseRaw)!!.isEmpty())) {
                var xreuseCheck: Int = Profile.parseInt(xreuseRaw)
                if (xreuseCheck < 0 || xreuseCheck > 100000) throw IllegalArgumentException("bad muxXudpMaxReuseTimes")
            }
            if (!(supported) && !(xdrive)) return ""
            if (!(xdrive) && (("xhttp").equals(type) || ("splithttp").equals(type))) return ""
            if (!(muxOn)) return ""
            // Vision flow only survives on raw/tcp + tls/reality
            // (vlessOutbound clears it elsewhere); mux then carries
            // xudp only, no maxInnerConns/maxReuseTimes.
            var vision: Boolean = !(((p)!!.`param`("flow"))!!.trim { it <= ' ' }.isEmpty()) && !(xdrive)
            var conc: Int = Profile.parseInt(mux)
            if (conc <= 0) conc = 8
            if (conc > 1024) conc = 1024
            var muxSb: StringBuilder? = StringBuilder(",\"multiplex\":{")
            var muxFirst: Boolean = true
            if (!(vision)) {
                ((muxSb)!!.append("\"maxInnerConns\":")).append(conc)
                muxFirst = false
            }
            if (!(muxFirst)) (muxSb)!!.append(",")
            var xudpConc: Int = Profile.parseInt(xudpRaw)
            ((muxSb)!!.append("\"xudpMaxInnerConns\":")).append(
                if (!((xudpRaw)!!.isEmpty()) && xudpConc >= 0) Math.min(1024, xudpConc) else 8)
            if (!(vision) && !((reuseRaw)!!.isEmpty())) {
                ((muxSb)!!.append(",\"maxReuseTimes\":")).append(Profile.parseInt(reuseRaw))
            }
            if (!((xreuseRaw)!!.isEmpty())) {
                ((muxSb)!!.append(",\"xudpMaxReuseTimes\":")).append(Profile.parseInt(xreuseRaw))
            }
            if (xdrive && ("skip").equals(xudp443)) {
                throw IllegalArgumentException(
                    "xdrive xudpProxyUDP443 skip unsupported")
            }
            if (!((xudp443)!!.isEmpty())) {
                ((muxSb)!!.append(",\"xudpProxyUDP443\":")).append(q(xudp443))
            }
            return ((muxSb)!!.append("}"))!!.toString()
        }
        internal @JvmStatic fun vlessOutbound(p: Profile?, tag: String?, dialerTag: String?, o: XrayConfig.Options?): String? {
            var sb: StringBuilder? = StringBuilder()
            (((sb)!!.append("{\"tag\":"))!!.append(q(tag)))!!.append(",\"protocol\":\"vless\",\"settings\":{")
            ((((sb)!!.append("\"address\":"))!!.append(q(serverAddress(p))))!!.append(",\"port\":"))!!.append((p)!!.port)
            ((sb)!!.append(",\"id\":"))!!.append(q((p)!!.credential))
            var flow: String = ((p)!!.`param`("flow"))!!.trim { it <= ' ' }
            var flowType: String = ((p)!!.paramAny("type", "network"))!!.trim { it <= ' ' }.lowercase(Locale.ROOT)
            var flowSec: String = ((p)!!.`param`("security", "none"))!!.trim { it <= ' ' }.lowercase(Locale.ROOT)
            if (!java.util.Arrays.asList("", "tcp", "raw").contains(flowType)
                    || !java.util.Arrays.asList("tls", "reality").contains(flowSec)) {
                flow = ""
            }
            if (!((flow)!!.isEmpty())) {
                if (!java.util.Arrays.asList("xtls-rprx-vision", "xtls-rprx-vision-udp443").contains(flow)) {
                    throw IllegalArgumentException("vless flow unsupported by current Xray: " + flow)
                }
                ((sb)!!.append(",\"flow\":"))!!.append(q(flow))
            }
            // Current Xray-core requires an explicit VLESS encryption value;
            // ordinary VLESS links omit it and mean "none" (ML-KEM links carry
            // their real value in the encryption parameter).
            var enc: String = ((p)!!.`param`("encryption", "none"))!!.trim { it <= ' ' }
            if ((enc)!!.isEmpty()) enc = "none"
            if (!("none").equals(enc)) {
                var parts: Array<String?>? = (enc)!!.split("\\.".toRegex()).toTypedArray()
                var keyOk: Boolean = false
                if (((parts)!!.size == 4)) {
                    try {
                        var keyBytes: ByteArray? = B64.decode((parts)!![3])
                        keyOk = ((keyBytes != null) && ((keyBytes)!!.size > 0))
                    } catch (e: Exception) {
                        keyOk = false
                    }
                }
                if (((parts)!!.size != 4) || !("mlkem768x25519plus").equals((parts)!![0])
                        || !java.util.Arrays.asList("native", "xorpub", "random").contains((parts)!![1])
                        || !java.util.Arrays.asList("1rtt", "0rtt").contains((parts)!![2])
                        || !(keyOk)) {
                    throw IllegalArgumentException("vless encryption unsupported by current Xray: " + enc)
                }
            }
            ((sb)!!.append(",\"encryption\":"))!!.append(q(enc))
            (sb)!!.append(muxJson(p, true))
            (sb)!!.append("}")
            (sb)!!.append(streamSettings(p, dialerTag, o))
            (sb)!!.append("}")
            return (sb)!!.toString()
        }
        internal @JvmStatic fun vmessOutbound(p: Profile?, tag: String?, dialerTag: String?, o: XrayConfig.Options?): String? {
            var scy: String = ((p)!!.`param`("scy", "auto"))!!.trim { it <= ' ' }.lowercase(Locale.ROOT)
            if ((scy)!!.isEmpty()) scy = "auto"
            if (!java.util.Arrays.asList("auto", "aes-128-gcm", "chacha20-poly1305").contains(scy)) {
                throw IllegalArgumentException("vmess security unsupported by current Xray: " + scy)
            }
            var sb: StringBuilder? = StringBuilder()
            (((sb)!!.append("{\"tag\":"))!!.append(q(tag)))!!.append(",\"protocol\":\"vmess\",\"settings\":{")
            ((((sb)!!.append("\"address\":"))!!.append(q(serverAddress(p))))!!.append(",\"port\":"))!!.append((p)!!.port)
            ((sb)!!.append(",\"id\":"))!!.append(q((p)!!.credential))
            var alterId: Int = Profile.parseInt((p)!!.paramAny("alterId", "aid"))
            if ((alterId > 0)) {
                throw IllegalArgumentException("vmess alterId unsupported by current Xray: " + alterId)
            }
            ((sb)!!.append(",\"security\":")).append(q(scy))
            (sb)!!.append(muxJson(p, true))
            (sb)!!.append("}")
            (sb)!!.append(streamSettings(p, dialerTag, o))
            (sb)!!.append("}")
            return (sb)!!.toString()
        }
        internal @JvmStatic fun trojanOutbound(p: Profile?, tag: String?, dialerTag: String?, o: XrayConfig.Options?): String? {
            var sb: StringBuilder? = StringBuilder()
            (((sb)!!.append("{\"tag\":"))!!.append(q(tag)))!!.append(",\"protocol\":\"trojan\",\"settings\":{")
            ((((sb)!!.append("\"address\":"))!!.append(q(serverAddress(p))))!!.append(",\"port\":"))!!.append((p)!!.port)
            ((sb)!!.append(",\"password\":"))!!.append(q((p)!!.credential))
            var tFlow: String = ((p)!!.`param`("flow"))!!.trim { it <= ' ' }
            if ("xdrive".equals(((p)!!.paramAny("type", "network"))!!.trim { it <= ' ' }, true)) {
                tFlow = ""
            }
            if (!((tFlow)!!.isEmpty())) {
                if (!java.util.Arrays.asList("xtls-rprx-vision", "xtls-rprx-vision-udp443").contains(tFlow)) {
                    throw IllegalArgumentException("trojan flow unsupported by current Xray: " + tFlow)
                }
                ((sb)!!.append(",\"flow\":")).append(q(tFlow))
            }
            (sb)!!.append(muxJson(p, false))
            (sb)!!.append("}")
            (sb)!!.append(streamSettings(p, dialerTag, o))
            (sb)!!.append("}")
            return (sb)!!.toString()
        }
        internal @JvmStatic fun shadowsocksOutbound(p: Profile?, tag: String?, dialerTag: String?, o: XrayConfig.Options?): String? {
            // Empty method reached the core as "" (qa v3.04).
            var ssMethod: String = ((p)!!.`param`("method"))!!.trim { it <= ' ' }.lowercase(Locale.ROOT)
            if ((ssMethod)!!.isEmpty()) {
                throw IllegalArgumentException("shadowsocks method required")
            }
            if (!java.util.Arrays.asList("aes-128-gcm", "aead_aes_128_gcm", "aes-256-gcm", "aead_aes_256_gcm",
                    "chacha20-poly1305", "aead_chacha20_poly1305", "chacha20-ietf-poly1305",
                    "xchacha20-poly1305", "aead_xchacha20_poly1305", "xchacha20-ietf-poly1305",
                    "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305").contains(ssMethod)) {
                throw IllegalArgumentException("shadowsocks method unsupported by current Xray: " + ssMethod)
            }
            if ((!(((p)!!.`param`("plugin"))!!.isEmpty()) && !(Profile.ssPluginWs(p)))) {
                throw IllegalArgumentException((("Shadowsocks plugin '" + (p)!!.`param`("plugin")) + "' is not supported by the Xray core"))
            }
            var sb: StringBuilder? = StringBuilder()
            (((sb)!!.append("{\"tag\":"))!!.append(q(tag)))!!.append(",\"protocol\":\"shadowsocks\",\"settings\":{")
            ((((sb)!!.append("\"address\":"))!!.append(q(serverAddress(p))))!!.append(",\"port\":"))!!.append((p)!!.port)
            ((sb)!!.append(",\"method\":"))!!.append(q(ssMethod))
            ((sb)!!.append(",\"password\":"))!!.append(q((p)!!.credential))
            var uot: String? = (p)!!.paramAny("udp-over-tcp", "udpOverTcp", "uot")
            if (("true".equals(uot, true) || "1".equals(uot))) {
                throw IllegalArgumentException("shadowsocks udp-over-tcp unsupported by current Xray")
            }
            (sb)!!.append(muxJson(p, false))
            (sb)!!.append("}")
            // Only emit streamSettings when transport/security/chain needs it;
            // plain SS UDP must not be wrapped in a stream transport.
            // Explicit type=raw is the same plain transport as tcp
            // (v3.03 audit) and "fm" is a finalMask spelling that
            // was silently lost here.
            var ssType: String = ((p)!!.`param`("type", "tcp"))!!.trim { it <= ' ' }.lowercase(Locale.ROOT)
            var ssPlainType: Boolean = ((ssType)!!.isEmpty() || (ssType)!!.equals("tcp") || (ssType)!!.equals("raw"))
            var ssHeader: String = ((p)!!.paramAny("headerType", "header_type"))!!.trim { it <= ' ' }.lowercase(Locale.ROOT)
            var ssAnti: AntiDpi? = ((o)!!.antiDpi)!!.mergedOver(AntiDpi.fromProfile(p))
            var ssTutRaw: String = ((p)!!.`param`("tcpUserTimeout"))!!.trim { it <= ' ' }
            if (((((!((dialerTag)!!.isEmpty()) || !("none".equals(((p)!!.`param`("security", "none"))!!.trim { it <= ' ' }, true))) || !(ssPlainType)) || !(((ssAnti)!!.buildDialMode())!!.isEmpty()) || !(((ssAnti)!!.dialMode)!!.trim { it <= ' ' }.isEmpty()) && !("none".equals(((ssAnti)!!.dialMode)!!.trim { it <= ' ' }, true)) && !("normal".equals(((ssAnti)!!.dialMode)!!.trim { it <= ' ' }, true))) || !(((p)!!.paramAny("exit_finalmask", "exitFinalMask", "finalMask", "finalmask", "fm"))!!.isEmpty()) || ((ssAnti)!!.fragmentEnabled) || (!((ssTutRaw)!!.isEmpty()) && Profile.parseInt(ssTutRaw) != 0) || (!((ssHeader)!!.isEmpty()) && !((ssHeader)!!.equals("none"))) || !(((p)!!.`param`("targetStrategy"))!!.isEmpty()) || !((((o)!!.targetStrategy ?: "")!!.trim { it <= ' ' }).isEmpty()) || !(((p)!!.paramAny("tcpUserTimeout", "happyEyeballs", "heTryDelayMs", "heInterleave", "heMaxConcurrentTry", "hePrioritizeIPv6", "tcpKeepAliveInterval", "tcpKeepAliveIdle", "tcpMptcp"))!!.isEmpty()))) {
                (sb)!!.append(streamSettings(p, dialerTag, o))
            }
            (sb)!!.append("}")
            return (sb)!!.toString()
        }
        internal @JvmStatic fun socksHttpOutbound(p: Profile?, tag: String?, dialerTag: String?, proto: String?, o: XrayConfig.Options?): String? {
            var sb: StringBuilder? = StringBuilder()
            if ("4".equals(((p)!!.`param`("socksVersion"))!!.trim { it <= ' ' })) {
                throw IllegalArgumentException("socks4-unsupported-by-core")
            }
            (((((sb)!!.append("{\"tag\":"))!!.append(q(tag)))!!.append(",\"protocol\":"))!!.append(q(proto)))!!.append(",\"settings\":{")
            ((((sb)!!.append("\"address\":"))!!.append(q(serverAddress(p))))!!.append(",\"port\":"))!!.append((p)!!.port)
            // Password-only credentials (socks://:secret@host) must
            // still emit auth (audit v3.02).
            if ((!(((p)!!.credential)!!.isEmpty()) || !(((p)!!.`param`("pass"))!!.isEmpty()))) {
                ((sb)!!.append(",\"user\":"))!!.append(q((p)!!.credential))
                ((sb)!!.append(",\"pass\":"))!!.append(q((p)!!.`param`("pass")))
            }
            (sb)!!.append(muxJson(p, false))
            (sb)!!.append("}")
            var skType: String = ((p)!!.`param`("type", "tcp"))!!.trim { it <= ' ' }.lowercase(Locale.ROOT)
            var skPlainType: Boolean = ((skType)!!.isEmpty() || (skType)!!.equals("tcp") || (skType)!!.equals("raw"))
            var skHeader: String = ((p)!!.paramAny("headerType", "header_type"))!!.trim { it <= ' ' }.lowercase(Locale.ROOT)
            var skAnti: AntiDpi? = ((o)!!.antiDpi)!!.mergedOver(AntiDpi.fromProfile(p))
            var skTutRaw: String = ((p)!!.`param`("tcpUserTimeout"))!!.trim { it <= ' ' }
            if (((((!((dialerTag)!!.isEmpty()) || (!((((p)!!.`param`("security"))!!.trim { it <= ' ' })!!.isEmpty()) && !("none".equals(((p)!!.`param`("security"))!!.trim { it <= ' ' }, true)))) || !(skPlainType)) || !(((skAnti)!!.buildDialMode())!!.isEmpty()) || !(((skAnti)!!.dialMode)!!.trim { it <= ' ' }.isEmpty()) && !("none".equals(((skAnti)!!.dialMode)!!.trim { it <= ' ' }, true)) && !("normal".equals(((skAnti)!!.dialMode)!!.trim { it <= ' ' }, true))) || !(((p)!!.paramAny("exit_finalmask", "exitFinalMask", "finalMask", "finalmask", "fm"))!!.isEmpty()) || ((skAnti)!!.fragmentEnabled) || (!((skTutRaw)!!.isEmpty()) && Profile.parseInt(skTutRaw) != 0) || (!((skHeader)!!.isEmpty()) && !((skHeader)!!.equals("none"))) || !(((p)!!.`param`("targetStrategy"))!!.isEmpty()) || !((((o)!!.targetStrategy ?: "")!!.trim { it <= ' ' }).isEmpty()) || !(((p)!!.paramAny("tcpUserTimeout", "happyEyeballs", "heTryDelayMs", "heInterleave", "heMaxConcurrentTry", "hePrioritizeIPv6", "tcpKeepAliveInterval", "tcpKeepAliveIdle", "tcpMptcp"))!!.isEmpty()))) {
                (sb)!!.append(streamSettings(p, dialerTag, o))
            }
            (sb)!!.append("}")
            return (sb)!!.toString()
        }
        internal @JvmStatic fun validWgCidr(entry: String?): Boolean {
            var e: String = ((entry)!!.trim { it <= ' ' })
            if ((e)!!.isEmpty()) return false
            var slash: Int = (e)!!.lastIndexOf('/')
            var ip: String? = if (slash >= 0) (e)!!.substring(0, slash) else e
            var isV4: Boolean = Routing.ipv4ToLong(ip) >= (0).toLong()
            var isV6: Boolean = Routing.expandIpv6(ip) != null
            if (!(isV4 || isV6)) return false
            if (slash < 0) return true
            var prefix: String? = (e)!!.substring(slash + 1)
            if (!((prefix)!!.matches(Regex("[0-9]{1,3}")))) return false
            var n: Int = java.lang.Integer.parseInt(prefix)
            return if (isV4) n <= 32 else n <= 128
        }
        internal @JvmStatic fun validWgPeerCidr(entry: String?): Boolean {
            var e: String = ((entry)!!.trim { it <= ' ' })
            if ((e)!!.isEmpty()) return false
            var slash: Int = (e)!!.lastIndexOf('/')
            var ip: String? = if (slash >= 0) (e)!!.substring(0, slash) else e
            var isV4: Boolean = Routing.ipv4ToLong(ip) >= (0).toLong()
            var isV6: Boolean = Routing.expandIpv6(ip) != null
            if (!(isV4 || isV6)) return false
            if (slash < 0) return true
            var prefix: String? = (e)!!.substring(slash + 1)
            if (!((prefix)!!.matches(Regex("[0-9]{1,3}")))) return false
            var n: Int = java.lang.Integer.parseInt(prefix)
            return if (isV4) n <= 32 else n <= 128
        }
        internal @JvmStatic fun wireguardOutbound(p: Profile?, tag: String?, o: XrayConfig.Options?, dialerTag: String?): String? {
            var sb: StringBuilder? = StringBuilder()
            (((sb)!!.append("{\"tag\":"))!!.append(q(tag)))!!.append(",\"protocol\":\"wireguard\",\"settings\":{")
            ((sb)!!.append("\"secretKey\":"))!!.append(q((p)!!.credential))
            var addrs: MutableList<String?>? = filterIpv6IfNeeded(
                splitCsv((p)!!.`param`("address", "10.0.0.2/32")),
                (o)!!.ipv6)
            if ((addrs)!!.isEmpty()) (addrs)!!.add("10.0.0.2/32")
            // Address/allowedIPs reached the WireGuard device
            // unvalidated; a bad CIDR fails only inside the core.
            for (addrEntry in (addrs)!!) {
                if (!(validWgCidr(addrEntry))) {
                    throw IllegalArgumentException("wireguard address unsupported by current Xray: " + addrEntry)
                }
            }
            ((sb)!!.append(",\"address\":"))!!.append(strArray(addrs))
            var wgServer: String? = serverAddress(p)
            var endpoint: String? = (if (((wgServer)!!.contains(":"))) ((("[" + wgServer) + "]:") + (p)!!.port) else ((wgServer + ":") + (p)!!.port))
            ((sb)!!.append(",\"peers\":[{\"endpoint\":"))!!.append(q(endpoint))
            ((sb)!!.append(",\"publicKey\":"))!!.append(q((p)!!.`param`("publicKey")))
            if (!(((p)!!.`param`("presharedKey"))!!.isEmpty())) {
                ((sb)!!.append(",\"preSharedKey\":"))!!.append(q((p)!!.`param`("presharedKey")))
            }
            // batch9-25: WG keepalive default 25 for NAT migration.
            var keepalive: Int = Profile.parseInt((p)!!.`param`("keepalive", "25"))
            if (((keepalive < 0) || (keepalive > 65535))
                    || (!(((p)!!.`param`("keepalive"))!!.trim { it <= ' ' }.isEmpty())
                        && !(((p)!!.`param`("keepalive"))!!.trim { it <= ' ' }.matches(Regex("[0-9]+"))))) {
                throw IllegalArgumentException("wireguard keepalive out of range")
            }
            if ((keepalive > 0)) {
                ((sb)!!.append(",\"keepAlive\":"))!!.append(keepalive)
            }
            var allowed: MutableList<String?>? = filterIpv6IfNeeded(
                splitCsv((p)!!.`param`("allowedIPs", "0.0.0.0/0,::/0")),
                (o)!!.ipv6)
            if ((allowed)!!.isEmpty()) (allowed)!!.add("0.0.0.0/0")
            for (allowedEntry in (allowed)!!) {
                if (!(validWgCidr(allowedEntry))) {
                    throw IllegalArgumentException("wireguard allowedIPs unsupported by current Xray: " + allowedEntry)
                }
            }
            ((sb)!!.append(",\"allowedIPs\":"))!!.append(strArray(allowed))
            // Extra imported peers (wg_peerN_*) are emitted too; dropping
            // them silently changed routing (audit v2.24).
            // Second .conf peer is stored as wg_peer1_* (audit v2.30:
            // loop started at 2 and read camelCase keys, so the peer
            // never reached the config).
            var i____loop111: Int = 1
            __loop111@ while ((i____loop111 <= 8)) {
                var pk: String? = (p)!!.`param`((("wg_peer" + i____loop111) + "_publicKey"))
                if ((pk)!!.isEmpty()) {
                    pk = (p)!!.`param`((("wg_peer" + i____loop111) + "_publickey"))
                }
                if ((pk)!!.isEmpty()) {
                    i____loop111++
                    continue@__loop111
                }
                var ep: String? = (p)!!.paramAny((("wg_peer" + i____loop111) + "_endpoint"), (("wg_peer" + i____loop111) + "_address"))
                (sb)!!.append(",{")
                if (!((ep)!!.isEmpty())) {
                    (((sb)!!.append("\"endpoint\":"))!!.append(q(endpointAddress(ep))))!!.append(",")
                }
                ((sb)!!.append("\"publicKey\":"))!!.append(q(pk))
                var psk: String? = (p)!!.paramAny((("wg_peer" + i____loop111) + "_presharedKey"), (("wg_peer" + i____loop111) + "_preSharedKey"), (("wg_peer" + i____loop111) + "_presharedkey"))
                if (!((psk)!!.isEmpty())) {
                    ((sb)!!.append(",\"preSharedKey\":"))!!.append(q(psk))
                }
                var pKeepRaw: String? = (p)!!.paramAny((("wg_peer" + i____loop111) + "_persistentkeepalive"), (("wg_peer" + i____loop111) + "_persistentKeepAlive"), (("wg_peer" + i____loop111) + "_keepalive"))
                var pKeep: Int = Profile.parseInt(pKeepRaw)
                if ((!((pKeepRaw)!!.trim { it <= ' ' }.isEmpty())) && (((pKeep < 0) || (pKeep > 65535)) || !((pKeepRaw)!!.trim { it <= ' ' }.matches(Regex("[0-9]+"))))) {
                    throw IllegalArgumentException("wireguard peer keepalive out of range")
                }
                if ((pKeep > 0)) {
                    ((sb)!!.append(",\"keepAlive\":"))!!.append(pKeep)
                }
                var pAllowed: MutableList<String?>? = filterIpv6IfNeeded(splitCsv((p)!!.paramAny((("wg_peer" + i____loop111) + "_allowedIPs"), (("wg_peer" + i____loop111) + "_allowedips"))), (o)!!.ipv6)
                if (!((pAllowed)!!.isEmpty())) {
                    for (pAllowedEntry in (pAllowed)!!) {
                        if (!(validWgPeerCidr(pAllowedEntry))) {
                            throw IllegalArgumentException("wireguard peer allowedIPs unsupported by current Xray: " + pAllowedEntry)
                        }
                    }
                    ((sb)!!.append(",\"allowedIPs\":"))!!.append(strArray(pAllowed))
                }
                (sb)!!.append("}")
                i____loop111++
            }
            var extraPeer: Int = 9
            while ((extraPeer <= 64)) {
                var epk: String? = (p)!!.paramAny((("wg_peer" + extraPeer) + "_publicKey"), (("wg_peer" + extraPeer) + "_publickey"))
                if ((epk)!!.isEmpty()) { extraPeer++; continue }
                var eep: String? = (p)!!.paramAny((("wg_peer" + extraPeer) + "_endpoint"), (("wg_peer" + extraPeer) + "_address"))
                (sb)!!.append(",{")
                if (!((eep)!!.isEmpty())) {
                    (((sb)!!.append("\"endpoint\":")).append(q(endpointAddress(eep)))).append(",")
                }
                ((sb)!!.append("\"publicKey\":")).append(q(epk))
                var epsk: String? = (p)!!.paramAny((("wg_peer" + extraPeer) + "_presharedKey"), (("wg_peer" + extraPeer) + "_preSharedKey"), (("wg_peer" + extraPeer) + "_presharedkey"))
                if (!((epsk)!!.isEmpty())) {
                    ((sb)!!.append(",\"preSharedKey\":")).append(q(epsk))
                }
                var epKeepRaw: String? = (p)!!.paramAny((("wg_peer" + extraPeer) + "_persistentkeepalive"), (("wg_peer" + extraPeer) + "_persistentKeepAlive"), (("wg_peer" + extraPeer) + "_keepalive"))
                var epKeep: Int = Profile.parseInt(epKeepRaw)
                if ((!((epKeepRaw)!!.trim { it <= ' ' }.isEmpty())) && (((epKeep < 0) || (epKeep > 65535)) || !((epKeepRaw)!!.trim { it <= ' ' }.matches(Regex("[0-9]+"))))) {
                    throw IllegalArgumentException("wireguard peer keepalive out of range")
                }
                if ((epKeep > 0)) {
                    ((sb)!!.append(",\"keepAlive\":")).append(epKeep)
                }
                var epAllowed: MutableList<String?>? = filterIpv6IfNeeded(splitCsv((p)!!.paramAny((("wg_peer" + extraPeer) + "_allowedIPs"), (("wg_peer" + extraPeer) + "_allowedips"))), (o)!!.ipv6)
                if (!((epAllowed)!!.isEmpty())) {
                    for (epAllowedEntry in (epAllowed)!!) {
                        if (!(validWgPeerCidr(epAllowedEntry))) {
                            throw IllegalArgumentException("wireguard peer allowedIPs unsupported by current Xray: " + epAllowedEntry)
                        }
                    }
                    ((sb)!!.append(",\"allowedIPs\":")).append(strArray(epAllowed))
                }
                (sb)!!.append("}")
                extraPeer++
            }
            for (e in ((p)!!.params)!!.entries) {
                var mPeer: java.util.regex.Matcher? = (java.util.regex.Pattern.compile("^wg_peer([0-9]+)_")).matcher((e)!!.key)
                if ((mPeer)!!.find() && (java.lang.Integer.parseInt((mPeer)!!.group(1)) > 64)) {
                    throw IllegalArgumentException("too many wireguard peers")
                }
            }
            (sb)!!.append("]")
            (sb)!!.append(",\"noKernelTun\":true")
            var mtu: Int = Profile.parseInt((p)!!.`param`("mtu", "1420"))
            if (((mtu < 576) || (mtu > 9000))) {
                mtu = 1420
            }
            ((sb)!!.append(",\"mtu\":"))!!.append(mtu)
            var reserved: IntArray? = parseReserved((p)!!.`param`("reserved"))
            if ((reserved == null) && !(((p)!!.`param`("reserved"))!!.trim { it <= ' ' }.isEmpty())) {
                throw IllegalArgumentException("wireguard reserved invalid")
            }
            if ((reserved != null)) {
                (((((((sb)!!.append(",\"reserved\":["))!!.append((reserved)!![0]))!!.append(","))!!.append((reserved)!![1]))!!.append(","))!!.append((reserved)!![2]))!!.append("]")
            }
            var dns: MutableList<String?>? = remoteDnsList(p, o, (p)!!.`param`("dns"), true, "wireguard")
            ((sb)!!.append(",\"remoteDNS\":")).append(strArray(dns))
            (sb)!!.append(muxJson(p, false))
            (sb)!!.append("}")
            var wgFm: String? = validatedFinalMask((p)!!.paramAny("exit_finalmask", "exitFinalMask", "finalMask", "finalmask", "fm"))
            var wgAnti: AntiDpi? = ((o)!!.antiDpi)!!.mergedOver(AntiDpi.fromProfile(p))
            var wgIssues: MutableList<String?>? = (wgAnti)!!.validate()
            if (!((wgIssues)!!.isEmpty())) {
                throw IllegalArgumentException(("anti-dpi: " + joinCsv(",", wgIssues)))
            }
            var wgDial: String? = (wgAnti)!!.buildDialMode()
            var wgSockopt: String = sockoptJson(p, dialerTag, o,
                "", wgDial, false)
            if ((!((wgFm)!!.isEmpty()) && !"{}".equals(wgFm))
                    || !(wgSockopt.isEmpty())) {
                (sb)!!.append(",\"streamSettings\":{")
                var wgFirst: Boolean = true
                if (!((wgFm)!!.isEmpty()) && !"{}".equals(wgFm)) {
                    ((sb)!!.append("\"finalmask\":")).append(wgFm)
                    wgFirst = false
                }
                if (!(wgSockopt.isEmpty())) {
                    if (!(wgFirst)) (sb)!!.append(",")
                    (sb)!!.append(wgSockopt.substring(1))
                }
                (sb)!!.append("}")
            }
            (sb)!!.append("}")
            return (sb)!!.toString()
        }
        /**
             * MASQUE CONNECT-IP outbound (stock core >= 26.10.10; bundled core is
             * 26.12.30): protocol masque + streamSettings.method=masque + TLS.
             * WARP form: masqueSettings.warp{privateKey(P-256),publicKey,address[]},
             * which excludes user/pass. Plain form: host/path/user/pass.
             */
        internal @JvmStatic fun validMasqueFingerprint(fp: String?): String? {
            var v: String = ((fp) ?: "").trim { it <= ' ' }.lowercase(Locale.ROOT)
            if ((v)!!.isEmpty() || ("none").equals(v)) return ""
            if (!("unsafe").equals(v) && !java.util.Arrays.asList("360", "android", "chrome", "edge", "firefox", "hello360_11_0", "hello360_7_5", "hello360_auto", "helloandroid_11_okhttp", "hellochrome_100", "hellochrome_100_psk", "hellochrome_102", "hellochrome_106_shuffle", "hellochrome_112_psk_shuf", "hellochrome_114_padding_psk_shuf", "hellochrome_115_pq", "hellochrome_115_pq_psk", "hellochrome_120", "hellochrome_120_pq", "hellochrome_131", "hellochrome_133", "hellochrome_155", "hellochrome_58", "hellochrome_62", "hellochrome_70", "hellochrome_72", "hellochrome_83", "hellochrome_87", "hellochrome_96", "hellochrome_auto", "helloedge_106", "helloedge_85", "helloedge_auto", "hellofirefox_102", "hellofirefox_105", "hellofirefox_120", "hellofirefox_148", "hellofirefox_55", "hellofirefox_56", "hellofirefox_63", "hellofirefox_65", "hellofirefox_99", "hellofirefox_auto", "hellogolang", "helloios_11_1", "helloios_12_1", "helloios_13", "helloios_14", "helloios_auto", "helloqq_11_1", "helloqq_auto", "hellorandomized", "hellorandomizedalpn", "hellorandomizednoalpn", "hellosafari_16_0", "hellosafari_26_3", "hellosafari_auto", "ios", "qq", "random", "randomized", "randomizednoalpn", "safari", "unsafe").contains(v)) {
                throw IllegalArgumentException("masque fingerprint unknown to current Xray: " + v)
            }
            return v
        }
        internal @JvmStatic fun validMasqueWarpCidr(entry: String?): Boolean {
            var e: String = ((entry)!!.trim { it <= ' ' })
            if ((e)!!.isEmpty()) return false
            var slash: Int = (e)!!.lastIndexOf('/')
            var ip: String? = if (slash >= 0) (e)!!.substring(0, slash) else e
            var isV4: Boolean = Routing.ipv4ToLong(ip) >= (0).toLong()
            var isV6: Boolean = Routing.expandIpv6(ip) != null
            if (!(isV4 || isV6)) return false
            if (slash < 0) return true
            var prefix: String? = (e)!!.substring(slash + 1)
            if (!((prefix)!!.matches(Regex("[0-9]{1,3}")))) return false
            var n: Int = java.lang.Integer.parseInt(prefix)
            return if (isV4) n <= 32 else n <= 128
        }
        internal @JvmStatic fun masqueOutbound(p: Profile?, tag: String?, dialerTag: String?, o: XrayConfig.Options?): String? {
            var warpPriv: String? = (p)!!.paramAny("privateKey", "masquePrivateKey", "warpPrivateKey", "private_key")
            var warpPub: String? = (p)!!.paramAny("publicKey", "masquePublicKey", "warpPublicKey", "public_key")
            var warpAddr: String? = (p)!!.paramAny("address", "warpAddress", "tunnelAddress", "masqueAddress")
            var warp: Boolean = !((warpPriv)!!.isEmpty())
            var sb: StringBuilder? = StringBuilder()
            (((sb)!!.append("{\"tag\":"))!!.append(q(tag)))!!.append(",\"protocol\":\"masque\",\"settings\":{")
            ((((sb)!!.append("\"address\":")).append(q(serverAddress(p)))).append(",\"port\":")).append((p)!!.port)
            var dns: MutableList<String?>? = remoteDnsList(p, o, (p)!!.paramAny("dns", "remoteDNS"), false, "masque")
            ((sb)!!.append(",\"remoteDNS\":")).append(strArray(dns))
            (sb)!!.append("}")
            (sb)!!.append(",\"streamSettings\":{\"method\":\"masque\",\"masqueSettings\":{")
            var first: Boolean = true
            var host: String? = (p)!!.paramAny("host", "authority")
            if (((host)!!.any { it.code < 0x20 || it.code == 0x7f })
                    || ((p)!!.`param`("path"))!!.any {
                        it.code < 0x20 || it.code == 0x7f }) {
                throw IllegalArgumentException("control character in masque host/path")
            }
            if (!((host)!!.isEmpty())) {
                ((sb)!!.append("\"host\":")).append(q(host))
                first = false
            }
            var path: String? = (p)!!.`param`("path")
            if (!((path)!!.isEmpty())) {
                if (!(first)) {
                    (sb)!!.append(",")
                }
                ((sb)!!.append("\"path\":")).append(q(path))
                first = false
            }
            if (warp) {
                if (!(first)) {
                    (sb)!!.append(",")
                }
                ((sb)!!.append("\"warp\":{\"privateKey\":")).append(q(warpPriv))
                if (!((warpPub)!!.isEmpty())) {
                    ((sb)!!.append(",\"publicKey\":")).append(q(warpPub))
                }
                // Current Xray requires warp address, at most one
                // IPv4 and one IPv6 entry; empty/invalid failed
                // only at core startup.
                var warpAddrs: MutableList<String?>? =
                    filterIpv6IfNeeded(splitCsv(warpAddr), (o)!!.ipv6)
                if ((warpAddrs)!!.isEmpty() && !((o)!!.ipv6)) {
                    (warpAddrs)!!.add("172.16.0.2/32")
                }
                var warpV4: Int = 0
                var warpV6: Int = 0
                for (warpEntry in (warpAddrs)!!) {
                    if (!(validMasqueWarpCidr(warpEntry))) {
                        throw IllegalArgumentException("masque warp address unsupported by current Xray: " + warpEntry)
                    }
                    var warpIp: String? = (warpEntry)!!.substringBefore('/')
                    if (Routing.ipv4ToLong(warpIp) >= (0).toLong()) warpV4++ else warpV6++
                }
                if (((warpAddrs)!!.isEmpty() || warpV4 > 1 || warpV6 > 1)) {
                    throw IllegalArgumentException("masque warp address unsupported by current Xray: need at most one IPv4 and one IPv6")
                }
                ((sb)!!.append(",\"address\":")).append(strArray(warpAddrs))
                (sb)!!.append("}")
                first = false
            } else if ((!(((p)!!.credential)!!.isEmpty()) || !(((p)!!.`param`("user"))!!.isEmpty()))) {
                if (!(first)) {
                    (sb)!!.append(",")
                }
                ((sb)!!.append("\"user\":")).append(q((p)!!.`param`("user", (p)!!.credential)))
                ((sb)!!.append(",\"pass\":")).append(q((p)!!.`param`("pass")))
                first = false
            }
            var masqueHeadersRaw: String = ((p)!!.`param`("headers"))!!.trim { it <= ' ' }
            if (!((masqueHeadersRaw)!!.isEmpty())) {
                var masqueHeaders: MutableMap<String?, Any?>? = null
                try {
                    masqueHeaders = MiniJson.parseObject(masqueHeadersRaw)
                } catch (e: Exception) {
                    throw IllegalArgumentException("masque headers must be a JSON object with string values")
                }
                if (masqueHeaders == null
                        || masqueHeaders.values.any { it !is String }) {
                    throw IllegalArgumentException("masque headers must be a JSON object with string values")
                }
                if (!(first)) {
                    (sb)!!.append(",")
                }
                ((sb)!!.append("\"headers\":")).append(MiniJson.stringify(masqueHeaders))
                first = false
            }
            (sb)!!.append("},\"security\":\"tls\",\"tlsSettings\":{")
            var masqueAnti: AntiDpi? = ((o)!!.antiDpi)!!.mergedOver(AntiDpi.fromProfile(p))
            var masqueIssues: MutableList<String?>? = (masqueAnti)!!.validate()
            if (!((masqueIssues)!!.isEmpty())) {
                throw IllegalArgumentException(("anti-dpi: " + joinCsv(",", masqueIssues)))
            }
            var sni: String? = (p)!!.paramAny("sni", "serverName")
            if (((sni)!!.isEmpty() && warp)) {
                sni = "consumer-masque.cloudflareclient.com"
            }
            if ((sni)!!.isEmpty()) {
                sni = host
            }
            var tFirst: Boolean = true
            if (!((sni)!!.isEmpty())) {
                ((sb)!!.append("\"serverName\":")).append(q(sni))
                tFirst = false
            }
            var alpn: String? = ((p)!!.`param`("alpn"))!!.trim { it <= ' ' }.lowercase(Locale.ROOT)
            var httpVersion: String? = ((p)!!.paramAny("httpVersion", "http_version", "transport"))!!.lowercase(Locale.ROOT)
            if (((alpn)!!.isEmpty() && (((httpVersion)!!.equals("h2") || (httpVersion)!!.equals("http2"))))) {
                alpn = "h2"
            }
            if (((alpn)!!.isEmpty() && (((httpVersion)!!.equals("h3") || (httpVersion)!!.equals("http3"))))) {
                alpn = "h3"
            }
            if ((alpn)!!.isEmpty()) {
                alpn = "h3"
            }
            if (!(tFirst)) {
                (sb)!!.append(",")
            }
            ((sb)!!.append("\"alpn\":")).append(strArray(splitCsv(alpn)))
            tFirst = false
            var fp: String? = validMasqueFingerprint((p)!!.`param`("fp"))
            var masqueH2: Boolean = ("h2").equals(alpn)
            if (masqueH2 && !("unsafe").equals(fp)
                    && (!(((masqueAnti)!!.cipherSuites)!!.isEmpty())
                    || !(((p)!!.`param`("curvePreferences"))!!.trim { it <= ' ' }.isEmpty()))) {
                throw IllegalArgumentException("unsupported:cipher-curve-need-unsafe-fingerprint")
            }
            if (masqueH2 && !((fp)!!.isEmpty())) {
                (sb)!!.append(",")
                ((sb)!!.append("\"fingerprint\":")).append(q(fp))
                tFirst = false
            }
            if (masqueH2 && !(((masqueAnti)!!.cipherSuites)!!.isEmpty())) {
                (sb)!!.append(",")
                ((sb)!!.append("\"cipherSuites\":")).append(q((masqueAnti)!!.cipherSuites))
                tFirst = false
            }
            var masqueCurves: String? = (p)!!.`param`("curvePreferences")
            if (!((masqueCurves)!!.isEmpty())) {
                for (curve in (splitCsv(masqueCurves))!!) {
                    var curveName: String = ((curve)!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT)
                    if (!java.util.Arrays.asList("x25519", "secp256r1", "secp384r1", "secp521r1", "x25519mlkem768", "secp256r1mlkem768", "secp384r1mlkem1024").contains(curveName)) {
                        throw IllegalArgumentException("curvePreferences unsupported by current Xray: " + curveName)
                    }
                }
                (sb)!!.append(",")
                ((sb)!!.append("\"curvePreferences\":")).append(strArray(splitCsv(masqueCurves)))
                tFirst = false
            }
            // Xray verifies the DER cert pin (hex) only; an SPKI pin
            // must never be emitted here, and its presence must not
            // silently turn into allowInsecure either.
            var pin: String? = (p)!!.certPin()
            if (!((pin)!!.isEmpty())) {
                (sb)!!.append(",")
                ((sb)!!.append("\"pinnedPeerCertSha256\":")).append(q(pin))
                tFirst = false
            } else if ((p)!!.userAllowInsecure()) {
                throw IllegalArgumentException("allowInsecure removed in current Xray; use pinnedPeerCertSha256 (pcs) or verifyPeerCertByName (vcn)")
            }
            var masqueVcn: String? = (p)!!.`param`("vcn")
            if (!((masqueVcn)!!.isEmpty())) {
                (sb)!!.append(",")
                ((sb)!!.append("\"verifyPeerCertByName\":")).append(q(masqueVcn))
                tFirst = false
            }
            var masqueEch: String? = (masqueAnti)!!.echConfig
            if (!((masqueEch)!!.isEmpty())) {
                (sb)!!.append(",")
                ((sb)!!.append("\"echConfigList\":")).append(q(masqueEch))
                tFirst = false
            }
            var masqueEchOb: String = ((p)!!.param("echOutbound") ?: "").trim { it <= ' ' }
            if (!masqueEchOb.isEmpty()) {
                var masqueEoErr: String = (p)!!.echOutboundError()
                if (!masqueEoErr.isEmpty()) {
                    throw IllegalArgumentException("unsupported:" + masqueEoErr)
                }
                (sb)!!.append(",")
                (((sb)!!.append("\"echSockopt\":{\"dialerProxy\":"))
                    .append(q(echOutboundTag(masqueEchOb))))
                    .append("}")
                tFirst = false
            }
            var masqueSession: String? = (p)!!.paramAny("sessionResumption", "enableSessionResumption")
            if (("1".equals(masqueSession) || "true".equals(masqueSession, true))) {
                (sb)!!.append(",\"enableSessionResumption\":true")
                tFirst = false
            }
            (sb)!!.append("}")
            var masqueFm: String? = validatedFinalMask((p)!!.paramAny("exit_finalmask", "exitFinalMask", "finalMask", "finalmask", "fm"))
            if (!((masqueFm)!!.isEmpty()) && !"{}".equals(masqueFm)) {
                ((sb)!!.append(",\"finalmask\":")).append(masqueFm)
            }
            (sb)!!.append(sockoptJson(p, dialerTag, o, "",
                (masqueAnti)!!.buildDialMode(), masqueH2))
            (sb)!!.append("}}")
            return (sb)!!.toString()
        }
        /** Thrown when a profile must run through the Aether child process. */
        const val AETHER_ENGINE: String = "aether-engine-process"
        /** Thrown when a profile must run in a child-process engine. */
        const val ENGINE_PROCESS: String = "engine-process"
        /**
             * Aether profile -> Xray outbound when enrolled keys are present
             * (wg/masque direct). Otherwise the service runs the bundled Aether
             * engine process and hops through its SOCKS (buildSocksHop); this
             * builder signals that with AETHER_ENGINE instead of faking it.
             */
        internal @JvmStatic fun aetherOutbound(p: Profile?, tag: String?, dialerTag: String?, o: XrayConfig.Options?): String? {
            var conn: String? = (p)!!.connectability()
            if (!("ready".equals(conn))) {
                throw IllegalArgumentException(conn)
            }
            if (needsAetherEngine(p)) {
                throw IllegalArgumentException(AETHER_ENGINE)
            }
            var proto: String? = ((p)!!.`param`("protocol"))!!.lowercase(Locale.ROOT)
            var synth: Profile? = Profile()
            (synth)!!.address = (p)!!.address
            (synth)!!.port = (p)!!.port
            (synth)!!.name = (p)!!.name
            ((synth)!!.params)!!.putAll(((p)!!.params)!!)
            ((synth)!!.params)!!.put("aetherWarp", "1")
            if (((synth)!!.`param`("targetStrategy"))!!
                    .trim { it <= ' ' }.isEmpty()) {
                ((synth)!!.params)!!.put(
                    "targetStrategy", "ForceIPv4v6")
            }
            if (((proto)!!.equals("wg") || (proto)!!.equals("wireguard"))) {
                (synth)!!.protocol = "wireguard"
                (synth)!!.credential = (p)!!.paramAny("privateKey", "secretKey")
                if (((synth)!!.`param`("address"))!!.isEmpty()) {
                    ((synth)!!.params)!!.put("address", "172.16.0.2/32")
                }
                if (((synth)!!.`param`("allowedIPs"))!!.isEmpty()) {
                    ((synth)!!.params)!!.put("allowedIPs", "0.0.0.0/0,::/0")
                }
                if (((synth)!!.`param`("mtu"))!!.isEmpty()) {
                    ((synth)!!.params)!!.put("mtu", "1280")
                }
                return wireguardOutbound(synth, tag, o, dialerTag)
            }
            (synth)!!.protocol = "masque"
            return masqueOutbound(synth, tag, dialerTag, o)
        }
        /** True when the profile needs the Aether/Psiphon child process. */
        @JvmStatic fun needsAetherEngine(p: Profile?): Boolean {
            if (!("aether".equals((p)!!.protocol))) {
                return false
            }
            // Imported Aether configs are built for the engine;
            // direct Xray MASQUE/WG broke them on device.
            if (!"1".equals((p)!!.paramAny("directXray", "direct_xray"))) {
                return true
            }
            if ((p)!!.hasPsiphon()) {
                return true
            }
            // Direct MASQUE must not bypass Psiphon
            // handshake (batch5-4).
            if (AetherEngine.handshakePsiphon(p)) {
                return true
            }
            var proto: String? = ((p)!!.`param`("protocol"))!!.lowercase(Locale.ROOT)
            if ((((proto)!!.equals("gool") || (proto)!!.equals("mim")) || (proto)!!.isEmpty())) {
                return true
            }
            // Empty port = scan: only the engine can scan, an
            // enrolled Xray outbound would dial port 0. An explicit
            // scan request or a missing endpoint likewise needs
            // the engine even with enrolled keys (v3.03 audit).
            if (((p)!!.port <= 0)) {
                return true
            }
            if (AetherEngine.truthy((p)!!.paramAny("scan", "scanMode"))) {
                return true
            }
            if ((((p)!!.address)!!.trim { it <= ' ' }.isEmpty())
                    && ((p)!!.paramAny("peer", "endpoint"))!!.trim { it <= ' ' }.isEmpty()) {
                return true
            }
            if (((proto)!!.equals("wg") || (proto)!!.equals("wireguard"))) {
                return !((Profile.validWgKey((p)!!.paramAny("privateKey", "secretKey")) && Profile.validWgKey((p)!!.`param`("publicKey"))))
            }
            if ((proto)!!.equals("masque")) {
                return ((((p)!!.paramAny("privateKey", "masquePrivateKey", "warpPrivateKey", "private_key"))!!.isEmpty() || ((p)!!.paramAny("publicKey", "masquePublicKey", "warpPublicKey", "public_key"))!!.isEmpty()) || ((p)!!.paramAny("address", "warpAddress", "tunnelAddress", "masqueAddress"))!!.isEmpty())
            }
            return true
        }
        /** True when a profile must run in a child-process engine
         *  (Aether/Psiphon or Tor) behind the gateway. */
        @JvmStatic fun needsEngine(p: Profile?): Boolean {
            if (p == null) return false
            if ("hysteria".equals((p)!!.protocol)) return true
            return needsAetherEngine(p)
        }
        /**
             * First-hop outbound. An engine first hop (Aether MASQUE/WARP or
             * plain Psiphon) runs in the child process, so the Xray side dials
             * the user config through the engine's local SOCKS — a real chain,
             * not a faked outbound. The service starts the engine before TUN.
             */
        internal @JvmStatic fun chainOutbound(o: XrayConfig.Options?): String? {
            return chainHopOutbound((o)!!.chainProfile, "chain", "", o)
        }
        /** One chain hop outbound dialing through nextTag ("" =
         *  direct). Engine hops become their live SOCKS hop. */
        internal @JvmStatic fun chainHopOutbound(chain: Profile?, tag: String?, nextTag: String?, o: XrayConfig.Options?,
                suppressGlobalTargetStrategy: Boolean = true): String? {
            var hopOptions: XrayConfig.Options? = shallowCopy(o)
            (hopOptions)!!.suppressGlobalTargetStrategy =
                suppressGlobalTargetStrategy
            if (needsEngine(chain)) {
                var hop: Profile? = Profile()
                (hop)!!.protocol = "socks"
                (hop)!!.address = "127.0.0.1"
                // Authenticated gateway boundary (v2.95): dial the
                // gateway with the session credentials, never the
                // unauthenticated engine listener. Override without
                // usable credentials fails closed, no silent fallback.
                if (((hopOptions)!!.engineSocksPort > 0)) {
                    if (!(((hopOptions)!!.engineSocksUser ?: "").isEmpty() && ((hopOptions)!!.engineSocksPass ?: "").isEmpty())
                            && !(Health.loopbackCredsUsable((hopOptions)!!.engineSocksUser, (hopOptions)!!.engineSocksPass))) {
                        throw IllegalArgumentException("engine gateway credentials required")
                    }
                    (hop)!!.port = (hopOptions)!!.engineSocksPort
                    (hop)!!.credential = (hopOptions)!!.engineSocksUser
                    ((hop)!!.params)!!.put("pass", (hopOptions)!!.engineSocksPass)
                } else {
                    // Tor/Hysteria1 chain hops only dial
                    // through the authenticated gateway; no
                    // gateway = fail closed, never the raw
                    // engine listener.
                    throw IllegalArgumentException("engine gateway credentials required")
                }
                (hop)!!.name = "chain-hop"
                return outbound(hop, tag, nextTag, hopOptions)
            }
            return outbound(chain, tag, nextTag, hopOptions)
        }
        /** Full config whose proxy outbound is a local SOCKS hop (Aether engine). */
        @JvmStatic fun buildSocksHop(socksPort: Int, o: XrayConfig.Options?): String? {
            return buildSocksHop(socksPort, o, null)
        }
        /**
             * Engine SOCKS hop. Exit-node dialMode/finalMask from the engine
             * profile (PattNG Aether editor) are carried onto the hop outbound
             * so they really apply in streamSettings, never silently dropped.
             */
        @JvmStatic fun buildSocksHop(socksPort: Int, o: XrayConfig.Options?, engine: Profile?): String? {
            return buildSocksHop(socksPort, o, engine, null)
        }
        /**
             * Engine hop with an optional exit-node user config: traffic goes
             * TUN -> exit config outbound -> (dialerProxy) engine SOCKS hop,
             * so the exit IP is the user config's, reached through Aether.
             * exitProfile null = freedom (direct tunnel exit). The editor
             * fingerprint is applied to the exit outbound when it has none.
             */
        @JvmStatic fun buildSocksHop(socksPort: Int, o: XrayConfig.Options?, engine: Profile?, exitProfile: Profile?): String? {
            // Fail closed (P3-46): the hop dials the authenticated
            // gateway; an invalid port or missing/unusable gateway
            // credentials must never emit an unauthenticated hop
            // to a raw engine listener.
            if (socksPort < 1 || socksPort > 65535) {
                throw IllegalArgumentException(
                    "engine gateway port invalid: " + socksPort)
            }
            if (o == null || (!(((o)!!.engineSocksUser ?: "").isEmpty()
                    && ((o)!!.engineSocksPass ?: "").isEmpty())
                    && !Health.loopbackCredsUsable(
                    (o)!!.engineSocksUser, (o)!!.engineSocksPass))) {
                throw IllegalArgumentException(
                    "engine gateway credentials required")
            }
            var hop: Profile? = Profile()
            (hop)!!.protocol = "socks"
            (hop)!!.address = "127.0.0.1"
            (hop)!!.port = socksPort
            (hop)!!.name = (if ((engine != null) && "hysteria".equals((engine)!!.protocol)) "Hysteria1" else "Aether")
            // Engine inbound requires these users (v2.44A);
            // for Aether/Psiphon the service passes the authenticated
            // gateway port as socksPort and these are its credentials
            // (v2.95; the engine binary itself has no SOCKS auth).
            (hop)!!.credential = (o)!!.engineSocksUser
            ((hop)!!.params)!!.put("pass", (o)!!.engineSocksPass)
            if ((engine != null)) {
                __loop114@ for (k in arrayOf("exit_dialmode", "exitDialMode", "dialMode", "exit_finalmask", "exitFinalMask", "finalMask", "finalmask", "decoySni", "decoy_sni", "decoyMethod", "decoyDrop", "decoyTtl", "decoyStrict")) {
                    var v: String? = (engine)!!.`param`(k)
                    if (!((v)!!.isEmpty())) {
                        ((hop)!!.params)!!.put(k, v)
                    }
                }
                // Normalize decoy SNI key for AntiDpi.fromProfile.
                var decoy: String? = (hop)!!.paramAny("decoySni", "decoy_sni")
                if (!((decoy)!!.isEmpty())) {
                    ((hop)!!.params)!!.put("decoySni", decoy)
                }
            }
            var copy: XrayConfig.Options? = shallowCopy(o)
            // qa v3.03 F1: reserved port goes on the copy;
            // the caller's Options is never mutated.
            if (socksPort > 0 && !((copy)!!.reservedPorts?.contains(socksPort) ?: false)) {
                (copy)!!.reservedPorts = ((copy)!!.reservedPorts ?: intArrayOf()) + socksPort
            }
            (copy)!!.pool = ArrayList<Profile?>()
            (copy)!!.balancerStrategy = ""
            if (socksPort == (copy)!!.socksPort || socksPort == (copy)!!.httpPort
                || socksPort == (copy)!!.lanSocksPort || socksPort == (copy)!!.lanHttpPort) {
                throw IllegalArgumentException(
                    "engine-gateway-port-collision: " + socksPort)
            }
            if ((exitProfile == null)) {
                (copy)!!.chainProfile = null
                return build(hop, copy, true)
            }
            if ("custom".equals((exitProfile)!!.protocol)) {
                // A custom exit runs its raw config and ignores the
                // engine chain hop (traffic bypasses Aether
                // entirely). Fail closed (audit v2.35). An exit
                // detour chain is dialed before the engine hop
                // (v3.04 audit), so it is supported.
                throw IllegalArgumentException("unsupported exit profile")
            }
            var exit: Profile? = copyProfile(exitProfile)
            if (((engine != null) && "aether".equals((engine)!!.protocol) && ((exit)!!.`param`("fp"))!!.isEmpty())) {
                var fp: String? = AetherEditor.fingerprintCoreValue((engine)!!.`param`("fingerprint"))
                if (!((fp)!!.isEmpty())) {
                    ((exit)!!.params)!!.put("fp", fp)
                }
            }
            (copy)!!.chainProfile = hop
            return build(exit, copy, true)
        }
        /** Shallow profile copy (params copied) for config building. */
        @JvmStatic fun copyProfile(p: Profile?): Profile? {
            var c: Profile? = Profile()
            (c)!!.id = (p)!!.id
            (c)!!.name = (p)!!.name
            (c)!!.protocol = (p)!!.protocol
            (c)!!.address = (p)!!.address
            (c)!!.port = (p)!!.port
            (c)!!.credential = (p)!!.credential
            (c)!!.rawLink = (p)!!.rawLink
            (c)!!.subscription = (p)!!.subscription
            (c)!!.subscriptionId = (p)!!.subscriptionId
            (c)!!.manual = (p)!!.manual
            (c)!!.pingMs = (p)!!.pingMs
            (c)!!.tcpPingMs = (p)!!.tcpPingMs
            ((c)!!.params)!!.putAll(((p)!!.params)!!)
            return c
        }
        /** reserved: "1,2,3" or base64 of 3 bytes. Null when absent/invalid. */
        internal @JvmStatic fun parseReserved(s: String?): IntArray? {
            if (((s == null) || ((s)!!.trim { it <= ' ' })!!.isEmpty())) {
                return null
            }
            var t: String = (s)!!.trim { it <= ' ' }
            if ((t)!!.contains(",")) {
                var parts: Array<String?>? = java.util.regex.Pattern.compile(",").split((t)!!)
                if (((parts)!!.size != 3)) {
                    return null
                }
                var `out`: IntArray? = IntArray(3)
                var i____loop115: Int = 0
                __loop115@ while ((i____loop115 < 3)) {
                    (`out`)!![i____loop115] = Profile.parseInt((parts)!![i____loop115])
                    if ((((`out`)!![i____loop115] < 0) || ((`out`)!![i____loop115] > 255))) {
                        return null
                    }
                    i____loop115++
                }
                return `out`
            }
            try {
                var b: ByteArray? = B64.decode(t)
                if (((b)!!.size == 3)) {
                    return intArrayOf((((b)!![0]).toInt() and 0xff), (((b)!![1]).toInt() and 0xff), (((b)!![2]).toInt() and 0xff))
                }
            } catch (ignored: Exception) {
            }
            return null
        }
        // v3.02 audit: imported TLS certificates were dropped.
        // Only inline verify-usage PEM entries are carried;
        // file/key/non-verify material is gated at import.
        @JvmStatic fun validatedTlsCertificates(raw: String?): String? {
            var t = (raw ?: "").trim()
            if (t.isEmpty()) return ""
            if (t.length > 262144) throw IllegalArgumentException("tls-cert too large")
            var parsed: Any? = try { MiniJson.parse(t) } catch (e: Exception) {
                throw IllegalArgumentException("tls-cert not json")
            }
            var list = parsed as? MutableList<*>
                ?: throw IllegalArgumentException("tls-cert not list")
            if (list.isEmpty()) throw IllegalArgumentException("tls-cert empty")
            var out = java.util.ArrayList<Any?>()
            for (e in list) {
                var m = e as? MutableMap<*, *>
                    ?: throw IllegalArgumentException("tls-cert entry")
                var usage = java.lang.String.valueOf(m["usage"] ?: "verify")
                if (!usage.equals("verify", true)) throw IllegalArgumentException("tls-cert usage")
                for (bad in arrayOf("certificateFile", "keyFile", "key")) {
                    var bv = m[bad]
                    if (bv != null && java.lang.String.valueOf(bv).trim().isNotEmpty()) {
                        throw IllegalArgumentException("tls-cert file/key")
                    }
                }
                var cert = m["certificate"]
                var lines = java.util.ArrayList<Any?>()
                if (cert is MutableList<*>) {
                    for (ln in cert) {
                        var s = java.lang.String.valueOf(ln ?: "")
                        if (s.length > 8192) throw IllegalArgumentException("tls-cert line")
                        lines.add(s)
                    }
                } else if (cert is String) {
                    for (ln in cert.split("\n")) lines.add(ln)
                } else {
                    throw IllegalArgumentException("tls-cert shape")
                }
                if (lines.isEmpty() || lines.all { java.lang.String.valueOf(it).trim().isEmpty() }) {
                    throw IllegalArgumentException("tls-cert empty pem")
                }
                var entry = java.util.LinkedHashMap<String?, Any?>()
                entry.put("usage", "verify")
                entry.put("certificate", lines)
                out.add(entry)
            }
            return MiniJson.stringify(out)
        }
        internal @JvmStatic fun validFingerprint(fp: String?, reality: Boolean): String? {
            var v: String = ((fp) ?: "").trim { it <= ' ' }.lowercase(Locale.ROOT)
            if ((v)!!.isEmpty() || ("none").equals(v)) return (if (reality) "chrome" else "")
            if (reality && (("unsafe").equals(v) || ("hellogolang").equals(v))) {
                throw IllegalArgumentException("reality fingerprint unsupported by current Xray: " + v)
            }
            if (!("unsafe").equals(v) && !java.util.Arrays.asList("360", "android", "chrome", "edge", "firefox", "hello360_11_0", "hello360_7_5", "hello360_auto", "helloandroid_11_okhttp", "hellochrome_100", "hellochrome_100_psk", "hellochrome_102", "hellochrome_106_shuffle", "hellochrome_112_psk_shuf", "hellochrome_114_padding_psk_shuf", "hellochrome_115_pq", "hellochrome_115_pq_psk", "hellochrome_120", "hellochrome_120_pq", "hellochrome_131", "hellochrome_133", "hellochrome_155", "hellochrome_58", "hellochrome_62", "hellochrome_70", "hellochrome_72", "hellochrome_83", "hellochrome_87", "hellochrome_96", "hellochrome_auto", "helloedge_106", "helloedge_85", "helloedge_auto", "hellofirefox_102", "hellofirefox_105", "hellofirefox_120", "hellofirefox_148", "hellofirefox_55", "hellofirefox_56", "hellofirefox_63", "hellofirefox_65", "hellofirefox_99", "hellofirefox_auto", "hellogolang", "helloios_11_1", "helloios_12_1", "helloios_13", "helloios_14", "helloios_auto", "helloqq_11_1", "helloqq_auto", "hellorandomized", "hellorandomizedalpn", "hellorandomizednoalpn", "hellosafari_16_0", "hellosafari_26_3", "hellosafari_auto", "ios", "qq", "random", "randomized", "randomizednoalpn", "safari", "unsafe").contains(v)) {
                throw IllegalArgumentException("fingerprint unknown to current Xray: " + v)
            }
            return v
        }
        internal @JvmStatic fun tlsSettings(p: Profile?): String? {
            return tlsSettings(p, AntiDpi.fromProfile(p))
        }
        internal @JvmStatic fun tlsSettings(p: Profile?, anti: AntiDpi?): String? {
            var sb: StringBuilder? = StringBuilder("{")
            // Global decoy preset alone must not break TLS verify
            // for every profile (v2.79): only with a Decoy dialMode.
            var decoyActive: Boolean = (((anti)!!.dialMode != null) && (((anti)!!.dialMode)!!.lowercase(java.util.Locale.ROOT))!!.contains("decoy"))
            if ((decoyActive && !(((anti)!!.decoySni)!!.isEmpty()))) {
                (((sb)!!.append("\"serverName\":"))!!.append(q((anti)!!.decoySni)))!!.append(",")
            } else if (!((sniFallback(p))!!.isEmpty())) {
                (((sb)!!.append("\"serverName\":"))!!.append(q(sniFallback(p))))!!.append(",")
            }
            var fp: String? = validFingerprint((if (!(((anti)!!.fingerprint)!!.isEmpty())) (anti)!!.fingerprint else (p)!!.`param`("fp")), false)
            if (!((fp)!!.isEmpty())) {
                (((sb)!!.append("\"fingerprint\":"))!!.append(q(fp)))!!.append(",")
            }
            var alpn: String? = (if (!(((anti)!!.alpn)!!.isEmpty())) (anti)!!.alpn else (p)!!.`param`("alpn"))
            var tlsType: String = ((p)!!.paramAny("type", "network"))!!.trim { it <= ' ' }.lowercase(Locale.ROOT)
            if (((alpn)!!.isEmpty()) && (("xhttp").equals(tlsType) || ("splithttp").equals(tlsType))) {
                alpn = "h2,http/1.1"
            }
            if ((alpn)!!.isEmpty() && ("hysteria".equals((p)!!.protocol) || "hysteria2".equals((p)!!.protocol) || "hy2".equals((p)!!.protocol))) {
                alpn = "h3"
            }
            if ((("ws").equals(tlsType) || ("websocket").equals(tlsType) || ("httpupgrade").equals(tlsType))
                    && !((alpn)!!.isEmpty()) && !("http/1.1".equals((alpn)!!.trim { it <= ' ' }))) {
                throw IllegalArgumentException("unsupported:websocket-alpn-http1-only")
            }
            var goTls: Boolean = ("unsafe").equals(fp)
            if (!goTls && !java.util.Arrays.asList("hysteria", "hysteria2", "hy2").contains((p)!!.protocol)
                    && (!(((anti)!!.cipherSuites)!!.isEmpty())
                    || !(((p)!!.`param`("curvePreferences"))!!.trim { it <= ' ' }.isEmpty()))) {
                throw IllegalArgumentException("unsupported:cipher-curve-need-unsafe-fingerprint")
            }
            if (!((alpn)!!.isEmpty())) {
                (((sb)!!.append("\"alpn\":"))!!.append(strArray(splitCsv(alpn))))!!.append(",")
            }
            // Cert pin only (hex): an SPKI pin is a different hash
            // and emitting it as pinnedPeerCertSha256 never verifies.
            var pin: String? = (p)!!.certPin()
            if (!((pin)!!.isEmpty())) {
                (((sb)!!.append("\"pinnedPeerCertSha256\":"))!!.append(q(pin)))!!.append(",")
            } else if ((p)!!.userAllowInsecure()) {
                // allowInsecure is removed in current Xray. Consent
                // without a pin fails explicitly; vc32800 TOFU pin
                // capture injects pcs before this builder runs.
                throw IllegalArgumentException("allowInsecure removed in current Xray; use pinnedPeerCertSha256 (pcs) or verifyPeerCertByName (vcn)")
            }
            var vcn: String? = (p)!!.`param`("vcn")
            if (!((vcn)!!.isEmpty())) {
                (((sb)!!.append("\"verifyPeerCertByName\":"))!!.append(q(vcn)))!!.append(",")
            }
            var tlsCerts: String? = (p)!!.`param`("tlsCertificates")
            if (!((tlsCerts)!!.trim { it <= ' ' }.isEmpty())) {
                var certList: Any? = null
                try { certList = MiniJson.parse(tlsCerts) } catch (e: Exception) {
                    throw IllegalArgumentException("bad tlsCertificates")
                }
                if (!((certList is MutableList<*>)) || ((certList) as MutableList<*>? )!!.isEmpty()
                        || ((certList) as MutableList<*>? )!!.size > 8) {
                    throw IllegalArgumentException("bad tlsCertificates")
                }
                for (c in ((certList) as MutableList<*>? )!!) {
                    if (!((c is MutableMap<*, *>))) throw IllegalArgumentException("bad tlsCertificates")
                    var cm: MutableMap<*, *>? = ((c) as MutableMap<*, *>? )
                    if (((cm)!!.containsKey("certificateFile") || (cm)!!.containsKey("keyFile")
                            || (cm)!!.containsKey("key"))) {
                        throw IllegalArgumentException("tls certificate file/key not supported")
                    }
                    var pem: Any? = (cm)!!.`get`("certificate")
                    var pemOk: Boolean = (pem is String) && ((pem) as String).contains("BEGIN CERTIFICATE")
                    if ((pem is MutableList<*>)) {
                        pemOk = !(((pem) as MutableList<*>? )!!.isEmpty())
                        for (line in ((pem) as MutableList<*>? )!!) {
                            if (!((line is String))) pemOk = false
                        }
                    }
                    if (!(pemOk)) throw IllegalArgumentException("bad tlsCertificates")
                }
                (((sb)!!.append("\"certificates\":")).append(MiniJson.stringify(certList))).append(",")
            }
            var ech: String? = (anti)!!.echConfig
            // off/auto already cleared; no raw fallback
            if (!((ech)!!.isEmpty())) {
                (((sb)!!.append("\"echConfigList\":"))!!.append(q(ech)))!!.append(",")
            }
            // ECH outbound: ECH config query dials through
            // the appended ech-* outbound (build() adds it).
            var echOb: String = ((p)!!.param("echOutbound") ?: "")
                .trim { it <= ' ' }
            if (!echOb.isEmpty()) {
                var eoErr: String = (p)!!.echOutboundError()
                if (!eoErr.isEmpty()) {
                    throw IllegalArgumentException(
                        "unsupported:" + eoErr)
                }
                (((sb)!!.append("\"echSockopt\":{\"dialerProxy\":"))
                    .append(q(echOutboundTag(echOb))))
                    .append("},")
            }
            if (!(((anti)!!.cipherSuites)!!.isEmpty())) {
                (((sb)!!.append("\"cipherSuites\":"))!!.append(q((anti)!!.cipherSuites)))!!.append(",")
            }
            var curves: String? = (p)!!.`param`("curvePreferences")
            if (!((curves)!!.isEmpty())) {
                // Current Xray silently drops an unknown curve
                // name (warning only); validate explicitly.
                for (curve in (splitCsv(curves))!!) {
                    var curveName: String = ((curve)!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT)
                    if (!java.util.Arrays.asList("x25519", "secp256r1", "secp384r1", "secp521r1", "x25519mlkem768", "secp256r1mlkem768", "secp384r1mlkem1024").contains(curveName)) {
                        throw IllegalArgumentException("curvePreferences unsupported by current Xray: " + curveName)
                    }
                }
                (((sb)!!.append("\"curvePreferences\":"))!!.append(strArray(splitCsv(curves))))!!.append(",")
            }
            if (AetherEngine.truthy((p)!!.`param`("disableSystemRoot"))) {
                (sb)!!.append("\"disableSystemRoot\":true,")
            }
            var session: String? = (p)!!.paramAny("sessionResumption", "enableSessionResumption")
            if (("1".equals(session) || "true".equals(session, true))) {
                (sb)!!.append("\"enableSessionResumption\":true,")
            }
            // allowInsecure never emitted (removed in current Xray).
            if (((sb)!![((sb)!!.length - 1)] == ',')) {
                (sb)!!.setLength(((sb)!!.length - 1))
            }
            (sb)!!.append("}")
            return (sb)!!.toString()
        }

        /** vc308 QA: host/authority fallback for SNI must be a plain
         * hostname. WS host may be a comma list or carry a port, and
         * an IP literal is not a valid SNI; using them raw produced
         * an invalid serverName and broke TLS that worked with no
         * SNI. Explicit sni/serverName/peer stays untouched. */
        /** SNI fallback order (row 34): explicit sni/serverName,
         *  then a domain host/authority, then a domain address.
         *  IP literals never become SNI. */
        internal @JvmStatic fun sniFallback(p: Profile?): String? {
            var explicit: String? = (p)!!.paramAny("sni", "serverName", "peer")
            if (!((explicit)!!.trim { it <= ' ' }).isEmpty()) {
                return (explicit)!!.trim { it <= ' ' }
            }
            for (key in arrayOf("host", "authority")) {
                var v: String = (((p)!!.`param`(key))!!.trim { it <= ' ' })
                    .substringBefore(",").trim { it <= ' ' }
                var hostOnly: String? = (v)!!.substringBefore(":")
                if (!((hostOnly)!!.isEmpty())
                    && !(Routing.isIpLiteral(hostOnly))) {
                    return hostOnly
                }
            }
            var addr: String = (if (((p)!!.address == null)) ""
                else ((p)!!.address!!).trim { it <= ' ' })
            return (if (((addr)!!.isEmpty()
                || Routing.isIpLiteral(addr))) "" else addr)
        }
        @JvmStatic fun sniHostFallback(p: Profile?): String? {
            var explicit: String? = (p)!!.paramAny("sni", "serverName", "peer")
            if (!((explicit)!!.isEmpty())) return explicit
            var raw: String? = (p)!!.paramAny("host", "authority")
            var first: String = ((raw)!!.split(",")[0]).trim().lowercase(java.util.Locale.ROOT)
            if (first.startsWith("[")) return ""
            var colon: Int = first.lastIndexOf(':')
            if (colon > 0) first = first.substring(0, colon)
            if (first.isEmpty() || first.length > 253) return ""
            if (first.matches(Regex("^[0-9.]+$"))) return ""
            if (first.matches(Regex("^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$"))) return first
            var addr: String = ((p)!!.address ?: "").trim { it <= ' ' }.lowercase(Locale.ROOT)
            if (addr.matches(Regex("^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$"))) return addr
            return ""
        }
        internal @JvmStatic fun realitySettings(p: Profile?): String? {
            var sb: StringBuilder? = StringBuilder("{")
            var realitySni: String = ((sniHostFallback(p)) ?: "").trim { it <= ' ' }
            if ((realitySni)!!.isEmpty()) {
                var realityFb: String? = sniFallback(p)
                var realityCanon: String? = if ((realityFb)!!.isEmpty() || Routing.isIpLiteral(realityFb)) null else Profile.canonicalHost(realityFb)
                if (realityCanon != null) realitySni = realityCanon
            }
            if ((realitySni)!!.isEmpty()) { throw IllegalArgumentException("unsupported:reality-serverName-required") }
            (((sb)!!.append("\"serverName\":")).append(q(realitySni))).append(",")
            (((sb)!!.append("\"fingerprint\":")).append(q(validFingerprint((p)!!.paramAny("fp", "fingerprint", "utls"), true)))).append(",")
            (((sb)!!.append("\"password\":")).append(q(((p)!!.`param`("pbk"))!!.trim { it <= ' ' }))).append(",")
            // Current Xray rejects a non-hex/over-long shortId,
            // a spiderX not starting with /, and an mldsa65Verify
            // that is not raw-base64url of 1952 bytes, all at core
            // startup; validate explicitly before emission.
            var sid: String = ((p)!!.`param`("sid"))!!.trim { it <= ' ' }
            if (((sid)!!.length > 16) || (((sid)!!.length % 2) != 0)
                    || !((sid)!!.matches(Regex("[0-9a-fA-F]*")))) {
                throw IllegalArgumentException("reality shortId unsupported by current Xray: " + sid)
            }
            (((sb)!!.append("\"shortId\":"))!!.append(q(sid)))!!.append(",")
            var spx: String = ((p)!!.`param`("spx", "/"))!!.trim { it <= ' ' }
            if ((spx)!!.isEmpty()) spx = "/"
            if (!((spx)!!.startsWith("/"))) {
                throw IllegalArgumentException("reality spiderX unsupported by current Xray: " + spx)
            }
            ((sb)!!.append("\"spiderX\":"))!!.append(q(spx))
            var pqv: String = ((p)!!.`param`("pqv"))!!.trim { it <= ' ' }
            if (!((pqv)!!.isEmpty())
                    && !(((pqv)!!.length == 2603)
                        && (pqv)!!.matches(Regex("[A-Za-z0-9_-]+")))) {
                throw IllegalArgumentException("reality mldsa65Verify unsupported by current Xray")
            }
            if (!((pqv)!!.isEmpty())) {
                ((sb)!!.append(",\"mldsa65Verify\":"))!!.append(q(pqv))
            }
            (sb)!!.append("}")
            return (sb)!!.toString()
        }
        internal @JvmStatic fun hysteriaOutbound(p: Profile?, tag: String?, dialerTag: String?, o: XrayConfig.Options?): String? {
            var sb: StringBuilder? = StringBuilder()
            (((sb)!!.append("{\"tag\":"))!!.append(q(tag)))!!.append(",\"protocol\":\"hysteria\",\"settings\":{")
            ((((sb)!!.append("\"version\":2,\"address\":")).append(q(serverAddress(p)))).append(",\"port\":")).append((p)!!.port)
            (sb)!!.append("}")
            (sb)!!.append(",\"streamSettings\":{")
            (sb)!!.append("\"network\":\"hysteria\",\"security\":\"tls\"")
            (((sb)!!.append(",\"hysteriaSettings\":{\"version\":2,\"auth\":"))!!.append(q((p)!!.credential)))!!.append("}")
            // v303-35: global AntiDpi applies to Hysteria2 too.
            var hyAnti: AntiDpi? = ((o)!!.antiDpi)!!.mergedOver(AntiDpi.fromProfile(p))
            var hyIssues: MutableList<String?>? = (hyAnti)!!.validate()
            if (!((hyIssues)!!.isEmpty())) {
                throw IllegalArgumentException(("anti-dpi: " + joinCsv(",", hyIssues)))
            }
            var hyAlpn: String = ((p)!!.`param`("alpn"))!!
                .trim { it <= ' ' }
            if (!(hyAlpn.isEmpty())
                    && !(splitCsv(hyAlpn)!!.any {
                        "h3".equals(((it ?: "")
                            .trim { c -> c <= ' ' }), true) })) {
                throw IllegalArgumentException(
                    "hysteria2 ALPN must include h3")
            }
            // HY2 alpn is always h3 in the output; the profile and
            // the global AntiDpi are not mutated (merged copy).
            var hyTlsAnti: AntiDpi? = ((o)!!.antiDpi)!!.mergedOver(AntiDpi.fromProfile(p))
            (hyTlsAnti)!!.alpn = "h3"
            ((sb)!!.append(",\"tlsSettings\":")).append(tlsSettings(p, hyTlsAnti))
            var hyFm: String? = validatedFinalMask((p)!!.paramAny("exit_finalmask", "exitFinalMask", "finalMask", "finalmask", "fm"))
            if (!((hyFm)!!.isEmpty()) && !"{}".equals(hyFm)) {
                // A valid raw finalMask overrides the generated
                // salamander/udphop/quicParams masks completely.
                ((sb)!!.append(",\"finalmask\":")).append(hyFm)
            } else {
                var obfs: String? = ((p)!!.`param`("obfs"))!!.lowercase(Locale.ROOT)
                var packetSize: String? = geckoPacketSize(p, obfs)
                var udpMasks: MutableList<String?>? = java.util.ArrayList<String?>()
                if (!((obfs)!!.isEmpty())) {
                    if ((!((obfs)!!.equals("salamander")) && !((obfs)!!.equals("gecko")))) {
                        throw IllegalArgumentException(("unsupported Hysteria2 obfs: " + obfs))
                    }
                    var pw: String? = (p)!!.`param`("obfs-password", (p)!!.`param`("obfsPassword"))
                    if (((pw)!!.trim { it <= ' ' }.isEmpty())) {
                        throw IllegalArgumentException("hysteria2 obfs requires a password")
                    }
                    var mask: StringBuilder? = StringBuilder("{\"type\":\"salamander\",\"settings\":{\"password\":")
                    ((mask)!!.append(q(pw)))
                    if (!((packetSize)!!.isEmpty())) {
                        ((mask)!!.append(",\"packetSize\":")).append(q(packetSize))
                    }
                    (mask)!!.append("}}")
                    (udpMasks)!!.add((mask)!!.toString())
                } else if (!((packetSize)!!.isEmpty())) {
                    throw IllegalArgumentException("gecko packetSize without obfs password")
                }
                var mport: String? = (p)!!.paramAny("mport", "ports", "portHopping")
                var up: String? = (p)!!.paramAny("upmbps", "upMbps", "brutalUp", "up")
                var down: String? = (p)!!.paramAny("downmbps", "downMbps", "brutalDown", "down")
                var congestion: String? = (p)!!.`param`("congestion")
                if (!((mport)!!.isEmpty())) {
                    var hopRaw: String = ((p)!!.paramAny("hopInterval", "hop-interval"))!!.trim { it <= ' ' }
                    var hopIntervalText: String? = hopIntervalRange(hopRaw, if (o == null) 30 else (o)!!.hysteriaHopInterval)
                    var hopMask: StringBuilder? = StringBuilder("{\"type\":\"udphop\",\"settings\":{\"mode\":\"intervallocal,intervalremote\",\"interval\":")
                    ((hopMask)!!.append(q(hopIntervalText)))
                    ((hopMask)!!.append(",\"remotePorts\":")).append(q(mport))
                    (hopMask)!!.append("}}")
                    (udpMasks)!!.add((hopMask)!!.toString())
                }
                var hasQuic: Boolean = (!((up)!!.isEmpty()) || !((down)!!.isEmpty()) || !((congestion)!!.isEmpty()))
                if (!((udpMasks)!!.isEmpty()) || hasQuic) {
                    (sb)!!.append(",\"finalmask\":{")
                    var fmFirst: Boolean = true
                    if (!((udpMasks)!!.isEmpty())) {
                        ((sb)!!.append("\"udp\":[")).append((udpMasks)!!.joinToString(",") { it ?: "" })
                        (sb)!!.append("]")
                        fmFirst = false
                    }
                    if (hasQuic) {
                        if (!(fmFirst)) (sb)!!.append(",")
                        (sb)!!.append(quicParamsJson(p, "", up, down, congestion, o))
                    }
                    (sb)!!.append("}")
                }
            }
            (sb)!!.append(sockoptJson(p, dialerTag, o, "",
                (hyAnti)!!.buildDialMode(), false))
            (sb)!!.append("}}")
            return (sb)!!.toString()
        }
        internal @JvmStatic fun quicParamsJson(p: Profile?, mport: String?, up: String?, down: String?, congestion: String?, o: XrayConfig.Options?): String? {
            var sb: StringBuilder? = StringBuilder("\"quicParams\":{")
            var first: Boolean = true
            var cong: String = ((congestion) ?: "").trim { it <= ' ' }.lowercase(Locale.ROOT)
            if (!((cong)!!.isEmpty())) {
                if (!java.util.Arrays.asList("brutal", "reno", "bbr", "force-brutal").contains(cong)) {
                    throw IllegalArgumentException("hysteria2 congestion unsupported by current Xray: " + cong)
                }
                if (("force-brutal").equals(cong) && ((up)!!.isEmpty())) {
                    throw IllegalArgumentException("hysteria2 force-brutal requires up rate")
                }
                ((sb)!!.append("\"congestion\":"))!!.append(q(cong))
                first = false
            }
            if (!((up)!!.isEmpty())) {
                if (!(first)) {
                    (sb)!!.append(",")
                }
                var upMbps: Double? = Profile.hy2RateMbps(up)
                if ((upMbps == null)) throw IllegalArgumentException(("bad hysteria2 up rate: " + up))
                ((sb)!!.append("\"brutalUp\":")).append(q((Profile.hy2RateText(upMbps) + " mbps")))
                first = false
            }
            if (!((down)!!.isEmpty())) {
                if (!(first)) {
                    (sb)!!.append(",")
                }
                var downMbps: Double? = Profile.hy2RateMbps(down)
                if ((downMbps == null)) throw IllegalArgumentException(("bad hysteria2 down rate: " + down))
                ((sb)!!.append("\"brutalDown\":")).append(q((Profile.hy2RateText(downMbps) + " mbps")))
                first = false
            }
            return ((sb)!!.append("}"))!!.toString()
        }
        /** Gecko packet-size range "min-max" (1<=min<=max<=2048) or "".
             *  obfs=gecko without sizes uses the documented-style default range. */
        internal @JvmStatic fun geckoPacketSize(p: Profile?, obfs: String?): String? {
            var direct: String? = (p)!!.paramAny("packetSize", "packet-size")
            var min: String? = (p)!!.paramAny("minPacketSize", "min-packet-size")
            var max: String? = (p)!!.paramAny("maxPacketSize", "max-packet-size")
            var range: String? = ""
            if (!((direct)!!.isEmpty())) {
                range = direct
            } else if ((!((min)!!.isEmpty()) || !((max)!!.isEmpty()))) {
                range = ((((if ((min)!!.isEmpty()) max else min)) + "-") + ((if ((max)!!.isEmpty()) min else max)))
            } else if ("gecko".equals(obfs)) {
                range = "512-1200"
            }
            if ((range)!!.isEmpty()) {
                return ""
            }
            var parts: Array<String?>? = java.util.regex.Pattern.compile("-").split((range)!!)
            var lo: Int = (if (((parts)!!.size >= 1)) Profile.parseInt((parts)!![0]) else -(1))
            var hi: Int = (if (((parts)!!.size >= 2)) Profile.parseInt((parts)!![1]) else lo)
            if ((((lo < 1) || (hi < lo)) || (hi > 2048))) {
                throw IllegalArgumentException(("invalid gecko packetSize: " + range))
            }
            return ((java.lang.String.valueOf(lo) + "-") + hi)
        }
    }
}
