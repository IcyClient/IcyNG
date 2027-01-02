package com.ali.icyng

import java.util.ArrayList
import java.util.LinkedHashMap
import java.util.Locale

/**
 * Custom routing rules + presets + offline tester (pure Java).
 * A rule matches when ALL of its non-empty conditions match (Xray field
 * rule semantics). Geo conditions (geosite:/geoip:) cannot be decided
 * offline: the evaluator reports GEO so the UI can say "core decides"
 * instead of guessing.
 */
class Routing {
    private constructor() {
    }
    open class Rule {
        @JvmField var id: String? = ""
        @JvmField var name: String? = ""
        @JvmField var enabled: Boolean = true
        @JvmField var action: String? = ACTION_PROXY
        // proxy|direct|block
        /** Domain matchers: "domain:example.com" (suffix), "full:a.b.c",
                 *  "keyword:ads", "geosite:category-ads-all", or bare = suffix. */
        @JvmField val domains: MutableList<String?>? = ArrayList<String?>()
        /** IP matchers: CIDR, single IP, or "geoip:ir" / "geoip:private". */
        @JvmField val ips: MutableList<String?>? = ArrayList<String?>()
        @JvmField var ports: String? = ""
        // "443" or "80,443" or "1000-2000"
        @JvmField var network: String? = ""
        // "" | tcp | udp | tcp,udp
        /** Process/package matchers (Xray field rule
         *  "process"): package names or process names. */
        @JvmField val processes: MutableList<String?>? = ArrayList<String?>()
        /** Sniffed-protocol matchers (Xray "protocol"):
         *  http|tls|quic|bittorrent. */
        @JvmField val protocols: MutableList<String?>? = ArrayList<String?>()
        /** Locked rules precede imported rules and survive
         *  preset import (PattNG locked rules). */
        @JvmField var locked: Boolean = false
        /** Explicit scope: true = every current app/inbound;
         *  false = TUN/loopback scope for direct rules. Proxy/block
         *  rules are always emitted with explicit inbound tags. */
        @JvmField var appliesToAllApps: Boolean = false
        constructor() {
        }
        constructor(name: String?, action: String?) {
            this.name = name
            this.action = action
            this.id = ("r" + (Profile.sha256Hex(((((name + "|") + action) + "|") + System.nanoTime())))!!.substring(0, 12))
        }
        @JvmField var dropped: Int = 0
        open fun isEmpty(): Boolean {
            return ((((domains)!!.isEmpty() && (ips)!!.isEmpty()) && (ports)!!.isEmpty()) && (network)!!.isEmpty() && (processes)!!.isEmpty() && (protocols)!!.isEmpty())
        }
        open fun toMap(): MutableMap<String?, Any?>? {
            var m: MutableMap<String?, Any?>? = LinkedHashMap<String?, Any?>()
            (m)!!.put("id", id)
            (m)!!.put("name", name)
            (m)!!.put("enabled", enabled)
            (m)!!.put("action", action)
            // Stored form is canonical (v2.85): a matcher the
            // validator/offline tester accepted in a non-canonical
            // spelling ("Domain:Example.COM.", "GEOIP:IR",
            // "443, 80", "TCP, udp") reached the core verbatim,
            // where the prefix check is case-sensitive and the
            // rule silently never matched (or the whole config
            // was rejected for the port spec).
            var cd: MutableList<String?>? = ArrayList<String?>()
            __loop1@ for (v in (domains)!!) {
                var c: String? = canonicalDomainMatcher(v)
                var keep: String? = (if ((c != null)) c else v)
                if (!((cd)!!.contains((keep)!!))) {
                    (cd)!!.add(keep)
                }
            }
            (m)!!.put("domains", cd)
            var ci: MutableList<String?>? = ArrayList<String?>()
            __loop2@ for (v in (ips)!!) {
                var c: String? = canonicalIpMatcher(v)
                var keep: String? = (if ((c != null)) c else v)
                if (!((ci)!!.contains((keep)!!))) {
                    (ci)!!.add(keep)
                }
            }
            (m)!!.put("ips", ci)
            (m)!!.put("ports", canonicalPorts(ports))
            (m)!!.put("network", canonicalNetwork(network))
            (m)!!.put("process", ArrayList<String?>(
                (processes)!!.map { (it ?: "").trim { c -> c <= ' ' } }
                    .filter { it.isNotEmpty() }.distinct()))
            (m)!!.put("protocol", ArrayList<String?>(
                (protocols)!!.map {
                    (it ?: "").trim { c -> c <= ' ' }
                        .lowercase(Locale.ROOT)
                }.filter { it.isNotEmpty() }.distinct()))
            (m)!!.put("locked", locked)
            (m)!!.put("appliesToAllApps", appliesToAllApps)
            return m
        }
        companion object {
            @JvmStatic fun fromMap(m: MutableMap<String?, Any?>?): Routing.Rule? {
                var r: Routing.Rule? = Routing.Rule()
                (r)!!.id = MiniJson.str(m, "id", "")
                (r)!!.name = MiniJson.str(m, "name", "")
                (r)!!.enabled = MiniJson.bool(m, "enabled", true)
                var act: String = ((MiniJson.str(m, "action", ACTION_PROXY))!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT)
                var widened: Boolean = false
                if ((((ACTION_DIRECT)!!.equals(act) || (ACTION_BLOCK)!!.equals(act)) || (ACTION_PROXY)!!.equals(act))) {
                    (r)!!.action = act
                } else {
                    (r)!!.action = ACTION_PROXY
                    widened = true
                }
                var d: Any? = (m)!!.`get`("domains")
                // A present-but-unusable matcher category must not
                // silently vanish and widen the rule (audit v2.71).
                if (((d != null) && !((d is MutableList<*>)))) {
                    widened = true
                }
                if ((d is MutableList<*>)) {
                    __loop3@ for (o in (((d) as MutableList<Any?>?))!!) {
                        if (((o is String) && (((r)!!.domains)!!.size < 200))) {
                            var v: String = (((o) as String?))!!.trim { it <= ' ' }
                            if ((!((v)!!.isEmpty()) && ((v)!!.length <= 512))) {
                                var c: String? = canonicalDomainMatcher(v)
                                var keep: String? = (if ((c != null)) c else v)
                                if (!(((r)!!.domains)!!.contains((keep)!!))) {
                                    ((r)!!.domains)!!.add(keep)
                                }
                            } else if (!((v)!!.isEmpty())) {
                                (r)!!.dropped++
                            }
                        } else {
                            (r)!!.dropped++
                        }
                    }
                }
                if ((((d is MutableList<*>) && !((((d) as MutableList<*>?))!!.isEmpty())) && ((r)!!.domains)!!.isEmpty())) {
                    widened = true
                }
                var i: Any? = (m)!!.`get`("ips")
                if (((i != null) && !((i is MutableList<*>)))) {
                    widened = true
                }
                if ((i is MutableList<*>)) {
                    __loop4@ for (o in (((i) as MutableList<Any?>?))!!) {
                        if (((o is String) && (((r)!!.ips)!!.size < 200))) {
                            var v: String = (((o) as String?))!!.trim { it <= ' ' }
                            if ((!((v)!!.isEmpty()) && ((v)!!.length <= 128))) {
                                var c: String? = canonicalIpMatcher(v)
                                var keep: String? = (if ((c != null)) c else v)
                                if (!(((r)!!.ips)!!.contains((keep)!!))) {
                                    ((r)!!.ips)!!.add(keep)
                                }
                            } else if (!((v)!!.isEmpty())) {
                                (r)!!.dropped++
                            }
                        } else {
                            (r)!!.dropped++
                        }
                    }
                }
                if ((((i is MutableList<*>) && !((((i) as MutableList<*>?))!!.isEmpty())) && ((r)!!.ips)!!.isEmpty())) {
                    widened = true
                }
                // process/protocol: present-but-unusable
                // categories widen the rule if dropped, so
                // they disable it like domains/ips above.
                for ((key, target, maxLen) in listOf(
                        Triple("process", (r)!!.processes, 128),
                        Triple("protocol", (r)!!.protocols, 32))) {
                    var rawList: Any? = (m)!!.get(key)
                    if (rawList != null
                            && rawList !is MutableList<*>) {
                        widened = true
                    }
                    if (rawList is MutableList<*>) {
                        for (o in rawList) {
                            if (o is String
                                    && (target)!!.size < 200) {
                                var v: String = o.trim { it <= ' ' }
                                if ("protocol".equals(key)) {
                                    v = v.lowercase(Locale.ROOT)
                                }
                                if (v.isNotEmpty()
                                        && v.length <= maxLen) {
                                    if (!(target)!!.contains(v)) {
                                        (target)!!.add(v)
                                    }
                                } else if (v.isNotEmpty()) {
                                    (r)!!.dropped++
                                }
                            } else {
                                (r)!!.dropped++
                            }
                        }
                        if (rawList.isNotEmpty()
                                && (target)!!.isEmpty()) {
                            widened = true
                        }
                    }
                }
                (r)!!.locked = MiniJson.bool(m, "locked", false)
                (r)!!.appliesToAllApps = MiniJson.bool(m, "appliesToAllApps", false)
                (r)!!.ports = (MiniJson.str(m, "ports", ""))!!.trim { it <= ' ' }
                if ((((r)!!.ports)!!.length > 128)) {
                    (r)!!.ports = ""
                    (r)!!.dropped++
                    widened = true
                } else {
                    (r)!!.ports = canonicalPorts((r)!!.ports)
                }
                // "TCP, udp" is a usable network spec, not a widened
                // rule: canonicalize instead of disabling (v2.85).
                (r)!!.network = canonicalNetwork(MiniJson.str(m, "network", ""))
                if ((((!(((r)!!.network)!!.isEmpty()) && !(((r)!!.network)!!.equals("tcp"))) && !(((r)!!.network)!!.equals("udp"))) && !(((r)!!.network)!!.equals("tcp,udp")))) {
                    (r)!!.network = ""
                    widened = true
                }
                if (((r)!!.id)!!.isEmpty()) {
                    (r)!!.id = ("r" + (Profile.sha256Hex(((r)!!.name + (r)!!.action)))!!.substring(0, 12))
                }
                // Imported/backup rules are validated at decode: an
                // invalid rule verbatim in the core config broke every
                // later connect (audit v2.30).
                if ((widened || !((validate(r))!!.isEmpty()))) {
                    (r)!!.enabled = false
                    (r)!!.dropped++
                }
                return r
            }
        }
    }
    // ------------------------------------------------------------- presets
    /** Iran-direct as TWO rules: Xray ANDs domain+ip in one field rule,
         *  so a combined rule would match almost nothing. */
    /** Adult (+18) block (owner): geosite category-porn ships in
         *  the bundled geosite.dat (verified CATEGORY-PORN present). */
    /** Block QUIC: UDP/443 to block so apps fall back to TCP/TLS. */
    // ------------------------------------------------------- offline tester
    enum class Verdict {
        MATCH, NO_MATCH, GEO_CORE_DECIDES;
    }
    class EvalResult {
        @JvmField var verdict: Routing.Verdict? = null
        @JvmField var rule: Routing.Rule? = null
        // null when nothing matched
        @JvmField var action: String? = null
        // final action (proxy default)
        internal constructor(v: Routing.Verdict?, r: Routing.Rule?, a: String?) {
            verdict = v
            rule = r
            action = a
        }
    }
    /**
         * Evaluate rules in order for a destination. domain may be "" when
         * only an IP is known and vice versa; port -1 / network "" = unknown
         * (conditions on unknown fields make the rule undecidable -> treated
         * as NO_MATCH unless geo, so the tester never over-claims).
         */
    // An earlier undecidable (geo) rule may win in the
    // core, so a later definite match is not definite
    // overall (audit v2.75).
    // ------------------------------------------- canonical matchers
    /** Canonical host/domain name: trimmed, lowercased, trailing
         *  root dot stripped, IDN labels in punycode. "" when the
         *  name cannot be canonicalized. ASCII names skip IDN so
         *  underscore labels (hosts entries) survive unchanged. */
    /** Canonical domain matcher, or null for an unknown prefix /
         *  empty value (the caller keeps the original so validate()
         *  can reject it). Prefix and value case, trailing dot and
         *  IDN spelling are normalized; a leading dot on a suffix
         *  matcher ("domain:.ir") and the regexp pattern itself are
         *  preserved verbatim. Bare matchers stay bare. */
    /** Canonical IP matcher, or null when the shape is not a
         *  geoip:/CIDR/single-IP matcher at all. The prefix length
         *  loses leading zeros and a leading '+'; the address is
         *  lowercased but never reinterpreted (a leading-zero IPv4
         *  stays as written for validate() to reject: inet_aton
         *  reads it as octal, the core rejects it). */
    /** Canonical port spec: intervals sorted, de-duplicated and
         *  merged ("443, 0443, +80" -> "80,443"). An unusable spec
         *  is returned trimmed-but-verbatim so validate() rejects
         *  it instead of a silently narrowed version being stored. */
    /** Canonical network spec ("TCP, udp" / "udp,tcp" ->
         *  "tcp,udp"). An unknown token is returned lowercased
         *  verbatim so validate()/fromMap can reject/disable it. */
    // Canonical on both sides (v2.85): "example.com." and an
    // IDN spelling are the same destination as the punycode
    // apex, and a matcher written that way must match it.
    // Private-ness of a known literal is decidable
    // offline (audit v2.73): a public IP is a
    // definite NO_MATCH, not core-decides. Only an
    // unknown/unparseable IP stays geo-pending.
    /** inet_aton numeric spellings (2130706433, 0x7f000001,
         *  0177.0.0.1, 127.1) as a dotted quad, or null. Guards must
         *  judge the address, not the spelling (audit v2.47). */
    // inet_aton: the last part fills the remaining bytes.
    // Non-canonical spellings only: a canonical dotted
    // quad is judged as written below.
    // Expanded spellings (0:0:0:0:0:0:0:1,
    // 0:0:0:0:0:ffff:7f00:1) are the same addresses as the
    // compressed forms; judge the expanded groups, not the
    // spelling (audit v2.31 SSRF bypass).
    // Embedded-IPv4 spellings (audit v2.38): compatible
    // ::a.b.c.d, translated ::ffff:0:a.b.c.d, NAT64
    // 64:ff9b::a.b.c.d and 6to4 2002:xxxx:: all carry an
    // IPv4 that guards must judge, not the spelling.
    // ff00::/8 multicast
    // 100::/64 discard
    // Teredo embeds IPv4
    // fe80::/10
    // fec0::/10 site-local (v2.84)
    // fc00::/7
    // fail closed
    /** IPv4 CIDR/single-IP match; IPv6 only exact / prefix-length via bytes. */
    // IPv6: compare expanded groups
    // Strict shape (audit v2.73): ":::"/"1:"/":1" expanded
    // as valid because split() drops empty groups.
    // Embedded IPv4 tail (::ffff:8.8.8.8) counts as two groups.
    /** Real hostname/suffix shape: labels of letters/digits
         *  with inner hyphens, optional leading dot for suffix
         *  matchers (domain:.ir), optional trailing dot. */
    // IDN labels are valid suffixes in punycode form; the
    // stored matcher is canonicalized to that form (v2.85).
    /** Validate a rule before saving; returns error code or "". */
    // Judge the canonical matcher (v2.85): case, trailing
    // dot and IDN spellings are usable because toMap/
    // fromMap store the canonical form the core receives.
    // Matcher syntax (audit v2.50): an invalid regexp or
    // empty geosite/domain/keyword reached the core and
    // rejected the WHOLE config, not just this rule.
    // Core is Go/RE2 (audit v2.74): lookahead/
    // lookbehind/backreferences compile in Java
    // but reject the whole core config.
    // Bare matcher is a hostname suffix; "*.x",
    // "x/path", "x..y" never match in core and a
    // block rule silently did nothing (v2.76).
    // Canonical dotted quad only (v2.85):
    // "010.0.0.0/8" passed ipv4ToLong as decimal
    // 10.0.0.0/8, is octal to inet_aton and is
    // rejected by the core's CIDR parser.
    // Canonical spec must be strict digits/ranges; a
    // spec canonicalPorts could not repair ("0",
    // "443,,80", "70000") fails here (v2.85).
    // A direct rule whose every matcher category is absent or
    // universal sends ALL TUN traffic direct (audit v2.38):
    // ports 1-65535 alone, regexp:.* alone, 0.0.0.0/0 alone.
    // Canonical first (v2.85): lowercasing the whole matcher
    // also lowercased the regexp pattern, turning \S into
    // \s in the probe below and misjudging universality.
    // Probe other regexp spellings against sample domains
    // instead of enumerating them (same check as the custom
    // config guard): a pattern matching every sample excludes
    // no domain in practice. Scoped patterns such as
    // regexp:.*\.ir$ match none of the samples.
    // Dotted probes only (audit v2.71): "x" let
    // regexp:\. / ^.{3,}$ pass while matching every
    // real FQDN.
    // Canonical first (v2.85): "0.0.0.0/00" and "::/+0" are
    // the same universal CIDR and must not slip past the
    // catch-all-direct guard by spelling.
    /** Domain matchers in one rule are OR-ed by the core: the
         *  category excludes nothing when it is absent OR when ANY
         *  entry is universal, even beside a scoped matcher
         *  (regexp:.* + domain:example.com still matches everything,
         *  audit v2.42). */
    /** Same OR semantics for ip matchers: geoip:all (or a CIDR
         *  union covering a whole family) beside geoip:ir is still
         *  universal (audit v2.42). */
    /** True when the rule matches every connection: each matcher
         *  category absent or universal (categories AND together). */
    /** CIDR list whose union covers all IPv4 or all IPv6
         *  (0.0.0.0/1+128.0.0.0/1, ::/1+8000::/1, audit v2.39). */
    // Categories AND together, entries inside a category OR
    // together: a universal entry beside a scoped one still
    // makes its category universal (audit v2.42).
    // Canonical (v2.85): "TCP, UDP" is both networks; the
    // raw-spelling check let it slip past this guard.
    /** One contributor rectangle: ip interval [lo,hi) x ports. */
    internal class Rect {
        internal @JvmField var lo: java.math.BigInteger? = null
        internal @JvmField var hi: java.math.BigInteger? = null
        internal @JvmField var ports: MutableList<IntArray?>? = null
        internal @JvmField var portsFull: Boolean = false
        internal constructor(lo: java.math.BigInteger?, hi: java.math.BigInteger?, ports: MutableList<IntArray?>?) {
            this.lo = lo
            this.hi = hi
            this.ports = ports
            this.portsFull = portIntervalsCoverAll(ports)
        }
    }
    /** Port intervals cover 1..65535, except possibly 53 (the
         *  core DNS rule pre-empts it, audit v2.38). */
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
    // scoped
    // Merge overlapping/adjacent ip intervals of this rule.
    // Pathological backups must not make decode quadratic;
    // fail closed (contributors get disabled) instead of
    // silently passing an unchecked union.
    // fail closed
    /** Disable every domain-universal direct rule when their union
         *  is a catch-all; domain-scoped direct rules stay. A rule
         *  like regexp:.* + domain:example.com contributed through its
         *  universal entry, so it is disabled too (audit v2.42).
         *  Returns count. */
    // --------------------------------------------------------- per-app data
    // only these use VPN
    // these bypass VPN
    /** Per-app split-tunnel selection (data layer; Builder wiring in service). */
    /** Canonical per-app mode; legacy spellings from older builds /
         *  backups map onto the three real modes, unknown stays unknown
         *  (reported, never silently treated as off = all-apps VPN). */
    /** Packages that can actually be handed to the TUN builder:
         *  valid, de-duplicated, own package excluded (loop prevention).
         *  Deleted packages are NOT known here; the service skips those
         *  individually and only fails when nothing could be applied. */
    /** Explicit per-app configuration problem, or "" when usable.
         *  Allow-mode with no selected app must never silently become
         *  "all apps through VPN". */
    /** True for a canonical dotted-quad IPv4 literal: decimal
         *  parts, no sign, no leading zeros (octal spellings are a
         *  different address to inet_aton). */
    /** Usable TUN interface address: canonical private unicast
         *  host inside its /30 (not network/broadcast/loopback/
         *  multicast/public). */
    /** Private/loopback literal host in any spelling: dotted,
         *  mapped, integer (2130706433), hex, octal/short inet_aton
         *  forms and localhost. Shared by subscription, Aether and
         *  custom-DNS guards (audit v2.45). */
    /** Normalize a pasted site link/domain to a bare host, or null. */
    /** Package-list text (one per line / comma / space)
         *  -> valid distinct package names, capped. Pure. */
    open class PerApp {
        @JvmField var mode: String? = PER_APP_OFF
        /** Mode to restore when re-enabled (turning per-app off and
                 *  back on must not silently flip bypass -> allow-only). */
        @JvmField var lastMode: String? = PER_APP_ALLOW
        @JvmField val packages: MutableList<String?>? = ArrayList<String?>()
        @JvmField var dropped: Int = 0
        open fun copy(): Routing.PerApp? {
            var c: Routing.PerApp? = Routing.PerApp()
            (c)!!.mode = mode
            (c)!!.lastMode = lastMode
            ((c)!!.packages)!!.addAll((packages)!!)
            (c)!!.dropped = dropped
            return c
        }
        /** Switch mode, remembering the last active one. */
        open fun setMode(newMode: String?) {
            var m: String? = normalizePerAppMode(newMode)
            if (((PER_APP_ALLOW)!!.equals(mode) || (PER_APP_DISALLOW)!!.equals(mode))) {
                lastMode = mode
            }
            mode = m
            if (((PER_APP_ALLOW)!!.equals(m) || (PER_APP_DISALLOW)!!.equals(m))) {
                lastMode = m
            }
        }
        /** Re-enable with the previous mode (allow only as default). */
        open fun enable() {
            mode = (if ((PER_APP_DISALLOW)!!.equals(normalizePerAppMode(lastMode))) PER_APP_DISALLOW else PER_APP_ALLOW)
            lastMode = mode
        }
        open fun toMap(): MutableMap<String?, Any?>? {
            var m: MutableMap<String?, Any?>? = LinkedHashMap<String?, Any?>()
            (m)!!.put("mode", normalizePerAppMode(mode))
            (m)!!.put("lastMode", normalizePerAppMode(lastMode))
            (m)!!.put("packages", ArrayList<Any?>(packages))
            return m
        }
        companion object {
            @JvmStatic fun fromMap(m: MutableMap<String?, Any?>?): Routing.PerApp? {
                var p: Routing.PerApp? = Routing.PerApp()
                if ((m == null)) {
                    return p
                }
                (p)!!.mode = normalizePerAppMode(MiniJson.str(m, "mode", PER_APP_OFF))
                var last: String? = normalizePerAppMode(MiniJson.str(m, "lastMode", ""))
                (p)!!.lastMode = (if (((PER_APP_ALLOW)!!.equals(last) || (PER_APP_DISALLOW)!!.equals(last))) last else (if ((PER_APP_DISALLOW)!!.equals((p)!!.mode)) PER_APP_DISALLOW else PER_APP_ALLOW))
                var pkgs: Any? = (m)!!.`get`("packages")
                if ((pkgs is MutableList<*>)) {
                    __loop5@ for (o in (((pkgs) as MutableList<Any?>?))!!) {
                        if (!((o is String))) {
                            (p)!!.dropped++
                            continue@__loop5
                        }
                        var pkg: String = (((o) as String?))!!.trim { it <= ' ' }
                        if (((isValidPackageName(pkg) && (((p)!!.packages)!!.size < 500)) && !(((p)!!.packages)!!.contains((pkg)!!)))) {
                            ((p)!!.packages)!!.add(pkg)
                        } else if (!(((p)!!.packages)!!.contains((pkg)!!))) {
                            (p)!!.dropped++
                        }
                    }
                }
                return p
            }
        }
    }
    class PresetImport {
        @JvmField val rules: MutableList<Routing.Rule?>? = ArrayList()
        @JvmField var imported: Int = 0
        @JvmField var dropped: Int = 0
    }
    companion object {
        @JvmStatic fun parsePackageList(text: String?):
                MutableList<String?> {
            var out: MutableList<String?> = ArrayList()
            for (tok in (text ?: "").split(Regex("[,;\\s]+"))) {
                var t: String = tok.trim { it <= ' ' }
                if (isValidPackageName(t) && !out.contains(t)) {
                    out.add(t)
                    if (out.size >= 500) break
                }
            }
            return out
        }
        @JvmStatic fun exportPackageList(
                packages: MutableList<String?>?): String {
            return (packages ?: ArrayList())
                .filter { isValidPackageName(it) }
                .distinct().joinToString("\n")
        }
        /** Invert selection within the known app list;
         *  selected-but-unknown packages are kept. Pure. */
        @JvmStatic fun invertPackages(
                known: MutableList<String?>?,
                selected: MutableList<String?>?):
                MutableList<String?> {
            var knownSet: MutableSet<String?> = HashSet()
            for (k in (known ?: ArrayList())) {
                if (isValidPackageName(k)) knownSet.add(k)
            }
            var out: MutableList<String?> = ArrayList()
            for (k in knownSet) {
                if (!(selected ?: ArrayList()).contains(k)) {
                    out.add(k)
                }
            }
            for (s2 in (selected ?: ArrayList())) {
                if (isValidPackageName(s2)
                        && !knownSet.contains(s2)
                        && !out.contains(s2)) {
                    out.add(s2)
                }
            }
            out.sortWith(compareBy { it ?: "" })
            return out
        }
        /** Heuristic auto-select: apps whose package or
         *  label names a proxy/VPN tool. Pure. */
        @JvmStatic fun isProxyAppName(pkg: String?,
                label: String?): Boolean {
            var hay: String = ((pkg ?: "") + " " + (label ?: ""))
                .lowercase(Locale.ROOT)
            for (needle in listOf("v2ray", "xray", "shadowsocks",
                    "wireguard", "openvpn", "psiphon",
                    "torproject", "torbrowser", "orbot",
                    "vpn", "proxy", "singbox", "sing-box",
                    "clash", "hysteria", "trojan", "vless",
                    "vmess", "outline", "warp")) {
                if (hay.contains(needle)) return true
            }
            return false
        }
        const val ACTION_PROXY: String = "proxy"
        const val ACTION_DIRECT: String = "direct"
        const val ACTION_BLOCK: String = "block"
        @JvmStatic fun presetIranDirect(): Routing.Rule? {
            var r: Routing.Rule? = Routing.Rule("preset-iran", ACTION_DIRECT)
            (r)!!.id = "preset-iran"
            ((r)!!.domains)!!.add("geosite:category-ir")
            ((r)!!.domains)!!.add("domain:.ir")
            ((r)!!.ips)!!.add("geoip:ir")
            return r
        }
        @JvmStatic fun presetIranDirectRules(): MutableList<Routing.Rule?>? {
            var d: Routing.Rule? = Routing.Rule("preset-iran-domain", ACTION_DIRECT)
            (d)!!.id = "preset-iran-domain"
            ((d)!!.domains)!!.add("geosite:category-ir")
            ((d)!!.domains)!!.add("domain:.ir")
            ((d)!!.domains)!!.add("full:ir")
            var i: Routing.Rule? = Routing.Rule("preset-iran-ip", ACTION_DIRECT)
            (i)!!.id = "preset-iran-ip"
            ((i)!!.ips)!!.add("geoip:ir")
            var `out`: MutableList<Routing.Rule?>? = java.util.ArrayList<Routing.Rule?>()
            (`out`)!!.add(d)
            (`out`)!!.add(i)
            return `out`
        }
        @JvmStatic fun presetAdsBlock(): Routing.Rule? {
            var r: Routing.Rule? = Routing.Rule("preset-ads", ACTION_BLOCK)
            (r)!!.id = "preset-ads"
            ((r)!!.domains)!!.add("geosite:category-ads-all")
            return r
        }
        @JvmStatic fun presetAdultBlock(): Routing.Rule? {
            var r: Routing.Rule? = Routing.Rule("preset-adult", ACTION_BLOCK)
            (r)!!.id = "preset-adult"
            ((r)!!.domains)!!.add("geosite:category-porn")
            return r
        }
        @JvmStatic fun presetLanDirect(): Routing.Rule? {
            var r: Routing.Rule? = Routing.Rule("preset-lan", ACTION_DIRECT)
            (r)!!.id = "preset-lan"
            ((r)!!.ips)!!.add("geoip:private")
            return r
        }
        @JvmStatic fun presetBlockQuic(): Routing.Rule? {
            var r: Routing.Rule? = Routing.Rule("preset-block-quic", ACTION_BLOCK)
            (r)!!.id = "preset-block-quic"
            (r)!!.network = "udp"
            (r)!!.ports = "443"
            return r
        }
        /** Export rules as a preset JSON document
         *  ({"version":1,"rules":[...]}). */
        @JvmStatic fun exportPreset(
                rules: MutableList<Routing.Rule?>?): String {
            var doc: MutableMap<String?, Any?> = LinkedHashMap()
            doc.put("version", 1L)
            var list: MutableList<Any?> = ArrayList()
            for (r in (rules ?: ArrayList())) {
                if (r != null) list.add((r)!!.toMap())
            }
            doc.put("rules", list)
            return MiniJson.stringify(doc) ?: ""
        }
        /** Import a preset document (or a bare rule array)
         *  over [existing]: locked existing rules come
         *  first and win id collisions; imported rules are
         *  never locked; invalid rules arrive disabled via
         *  Rule.fromMap and are counted, not silently kept
         *  enabled. Catch-all-direct unions are disabled
         *  by the caller's validateAll gate at build. */
        @JvmStatic fun importPreset(text: String?,
                existing: MutableList<Routing.Rule?>?):
                Routing.PresetImport {
            var result: Routing.PresetImport = Routing.PresetImport()
            var lockedFirst: MutableList<Routing.Rule?> = ArrayList()
            var seenIds: MutableSet<String?> = HashSet()
            for (r in (existing ?: ArrayList())) {
                if (r != null && (r)!!.locked) {
                    lockedFirst.add(r)
                    if (!((r)!!.id ?: "").isEmpty()) {
                        seenIds.add((r)!!.id)
                    }
                }
            }
            var parsed: Any? = try {
                MiniJson.parse((text ?: "").trim { it <= ' ' })
            } catch (e: Exception) { null }
            var items: MutableList<*>? = when {
                parsed is MutableList<*> -> parsed
                parsed is MutableMap<*, *> ->
                    (parsed as MutableMap<String?, Any?>)
                        .get("rules") as? MutableList<*>
                else -> null
            }
            if (items == null) {
                result.dropped++
                (result.rules)!!.addAll(lockedFirst)
                return result
            }
            var importedRules: MutableList<Routing.Rule?> =
                ArrayList()
            for (o in items) {
                if ((result.rules)!!.size + importedRules.size
                        + lockedFirst.size >= 500) {
                    result.dropped++
                    continue
                }
                if (o !is MutableMap<*, *>) {
                    result.dropped++
                    continue
                }
                var r: Routing.Rule? = Routing.Rule.fromMap(
                    o as MutableMap<String?, Any?>)
                if (r == null) {
                    result.dropped++
                    continue
                }
                (r)!!.locked = false
                if (!((r)!!.id ?: "").isEmpty()
                        && !seenIds.add((r)!!.id)) {
                    result.dropped++
                    continue
                }
                if ((r)!!.dropped > 0) result.dropped++
                importedRules.add(r)
                result.imported++
            }
            (result.rules)!!.addAll(lockedFirst)
            (result.rules)!!.addAll(importedRules)
            return result
        }
        /** [locked, unlocked] counts of [existing] for the
         *  preset-import preview (reaudit 31): locked rules are
         *  kept, unlocked ones are replaced by the preset. */
        @JvmStatic fun presetReplaceCounts(
                existing: MutableList<Routing.Rule?>?): IntArray {
            var locked = 0; var unlocked = 0
            for (r in (existing ?: ArrayList())) {
                if (r == null) continue
                if ((r)!!.locked) locked++ else unlocked++
            }
            return intArrayOf(locked, unlocked)
        }
        /** URL for an import preview (reaudit 67): scheme, host,
         *  port and path in full, query values and userinfo
         *  masked so a token in the link is not displayed, but
         *  the user can see exactly where it points. */
        @JvmStatic fun maskedUrlForPreview(url: String?): String {
            var u: String = (url ?: "").trim()
            if (u.isEmpty()) return ""
            var noFrag: String = u.substringBefore('#')
            var q: Int = noFrag.indexOf('?')
            var base: String = if (q >= 0) noFrag.substring(0, q) else noFrag
            var query: String = if (q >= 0) noFrag.substring(q + 1) else ""
            var schemeEnd: Int = base.indexOf("://")
            if (schemeEnd >= 0) {
                var rest: String = base.substring(schemeEnd + 3)
                var slash: Int = rest.indexOf('/')
                var authority: String =
                    if (slash >= 0) rest.substring(0, slash) else rest
                var path: String =
                    if (slash >= 0) rest.substring(slash) else ""
                var at: Int = authority.lastIndexOf('@')
                if (at >= 0) authority = "***@" + authority.substring(at + 1)
                base = base.substring(0, schemeEnd + 3) + authority + path
            }
            if (query.isEmpty()) return base.take(300)
            var maskedQuery: String = query.split('&').joinToString("&") { part ->
                var eq: Int = part.indexOf('=')
                if (eq > 0) part.substring(0, eq) + "=***" else part
            }
            return (base + "?" + maskedQuery).take(300)
        }
        @JvmStatic fun evaluate(rules: MutableList<Routing.Rule?>?, domain: String?, ip: String?, port: Int, network: String?): Routing.EvalResult? {
            var geoPending: Routing.EvalResult? = null
            __loop6@ for (r in (rules)!!) {
                if ((!((r)!!.enabled) || (r)!!.isEmpty())) {
                    continue@__loop6
                }
                var v: Routing.Verdict? = matchRule(r, domain, ip, port, network)
                if (((v == Verdict.MATCH) && (geoPending == null))) {
                    return Routing.EvalResult(v, r, (r)!!.action)
                }
                if (((v == Verdict.GEO_CORE_DECIDES) && (geoPending == null))) {
                    geoPending = Routing.EvalResult(v, r, (r)!!.action)
                }
            }
            if ((geoPending != null)) {
                return geoPending
            }
            return Routing.EvalResult(Verdict.NO_MATCH, null, ACTION_PROXY)
        }
        /** Offline tester with process/protocol context;
         *  unknown context (empty) never matches a rule
         *  that requires it. */
        @JvmStatic fun evaluate(rules: MutableList<Routing.Rule?>?,
                domain: String?, ip: String?, port: Int,
                network: String?, process: String?,
                protocol: String?): Routing.EvalResult? {
            var geoPending: Routing.EvalResult? = null
            __loop6b@ for (r in (rules)!!) {
                if ((!((r)!!.enabled) || (r)!!.isEmpty())) {
                    continue@__loop6b
                }
                var v: Routing.Verdict? = matchRule(r, domain, ip,
                    port, network, process, protocol)
                if (((v == Verdict.MATCH) && (geoPending == null))) {
                    return Routing.EvalResult(v, r, (r)!!.action)
                }
                if (((v == Verdict.GEO_CORE_DECIDES)
                        && (geoPending == null))) {
                    geoPending = Routing.EvalResult(v, r, (r)!!.action)
                }
            }
            if ((geoPending != null)) return geoPending
            return Routing.EvalResult(Verdict.NO_MATCH, null,
                ACTION_PROXY)
        }
        internal @JvmStatic fun matchRule(r: Routing.Rule?, domain: String?, ip: String?, port: Int, network: String?): Routing.Verdict? {
            return matchRule(r, domain, ip, port, network, "", "")
        }
        internal @JvmStatic fun matchRule(r: Routing.Rule?, domain: String?, ip: String?, port: Int, network: String?, process: String?, protocol: String?): Routing.Verdict? {
            var geoPending: Boolean = false
            if (!(((r)!!.domains)!!.isEmpty())) {
                var v: Routing.Verdict? = matchDomains((r)!!.domains, domain)
                if ((v == Verdict.NO_MATCH)) {
                    return Verdict.NO_MATCH
                }
                if ((v == Verdict.GEO_CORE_DECIDES)) {
                    geoPending = true
                }
            }
            if (!(((r)!!.ips)!!.isEmpty())) {
                var v: Routing.Verdict? = matchIps((r)!!.ips, ip)
                if ((v == Verdict.NO_MATCH)) {
                    return Verdict.NO_MATCH
                }
                if ((v == Verdict.GEO_CORE_DECIDES)) {
                    geoPending = true
                }
            }
            if (!(((r)!!.ports)!!.isEmpty())) {
                if ((port < 0)) {
                    if (geoPending) {
                        return Verdict.GEO_CORE_DECIDES
                    }
                    return Verdict.NO_MATCH
                }
                if (!(portMatches((r)!!.ports, port))) {
                    return Verdict.NO_MATCH
                }
            }
            if (!(((r)!!.network)!!.isEmpty())) {
                if (((network == null) || (network)!!.isEmpty())) {
                    if (geoPending) {
                        return Verdict.GEO_CORE_DECIDES
                    }
                    return Verdict.NO_MATCH
                }
                var ok: Boolean = false
                __loop7@ for (n in (java.util.regex.Pattern.compile(",").split(((r)!!.network)!!))!!) {
                    if (((n)!!.trim { it <= ' ' })!!.equals((network)!!.trim { it <= ' ' }, true)) {
                        ok = true
                    }
                }
                if (!(ok)) {
                    return Verdict.NO_MATCH
                }
            }
            if (!(((r)!!.processes)!!.isEmpty())) {
                var proc: String = (process ?: "")
                    .trim { it <= ' ' }
                if ((proc)!!.isEmpty()) {
                    return if (geoPending)
                        Verdict.GEO_CORE_DECIDES else Verdict.NO_MATCH
                }
                var okProc: Boolean = false
                for (cand in ((r)!!.processes)!!) {
                    if ((cand ?: "").trim { it <= ' ' }
                            .equals(proc, true)) okProc = true
                }
                if (!okProc) return Verdict.NO_MATCH
            }
            if (!(((r)!!.protocols)!!.isEmpty())) {
                var proto: String = (protocol ?: "")
                    .trim { it <= ' ' }.lowercase(Locale.ROOT)
                if ((proto)!!.isEmpty()) {
                    return if (geoPending)
                        Verdict.GEO_CORE_DECIDES else Verdict.NO_MATCH
                }
                var okProto: Boolean = false
                for (cand in ((r)!!.protocols)!!) {
                    if ((cand ?: "").trim { it <= ' ' }
                            .lowercase(Locale.ROOT)
                            .equals(proto)) okProto = true
                }
                if (!okProto) return Verdict.NO_MATCH
            }
            return (if (geoPending) Verdict.GEO_CORE_DECIDES else Verdict.MATCH)
        }
        @JvmStatic fun canonicalDomainName(v: String?): String? {
            if ((v == null)) {
                return ""
            }
            var s: String = ((v)!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT)
            __loop8@ while ((s)!!.endsWith(".")) {
                s = (s)!!.substring(0, ((s)!!.length - 1))
            }
            if ((s)!!.isEmpty()) {
                return ""
            }
            var ascii: Boolean = true
            var i____loop9: Int = 0
            __loop9@ while ((i____loop9 < (s)!!.length)) {
                if ((((s)!![i____loop9]).toInt() > 127)) {
                    ascii = false
                    break@__loop9
                }
                i____loop9++
            }
            if (!(ascii)) {
                try {
                    s = java.net.IDN.toASCII(s)
                } catch (e: Exception) {
                    return ""
                }
                s = (s)!!.lowercase(Locale.ROOT)
                __loop10@ while ((s)!!.endsWith(".")) {
                    s = (s)!!.substring(0, ((s)!!.length - 1))
                }
            }
            return s
        }
        @JvmStatic fun canonicalDomainMatcher(raw: String?): String? {
            if ((raw == null)) {
                return null
            }
            var m: String = (raw)!!.trim { it <= ' ' }
            if ((m)!!.isEmpty()) {
                return null
            }
            var lower: String = (m)!!.lowercase(Locale.ROOT)
            if ((lower)!!.startsWith("geosite:")) {
                return ("geosite:" + ((lower)!!.substring(8))!!.trim { it <= ' ' })
            }
            if ((lower)!!.startsWith("regexp:")) {
                return ("regexp:" + (m)!!.substring(7))
            }
            if ((lower)!!.startsWith("keyword:")) {
                return ("keyword:" + (lower)!!.substring(8))
            }
            if ((lower)!!.startsWith("full:")) {
                var v: String = ((m)!!.substring(5))!!.trim { it <= ' ' }
                __loop11@ while ((v)!!.startsWith(".")) {
                    v = (v)!!.substring(1)
                }
                var name: String? = canonicalDomainName(v)
                return (if ((name)!!.isEmpty()) null else ("full:" + name))
            }
            var domainPrefix: Boolean = (lower)!!.startsWith("domain:")
            var v: String = (if (domainPrefix) ((m)!!.substring(7))!!.trim { it <= ' ' } else m)
            if ((!(domainPrefix) && (v)!!.contains(":"))) {
                return null
            }
            var leadingDot: Boolean = (v)!!.startsWith(".")
            var name: String? = canonicalDomainName((if (leadingDot) (v)!!.substring(1) else v))
            if ((name)!!.isEmpty()) {
                return null
            }
            return ((((if (domainPrefix) "domain:" else "")) + ((if (leadingDot) "." else ""))) + name)
        }
        @JvmStatic fun canonicalIpMatcher(raw: String?): String? {
            if ((raw == null)) {
                return null
            }
            var m: String = (raw)!!.trim { it <= ' ' }
            if ((m)!!.isEmpty()) {
                return null
            }
            var lower: String = (m)!!.lowercase(Locale.ROOT)
            if ((lower)!!.startsWith("geoip:")) {
                return ("geoip:" + ((lower)!!.substring(6))!!.trim { it <= ' ' })
            }
            var slash: Int = (m)!!.indexOf('/')
            var addr: String = ((((if ((slash >= 0)) (m)!!.substring(0, slash) else m)))!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT)
            if ((addr)!!.isEmpty()) {
                return null
            }
            if ((slash < 0)) {
                return addr
            }
            var p: String = ((m)!!.substring((slash + 1)))!!.trim { it <= ' ' }
            if ((p)!!.startsWith("+")) {
                p = (p)!!.substring(1)
            }
            if (!((p)!!.matches(Regex("[0-9]+")))) {
                return null
            }
            try {
                return ((addr + "/") + java.lang.Integer.parseInt(p))
            } catch (e: NumberFormatException) {
                return null
            }
        }
        @JvmStatic fun canonicalPorts(ports: String?): String? {
            if (((ports == null) || ((ports)!!.trim { it <= ' ' })!!.isEmpty())) {
                return ""
            }
            var raw: String = (ports)!!.trim { it <= ' ' }
            var iv: MutableList<IntArray?>? = ArrayList<IntArray?>()
            __loop12@ for (part in (java.util.regex.Pattern.compile(",").split((raw)!!, -(1)))!!) {
                var p: String = (part)!!.trim { it <= ' ' }
                var dash: Int = (p)!!.indexOf('-')
                var loS: String = (if ((dash > 0)) ((p)!!.substring(0, dash))!!.trim { it <= ' ' } else p)
                var hiS: String = (if ((dash > 0)) ((p)!!.substring((dash + 1)))!!.trim { it <= ' ' } else p)
                if ((!((loS)!!.matches(Regex("\\+?[0-9]+"))) || !((hiS)!!.matches(Regex("\\+?[0-9]+"))))) {
                    return raw
                }
                var lo: Int = 0
                var hi: Int = 0
                try {
                    lo = java.lang.Integer.parseInt((loS)!!.replace("+", ""))
                    hi = java.lang.Integer.parseInt((hiS)!!.replace("+", ""))
                } catch (e: NumberFormatException) {
                    return raw
                }
                if ((((lo < 1) || (hi > 65535)) || (hi < lo))) {
                    return raw
                }
                (iv)!!.add(intArrayOf(lo, hi))
            }
            (iv)!!.sortWith({ a, b -> java.lang.Integer.compare((a)!![0], (b)!![0]) })
            var sb: StringBuilder? = StringBuilder()
            var curLo: Int = -(1)
            var curHi: Int = -(1)
            __loop13@ for (x in (iv)!!) {
                if ((curLo < 0)) {
                    curLo = (x)!![0]
                    curHi = (x)!![1]
                    continue@__loop13
                }
                if (((x)!![0] <= (curHi + 1))) {
                    curHi = Math.max(curHi, (x)!![1])
                    continue@__loop13
                }
                if (((sb)!!.length > 0)) {
                    (sb)!!.append(',')
                }
                (sb)!!.append(curLo)
                if ((curHi > curLo)) {
                    ((sb)!!.append('-'))!!.append(curHi)
                }
                curLo = (x)!![0]
                curHi = (x)!![1]
            }
            if ((curLo >= 0)) {
                if (((sb)!!.length > 0)) {
                    (sb)!!.append(',')
                }
                (sb)!!.append(curLo)
                if ((curHi > curLo)) {
                    ((sb)!!.append('-'))!!.append(curHi)
                }
            }
            return (sb)!!.toString()
        }
        @JvmStatic fun canonicalNetwork(network: String?): String? {
            if (((network == null) || ((network)!!.trim { it <= ' ' })!!.isEmpty())) {
                return ""
            }
            var tcp: Boolean = false
            var udp: Boolean = false
            __loop14@ for (part in (java.util.regex.Pattern.compile(",").split((network)!!, -(1)))!!) {
                var x: String = ((part)!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT)
                if ((x)!!.equals("tcp")) {
                    tcp = true
                } else if ((x)!!.equals("udp")) {
                    udp = true
                } else {
                    return ((network)!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT)
                }
            }
            return (if ((tcp && udp)) "tcp,udp" else (if (tcp) "tcp" else "udp"))
        }
        internal @JvmStatic fun matchDomains(matchers: MutableList<String?>?, domain: String?): Routing.Verdict? {
            var geo: Boolean = false
            var d: String? = canonicalDomainName(domain)
            __loop15@ for (raw in (matchers)!!) {
                var m: String? = canonicalDomainMatcher(raw)
                if ((m == null)) {
                    continue@__loop15
                }
                if ((m)!!.startsWith("geosite:")) {
                    geo = true
                    continue@__loop15
                }
                if ((m)!!.startsWith("regexp:")) {
                    if ((d)!!.isEmpty()) {
                        geo = true
                        continue@__loop15
                    }
                    try {
                        var pat: String? = (m)!!.substring(7)
                        if (((java.util.regex.Pattern.compile(pat, java.util.regex.Pattern.CASE_INSENSITIVE))!!.matcher(d))!!.find()) {
                            return Verdict.MATCH
                        }
                    } catch (bad: Exception) {
                        geo = true
                    }
                    continue@__loop15
                }
                if ((d)!!.isEmpty()) {
                    continue@__loop15
                }
                if ((m)!!.startsWith("full:")) {
                    if ((d)!!.equals((m)!!.substring(5))) {
                        return Verdict.MATCH
                    }
                } else if ((m)!!.startsWith("keyword:")) {
                    if ((!(((m)!!.substring(8))!!.isEmpty()) && (d)!!.contains(((m)!!.substring(8))!!))) {
                        return Verdict.MATCH
                    }
                } else {
                    var suffix: String? = (if ((m)!!.startsWith("domain:")) (m)!!.substring(7) else m)
                    if ((suffix)!!.startsWith(".")) {
                        suffix = (suffix)!!.substring(1)
                    }
                    if (((d)!!.equals(suffix) || (d)!!.endsWith((("." + suffix))!!))) {
                        return Verdict.MATCH
                    }
                }
            }
            return (if (geo) Verdict.GEO_CORE_DECIDES else Verdict.NO_MATCH)
        }
        internal @JvmStatic fun matchIps(matchers: MutableList<String?>?, ip: String?): Routing.Verdict? {
            var geo: Boolean = false
            __loop16@ for (raw in (matchers)!!) {
                var canon: String? = canonicalIpMatcher(raw)
                var m: String = (if ((canon != null)) canon else ((raw)!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT))
                if ((m)!!.startsWith("geoip:")) {
                    if ((((m)!!.equals("geoip:private") && (ip != null)) && !(((ip)!!.trim { it <= ' ' })!!.isEmpty()))) {
                        if (isPrivateIp(ip)) {
                            return Verdict.MATCH
                        }
                        if ((isIpLiteral((ip)!!.trim { it <= ' ' }) || (numericIpv4Dotted(ip) != null))) {
                            continue@__loop16
                        }
                    }
                    geo = true
                    continue@__loop16
                }
                if ((((ip != null) && !((ip)!!.isEmpty())) && cidrMatches(m, ip))) {
                    return Verdict.MATCH
                }
            }
            return (if (geo) Verdict.GEO_CORE_DECIDES else Verdict.NO_MATCH)
        }
        internal @JvmStatic fun numericIpv4Dotted(ip: String?): String? {
            if ((ip == null)) {
                return null
            }
            var h: String = ((ip)!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT)
            if (((h)!!.isEmpty() || (h)!!.contains(":"))) {
                return null
            }
            var parts: Array<String?>? = java.util.regex.Pattern.compile("\\.").split((h)!!, -(1))
            if (((parts)!!.size > 4)) {
                return null
            }
            var vals: LongArray? = LongArray((parts)!!.size)
            var i____loop17: Int = 0
            __loop17@ while ((i____loop17 < (parts)!!.size)) {
                var part: String? = (parts)!![i____loop17]
                try {
                    if ((part)!!.matches(Regex("0x[0-9a-f]+"))) {
                        (vals)!![i____loop17] = java.lang.Long.parseLong((part)!!.substring(2), 16)
                    } else if ((part)!!.matches(Regex("0[0-7]+"))) {
                        (vals)!![i____loop17] = java.lang.Long.parseLong(part, 8)
                    } else if ((part)!!.matches(Regex("[0-9]+"))) {
                        (vals)!![i____loop17] = java.lang.Long.parseLong(part, 10)
                    } else {
                        return null
                    }
                } catch (e: NumberFormatException) {
                    return null
                }
                i____loop17++
            }
            var n: Int = (parts)!!.size
            var i____loop18: Int = 0
            __loop18@ while ((i____loop18 < (n - 1))) {
                if (((vals)!![i____loop18] > (255).toLong())) {
                    return null
                }
                i____loop18++
            }
            var lastMax: Long = (((1L shl (8 * ((5 - n))))) - 1)
            if (((vals)!![(n - 1)] > lastMax)) {
                return null
            }
            var v: Long = (vals)!![(n - 1)]
            var i____loop19: Int = 0
            __loop19@ while ((i____loop19 < (n - 1))) {
                v = (v or ((vals)!![i____loop19] shl (8 * ((3 - i____loop19)))))
                i____loop19++
            }
            return ((((((java.lang.String.valueOf(((v shr 24))) + ".") + (((v shr 16) and (0xff).toLong()))) + ".") + (((v shr 8) and (0xff).toLong()))) + ".") + ((v and (0xff).toLong())))
        }
        @JvmStatic fun isPrivateIp(ip: String?): Boolean {
            if (ip == null) return true
            if (!(isIpv4Literal((ip)!!.trim { it <= ' ' }))) {
                var dotted: String? = numericIpv4Dotted(ip)
                if ((dotted != null)) {
                    return isPrivateIp(dotted)
                }
            }
            var v: Long = ipv4ToLong(ip)
            if ((v >= (0).toLong())) {
                return ((((((((((cidrMatches("0.0.0.0/8", ip) || cidrMatches("10.0.0.0/8", ip)) || cidrMatches("172.16.0.0/12", ip)) || cidrMatches("192.168.0.0/16", ip)) || cidrMatches("127.0.0.0/8", ip)) || cidrMatches("169.254.0.0/16", ip)) || cidrMatches("100.64.0.0/10", ip)) || cidrMatches("192.0.0.0/24", ip)) || cidrMatches("198.18.0.0/15", ip)) || cidrMatches("224.0.0.0/4", ip)) || cidrMatches("240.0.0.0/4", ip))
            }
            var x: String = (java.util.regex.Pattern.compile("%").split((((ip)!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT))!!))!![0]
            var g: IntArray? = expandIpv6(x)
            if ((g != null)) {
                var headZero: Boolean = ((((((g)!![0] == 0) && ((g)!![1] == 0)) && ((g)!![2] == 0)) && ((g)!![3] == 0)) && ((g)!![4] == 0))
                if ((((headZero && ((g)!![5] == 0)) && ((g)!![6] == 0)) && ((g)!![7] <= 1))) {
                    return true
                }
                if ((headZero && ((g)!![5] == 0xffff))) {
                    return isPrivateIp(((((((java.lang.String.valueOf((((g)!![6] shr 8))) + ".") + (((g)!![6] and 0xff))) + ".") + (((g)!![7] shr 8))) + ".") + (((g)!![7] and 0xff))))
                }
                if ((headZero && ((g)!![5] == 0))) {
                    return isPrivateIp(((((((java.lang.String.valueOf((((g)!![6] shr 8))) + ".") + (((g)!![6] and 0xff))) + ".") + (((g)!![7] shr 8))) + ".") + (((g)!![7] and 0xff))))
                }
                if ((((((((g)!![0] == 0) && ((g)!![1] == 0)) && ((g)!![2] == 0)) && ((g)!![3] == 0)) && ((g)!![4] == 0xffff)) && ((g)!![5] == 0))) {
                    return isPrivateIp(((((((java.lang.String.valueOf((((g)!![6] shr 8))) + ".") + (((g)!![6] and 0xff))) + ".") + (((g)!![7] shr 8))) + ".") + (((g)!![7] and 0xff))))
                }
                if ((((((((g)!![0] == 0x64) && ((g)!![1] == 0xff9b)) && ((g)!![2] == 0)) && ((g)!![3] == 0)) && ((g)!![4] == 0)) && ((g)!![5] == 0))) {
                    return isPrivateIp(((((((java.lang.String.valueOf((((g)!![6] shr 8))) + ".") + (((g)!![6] and 0xff))) + ".") + (((g)!![7] shr 8))) + ".") + (((g)!![7] and 0xff))))
                }
                if (((((g)!![0] == 0x64) && ((g)!![1] == 0xff9b)) && ((g)!![2] == 1))) {
                    return true
                }
                if (((g)!![0] == 0x2002)) {
                    return isPrivateIp(((((((java.lang.String.valueOf((((g)!![1] shr 8))) + ".") + (((g)!![1] and 0xff))) + ".") + (((g)!![2] shr 8))) + ".") + (((g)!![2] and 0xff))))
                }
                if (((((g)!![0] and 0xff00)) == 0xff00)) {
                    return true
                }
                if ((((((g)!![0] == 0x0100) && ((g)!![1] == 0)) && ((g)!![2] == 0)) && ((g)!![3] == 0))) {
                    return true
                }
                if ((((g)!![0] == 0x2001) && ((g)!![1] == 0))) {
                    return true
                }
                if (((((g)!![0] and 0xffc0)) == 0xfe80)) {
                    return true
                }
                if (((((g)!![0] and 0xffc0)) == 0xfec0)) {
                    return true
                }
                if (((((g)!![0] and 0xfe00)) == 0xfc00)) {
                    return true
                }
                return false
            }
            if ((x)!!.startsWith("::ffff:")) {
                return true
            }
            return ((x)!!.equals("::1") || (x)!!.equals("::"))
        }
        internal @JvmStatic fun ipv4ToLong(ip: String?): Long {
            if ((ip == null)) {
                return (-(1)).toLong()
            }
            var parts: Array<String?>? = java.util.regex.Pattern.compile("\\.").split(((ip)!!.trim { it <= ' ' })!!)
            if (((parts)!!.size != 4)) {
                return (-(1)).toLong()
            }
            var v: Long = (0).toLong()
            __loop20@ for (part in (parts)!!) {
                try {
                    var n: Int = java.lang.Integer.parseInt(part)
                    if (((n < 0) || (n > 255))) {
                        return (-(1)).toLong()
                    }
                    v = ((v shl 8) or (n).toLong())
                } catch (e: NumberFormatException) {
                    return (-(1)).toLong()
                }
            }
            return v
        }
        @JvmStatic fun cidrMatches(cidr: String?, ip: String?): Boolean {
            if (cidr == null || ip == null) return false
            var c: String = (cidr)!!.trim { it <= ' ' }
            var slash: Int = (c)!!.indexOf('/')
            var base: String = (if ((slash >= 0)) (c)!!.substring(0, slash) else c)
            var prefix: Int = -1
            if (slash >= 0) {
                var ps: String = (c)!!.substring(slash + 1).trim { it <= ' ' }
                if (!(ps)!!.matches(Regex("[0-9]+"))) return false
                prefix = Profile.parseInt(ps)
                if (prefix < 0 || prefix > 128) return false
            }
            var b: Long = ipv4ToLong(base)
            var v: Long = ipv4ToLong(ip)
            if (((b >= (0).toLong()) && (v >= (0).toLong()))) {
                if ((prefix < 0)) {
                    return (b == v)
                }
                if ((prefix == 0)) {
                    return true
                }
                if ((prefix > 32)) {
                    return false
                }
                var mask: Long = ((0xffffffffL shl (32 - prefix)) and 0xffffffffL)
                return (((b and mask)) == ((v and mask)))
            }
            var bg: IntArray? = expandIpv6(base)
            var vg: IntArray? = expandIpv6(ip)
            if (((bg == null) || (vg == null))) {
                return (base)!!.equals((ip)!!.trim { it <= ' ' }, true)
            }
            if ((prefix < 0)) {
                prefix = 128
            }
            var i____loop21: Int = 0
            __loop21@ while ((i____loop21 < 8)) {
                var bits: Int = Math.min(16, Math.max(0, (prefix - (i____loop21 * 16))))
                if ((bits == 0)) {
                    break@__loop21
                }
                var mask: Int = (if ((bits == 16)) 0xffff else ((0xffff shl (16 - bits)) and 0xffff))
                if (((((bg)!![i____loop21] and mask)) != (((vg)!![i____loop21] and mask)))) {
                    return false
                }
                i____loop21++
            }
            return true
        }
        internal @JvmStatic fun expandIpv6(ip: String?): IntArray? {
            if (((ip == null) || !((ip)!!.contains(":")))) {
                return null
            }
            var s: String = ((ip)!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT)
            if ((((s)!!.contains(":::") || ((s)!!.startsWith(":") && !((s)!!.startsWith("::")))) || ((s)!!.endsWith(":") && !((s)!!.endsWith("::"))))) {
                return null
            }
            var dc: Int = (s)!!.indexOf("::")
            var head: MutableList<String?>? = ArrayList<String?>()
            var tail: MutableList<String?>? = ArrayList<String?>()
            if ((dc >= 0)) {
                var h: String? = (s)!!.substring(0, dc)
                var t: String? = (s)!!.substring((dc + 2))
                if (!((h)!!.isEmpty())) {
                    __loop22@ for (g in (java.util.regex.Pattern.compile(":").split((h)!!, -(1)))!!) {
                        (head)!!.add(g)
                    }
                }
                if (!((t)!!.isEmpty())) {
                    __loop23@ for (g in (java.util.regex.Pattern.compile(":").split((t)!!, -(1)))!!) {
                        (tail)!!.add(g)
                    }
                }
            } else {
                __loop24@ for (g in (java.util.regex.Pattern.compile(":").split((s)!!, -(1)))!!) {
                    (head)!!.add(g)
                }
            }
            // Embedded IPv4 is only the FINAL component (v3.04
            // audit): 1.2.3.4:: / 1.2.3.4::1 / ::1.2.3.4:: are
            // invalid, ::ffff:1.2.3.4 is standard.
            run {
                var all: MutableList<String?>? = ArrayList<String?>()
                (all)!!.addAll((head)!!); (all)!!.addAll((tail)!!)
                for (idx in (all)!!.indices) {
                    if (((all)!![idx])!!.contains(".") && idx != (all)!!.size - 1) return null
                }
                if ((dc >= 0) && (tail)!!.isEmpty()) {
                    for (g in (head)!!) if ((g)!!.contains(".")) return null
                }
            }
            var lastList: MutableList<String?>? = (if (!((tail)!!.isEmpty())) tail else head)
            if ((!((lastList)!!.isEmpty()) && ((lastList)!!.`get`(((lastList)!!.size - 1)))!!.contains("."))) {
                // Embedded IPv4 must be canonical (qa v3.04):
                // "::ffff:0177.0.0.1" judged decimal-public
                // while inet_aton reads loopback.
                var tailV4: String? = (lastList)!!.removeAt(((lastList)!!.size - 1))
                if (!isIpv4Literal(tailV4)) {
                    return null
                }
                var v: Long = ipv4ToLong(tailV4)
                if ((v < (0).toLong())) {
                    return null
                }
                (lastList)!!.add(java.lang.Integer.toHexString(((v shr 16)).toInt()))
                (lastList)!!.add(java.lang.Integer.toHexString(((v and (0xffff).toLong())).toInt()))
            }
            if ((((head)!!.size + (tail)!!.size) > 8)) {
                return null
            }
            // "::" must compress at least one group (v3.03
            // audit): 1:2:3:4:5:6:7::8 / 1:...:8:: compress zero
            // groups and the core (Go ParseIP) rejects them.
            if (((dc >= 0) && (((head)!!.size + (tail)!!.size) >= 8))) {
                return null
            }
            if (((dc < 0) && ((head)!!.size != 8))) {
                return null
            }
            var `out`: IntArray? = IntArray(8)
            try {
                var i____loop25: Int = 0
                __loop25@ while ((i____loop25 < (head)!!.size)) {
                    if (!(((head)!!.`get`(i____loop25))!!.matches(Regex("[0-9a-f]{1,4}")))) {
                        return null
                    }
                    (`out`)!![i____loop25] = java.lang.Integer.parseInt((head)!!.`get`(i____loop25), 16)
                    if ((((`out`)!![i____loop25] < 0) || ((`out`)!![i____loop25] > 0xffff))) {
                        return null
                    }
                    i____loop25++
                }
                var i____loop26: Int = 0
                __loop26@ while ((i____loop26 < (tail)!!.size)) {
                    if (!(((tail)!!.`get`(i____loop26))!!.matches(Regex("[0-9a-f]{1,4}")))) {
                        return null
                    }
                    (`out`)!![((8 - (tail)!!.size) + i____loop26)] = java.lang.Integer.parseInt((tail)!!.`get`(i____loop26), 16)
                    if ((((`out`)!![((8 - (tail)!!.size) + i____loop26)] < 0) || ((`out`)!![((8 - (tail)!!.size) + i____loop26)] > 0xffff))) {
                        return null
                    }
                    i____loop26++
                }
            } catch (e: NumberFormatException) {
                return null
            }
            return `out`
        }
        @JvmStatic fun portMatches(spec: String?, port: Int): Boolean {
            __loop27@ for (part in (java.util.regex.Pattern.compile(",").split((spec)!!))!!) {
                var p: String = (part)!!.trim { it <= ' ' }
                var dash: Int = (p)!!.indexOf('-')
                if ((dash > 0)) {
                    var lo: Int = Profile.parseInt((p)!!.substring(0, dash))
                    var hi: Int = Profile.parseInt((p)!!.substring((dash + 1)))
                    if (((((lo >= 0) && (hi >= lo)) && (port >= lo)) && (port <= hi))) {
                        return true
                    }
                } else if ((Profile.parseInt(p) == port)) {
                    return true
                }
            }
            return false
        }
        internal @JvmStatic fun validDomainSuffix(v: String?, allowLeadingDot: Boolean): Boolean {
            if ((v == null)) {
                return false
            }
            var s: String? = ((v)!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT)
            if ((allowLeadingDot && (s)!!.startsWith("."))) {
                s = (s)!!.substring(1)
            }
            s = canonicalDomainName(s)
            if (((s)!!.isEmpty() || ((s)!!.length > 253))) {
                return false
            }
            __loop28@ for (label in (java.util.regex.Pattern.compile("\\.").split((s)!!, -(1)))!!) {
                if ((((label)!!.isEmpty() || ((label)!!.length > 63)) || !((label)!!.matches(Regex("[a-z0-9]([a-z0-9-]*[a-z0-9])?"))))) {
                    return false
                }
            }
            return true
        }
        /** Possessive quantifiers (a++, a*+, a?+, a{1,3}+) compile
             *  in Java but are invalid in Go RE2 and reject the whole
             *  core config (v3.03 audit). Escaped and in-class
             *  plus signs are literals, lazy quantifiers stay valid. */
        /** QA-line name (same check). */
        internal @JvmStatic fun re2PossessiveQuantifier(rx: String?): Boolean =
            hasPossessiveQuantifier(rx)
        internal @JvmStatic fun hasPossessiveQuantifier(rx: String?): Boolean {
            if ((rx == null)) return false
            var i: Int = 0
            var inClass: Boolean = false
            while ((i < (rx)!!.length)) {
                var c: Char = (rx)!![i]
                if ((c == '\\')) {
                    i += 2
                    continue
                }
                if ((c == '[')) inClass = true
                if ((c == ']')) inClass = false
                if (!(inClass) && ((c == '+') || (c == '*') || (c == '?'))) {
                    if ((((i + 1) < (rx)!!.length) && ((rx)!![(i + 1)] == '+'))) {
                        return true
                    }
                }
                if (!(inClass) && (c == '{')) {
                    var close: Int = (rx)!!.indexOf('}', i)
                    if (((close > i)
                            && ((rx)!!.substring((i + 1), close)).matches(Regex("[0-9]+(,[0-9]*)?"))
                            && ((close + 1) < (rx)!!.length)
                            && ((rx)!![(close + 1)] == '+'))) {
                        return true
                    }
                }
                i++
            }
            return false
        }
        /** RE2-unsupported escapes/classes Java accepts (v3.04
         *  audit): \G \h \H \e outside/inside classes and &&
         *  set intersection inside a character class. Escaped
         *  literals (\\G, [\\&\\&]) stay valid. */
        internal @JvmStatic fun hasRe2Unsupported(rx: String?): Boolean {
            if (rx == null) return false
            var i: Int = 0
            var inClass: Boolean = false
            while (i < (rx)!!.length) {
                var c: Char = (rx)!![i]
                if (c == '\\' && i + 1 < (rx)!!.length) {
                    var n: Char = (rx)!![i + 1]
                    if (n == 'G' || n == 'h' || n == 'H' || n == 'e') return true
                    i += 2
                    continue
                }
                if (c == '[') inClass = true
                if (c == ']') inClass = false
                if (inClass && c == '&' && i + 1 < (rx)!!.length && (rx)!![i + 1] == '&') {
                    return true
                }
                i++
            }
            return false
        }
        @JvmStatic fun validate(r: Routing.Rule?): String? {
            if ((r == null)) {
                return "empty"
            }
            if (((!((ACTION_PROXY)!!.equals((r)!!.action)) && !((ACTION_DIRECT)!!.equals((r)!!.action))) && !((ACTION_BLOCK)!!.equals((r)!!.action)))) {
                return "bad-action"
            }
            if ((r)!!.isEmpty()) {
                return "empty"
            }
            __loop29@ for (d in ((r)!!.domains)!!) {
                var m: String? = canonicalDomainMatcher(d)
                if ((((m == null) || ((d)!!.trim { it <= ' ' })!!.contains(" ")) || (d)!!.contains("://"))) {
                    return "bad-domain"
                }
                if ((m)!!.startsWith("regexp:")) {
                    var rx: String? = (m)!!.substring(7)
                    if ((rx)!!.isEmpty()) {
                        return "bad-domain"
                    }
                    if (((((((((rx)!!.contains("(?=") || (rx)!!.contains("(?!")) || (rx)!!.contains("(?<=")) || (rx)!!.contains("(?<!")) || (rx)!!.contains("(?P<")) || (rx)!!.contains("(?>")) || (rx)!!.contains("\\k<")) || (rx)!!.matches(Regex(".*\\\\[1-9].*")))) {
                        return "bad-domain"
                    }
                    if (hasPossessiveQuantifier(rx)) {
                        return "bad-domain"
                    }
                    if (hasRe2Unsupported(rx)) {
                        return "bad-domain"
                    }
                    try {
                        java.util.regex.Pattern.compile(rx)
                    } catch (e: Exception) {
                        return "bad-domain"
                    }
                } else if ((m)!!.startsWith("geosite:")) {
                    if (!(((m)!!.substring(8))!!.matches(Regex("[a-z0-9_@!.-]+")))) {
                        return "bad-domain"
                    }
                } else if (((m)!!.startsWith("domain:") || (m)!!.startsWith("full:"))) {
                    var v: String? = (m)!!.substring(((m)!!.indexOf(':') + 1))
                    if (!(validDomainSuffix(v, (m)!!.startsWith("domain:")))) {
                        return "bad-domain"
                    }
                } else if ((m)!!.startsWith("keyword:")) {
                    if (((m)!!.length <= 8)) {
                        return "bad-domain"
                    }
                } else if ((m)!!.contains(":")) {
                    return "bad-domain"
                } else if (!(validDomainSuffix(m, true))) {
                    return "bad-domain"
                }
            }
            __loop30@ for (i in ((r)!!.ips)!!) {
                var m: String? = canonicalIpMatcher(i)
                if ((m == null)) {
                    return "bad-ip"
                }
                if ((m)!!.startsWith("geoip:")) {
                    if (!(((m)!!.substring(6))!!.matches(Regex("[a-z0-9_@!.-]+")))) {
                        return "bad-ip"
                    }
                } else {
                    var addr: String? = (java.util.regex.Pattern.compile("/").split((m)!!))!![0]
                    var v4: Boolean = isIpv4Literal(addr)
                    if ((!(v4) && (expandIpv6(addr) == null))) {
                        return "bad-ip"
                    }
                    var slash: Int = (m)!!.indexOf('/')
                    if ((slash >= 0)) {
                        var prefix: Int = Profile.parseInt((m)!!.substring((slash + 1)))
                        if (((prefix < 0) || (prefix > ((if (v4) 32 else 128))))) {
                            return "bad-ip"
                        }
                    }
                }
            }
            if (!(((r)!!.ports)!!.isEmpty())) {
                __loop31@ for (part in (java.util.regex.Pattern.compile(",").split((canonicalPorts((r)!!.ports))!!))!!) {
                    var dash: Int = (part)!!.indexOf('-')
                    var loS: String? = (if ((dash > 0)) (part)!!.substring(0, dash) else part)
                    var hiS: String? = (if ((dash > 0)) (part)!!.substring((dash + 1)) else part)
                    if ((!((loS)!!.matches(Regex("[0-9]+"))) || !((hiS)!!.matches(Regex("[0-9]+"))))) {
                        return "bad-port"
                    }
                    var lo: Int = Profile.parseInt(loS)
                    var hi: Int = Profile.parseInt(hiS)
                    if ((((lo < 1) || (hi > 65535)) || (hi < lo))) {
                        return "bad-port"
                    }
                }
            }
            if (!(((r)!!.network)!!.isEmpty())) {
                var n: String? = canonicalNetwork((r)!!.network)
                if (((!((n)!!.equals("tcp")) && !((n)!!.equals("udp"))) && !((n)!!.equals("tcp,udp")))) {
                    return "bad-network"
                }
            }
            __loop31b@ for (proc in ((r)!!.processes)!!) {
                var v: String = (proc ?: "").trim { it <= ' ' }
                if ((v)!!.isEmpty() || (v)!!.length > 128
                        || (v)!!.any { it <= ' ' || it == '/' }) {
                    return "bad-process"
                }
            }
            __loop31c@ for (proto in ((r)!!.protocols)!!) {
                var v: String = (proto ?: "").trim { it <= ' ' }
                    .lowercase(Locale.ROOT)
                if (v !in listOf("http", "tls", "quic",
                        "bittorrent")) {
                    return "bad-protocol"
                }
            }
            if (((ACTION_DIRECT)!!.equals((r)!!.action) && isCatchAll(r))) {
                return "catch-all-direct"
            }
            return ""
        }
        internal @JvmStatic fun domainUniversal(d: String?): Boolean {
            var canon: String? = canonicalDomainMatcher(d)
            var m: String = (if ((canon != null)) canon else ((d)!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT))
            if (((((((((((((((((m)!!.equals("regexp:.*") || (m)!!.equals("regexp:.+")) || (m)!!.equals("regexp:.")) || (m)!!.equals("regexp:^.*\$")) || (m)!!.equals("regexp:^.+ \$".replace(" ", ""))) || (m)!!.equals("regexp:^.*")) || (m)!!.equals("regexp:.*\$")) || (m)!!.equals("keyword:")) || (m)!!.equals("keyword:.")) || (m)!!.equals("domain:")) || (m)!!.equals("domain:*")) || (m)!!.equals("full:")) || (m)!!.equals("geosite:")) || (m)!!.equals("geosite:all")) || (m)!!.equals(".")) || (m)!!.equals("*"))) {
                return true
            }
            if ((m)!!.startsWith("regexp:")) {
                try {
                    var pat: java.util.regex.Pattern? = java.util.regex.Pattern.compile((m)!!.substring(7))
                    return (((((pat)!!.matcher("example.com"))!!.find() && ((pat)!!.matcher("a.b"))!!.find()) && ((pat)!!.matcher("x.y"))!!.find()) && ((pat)!!.matcher("foo.bar.baz"))!!.find())
                } catch (ignored: Exception) {
                    return false
                }
            }
            return false
        }
        internal @JvmStatic fun ipUniversal(i: String?): Boolean {
            var canon: String? = canonicalIpMatcher(i)
            var m: String = (if ((canon != null)) canon else ((i)!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT))
            return ((((m)!!.equals("0.0.0.0/0") || (m)!!.equals("::/0")) || (m)!!.equals("geoip:")) || (m)!!.equals("geoip:all"))
        }
        internal @JvmStatic fun domainCategoryUniversal(domains: MutableList<String?>?): Boolean {
            if (((domains == null) || (domains)!!.isEmpty())) {
                return true
            }
            __loop32@ for (d in (domains)!!) {
                if (domainUniversal(d)) {
                    return true
                }
            }
            return false
        }
        internal @JvmStatic fun ipCategoryUniversal(ips: MutableList<String?>?): Boolean {
            if (((ips == null) || (ips)!!.isEmpty())) {
                return true
            }
            __loop33@ for (i in (ips)!!) {
                if (ipUniversal(i)) {
                    return true
                }
            }
            return cidrUnionUniversal(ips)
        }
        internal @JvmStatic fun portsUniversal(ports: String?): Boolean {
            if (((ports == null) || ((ports)!!.trim { it <= ' ' })!!.isEmpty())) {
                return true
            }
            var cov: BooleanArray? = BooleanArray(65536)
            __loop34@ for (part in (java.util.regex.Pattern.compile(",").split((ports)!!))!!) {
                var p: String = (part)!!.trim { it <= ' ' }
                var dash: Int = (p)!!.indexOf('-')
                var lo: Int = Profile.parseInt((if ((dash > 0)) (p)!!.substring(0, dash) else p))
                var hi: Int = (if ((dash > 0)) Profile.parseInt((p)!!.substring((dash + 1))) else lo)
                if ((((lo < 1) || (hi > 65535)) || (hi < lo))) {
                    return false
                }
                var x____loop35: Int = lo
                __loop35@ while ((x____loop35 <= hi)) {
                    (cov)!![x____loop35] = true
                    x____loop35++
                }
            }
            var x____loop36: Int = 1
            __loop36@ while ((x____loop36 <= 65535)) {
                if (!((cov)!![x____loop36])) {
                    return false
                }
                x____loop36++
            }
            return true
        }
        internal @JvmStatic fun cidrUnionUniversal(ips: MutableCollection<String?>?): Boolean {
            var fam____loop37: Int = 0
            __loop37@ while ((fam____loop37 < 2)) {
                var iv: MutableList<Array<java.math.BigInteger?>?>? = java.util.ArrayList<Array<java.math.BigInteger?>?>()
                var bits: Int = (if ((fam____loop37 == 0)) 32 else 128)
                __loop38@ for (raw in (ips)!!) {
                    var m: String = ((raw)!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT)
                    var slash: Int = (m)!!.indexOf('/')
                    if ((slash < 0)) {
                        continue@__loop38
                    }
                    var addr: String? = (m)!!.substring(0, slash)
                    var v6: Boolean = (addr)!!.contains(":")
                    if (((fam____loop37 == 1) != v6)) {
                        continue@__loop38
                    }
                    var prefix: Int = 0
                    try {
                        prefix = java.lang.Integer.parseInt((m)!!.substring((slash + 1)))
                    } catch (e: NumberFormatException) {
                        continue@__loop38
                    }
                    if (((prefix < 0) || (prefix > bits))) {
                        continue@__loop38
                    }
                    var base: java.math.BigInteger? = parseIpBig(addr, v6)
                    if ((base == null)) {
                        continue@__loop38
                    }
                    var size: java.math.BigInteger? = java.math.BigInteger.ONE.shiftLeft((bits - prefix))
                    base = ((base)!!.divide(size))!!.multiply(size)
                    (iv)!!.add(arrayOf(base, ((base)!!.add(size))!!.subtract(java.math.BigInteger.ONE)))
                }
                if ((iv)!!.isEmpty()) {
                    fam____loop37++
                    continue@__loop37
                }
                (iv)!!.sortWith({ a, b -> ((a)!![0])!!.compareTo(((b)!![0])!!) })
                var cur: java.math.BigInteger? = java.math.BigInteger.ZERO
                var max: java.math.BigInteger? = (java.math.BigInteger.ONE.shiftLeft(bits))!!.subtract(java.math.BigInteger.ONE)
                __loop39@ for (x in (iv)!!) {
                    if ((((x)!![0])!!.compareTo((cur)!!) > 0)) {
                        break@__loop39
                    }
                    if ((((x)!![1])!!.compareTo((cur)!!) >= 0)) {
                        cur = ((x)!![1])!!.add(java.math.BigInteger.ONE)
                    }
                    if (((cur)!!.compareTo((max)!!) > 0)) {
                        return true
                    }
                }
                if (((cur)!!.compareTo((max)!!) > 0)) {
                    return true
                }
                fam____loop37++
            }
            return false
        }
        internal @JvmStatic fun parseIpBig(addr: String?, v6: Boolean): java.math.BigInteger? {
            try {
                if (!(v6)) {
                    var p: Array<String?>? = java.util.regex.Pattern.compile("\\.").split((addr)!!, -(1))
                    if (((p)!!.size != 4)) {
                        return null
                    }
                    var v: Long = (0).toLong()
                    __loop40@ for (x in (p)!!) {
                        var n: Int = java.lang.Integer.parseInt(x)
                        if (((n < 0) || (n > 255))) {
                            return null
                        }
                        v = ((v shl 8) or (n).toLong())
                    }
                    return java.math.BigInteger.valueOf(v)
                }
                var a: String? = addr
                var zone: Int = (a)!!.indexOf('%')
                if ((zone >= 0)) {
                    a = (a)!!.substring(0, zone)
                }
                var halves: Array<String?>? = java.util.regex.Pattern.compile("::").split((a)!!, -(1))
                if (((halves)!!.size > 2)) {
                    return null
                }
                var groups: MutableList<Int?>? = java.util.ArrayList<Int?>()
                var parseSide: java.util.function.Function<String?, MutableList<Int?>?>? = object : java.util.function.Function<String?, MutableList<Int?>?> { override fun apply(side: String?): MutableList<Int?>? { return run __lam41@{
                    var `out`: MutableList<Int?>? = java.util.ArrayList<Int?>()
                    if ((side)!!.isEmpty()) {
                        return@__lam41 `out`
                    }
                    __loop42@ for (g in (java.util.regex.Pattern.compile(":").split((side)!!, -(1)))!!) {
                        if ((g)!!.contains(".")) {
                            var v4: java.math.BigInteger? = parseIpBig(g, false)
                            if ((v4 == null)) {
                                return@__lam41 null
                            }
                            (`out`)!!.add(((v4)!!.toInt() ushr 16))
                            (`out`)!!.add(((v4)!!.toInt() and 0xffff))
                        } else {
                            var n: Int = java.lang.Integer.parseInt(g, 16)
                            if (((n < 0) || (n > 0xffff))) {
                                return@__lam41 null
                            }
                            (`out`)!!.add(n)
                        }
                    }
                    return@__lam41 `out`
                } } }
                var left: MutableList<Int?>? = (parseSide)!!.apply((halves)!![0])
                if ((left == null)) {
                    return null
                }
                if (((halves)!!.size == 2)) {
                    var right: MutableList<Int?>? = (parseSide)!!.apply((halves)!![1])
                    if (((right == null) || (((left)!!.size + (right)!!.size) > 8))) {
                        return null
                    }
                    (groups)!!.addAll((left)!!)
                    var i____loop43: Int = ((left)!!.size + (right)!!.size)
                    __loop43@ while ((i____loop43 < 8)) {
                        (groups)!!.add(0)
                        i____loop43++
                    }
                    (groups)!!.addAll((right)!!)
                } else {
                    if (((left)!!.size != 8)) {
                        return null
                    }
                    (groups)!!.addAll((left)!!)
                }
                var v: java.math.BigInteger? = java.math.BigInteger.ZERO
                __loop44@ for (g in (groups)!!) {
                    v = ((v)!!.shiftLeft(16))!!.or(java.math.BigInteger.valueOf(((g)!!).toLong()))
                }
                return v
            } catch (e: RuntimeException) {
                return null
            }
        }
        @JvmStatic fun isCatchAll(r: Routing.Rule?): Boolean {
            if (!((r)!!.processes)!!.isEmpty()
                    || !((r)!!.protocols)!!.isEmpty()) {
                return false
            }
            if (!(domainCategoryUniversal((r)!!.domains))) {
                return false
            }
            if (!(ipCategoryUniversal((r)!!.ips))) {
                return false
            }
            if (!(portsUniversal((r)!!.ports))) {
                return false
            }
            var n: String? = canonicalNetwork((r)!!.network)
            return ((n)!!.isEmpty() || (n)!!.equals("tcp,udp"))
        }
        internal @JvmStatic fun portIntervalsCoverAll(iv: MutableList<IntArray?>?): Boolean {
            var sorted: MutableList<IntArray?>? = java.util.ArrayList<IntArray?>(iv)
            (sorted)!!.sortWith({ a, b -> java.lang.Integer.compare((a)!![0], (b)!![0]) })
            var cur: Int = 1
            __loop45@ for (x in (sorted)!!) {
                if (((x)!![0] > cur)) {
                    if (((cur == 53) && ((x)!![0] == 54))) {
                        cur = 54
                    } else {
                        return false
                    }
                }
                if (((x)!![1] >= cur)) {
                    cur = ((x)!![1] + 1)
                }
                if ((cur > 65535)) {
                    return true
                }
            }
            return (cur > 65535)
        }
        internal @JvmStatic fun portIntervals(ports: String?): MutableList<IntArray?>? {
            var `out`: MutableList<IntArray?>? = java.util.ArrayList<IntArray?>()
            if (((ports == null) || ((ports)!!.trim { it <= ' ' })!!.isEmpty())) {
                (`out`)!!.add(intArrayOf(1, 65535))
                return `out`
            }
            __loop46@ for (part in (java.util.regex.Pattern.compile(",").split((ports)!!))!!) {
                var p: String = (part)!!.trim { it <= ' ' }
                var dash: Int = (p)!!.indexOf('-')
                var lo: Int = Profile.parseInt((if ((dash > 0)) (p)!!.substring(0, dash) else p))
                var hi: Int = (if ((dash > 0)) Profile.parseInt((p)!!.substring((dash + 1))) else lo)
                if ((((lo < 1) || (hi > 65535)) || (hi < lo))) {
                    continue@__loop46
                }
                (`out`)!!.add(intArrayOf(lo, hi))
            }
            return `out`
        }
        /** Outbound tag a rule emits (proxy/direct/block;
         *  proxy becomes the balancer tag when balancing). */
        @JvmStatic fun outboundTagOf(r: Rule?): String {
            var a: String = ((r?.action) ?: ACTION_PROXY)
                .trim { it <= ' ' }.lowercase(Locale.ROOT)
            return if (a in listOf(ACTION_PROXY, ACTION_DIRECT,
                    ACTION_BLOCK)) a else ACTION_PROXY
        }
        /** Full one-line rule summary for the list row:
         *  lock, name, every matcher category, outboundTag. */
        @JvmStatic fun ruleSummary(r: Rule?): String {
            if (r == null) return ""
            var parts: MutableList<String> = ArrayList()
            var head: String = (if ((r)!!.locked) "\uD83D\uDD12 "
                else "") + ((r)!!.name ?: "")
            parts.add(head)
            fun addList(label: String,
                    xs: MutableList<String?>?) {
                var vals: List<String> = (xs ?: ArrayList())
                    .filter { !it.isNullOrBlank() }
                    .map { it!!.trim { c -> c <= ' ' } }
                if (vals.isNotEmpty()) {
                    parts.add(label + ": "
                        + vals.joinToString(" "))
                }
            }
            addList("domain", (r)!!.domains)
            addList("ip", (r)!!.ips)
            addList("process", (r)!!.processes)
            addList("protocol", (r)!!.protocols)
            if (!((r)!!.ports ?: "").isBlank()) {
                parts.add("port: " + ((r)!!.ports)!!
                    .trim { it <= ' ' })
            }
            if (!((r)!!.network ?: "").isBlank()) {
                parts.add("network: " + ((r)!!.network)!!
                    .trim { it <= ' ' })
            }
            parts.add("\u2192 " + outboundTagOf(r))
            return parts.joinToString("  ·  ")
        }
        /** Split an editor list field (comma/space/newline). */
        @JvmStatic fun parseRuleList(text: String?):
                MutableList<String?> {
            var out: MutableList<String?> = ArrayList()
            for (tok in (text ?: "").split(
                    Regex("[,;\\s]+"))) {
                var t: String = tok.trim { it <= ' ' }
                if (t.isNotEmpty() && !out.contains(t)) out.add(t)
            }
            return out
        }
        /** Drag reorder: move one rule to [toIndex]
         *  (order = priority), shifting the rules between.
         *  Locked rules never move and are never crossed:
         *  a move whose path crosses a locked rule is
         *  refused whole, never partially applied. Returns
         *  true only when the order changed. Pure. */
        @JvmStatic fun moveRuleToIndex(
                list: MutableList<Rule?>?,
                id: String?, toIndex: Int): Boolean {
            if (list == null || id.isNullOrEmpty()) return false
            if (toIndex < 0 || toIndex >= (list)!!.size) {
                return false
            }
            var idx: Int = -1
            var matches65: Int = 0
            for (i in (list)!!.indices) {
                var r: Rule? = (list)!!.get(i)
                if (r != null && id.equals((r)!!.id)) {
                    idx = i
                    matches65++
                }
            }
            // Finding 65: duplicated id refuses, never last-match.
            if (matches65 != 1) return false
            if (idx < 0 || idx == toIndex) return false
            var cur: Rule? = (list)!!.get(idx)
            if (cur?.locked == true) return false
            var lo: Int = Math.min(idx, toIndex)
            var hi: Int = Math.max(idx, toIndex)
            for (i in lo..hi) {
                if (i == idx) continue
                if ((list)!!.get(i)?.locked == true) {
                    return false
                }
            }
            var moved: Rule? = (list)!!.removeAt(idx)
            (list)!!.add(toIndex, moved)
            return true
        }
        /** Reorder rules (order = priority). Locked rules
         *  never move and are never crossed. Adjacent moves
         *  go through moveRuleToIndex; a larger delta keeps
         *  the historical swap. Pure. */
        @JvmStatic fun moveRule(list: MutableList<Rule?>?,
                id: String?, delta: Int): Boolean {
            if (list == null || id.isNullOrEmpty()
                    || delta == 0) return false
            var idx: Int = -1
            for (i in (list)!!.indices) {
                var r: Rule? = (list)!!.get(i)
                if (r != null && id.equals((r)!!.id)) idx = i
            }
            if (idx < 0) return false
            var target: Int = idx + delta
            if (target < 0 || target >= (list)!!.size) {
                return false
            }
            if (delta == 1 || delta == -1) {
                return moveRuleToIndex(list, id, target)
            }
            var cur: Rule? = (list)!!.get(idx)
            var other: Rule? = (list)!!.get(target)
            if ((cur?.locked == true)
                    || (other?.locked == true)) return false
            (list)!!.set(idx, other)
            (list)!!.set(target, cur)
            return true
        }
        @JvmStatic fun validateAll(rules: MutableList<Routing.Rule?>?): String? {
            if ((rules == null)) {
                return ""
            }
            var fam____loop47: Int = 0
            __loop47@ while ((fam____loop47 < 2)) {
                __loop48@ for (net in arrayOf("tcp", "udp")) {
                    if (sliceCatchAll(rules, (fam____loop47 == 1), net)) {
                        return "catch-all-direct"
                    }
                }
                fam____loop47++
            }
            return ""
        }
        private @JvmStatic fun sliceCatchAll(rules: MutableList<Routing.Rule?>?, v6: Boolean, net: String?): Boolean {
            var bits: Int = (if (v6) 128 else 32)
            var space: java.math.BigInteger? = java.math.BigInteger.ONE.shiftLeft(bits)
            var rects: MutableList<Routing.Rect?>? = java.util.ArrayList<Routing.Rect?>()
            var seen: MutableSet<String?>? = java.util.HashSet<String?>()
            __loop49@ for (r in (rules)!!) {
                if ((((r == null) || !((r)!!.enabled)) || !((ACTION_DIRECT)!!.equals((r)!!.action)))) {
                    continue@__loop49
                }
                if (!((r)!!.processes)!!.isEmpty()
                        || !((r)!!.protocols)!!.isEmpty()) {
                    continue@__loop49
                }
                if (!(domainCategoryUniversal((r)!!.domains))) {
                    continue@__loop49
                }
                var n: String = (((r)!!.network)!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT)
                if (!((n)!!.isEmpty())) {
                    var has: Boolean = false
                    __loop50@ for (t in (java.util.regex.Pattern.compile(",").split((n)!!))!!) {
                        if (((t)!!.trim { it <= ' ' })!!.equals(net)) {
                            has = true
                        }
                    }
                    if (!(has)) {
                        continue@__loop49
                    }
                }
                var ports: MutableList<IntArray?>? = portIntervals((r)!!.ports)
                if ((ports)!!.isEmpty()) {
                    continue@__loop49
                }
                var iv: MutableList<Array<java.math.BigInteger?>?>? = java.util.ArrayList<Array<java.math.BigInteger?>?>()
                if (((r)!!.ips)!!.isEmpty()) {
                    (iv)!!.add(arrayOf(java.math.BigInteger.ZERO, space))
                } else {
                    __loop51@ for (raw in ((r)!!.ips)!!) {
                        var m: String = ((raw)!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT)
                        if (((m)!!.equals("geoip:all") || (m)!!.equals("geoip:"))) {
                            (iv)!!.add(arrayOf(java.math.BigInteger.ZERO, space))
                            continue@__loop51
                        }
                        if ((m)!!.startsWith("geoip:")) {
                            continue@__loop51
                        }
                        var slash: Int = (m)!!.indexOf('/')
                        var addr: String? = (if ((slash >= 0)) (m)!!.substring(0, slash) else m)
                        if (((addr)!!.contains(":") != v6)) {
                            continue@__loop51
                        }
                        var prefix: Int = (if ((slash >= 0)) Profile.parseInt((m)!!.substring((slash + 1))) else bits)
                        if (((prefix < 0) || (prefix > bits))) {
                            continue@__loop51
                        }
                        var base: java.math.BigInteger? = parseIpBig(addr, v6)
                        if ((base == null)) {
                            continue@__loop51
                        }
                        var size: java.math.BigInteger? = java.math.BigInteger.ONE.shiftLeft((bits - prefix))
                        base = ((base)!!.divide(size))!!.multiply(size)
                        (iv)!!.add(arrayOf(base, (base)!!.add(size)))
                    }
                }
                if ((iv)!!.isEmpty()) {
                    continue@__loop49
                }
                (iv)!!.sortWith({ a, b -> ((a)!![0])!!.compareTo(((b)!![0])!!) })
                var merged: MutableList<Array<java.math.BigInteger?>?>? = java.util.ArrayList<Array<java.math.BigInteger?>?>()
                __loop52@ for (x in (iv)!!) {
                    if ((!((merged)!!.isEmpty()) && (((x)!![0])!!.compareTo((((merged)!!.`get`(((merged)!!.size - 1)))!![1])!!) <= 0))) {
                        var last: Array<java.math.BigInteger?>? = (merged)!!.`get`(((merged)!!.size - 1))
                        if ((((x)!![1])!!.compareTo(((last)!![1])!!) > 0)) {
                            (last)!![1] = (x)!![1]
                        }
                    } else {
                        (merged)!!.add(x)
                    }
                }
                var portKey: StringBuilder? = StringBuilder()
                __loop53@ for (p in (ports)!!) {
                    ((((portKey)!!.append((p)!![0]))!!.append('-'))!!.append((p)!![1]))!!.append(',')
                }
                __loop54@ for (x in (merged)!!) {
                    var key: String? = ((((java.lang.String.valueOf((x)!![0]) + ":") + (x)!![1]) + ":") + portKey)
                    if ((seen)!!.add(key)) {
                        (rects)!!.add(Routing.Rect((x)!![0], (x)!![1], ports))
                    }
                }
                if (((rects)!!.size > 2048)) {
                    return true
                }
            }
            if ((rects)!!.isEmpty()) {
                return false
            }
            var bounds: java.util.TreeSet<java.math.BigInteger?>? = java.util.TreeSet<java.math.BigInteger?>()
            (bounds)!!.add(java.math.BigInteger.ZERO)
            (bounds)!!.add(space)
            __loop55@ for (rc in (rects)!!) {
                (bounds)!!.add((rc)!!.lo)
                (bounds)!!.add((rc)!!.hi)
            }
            var pts: MutableList<java.math.BigInteger?>? = java.util.ArrayList<java.math.BigInteger?>(bounds)
            var work: Long = (0).toLong()
            var i____loop56: Int = 0
            __loop56@ while (((i____loop56 + 1) < (pts)!!.size)) {
                var seg: java.math.BigInteger? = (pts)!!.`get`(i____loop56)
                if (((seg)!!.compareTo((space)!!) >= 0)) {
                    break@__loop56
                }
                var full: Boolean = false
                var cov: BooleanArray? = null
                __loop57@ for (rc in (rects)!!) {
                    if ((++work > 4000000L)) {
                        return true
                    }
                    if (((((rc)!!.lo)!!.compareTo((seg)!!) > 0) || (((rc)!!.hi)!!.compareTo((seg)!!) <= 0))) {
                        continue@__loop57
                    }
                    if ((rc)!!.portsFull) {
                        full = true
                        break@__loop57
                    }
                    if ((cov == null)) {
                        cov = BooleanArray(65536)
                    }
                    __loop58@ for (p in ((rc)!!.ports)!!) {
                        var x____loop59: Int = (p)!![0]
                        __loop59@ while ((x____loop59 <= (p)!![1])) {
                            (cov)!![x____loop59] = true
                            x____loop59++
                        }
                    }
                }
                if (!(full)) {
                    if ((cov == null)) {
                        return false
                    }
                    var x____loop60: Int = 1
                    __loop60@ while ((x____loop60 <= 65535)) {
                        if (((x____loop60 != 53) && !((cov)!![x____loop60]))) {
                            return false
                        }
                        x____loop60++
                    }
                }
                i____loop56++
            }
            return true
        }
        @JvmStatic fun disableCatchAllUnion(rules: MutableList<Routing.Rule?>?): Int {
            if (((rules == null) || (validateAll(rules))!!.isEmpty())) {
                return 0
            }
            var n: Int = 0
            __loop61@ for (r in (rules)!!) {
                if ((((r == null) || !((r)!!.enabled)) || !((ACTION_DIRECT)!!.equals((r)!!.action)))) {
                    continue@__loop61
                }
                if (domainCategoryUniversal((r)!!.domains)
                        && ((r)!!.processes)!!.isEmpty()
                        && ((r)!!.protocols)!!.isEmpty()) {
                    (r)!!.enabled = false
                    (r)!!.dropped++
                    n++
                }
            }
            return n
        }
        const val PER_APP_OFF: String = "off"
        const val PER_APP_ALLOW: String = "allow"
        const val PER_APP_DISALLOW: String = "disallow"
        @JvmStatic fun normalizePerAppMode(mode: String?): String? {
            var m: String = (if ((mode == null)) "" else ((mode)!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT))
            when (m) {
                "", "off", "none", "disabled" -> {
                    return PER_APP_OFF
                }
                "allow", "only", "allowlist", "whitelist", "selected" -> {
                    return PER_APP_ALLOW
                }
                "disallow", "bypass", "disallowlist", "blacklist", "exclude", "excluded" -> {
                    return PER_APP_DISALLOW
                }
                else -> {
                    return m
                }
            }
        }
        @JvmStatic fun isValidPackageName(pkg: String?): Boolean {
            return (((pkg != null) && ((pkg)!!.length <= 255)) && (pkg)!!.matches(Regex("[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)+")))
        }
        @JvmStatic fun perAppCandidates(perApp: Routing.PerApp?, ownPackage: String?): MutableList<String?>? {
            var `out`: MutableList<String?>? = ArrayList<String?>()
            if (((perApp == null) || ((perApp)!!.packages == null))) {
                return `out`
            }
            __loop62@ for (pkg in ((perApp)!!.packages)!!) {
                if ((pkg == null)) {
                    continue@__loop62
                }
                var v: String = (pkg)!!.trim { it <= ' ' }
                if ((!(isValidPackageName(v)) || (v)!!.equals(ownPackage))) {
                    continue@__loop62
                }
                if (!((`out`)!!.contains((v)!!))) {
                    (`out`)!!.add(v)
                }
            }
            return `out`
        }
        @JvmStatic fun perAppIssue(perApp: Routing.PerApp?, proxyOnly: Boolean): String? {
            return perAppIssue(perApp, proxyOnly, null)
        }
        @JvmStatic fun perAppIssue(perApp: Routing.PerApp?, proxyOnly: Boolean, ownPackage: String?): String? {
            if ((perApp == null)) {
                return ""
            }
            var mode: String? = normalizePerAppMode((perApp)!!.mode)
            if ((PER_APP_OFF)!!.equals(mode)) {
                return ""
            }
            if ((!((PER_APP_ALLOW)!!.equals(mode)) && !((PER_APP_DISALLOW)!!.equals(mode)))) {
                return "perapp-mode"
            }
            if (proxyOnly) {
                return "perapp-proxy-only"
            }
            if (((PER_APP_ALLOW)!!.equals(mode) && (perAppCandidates(perApp, ownPackage))!!.isEmpty())) {
                return "perapp-empty-allow"
            }
            return ""
        }
        @JvmStatic fun isIpv4Literal(s: String?): Boolean {
            if ((s == null)) {
                return false
            }
            var parts: Array<String?>? = java.util.regex.Pattern.compile("\\.").split(((s)!!.trim { it <= ' ' })!!, -(1))
            if (((parts)!!.size != 4)) {
                return false
            }
            __loop63@ for (part in (parts)!!) {
                if (!((part)!!.matches(Regex("[0-9]+")))) {
                    return false
                }
                if ((((part)!!.length > 1) && (part)!!.startsWith("0"))) {
                    return false
                }
                try {
                    if ((java.lang.Integer.parseInt(part) > 255)) {
                        return false
                    }
                } catch (e: NumberFormatException) {
                    return false
                }
            }
            return true
        }
        @JvmStatic fun isValidTunAddrV4(s: String?): Boolean {
            if (!(isIpv4Literal(s))) {
                return false
            }
            var v: String = (s)!!.trim { it <= ' ' }
            var n: Long = ipv4ToLong(v)
            var last: Int = ((n and (0xff).toLong())).toInt()
            if ((((last % 4) == 0) || ((last % 4) == 3))) {
                return false
            }
            return ((cidrMatches("10.0.0.0/8", v) || cidrMatches("172.16.0.0/12", v)) || cidrMatches("192.168.0.0/16", v))
        }
        @JvmStatic fun privateLiteralHost(host: String?): Boolean {
            if ((host == null)) {
                return true
            }
            var h: String = ((host)!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT)
            if (((h)!!.startsWith("[") && (h)!!.endsWith("]"))) {
                h = (h)!!.substring(1, ((h)!!.length - 1))
            }
            __loop64@ while ((h)!!.endsWith(".")) {
                h = (h)!!.substring(0, ((h)!!.length - 1))
            }
            if (((((h)!!.equals("localhost") || (h)!!.endsWith(".localhost")) || (h)!!.equals("0.0.0.0")) || (h)!!.equals("::"))) {
                return true
            }
            if ((h)!!.matches(Regex("0x[0-9a-f]+"))) {
                try {
                    var v: Long = java.lang.Long.parseLong((h)!!.substring(2), 16)
                    if ((v > 0xffffffffL)) {
                        return true
                    }
                    return isPrivateIp(((((((java.lang.String.valueOf(((v shr 24))) + ".") + (((v shr 16) and (0xff).toLong()))) + ".") + (((v shr 8) and (0xff).toLong()))) + ".") + ((v and (0xff).toLong()))))
                } catch (e: NumberFormatException) {
                    return true
                }
            }
            var parts: Array<String?>? = java.util.regex.Pattern.compile("\\.").split((h)!!, -(1))
            var allNumeric: Boolean = ((parts)!!.size > 1)
            __loop65@ for (part in (parts)!!) {
                if (!((part)!!.matches(Regex("0x[0-9a-f]+|[0-9]+")))) {
                    allNumeric = false
                }
            }
            if ((allNumeric && !(isIpv4Literal(h)))) {
                return true
            }
            if (isPrivateIp(h)) {
                return true
            }
            if ((h)!!.matches(Regex("[0-9]+"))) {
                if ((((h)!!.length > 1) && (h)!!.startsWith("0"))) {
                    return true
                }
                try {
                    var v: Long = java.lang.Long.parseLong(h)
                    if (((v < (0).toLong()) || (v > 0xffffffffL))) {
                        return true
                    }
                    return isPrivateIp(((((((java.lang.String.valueOf(((v shr 24))) + ".") + (((v shr 16) and (0xff).toLong()))) + ".") + (((v shr 8) and (0xff).toLong()))) + ".") + ((v and (0xff).toLong()))))
                } catch (e: NumberFormatException) {
                    return true
                }
            }
            return false
        }
        @JvmStatic fun isIpLiteral(s: String?): Boolean {
            if ((s == null)) {
                return false
            }
            var v: String = (s)!!.trim { it <= ' ' }
            return (isIpv4Literal(v) || (expandIpv6(v) != null))
        }
        /** Duplicate/conflicting rule check (batch4-24):
         *  same matcher with same action = duplicate, with a
         *  different action = shadowed conflict. */
        @JvmStatic fun ruleConflict(existing: MutableList<Rule?>?,
                                    candidate: Rule?): String {
            if (existing == null || candidate == null) return ""
            var candKeys = ((candidate.domains ?: emptyList())
                + (candidate.ips ?: emptyList()))
                .map { (it ?: "").lowercase() }.toSet()
            for (r in existing) {
                if (r == null || !r.enabled) continue
                var keys = ((r.domains ?: emptyList())
                    + (r.ips ?: emptyList()))
                    .map { (it ?: "").lowercase() }.toSet()
                if (keys.intersect(candKeys).isNotEmpty()) {
                    return if ((r.action ?: "").equals(candidate.action, true))
                        "duplicate" else "conflict"
                }
            }
            return ""
        }
        @JvmStatic fun siteDomain(input: String?): String? {
            if ((input == null)) {
                return null
            }
            var v: String = ((input)!!.trim { it <= ' ' })!!.lowercase(java.util.Locale.ROOT)
            if ((v)!!.startsWith("https://")) {
                v = (v)!!.substring(8)
            } else if ((v)!!.startsWith("http://")) {
                v = (v)!!.substring(7)
            }
            var slash: Int = (v)!!.indexOf('/')
            if ((slash >= 0)) {
                v = (v)!!.substring(0, slash)
            }
            var at: Int = (v)!!.lastIndexOf('@')
            if ((at >= 0)) {
                v = (v)!!.substring((at + 1))
            }
            var colon: Int = (v)!!.indexOf(':')
            if ((colon >= 0)) {
                v = (v)!!.substring(0, colon)
            }
            if ((v)!!.startsWith("www.")) {
                v = (v)!!.substring(4)
            }
            if ((v)!!.endsWith(".")) {
                v = (v)!!.substring(0, ((v)!!.length - 1))
            }
            try {
                v = java.net.IDN.toASCII(v)
            } catch (e: Exception) {
                return null
            }
            if (!((v)!!.matches(Regex("[a-z0-9]([a-z0-9-]*[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+")))) {
                return null
            }
            return v
        }
    }
}
