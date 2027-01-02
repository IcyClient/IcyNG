package com.ali.icyng

import java.util.ArrayList
import java.util.Locale

/**
 * SNI-spoofing / anti-DPI settings model (pure Java).
 *
 * Applied on the STOCK Xray core (verified finalmask/tlsSettings docs):
 *  - fragment finalmask (tcp: packets/lengths/delays/maxSplit)
 *  - TLS fingerprint (fp, incl. "unsafe"), ALPN, ECH config list,
 *    cipherSuites, decoy SNI (tlsSettings.serverName != address)
 * dialMode oob/ttl/Decoy222 (SNI spoofing) IS applied via
 * streamSettings.sockopt.dialMode on the bundled patterniha
 * AndroidLibXrayLite v26.12.30 core (LGPL/MPL). Default OFF, strict
 * default ON, never combined with fragment. Grammar:
 *   oob[.4|.6].<bytes> | ttl[.4|.6].<ttls> |
 *   Decoy222.[strict.][transmitfile.][cut3|cut4.]
 *           [hello|swap|hex|get|post|embed.][1..255|ipopt|md5.]<decoy>
 */
open class AntiDpi {
    // Stock-core-applied
    @JvmField var fragmentEnabled: Boolean = false
    @JvmField var fragmentPackets: String? = "tlshello"
    // or "1-3"
    @JvmField var fragmentLengths: String? = "10-20"
    // csv of ranges
    @JvmField var fragmentDelays: String? = "10-20"
    @JvmField var fragmentMaxSplit: String? = ""
    // "" = core default
    @JvmField var fingerprint: String? = ""
    // chrome/firefox/safari/unsafe/...
    @JvmField var alpn: String? = ""
    // csv
    @JvmField var echConfig: String? = ""
    // ECH config list (base64)
    @JvmField var cipherSuites: String? = ""
    // tlsSettings.cipherSuites
    @JvmField var decoySni: String? = ""
    // serverName override (SNI spoof)
    // Patched-core only (Decoy222/SniMirage + PattNG dial modes)
    @JvmField var dialMode: String? = ""
    // ""|oob|ttl|decoy|Decoy222
    @JvmField var decoyMethod: String? = ""
    // hello|swap|get|post|embed|hex
    @JvmField var decoyDrop: String? = ""
    // auto|ttl|ipopt|md5
    @JvmField var decoyTtl: Int = 0
    // 1..255 when drop=ttl
    @JvmField var decoyStrict: Boolean = true
    // fail closed if decoy fails
    @JvmField var decoyStrictRaw: String? = ""
    // as imported, for validation
    @JvmField var decoyFingerprint: String? = ""
    open fun hasStockSettings(): Boolean {
        return (((((fragmentEnabled || !((fingerprint)!!.isEmpty())) || !((alpn)!!.isEmpty())) || !((echConfig)!!.isEmpty())) || !((cipherSuites)!!.isEmpty())) || !((decoySni)!!.isEmpty()))
    }
    open fun hasPatchedOnlySettings(): Boolean {
        var d: String = ((dialMode)!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT)
        return ((!((d)!!.isEmpty()) && !((d)!!.equals("none"))) && !((d)!!.equals("normal")))
    }
    /** Notes for UI (dialMode applies on the bundled patched core). */
    open fun unsupportedNotes(): MutableList<String?>? {
        var `out`: MutableList<String?>? = ArrayList<String?>()
        if ((hasPatchedOnlySettings() && fragmentEnabled)) {
            (`out`)!!.add("dialmode-not-combinable-with-fragment")
        }
        if ((hasPatchedOnlySettings() && (buildDialMode())!!.isEmpty())) {
            (`out`)!!.add(("dialmode-incomplete:" + dialMode))
        }
        return `out`
    }
    /** Canonical sockopt.dialMode string, "" when off/incomplete. */
    open fun buildDialMode(): String? {
        var d: String = (dialMode)!!.trim { it <= ' ' }
        if ((((d)!!.isEmpty() || (d)!!.equals("none", true)) || (d)!!.equals("normal", true))) {
            return ""
        }
        // Full grammar already in the value (contains a dot after the mode).
        if ((d)!!.contains(".")) {
            return (if (isValidDialMode(d)) d else "")
        }
        when ((d)!!.lowercase(Locale.ROOT)) {
            "oob" -> {
                return "oob.1"
            }
            "ttl" -> {
                return ("ttl." + ((if ((decoyTtl > 0)) decoyTtl else 64)))
            }
            "decoy", "decoy222", "mirage", "snimirage" -> {
                // Bare mode with no decoy uses the valid default decoy
                // instead of silently producing no dialMode.
                if (((decoySni)!!.trim { it <= ' ' })!!.isEmpty()) {
                    return AetherEditor.DEFAULT_DIALMODE
                }
                var sb: StringBuilder? = StringBuilder("Decoy222.")
                if (decoyStrict) {
                    (sb)!!.append("strict.")
                }
                var method: String? = (if ((decoyMethod)!!.isEmpty()) "swap" else (decoyMethod)!!.lowercase(Locale.ROOT))
                ((sb)!!.append(method))!!.append(".")
                var drop: String? = (decoyDrop)!!.lowercase(Locale.ROOT)
                if (((drop)!!.equals("ipopt") || (drop)!!.equals("md5"))) {
                    ((sb)!!.append(drop))!!.append(".")
                } else if ((decoyTtl > 0)) {
                    ((sb)!!.append(decoyTtl))!!.append(".")
                }
                (sb)!!.append(decoySni)
                return (sb)!!.toString()
            }
            else -> {
                return ""
            }
        }
    }
    /** Validate a full dialMode grammar string. */
    // bare mode, decoy from settings
    // Optional tokens, then the decoy hostname (rest, may contain dots)
    /** ECH config list must be real base64 (audit v2.73):
         *  "===="/"A" passed the old charset regex and reached the
         *  core. Standard or URL-safe alphabet, padding only at the
         *  end (or omitted), canonical re-encode. */
    // Non-zero trailing bits tolerated (imported lists);
    // structure/alphabet/padding are what break the core.
    open fun validate(): MutableList<String?>? {
        var `out`: MutableList<String?>? = ArrayList<String?>()
        if (!(isValidDialMode(dialMode))) {
            (`out`)!!.add("unknown-dialmode")
        }
        if ((hasPatchedOnlySettings() && fragmentEnabled)) {
            (`out`)!!.add("dialmode+fragment")
        }
        if ((!((decoyMethod)!!.isEmpty()) && !((decoyMethod)!!.matches(Regex("(?i)hello|swap|get|post|embed|hex"))))) {
            (`out`)!!.add("unknown-decoy-method")
        }
        if ((!((decoyDrop)!!.isEmpty()) && !((decoyDrop)!!.matches(Regex("(?i)auto|ttl|ipopt|md5"))))) {
            (`out`)!!.add("unknown-decoy-drop")
        }
        if (((decoyTtl < 0) || (decoyTtl > 255))) {
            (`out`)!!.add("bad-decoy-ttl")
        }
        if (fragmentEnabled) {
            if ((!((fragmentPackets)!!.equals("tlshello")) && !((fragmentPackets)!!.matches(Regex("\\d+-\\d+"))))) {
                (`out`)!!.add("bad-fragment-packets")
            } else if ((fragmentPackets)!!.matches(Regex("\\d+-\\d+"))) {
                var fp: Array<String?>? = java.util.regex.Pattern.compile("-").split((fragmentPackets)!!)
                var flo: Int = Profile.parseInt((fp)!![0])
                var fhi: Int = Profile.parseInt((fp)!![1])
                if ((((flo < 0) || (fhi < flo)) || (fhi > 1000))) {
                    (`out`)!!.add("bad-fragment-packets")
                }
            }
            if (!(isRangeCsv(fragmentLengths))) {
                (`out`)!!.add("bad-fragment-lengths")
            }
            // Delays are ms between fragments: cap at 2s, a
            // 100s delay stalls every connection (P3-44).
            if (!(isRangeCsv(fragmentDelays, 2000L))) {
                (`out`)!!.add("bad-fragment-delays")
            }
            if ((!((fragmentMaxSplit)!!.isEmpty()) && (((fragmentMaxSplit)!!.contains(",") || !(isRangeCsv(fragmentMaxSplit)))))) {
                (`out`)!!.add("bad-fragment-maxsplit")
            }
        }
        if (!((fingerprint)!!.isEmpty())) {
            // B-11: same whitelist as the builder, incl. the
            // hello* fingerprints (hellochrome_120 etc.); a
            // short regex here rejected profiles the builder
            // accepts. REALITY-only rejections (unsafe /
            // hellogolang) stay in realitySettings.
            try {
                XrayConfig.validFingerprint(fingerprint, false)
            } catch (e: Exception) {
                (`out`)!!.add("unknown-fingerprint")
            }
        }
        if ((!((alpn)!!.isEmpty()) && !((alpn)!!.matches(Regex("[A-Za-z0-9._/-]+(\\s*,\\s*[A-Za-z0-9._/-]+)*"))))) {
            (`out`)!!.add("bad-alpn")
        }
        if ((((!((echConfig)!!.isEmpty()) && !((echConfig)!!.equals("off", true))) && !((echConfig)!!.equals("auto", true))) && !(validEchBase64((echConfig)!!.trim { it <= ' ' })))) {
            (`out`)!!.add("bad-ech")
        }
        if ((!((cipherSuites)!!.isEmpty()) && !((cipherSuites)!!.matches(Regex("[A-Za-z0-9_:\\-]+(\\s*,\\s*[A-Za-z0-9_:\\-]+)*"))))) {
            (`out`)!!.add("bad-ciphersuites")
        }
        if ((cipherSuites)!!.uppercase().let {
                it.contains("RC4") || it.contains("3DES")
                    || it.contains("NULL") || it.contains("EXPORT")
                    || it.contains("DES_CBC") || it.contains("MD5")
            }) {
            (`out`)!!.add("weak-ciphersuites")
        }
        if ((!((decoySni)!!.isEmpty()) && !((decoySni)!!.matches(Regex("[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?"))))) {
            (`out`)!!.add("bad-decoy-sni")
        }
        // The constructed dialMode must pass the grammar too
        // (audit v2.71): decoySni "localhost"/"a..b" or a
        // token/numeric first label built a string the core
        // rejects, while validate() stayed silent.
        if (((!(((dialMode)!!.trim { it <= ' ' })!!.isEmpty()) && !(((dialMode)!!.trim { it <= ' ' })!!.equals("none", true))) && !(((dialMode)!!.trim { it <= ' ' })!!.equals("normal", true)))) {
            var built: String? = buildDialMode()
            if (((built)!!.isEmpty() || !(isValidDialMode(built)))) {
                if (!((`out`)!!.contains("unknown-dialmode"))) {
                    (`out`)!!.add("unknown-dialmode")
                }
            }
        }
        if (!((decoySni)!!.isEmpty())) {
            var first: String? = ((java.util.regex.Pattern.compile("\\.").split((decoySni)!!, -(1)))!![0])!!.lowercase(Locale.ROOT)
            // batch11-24: swap.example.com / 123.example.com are hosts
            if (((decoySni)!!.contains("..") || (!(decoySni)!!.contains(".") && ((first)!!.matches(Regex("\\d+")) || (java.util.Arrays.asList("strict", "transmitfile", "cut3", "cut4", "hello", "swap", "hex", "get", "post", "embed", "auto", "ipopt", "md5"))!!.contains((first)!!))))) {
                if (!((`out`)!!.contains("bad-decoy-sni"))) {
                    (`out`)!!.add("bad-decoy-sni")
                }
            }
        }
        if ((!((decoyStrictRaw)!!.isEmpty()) && !((decoyStrictRaw)!!.matches(Regex("(?i)0|1|true|false|yes|no|on|off"))))) {
            (`out`)!!.add("unknown-decoy-strict")
        }
        return `out`
    }
    /** Read from profile params (link-carried anti-DPI fields). */
    // fragment=0/false/off means OFF, not a broken fragment
    // spec that fails the connect (audit v2.30).
    // "packets,lengths,delays" e.g. "tlshello,10-20,10-20"
    /** Global settings override profile values only when explicitly set. */
    open fun mergedOver(profileLevel: AntiDpi?): AntiDpi? {
        var `out`: AntiDpi? = AntiDpi()
        (`out`)!!.fragmentEnabled = (fragmentEnabled || (profileLevel)!!.fragmentEnabled)
        (`out`)!!.fragmentPackets = (if (fragmentEnabled) fragmentPackets else (profileLevel)!!.fragmentPackets)
        (`out`)!!.fragmentLengths = (if (fragmentEnabled) fragmentLengths else (profileLevel)!!.fragmentLengths)
        (`out`)!!.fragmentDelays = (if (fragmentEnabled) fragmentDelays else (profileLevel)!!.fragmentDelays)
        (`out`)!!.fragmentMaxSplit = (if ((fragmentMaxSplit)!!.isEmpty()) (profileLevel)!!.fragmentMaxSplit else fragmentMaxSplit)
        (`out`)!!.fingerprint = (if ((fingerprint)!!.isEmpty()) (profileLevel)!!.fingerprint else fingerprint)
        (`out`)!!.alpn = (if ((alpn)!!.isEmpty()) (profileLevel)!!.alpn else alpn)
        (`out`)!!.echConfig = (if ((echConfig)!!.isEmpty()) (profileLevel)!!.echConfig else (if ((echConfig)!!.equals("off", true)) "" else echConfig))
        (`out`)!!.cipherSuites = (if ((cipherSuites)!!.isEmpty()) (profileLevel)!!.cipherSuites else cipherSuites)
        (`out`)!!.decoySni = (if ((decoySni)!!.isEmpty()) (profileLevel)!!.decoySni else decoySni)
        (`out`)!!.dialMode = (if ((dialMode)!!.isEmpty()) (profileLevel)!!.dialMode else dialMode)
        (`out`)!!.decoyMethod = (if ((decoyMethod)!!.isEmpty()) (profileLevel)!!.decoyMethod else decoyMethod)
        (`out`)!!.decoyDrop = (if ((decoyDrop)!!.isEmpty()) (profileLevel)!!.decoyDrop else decoyDrop)
        (`out`)!!.decoyTtl = (if ((decoyTtl == 0)) (profileLevel)!!.decoyTtl else decoyTtl)
        (`out`)!!.decoyStrict = (if ((decoyStrictRaw)!!.isEmpty()) (profileLevel)!!.decoyStrict else decoyStrict)
        (`out`)!!.decoyStrictRaw = (if ((decoyStrictRaw)!!.isEmpty()) (profileLevel)!!.decoyStrictRaw else decoyStrictRaw)
        (`out`)!!.decoyFingerprint = (if ((decoyFingerprint)!!.isEmpty()) (profileLevel)!!.decoyFingerprint else decoyFingerprint)
        return `out`
    }
    companion object {
        @JvmStatic fun isValidDialMode(v: String?): Boolean {
            if (((v == null) || ((v)!!.trim { it <= ' ' })!!.isEmpty())) {
                return true
            }
            var d: String = (v)!!.trim { it <= ' ' }
            var low: String? = (d)!!.lowercase(Locale.ROOT)
            if (((low)!!.equals("none") || (low)!!.equals("normal"))) {
                return true
            }
            if ((low)!!.startsWith("oob")) {
                if ((low)!!.equals("oob")) {
                    return true
                }
                if (!((low)!!.matches(Regex("oob(\\.[46])?\\.\\d+(-\\d+)?(,\\d+(-\\d+)?)*")))) {
                    return false
                }
                var body: String? = (low)!!.replace(Regex("^oob(\\.[46])?\\."), "")
                __loop1@ for (part in (java.util.regex.Pattern.compile(",").split((body)!!))!!) {
                    var rg: Array<String?>? = java.util.regex.Pattern.compile("-").split((part)!!, -(1))
                    try {
                        var lo: Long = java.lang.Long.parseLong((rg)!![0])
                        var hi: Long = (if (((rg)!!.size > 1)) java.lang.Long.parseLong((rg)!![1]) else lo)
                        if ((((lo < (0).toLong()) || (hi < lo)) || (hi > (100000).toLong()))) {
                            return false
                        }
                    } catch (e: NumberFormatException) {
                        return false
                    }
                }
                return true
            }
            if ((low)!!.startsWith("ttl")) {
                if ((low)!!.equals("ttl")) {
                    return true
                }
                if (!((low)!!.matches(Regex("ttl(\\.[46])?\\.\\d+(-\\d+)?(,\\d+)*")))) {
                    return false
                }
                var ttlBody: String? = (low)!!.replace(Regex("^ttl(\\.[46])?\\."), "")
                __loop2@ for (part in (java.util.regex.Pattern.compile(",").split((ttlBody)!!))!!) {
                    var rg: Array<String?>? = java.util.regex.Pattern.compile("-").split((part)!!, -(1))
                    var lo: Int = Profile.parseInt((rg)!![0])
                    var hi: Int = (if (((rg)!!.size > 1)) Profile.parseInt((rg)!![1]) else lo)
                    if ((((lo < 1) || (hi > 255)) || (hi < lo))) {
                        return false
                    }
                }
                return true
            }
            if (((((low)!!.startsWith("decoy222") || (low)!!.startsWith("decoy")) || (low)!!.startsWith("mirage")) || (low)!!.startsWith("snimirage"))) {
                if (!((d)!!.contains("."))) {
                    return true
                }
                var modeTok: String? = (low)!!.substring(0, (low)!!.indexOf('.'))
                if ((((!((modeTok)!!.equals("decoy222")) && !((modeTok)!!.equals("decoy"))) && !((modeTok)!!.equals("mirage"))) && !((modeTok)!!.equals("snimirage")))) {
                    return false
                }
                var rest: String? = (d)!!.substring(((d)!!.indexOf('.') + 1))
                var seenTok: MutableSet<String?>? = java.util.HashSet<String?>()
                var changed: Boolean = true
                __loop3@ while (changed) {
                    changed = false
                    var rlow: String? = (rest)!!.lowercase(Locale.ROOT)
                    __loop4@ for (tok in arrayOf("strict.", "transmitfile.", "cut3.", "cut4.", "hello.", "swap.", "hex.", "get.", "post.", "embed.", "auto.", "ipopt.", "md5.")) {
                        if ((rlow)!!.startsWith((tok)!!)) {
                            if (!((seenTok)!!.add(tok))) {
                                return false
                            }
                            // One cut, one method, one drop only
                            // (batch11-3): contradictory combos
                            // pass here but the core rejects them.
                            var cat304: String? = when (tok) {
                                "cut3.", "cut4." -> "cut"
                                "hello.", "swap.", "hex.", "get.",
                                    "post.", "embed." -> "method"
                                "auto.", "ipopt.", "md5." -> "drop"
                                else -> tok
                            }
                            if (!((seenTok)!!.add("cat:" + cat304))) {
                                return false
                            }
                            rest = (rest)!!.substring((tok)!!.length)
                            changed = true
                            break@__loop4
                        }
                    }
                    if (!(changed)) {
                        var m: java.util.regex.Matcher? = (java.util.regex.Pattern.compile("^(\\d{1,3})\\.(.+)\$"))!!.matcher(rest)
                        if ((m)!!.matches()) {
                            var t: Int = Profile.parseInt((m)!!.group(1))
                            if (((t >= 1) && (t <= 255))) {
                                rest = (m)!!.group(2)
                                changed = true
                            }
                        }
                    }
                }
                return ((rest)!!.matches(Regex("[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+")))
            }
            return false
        }
        internal @JvmStatic fun validEchBase64(v: String?): Boolean {
            if (((v == null) || (v)!!.isEmpty())) {
                return false
            }
            var url: Boolean = (((v)!!.indexOf('-') >= 0) || ((v)!!.indexOf('_') >= 0))
            var std: Boolean = (((v)!!.indexOf('+') >= 0) || ((v)!!.indexOf('/') >= 0))
            if ((url && std)) {
                return false
            }
            var t: String? = ((v)!!.replace('-', '+'))!!.replace('_', '/')
            var pad: Int = (if ((t)!!.endsWith("==")) 2 else (if ((t)!!.endsWith("=")) 1 else 0))
            var body: String? = (t)!!.substring(0, ((t)!!.length - pad))
            if (((body)!!.isEmpty() || ((body)!!.indexOf('=') >= 0))) {
                return false
            }
            if (!((body)!!.matches(Regex("[A-Za-z0-9+/]+")))) {
                return false
            }
            if (((pad > 0) && (((t)!!.length % 4) != 0))) {
                return false
            }
            if (((pad == 0) && (((body)!!.length % 4) == 1))) {
                return false
            }
            var padded: String? = body
            __loop5@ while ((((padded)!!.length % 4) != 0)) {
                padded += "="
            }
            try {
                return ((B64.decode(padded))!!.size > 0)
            } catch (e: RuntimeException) {
                return false
            }
        }
        internal @JvmStatic fun isRangeCsv(s: String?, max: Long = 100000L): Boolean {
            if (((s == null) || ((s)!!.trim { it <= ' ' })!!.isEmpty())) {
                return false
            }
            __loop6@ for (part in (java.util.regex.Pattern.compile(",").split((s)!!, -(1)))!!) {
                var p: String = (part)!!.trim { it <= ' ' }
                if ((!((p)!!.matches(Regex("\\d{1,7}"))) && !((p)!!.matches(Regex("\\d{1,7}-\\d{1,7}"))))) {
                    return false
                }
                try {
                    var ab: Array<String?>? = java.util.regex.Pattern.compile("-").split((p)!!)
                    var lo: Long = java.lang.Long.parseLong((ab)!![0])
                    var hi: Long = (if (((ab)!!.size > 1)) java.lang.Long.parseLong((ab)!![1]) else lo)
                    if ((((lo < (1).toLong()) || (hi > max)) || (lo > hi))) {
                        return false
                    }
                } catch (e: Exception) {
                    return false
                }
            }
            return true
        }
        @JvmStatic fun fromProfile(p: Profile?): AntiDpi? {
            var a: AntiDpi? = AntiDpi()
            // batch12-8: chrome-120 -> chrome
            (a)!!.fingerprint = ((p)!!.paramAny("fp", "fingerprint", "utls"))!!.replace(Regex("(?i)^(chrome|firefox|safari|ios|android|edge|360|qq)-[0-9.]+$"), "$1")
            (a)!!.alpn = (p)!!.`param`("alpn")
            (a)!!.echConfig = (p)!!.paramAny("ech", "echConfigList", "ech_config")
            if ((((a)!!.echConfig)!!.equals("off", true) || ((a)!!.echConfig)!!.equals("auto", true))) {
                (a)!!.echConfig = ""
            }
            (a)!!.cipherSuites = (p)!!.paramAny("cipherSuites", "ciphersuites", "cs")
            (a)!!.decoySni = (p)!!.paramAny("decoySni", "decoy_sni", "sniSpoof", "spoofSni")
            (a)!!.dialMode = (p)!!.dialMode()
            (a)!!.decoyMethod = (p)!!.paramAny("decoyMethod", "mirageMethod")
            (a)!!.decoyDrop = (p)!!.paramAny("decoyDrop", "dropStrategy")
            (a)!!.decoyTtl = Math.max(0, Profile.parseInt((p)!!.paramAny("decoyTtl", "ttl")))
            (a)!!.decoyStrictRaw = (p)!!.paramAny("decoyStrict", "strict")
            (a)!!.decoyStrict = (((!("0".equals((a)!!.decoyStrictRaw)) && !("false".equals((a)!!.decoyStrictRaw, true))) && !("no".equals((a)!!.decoyStrictRaw, true))) && !("off".equals((a)!!.decoyStrictRaw, true)))
            (a)!!.fragmentMaxSplit = (p)!!.paramAny("fragmentMaxSplit", "maxSplit")
            (a)!!.decoyFingerprint = (p)!!.paramAny("decoyFingerprint", "mirageFingerprint")
            var frag: String? = (p)!!.paramAny("fragment", "frag")
            if (((((frag)!!.equals("0") || (frag)!!.equals("false", true)) || (frag)!!.equals("off", true)) || (frag)!!.equals("none", true))) {
                frag = ""
            }
            if (!((frag)!!.isEmpty())) {
                var parts: Array<String?>? = java.util.regex.Pattern.compile(",").split((frag)!!, -(1))
                var anyPart304: Boolean = false
                for (pp in (parts)!!) {
                    if (!(((pp)!!.trim { it <= ' ' })!!.isEmpty())) {
                        anyPart304 = true
                    }
                }
                (a)!!.fragmentEnabled = anyPart304
                if (((parts)!!.size > 3)) {
                    (a)!!.fragmentDelays = "invalid-extra-part"
                }
                if ((((parts)!!.size > 0) && !((((parts)!![0])!!.trim { it <= ' ' })!!.isEmpty()))) {
                    (a)!!.fragmentPackets = ((parts)!![0])!!.trim { it <= ' ' }
                }
                if ((((parts)!!.size > 1) && !((((parts)!![1])!!.trim { it <= ' ' })!!.isEmpty()))) {
                    (a)!!.fragmentLengths = ((parts)!![1])!!.trim { it <= ' ' }
                }
                if ((((parts)!!.size > 2) && !((((parts)!![2])!!.trim { it <= ' ' })!!.isEmpty()))) {
                    (a)!!.fragmentDelays = ((parts)!![2])!!.trim { it <= ' ' }
                }
                if (((parts)!!.size > 3)) {
                    (a)!!.fragmentDelays = "invalid-extra-part"
                }
            }
            return a
        }
    }
}
