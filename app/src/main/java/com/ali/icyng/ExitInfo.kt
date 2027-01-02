package com.ali.icyng

import java.util.Locale

/**
 * Exit IP / country parsing (pure, original). The values come only from
 * the real response of the check service reached through the tunnel:
 * Cloudflare trace text (ip=..., loc=CC) or a JSON body with
 * ip + country_name/country_code. When the service does not return a
 * country, country stays empty and the UI shows the IP only — a country
 * is never guessed or faked.
 */
class ExitInfo {
    private constructor() {
    }
    class Result {
        @JvmField var ip: String? = ""
        /** Country name when returned, else 2-letter code, else "". */
        @JvmField var country: String? = ""
        /** 2-letter code when returned (v2.82): region checks must
                 *  compare code-to-code, never "SE" vs "Sweden". */
        @JvmField var countryCode: String? = ""
        /** Real measured exit city when the service returns one. */
        @JvmField var city: String? = ""
        open fun hasIp(): Boolean {
            return !((ip)!!.isEmpty())
        }
        /** "1.2.3.4 (New York, US)" / "(US)" / just the IP. The
                 *  city is measured after connecting, never promised. */
        open fun display(): String? {
            return ExitInfo.display(ip, city, country)
        }
    }
    companion object {
        /** Fallback check service, used ONLY on explicit user
         *  action (manual tap), the exitIpAuto opt-in toggle,
         *  or Psiphon selected-country verification the user
         *  asked for. Never called by default on connect. */
        const val DEFAULT_INFO_URL: String = "https://api.ip.sb/geoip"

        /**
         * Resolve the exit-info URL for a check, or "" when no
         * external call is allowed. A user-configured https URL
         * always wins. With none configured, the fallback
         * service is used only when [consented] (manual tap,
         * exitIpAuto toggle, or selected-country verification).
         */
        @JvmStatic
        fun resolveInfoUrl(stored: String?, consented: Boolean): String {
            val v = (stored ?: "").trim()
            if (v.lowercase(Locale.ROOT).startsWith("https://")) return v
            return if (consented) DEFAULT_INFO_URL else ""
        }

        /** True when [url] is the fallback service (a second
         *  geo source may then complete country/city). */
        @JvmStatic
        fun isDefaultInfoUrl(url: String?): Boolean =
            DEFAULT_INFO_URL.equals((url ?: "").trim())
        /** Merge a second geo response ONLY for the same IP
         *  (v3.04 audit): a different IP never replaces the
         *  first exit; conflicting country codes for one IP
         *  clear country/city and keep the IP. */
        @JvmStatic fun mergeSameIp(first: ExitInfo.Result?, second: ExitInfo.Result?): ExitInfo.Result? {
            // Reaudit 24: a private/reserved IP is never a
            // measured exit, even handed in pre-built.
            if (first != null && validIp((first)!!.ip)!!.isEmpty()) {
                return if (second != null &&
                    validIp((second)!!.ip)!!.isNotEmpty()) second
                else ExitInfo.Result()
            }
            if (second != null && validIp((second)!!.ip)!!.isEmpty()) {
                return first ?: ExitInfo.Result()
            }
            if (first == null) return second ?: ExitInfo.Result()
            if (second == null || !((second)!!.hasIp())) return first
            if (!((first)!!.hasIp())) return second
            if (!((first)!!.ip)!!.equals((second)!!.ip, true)) return first
            var out: ExitInfo.Result? = ExitInfo.Result()
            (out)!!.ip = (first)!!.ip
            var c1: String? = (first)!!.countryCode ?: ""
            var c2: String? = (second)!!.countryCode ?: ""
            if ((c1)!!.isNotEmpty() && (c2)!!.isNotEmpty() && !(c1)!!.equals(c2, true)) {
                (out)!!.country = ""
                (out)!!.countryCode = ""
                (out)!!.city = ""
                return out
            }
            (out)!!.countryCode = if ((c1)!!.isNotEmpty()) c1 else c2
            (out)!!.country = if (!(((first)!!.country ?: "")).isEmpty()) (first)!!.country else (second)!!.country
            (out)!!.city = if (!(((first)!!.city ?: "")).isEmpty()) (first)!!.city else (second)!!.city
            return out
        }
        /** Complete exit line shared by Home and widget: IP plus
             *  city/country, no dangling comma when one is missing. */
        @JvmStatic fun display(ip: String?, city: String?, country: String?): String? {
            if (((ip == null) || (ip)!!.isEmpty())) {
                return ""
            }
            var ci: String = (if ((city == null)) "" else (city)!!.trim { it <= ' ' })
            var co: String = (if ((country == null)) "" else (country)!!.trim { it <= ' ' })
            var place: String? = (if ((ci)!!.isEmpty()) co else (if ((co)!!.isEmpty()) ci else ((ci + ", ") + co)))
            return (if ((place)!!.isEmpty()) ip else (((ip + " (") + place) + ")"))
        }
        /** Parse a check-service response body (trace text or JSON). */
        @JvmStatic fun parse(body: String?): ExitInfo.Result? {
            var r: ExitInfo.Result? = ExitInfo.Result()
            if ((body == null)) {
                return r
            }
            var t: String = (body)!!.trim { it <= ' ' }
            if ((t)!!.isEmpty()) {
                return r
            }
            if ((t)!!.startsWith("{")) {
                try {
                    var m: MutableMap<String?, Any?>? = MiniJson.parseObject(t)
                    (r)!!.ip = str((m)!!.`get`("ip"))
                    var name: String? = str((m)!!.`get`("country_name"))
                    if ((name)!!.isEmpty()) {
                        name = str((m)!!.`get`("country"))
                    }
                    var code: String? = str((m)!!.`get`("country_code"))
                    if ((code)!!.isEmpty()) {
                        code = str((m)!!.`get`("countryCode"))
                    }
                    (r)!!.countryCode = validCode(code)
                    if (((r)!!.countryCode)!!.isEmpty()) {
                        (r)!!.countryCode = validCode(name)
                    }
                    // Name/code contradiction: trust neither.
                    var byName: String? = codeForName(name)
                    if ((byName)!!.isNotEmpty() && (r)!!.countryCode!!.isNotEmpty()
                            && byName != (r)!!.countryCode) {
                        // Contradiction clears city too (v3.04):
                        // it belonged to one of the two claims.
                        (r)!!.countryCode = ""; name = ""
                        (r)!!.city = ""
                        var m2: MutableMap<String?, Any?>? = m
                        (m2)!!.remove("city")
                    }
                    // Name-only geo reply ("Sweden", no code) must
                    // still compare code-to-code (v2.85): comparing
                    // "SE" with "Sweden" disconnected a correct
                    // Psiphon exit.
                    if (((r)!!.countryCode)!!.isEmpty()) {
                        (r)!!.countryCode = codeForName(name)
                    }
                    // Reaudit 24: the ISO code is the authority.
                    // A display name is kept only when it really
                    // resolves to that code (incl. real names
                    // with '&', e.g. Trinidad & Tobago);
                    // otherwise the code itself is shown, and a
                    // name resolving to nothing is unknown, not
                    // a claimed country.
                    (r)!!.country = when {
                        (r)!!.countryCode!!.isEmpty() -> ""
                        (name)!!.length <= 60 &&
                            (name)!!.matches(Regex("[\\p{L}0-9 .,&/'()\u2019-]+")) &&
                            codeForName(name) == (r)!!.countryCode ->
                            name
                        else -> (r)!!.countryCode
                    }
                    var city: String? = str((m)!!.`get`("city"))
                    if ((r)!!.countryCode!!.isNotEmpty() &&
                        ((city)!!.length <= 60) &&
                        (city)!!.matches(Regex("[\\p{L}0-9 .,&/'()\u2019-]+"))) {
                        (r)!!.city = city
                    }
                } catch (ignored: Exception) {
                }
                // malformed JSON: no values claimed
                (r)!!.ip = validIp((r)!!.ip)
                if (((r)!!.ip)!!.isEmpty()) {
                    (r)!!.country = ""
                    (r)!!.countryCode = ""
                    (r)!!.city = ""
                }
                return r
            }
            var seenIp = false; var seenLoc = false; var dup = false
            __loop1@ for (line in (java.util.regex.Pattern.compile("\\R").split((t)!!))!!) {
                var eq: Int = (line)!!.indexOf('=')
                if ((eq <= 0)) {
                    continue@__loop1
                }
                var key: String = (((line)!!.substring(0, eq))!!.trim { it <= ' ' })!!.lowercase(Locale.ROOT)
                var `value`: String? = ((line)!!.substring((eq + 1)))!!.trim { it <= ' ' }
                if ((key)!!.equals("ip")) {
                    if (seenIp) dup = true
                    seenIp = true
                    (r)!!.ip = validIp(`value`)
                } else if ((key)!!.equals("loc")) {
                    if (seenLoc) dup = true
                    seenLoc = true
                    (r)!!.countryCode = validCode(`value`)
                    (r)!!.country = (r)!!.countryCode
                }
            }
            // Duplicate keys can splice two answers; country
            // without a valid IP is never a confirmed exit.
            if (dup) { (r)!!.ip = ""; (r)!!.country = ""; (r)!!.countryCode = "" }
            if (((r)!!.ip)!!.isEmpty() && !seenIp) {
                (r)!!.ip = validIp(t)
            }
            if (((r)!!.ip)!!.isEmpty()) {
                (r)!!.country = ""; (r)!!.countryCode = ""
            }
            return r
        }
        private @JvmStatic fun str(o: Any?): String? {
            // Boolean/number placeholders are not a location
            // (batch11-15).
            if (o == null || o is Boolean || o is Number) return ""
            return (java.lang.String.valueOf(o))!!.trim { it <= ' ' }
        }
        /** Accept only a plausible IP literal; anything else is dropped. */
        internal @JvmStatic fun validIp(v: String?): String? {
            if ((v == null)) {
                return ""
            }
            var t: String = (v)!!.trim { it <= ' ' }
            if (((t)!!.isEmpty() || ((t)!!.length > 45))) {
                return ""
            }
            if (((Routing.ipv4ToLong(t) >= (0).toLong()) && (t)!!.matches(Regex("(0|[1-9][0-9]{0,2})(\\.(0|[1-9][0-9]{0,2})){3}")))) {
                // Reaudit 24: private/loopback/link-local/
                // CGNAT/multicast/reserved is not an exit.
                return if (isPublicExitIp(t)) t else ""
            }
            if ((t)!!.contains(":")
                    && (t)!!.matches(Regex("[0-9A-Fa-f:.]+"))) {
                // Literal charset only (batch11-17): a bogus
                // value must never reach name resolution.
                // Zone-id rejected (v3.04 audit); expandIpv6 is
                // the strict literal check (no DNS, no zone).
                if ((t)!!.contains("%")) return ""
                if (Routing.expandIpv6(t) != null) {
                    return if (isPublicExitIp(t)) t else ""
                }
            }
            /* invalid literal */
            return ""
        }
        /** Reaudit 24: true only for a public exit IP literal.
         *  Private/loopback/link-local/CGNAT/benchmarking/
         *  multicast/reserved and embedded-private forms
         *  (v4-mapped, 6to4, NAT64, Teredo) are rejected via
         *  Routing.isPrivateIp plus the special ranges it does
         *  not cover. Documentation ranges (192.0.2.0/24,
         *  198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32)
         *  stay accepted: they are the test fixtures for a
         *  public-shaped exit and can never be a real private
         *  leak. Pure; no DNS. */
        internal @JvmStatic fun isPublicExitIp(v: String?): Boolean {
            val t = (v ?: "").trim()
            if (t.isEmpty()) return false
            if (Routing.isPrivateIp(t)) return false
            val v4 = Routing.ipv4ToLong(t)
            if (v4 >= 0L) {
                // 192.88.99.0/24 deprecated 6to4 relay anycast.
                if (Routing.cidrMatches("192.88.99.0/24", t)) {
                    return false
                }
                return true
            }
            val g = Routing.expandIpv6(t) ?: return false
            // 2001:2::/48 benchmarking, 2001:10::/28 and
            // 2001:20::/28 ORCHID, 3fff::/20 documentation,
            // 5f00::/16 SRv6 SIDs: not public exits.
            if (g[0] == 0x2001 && g[1] == 0x0002) return false
            if (g[0] == 0x2001 && (g[1] and 0xfff0) == 0x0010) {
                return false
            }
            if (g[0] == 0x2001 && (g[1] and 0xfff0) == 0x0020) {
                return false
            }
            if ((g[0] and 0xfff0) == 0x3ff0) return false
            if (g[0] == 0x5f00) return false
            // Global unicast only (2000::/3) beyond the
            // embedded forms isPrivateIp already judged.
            if ((g[0] and 0xe000) != 0x2000) return false
            return true
        }

        /** Normalize a country name for comparison: case,
         *  diacritics, '&' vs 'and' and punctuation must not
         *  defeat a real name (reaudit 24). */
        internal @JvmStatic fun normalizeCountryName(
                name: String?): String {
            var t = (name ?: "").trim().lowercase(Locale.ROOT)
            t = java.text.Normalizer.normalize(
                t, java.text.Normalizer.Form.NFD)
                .replace(Regex("\\p{Mn}+"), "")
            t = t.replace("&", " and ")
            t = t.replace(Regex("[^a-z0-9]+"), " ")
            return t.trim().replace(Regex("\\s+"), " ")
        }

        /** ISO code for an English country name, else "". */
        internal @JvmStatic fun codeForName(name: String?): String? {
            if ((name == null)) {
                return ""
            }
            var t: String = (name)!!.trim { it <= ' ' }
            if ((t)!!.length > 60) {
                return ""
            }
            if ((t)!!.equals("uk", true)) {
                return "GB"
            }
            if ((t)!!.length < 3) {
                return ""
            }
            val norm = normalizeCountryName(t)
            __loop2@ for (cc in (Locale.getISOCountries())!!) {
                var dn: String? = Locale("", cc).getDisplayCountry(Locale.ENGLISH)
                if (normalizeCountryName(dn) == norm) {
                    return cc
                }
            }
            // Common geo-service spellings (normalized form).
            when (norm) {
                "united states", "usa", "united states of america" -> {
                    return "US"
                }
                "united kingdom", "uk", "great britain" -> {
                    return "GB"
                }
                "russia", "russian federation" -> {
                    return "RU"
                }
                "iran" -> {
                    return "IR"
                }
                "south korea" -> {
                    return "KR"
                }
                "north korea" -> {
                    return "KP"
                }
                "vietnam" -> {
                    return "VN"
                }
                "czechia" -> {
                    return "CZ"
                }
                "moldova" -> {
                    return "MD"
                }
                "bolivia" -> {
                    return "BO"
                }
                "venezuela" -> {
                    return "VE"
                }
                "tanzania" -> {
                    return "TZ"
                }
                "syria" -> {
                    return "SY"
                }
                "laos" -> {
                    return "LA"
                }
                "brunei" -> {
                    return "BN"
                }
                "palestine" -> {
                    return "PS"
                }
                // Real names geo services return that Locale
                // display names do not match verbatim.
                "trinidad and tobago" -> return "TT"
                "antigua and barbuda" -> return "AG"
                "bosnia and herzegovina" -> return "BA"
                "saint kitts and nevis" -> return "KN"
                "sao tome and principe" -> return "ST"
                "korea republic of", "republic of korea" ->
                    return "KR"
                "korea democratic peoples republic of",
                "democratic peoples republic of korea" ->
                    return "KP"
                "cote d ivoire", "ivory coast" -> return "CI"
                "czech republic" -> return "CZ"
                "macedonia", "north macedonia" -> return "MK"
                "swaziland", "eswatini" -> return "SZ"
                "cape verde", "cabo verde" -> return "CV"
                "east timor", "timor leste" -> return "TL"
                "burma" -> return "MM"
                "iran islamic republic of" -> return "IR"
                "syrian arab republic" -> return "SY"
                "lao peoples democratic republic" -> return "LA"
                "brunei darussalam" -> return "BN"
                "moldova republic of" -> return "MD"
                "bolivia plurinational state of" -> return "BO"
                "venezuela bolivarian republic of" -> return "VE"
                "tanzania united republic of" -> return "TZ"
                "micronesia federated states of" -> return "FM"
                "palestine state of" -> return "PS"
                else -> {
                    return ""
                }
            }
        }
        /** Accept only a 2-letter country code (XX/T1 placeholders dropped). */
        internal @JvmStatic fun validCode(v: String?): String? {
            if ((v == null)) {
                return ""
            }
            var t: String = ((v)!!.trim { it <= ' ' })!!.uppercase(Locale.ROOT)
            if ((t)!!.equals("UK")) {
                return "GB"
            }
            if (!((t)!!.matches(Regex("[A-Z]{2}")))) {
                return ""
            }
            // v2.91 audit: ZZ/AA/EU etc. are not measured exits;
            // unknown must stay unknown, not a Psiphon mismatch.
            for (cc in (Locale.getISOCountries())!!) {
                if ((cc)!!.equals(t)) {
                    return t
                }
            }
            return ""
        }
    }
}
