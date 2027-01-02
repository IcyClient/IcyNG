package com.ali.icyng

import java.net.URLEncoder
import java.nio.charset.StandardCharsets

/**
 * Real report/feedback payload (pure, JVM-tested). The app has no
 * feedback server, so sending hands the composed report to the
 * channel the user picks (Telegram share, GitHub issue form,
 * system share sheet, clipboard) and the UI reports that result
 * honestly: opened/copied/failed, never a fake "sent".
 * Diagnostics are redacted (Health.redact) and bounded; config
 * links, keys and subscription URLs never ride along.
 */
class Feedback {
    private constructor() {
    }
    companion object {
        /** Report bot (v2.85). No bot token ever ships in the app:
             *  the prepared text is handed to Telegram and the user
             *  sends it; success means opened/prepared, never fake. */
        const val TELEGRAM_BOT: String = "IcyClientbot"
        const val TELEGRAM_BOT_URL: String = ("https://t.me/" + TELEGRAM_BOT)
        /** Strip IPs, emails and @handles on top of Health.redact
             *  (config/key/UUID): a report carries no identity. */
        @JvmStatic fun sanitize(s: String?): String? {
            if ((s == null)) {
                return ""
            }
            // Persian/Arabic digits -> ASCII so phone regex sees them.
            var norm: StringBuilder? = StringBuilder((s)!!.length)
            __loop1@ for (c in ((s)!!.toCharArray())!!) {
                if (((c >= '۰') && (c <= '۹'))) {
                    (norm)!!.append((((('0').toInt() + (c).toInt()) - ('۰').toInt())).toChar())
                } else if (((c >= '٠') && (c <= '٩'))) {
                    (norm)!!.append((((('0').toInt() + (c).toInt()) - ('٠').toInt())).toChar())
                } else {
                    (norm)!!.append(c)
                }
            }
            var `out`: String? = Health.redact((norm)!!.toString())
            `out` = (`out`)!!.replace(Regex("(?i)\\b(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\\b"), "[mac]")
            `out` = (`out`)!!.replace(Regex("(?i)(?<![0-9a-f:.])(?:(?:[0-9a-f]{1,4}:){7}[0-9a-f]{1,4}|(?:[0-9a-f]{1,4}:){1,7}:|(?:[0-9a-f]{1,4}:){1,6}:[0-9a-f]{1,4}|(?:[0-9a-f]{1,4}:){1,5}(?::[0-9a-f]{1,4}){1,2}|(?:[0-9a-f]{1,4}:){1,4}(?::[0-9a-f]{1,4}){1,3}|(?:[0-9a-f]{1,4}:){1,3}(?::[0-9a-f]{1,4}){1,4}|(?:[0-9a-f]{1,4}:){1,2}(?::[0-9a-f]{1,4}){1,5}|[0-9a-f]{1,4}:(?:(?::[0-9a-f]{1,4}){1,6})|:(?:(?::[0-9a-f]{1,4}){1,7}|:)|fe80:(?::[0-9a-f]{0,4}){0,4}%[\\w.-]+|::(?:ffff(?::0{1,4})?:)?(?:\\d{1,3}\\.){3}\\d{1,3}|(?:[0-9a-f]{1,4}:){1,4}:(?:\\d{1,3}\\.){3}\\d{1,3})(?:%[\\w.-]+)?(?![0-9a-f:.])"), "[ip]")
            `out` = (`out`)!!.replace(Regex("\\b(?:\\d{1,3}\\.){3}\\d{1,3}(?::\\d{1,5})?\\b"), "[ip]")
            `out` = (`out`)!!.replace(Regex("[\\w.+-]+@[\\w-]+\\.[\\w.-]+"), "[email]")
            `out` = (`out`)!!.replace(Regex("@[A-Za-z][A-Za-z0-9_]{2,}"), "[user]")
            // v2.85 rebuild: no identity/server leak in reports.
            `out` = (`out`)!!.replace(Regex("(?i)\\bhttps?://\\S+"), "[url]")
            `out` = (`out`)!!.replace(Regex("(?i)\\b(?:password|passwd|passphrase|pwd|pass|secret|token)\\s*(?:[:=]|is)\\s*[^\r\n]*"), "password=<redacted>")
            `out` = (`out`)!!.replace(Regex("(?i)\\b(?:token|secret)\\s+[A-Za-z0-9._-]{8,}"), "token <redacted>")
            `out` = (`out`)!!.replace(Regex("(?i)\\b(?:password|passwd|passphrase|pwd|api[_-]?key|access[_-]?key)\\s+\\S+"), "password=<redacted>")
            `out` = (`out`)!!.replace(Regex("\\+\\d{1,3}(?:[\\s-]\\d{2,4}){2,4}\\b"), "[phone]")
            `out` = (`out`)!!.replace(Regex("(?i)\\b[0-9a-f]{32}\\b"), "[uuid]")
            `out` = (`out`)!!.replace(Regex("(?i)\\b(?:[0-9a-f]{2}-){5}[0-9a-f]{2}\\b"), "[mac]")
            `out` = (`out`)!!.replace(Regex("(?i)\\b(wss?|vless|vmess|trojan|ss)://\\S+"), "$1://[redacted]")
            `out` = (`out`)!!.replace(Regex("(?i)(?<![\\w/])//[a-z0-9-]+(?:\\.[a-z0-9-]+)+/\\S+"), "[url]")
            `out` = (`out`)!!.replace(Regex("(?:\\+98[\\s-]?|0098[\\s-]?|0)9\\d{2}[\\s-]?\\d{3}[\\s-]?\\d{4}|\\+\\d{10,15}"), "[phone]")
            `out` = (`out`)!!.replace(Regex("(?i)\\b[a-z0-9-]+(?:\\.[a-z0-9-]+)+:\\d{2,5}\\b"), "[host]")
            `out` = (`out`)!!.replace(Regex("(?i)\\b(?:sni|host|server|address)\\s*[:=]\\s*\\S+"), "[host]")
            // Scheme-less link path token (batch4-45):
            // host/path/TOKEN keeps only [url].
            `out` = (`out`)!!.replace(Regex("(?i)\\b[a-z0-9-]+(?:\\.[a-z0-9-]+)+/\\S+"), "[url]")
            `out` = (`out`)!!.replace(Regex("(?i)(?<![\\w.-])/(?:[A-Za-z0-9._~-]{16,})(?:/\\S*)?"), "/[token]")
            // Bare hostname (no port) is still a server identity.
            `out` = (`out`)!!.replace(Regex("(?i)\\b[a-z0-9-]+(?:\\.[a-z0-9-]+)+\\.(?:[a-z]{2,24})\b"), "[host]")
            // v2.92 audit: encoded/unknown-scheme URLs, unknown-TLD
            // hosts and device identifiers leaked verbatim.
            `out` = (`out`)!!.replace(Regex("(?i)\\b[a-z][a-z0-9+.-]*%3a%2f%2f\\S+"), "[url]")
            `out` = (`out`)!!.replace(Regex("(?i)\\b(?!(?:vless|vmess|trojan|ss|wss?|https?)://)[a-z][a-z0-9+.-]*://\\S+"), "[url]")
            `out` = (`out`)!!.replace(Regex("(?i)\\b(?:hwid|device_id|deviceid|client_id|subscription_id|api_hash|android_id)\\s*[:=]\\s*\\S+"), "device_id=<redacted>")
            `out` = (`out`)!!.replace(Regex("(?i)\\b[a-z0-9-]+(?:\\.[a-z0-9-]+)+\\.[a-z]{2,}\\b"), "[host]")
            return `out`
        }
        const val MAX_BODY: Int = 4000
        const val MAX_LOG: Int = 6000
        @JvmStatic fun isValid(title: String?, body: String?): Boolean {
            return ((body != null) && !(((body)!!.trim { it <= ' ' })!!.isEmpty()))
        }
        @JvmStatic fun buildReport(title: String?, body: String?, version: String?, android: String?, abi: String?, status: String?, logTail: String?, includeLog: Boolean): String? {
            var sb: StringBuilder? = StringBuilder()
            (sb)!!.append("IcyNG report\n")
            if (((title != null) && !(((title)!!.trim { it <= ' ' })!!.isEmpty()))) {
                (((sb)!!.append("Title: "))!!.append(oneLine(sanitize(title))))!!.append("\n")
            }
            // Device fields only on explicit user selection
            // (v2.87): empty means not selected, omit entirely.
            if (((version != null) && !(((version)!!.trim { it <= ' ' })!!.isEmpty()))) {
                (((sb)!!.append("Version: "))!!.append(safe(version)))!!.append("\n")
            }
            if (((android != null) && !(((android)!!.trim { it <= ' ' })!!.isEmpty()))) {
                (((sb)!!.append("Android: "))!!.append(safe(android)))!!.append("\n")
            }
            if (((abi != null) && !(((abi)!!.trim { it <= ' ' })!!.isEmpty()))) {
                (((sb)!!.append("ABI: "))!!.append(safe(abi)))!!.append("\n")
            }
            if (((status != null) && !(((status)!!.trim { it <= ' ' })!!.isEmpty()))) {
                (((sb)!!.append("Status: "))!!.append(safe(status)))!!.append("\n")
            }
            (sb)!!.append("\n")
            var b: String? = (if ((body == null)) "" else (body)!!.trim { it <= ' ' })
            // Redact BEFORE truncating (audit v2.70): cutting first
            // could leave a 42-char fragment of a 44-char key (or a
            // partial UUID) that no redaction pattern matches.
            b = sanitize(b)
            if (((b)!!.length > MAX_BODY)) {
                b = (b)!!.substring(0, MAX_BODY)
                if (java.lang.Character.isHighSurrogate((b)!![((b)!!.length - 1)])) {
                    b = (b)!!.substring(0, ((b)!!.length - 1))
                }
            }
            ((sb)!!.append(b))!!.append("\n")
            if (((includeLog && (logTail != null)) && !(((logTail)!!.trim { it <= ' ' })!!.isEmpty()))) {
                var log: String? = sanitize((logTail)!!.trim { it <= ' ' })
                if (((log)!!.length > MAX_LOG)) {
                    log = (log)!!.substring(((log)!!.length - MAX_LOG))
                    if ((!((log)!!.isEmpty()) && java.lang.Character.isLowSurrogate((log)!![0]))) {
                        log = (log)!!.substring(1)
                    }
                }
                (((sb)!!.append("\n--- log (redacted) ---\n"))!!.append(log))!!.append("\n")
            }
            return (sb)!!.toString()
        }
        /** URL channels (GitHub/Telegram) reject or truncate very
             *  long URLs, especially percent-encoded Persian text
             *  (audit v2.76): cap the encoded report and say so in the
             *  text instead of silently opening a broken URL. The full
             *  report still goes via share sheet / clipboard. */
        internal const val MAX_URL_ENCODED: Int = 7000
        internal @JvmStatic fun capForUrl(report: String?): String? {
            return capForUrl(report, MAX_URL_ENCODED)
        }
        internal @JvmStatic fun capForUrl(report: String?, budget: Int): String? {
            var r: String? = (if ((report == null)) "" else report)
            if (((enc(r))!!.length <= budget)) {
                return r
            }
            var note: String? = ("\n[truncated for URL channel; " + "full report via share/copy]")
            var lo: Int = 0
            var hi: Int = (r)!!.length
            __loop2@ while ((lo < hi)) {
                var mid: Int = ((((lo + hi) + 1)) / 2)
                if (((enc((java.lang.String.valueOf((r)!!.substring(0, mid)) + note)))!!.length <= budget)) {
                    lo = mid
                } else {
                    hi = (mid - 1)
                }
            }
            var cut: String? = (r)!!.substring(0, lo)
            if ((!((cut)!!.isEmpty()) && java.lang.Character.isHighSurrogate((cut)!![((cut)!!.length - 1)]))) {
                cut = (cut)!!.substring(0, ((cut)!!.length - 1))
            }
            return (cut + note)
        }
        const val MAX_TELEGRAM: Int = 4096
        /** Cap for a Telegram message: keep the head (title/version)
             *  and the log tail, say it was truncated. */
        @JvmStatic fun capForTelegram(report: String?): String? {
            var r: String? = (if ((report == null)) "" else report)
            if (((r)!!.length <= MAX_TELEGRAM)) {
                return r
            }
            var note: String? = "\n[truncated for Telegram; full report via share/copy]\n"
            var head: Int = 1200
            var tail: Int = ((MAX_TELEGRAM - head) - (note)!!.length)
            var h: String? = (r)!!.substring(0, head)
            if (java.lang.Character.isHighSurrogate((h)!![((h)!!.length - 1)])) {
                h = (h)!!.substring(0, ((h)!!.length - 1))
            }
            var tl: String? = (r)!!.substring(((r)!!.length - tail))
            if ((!((tl)!!.isEmpty()) && java.lang.Character.isLowSurrogate((tl)!![0]))) {
                tl = (tl)!!.substring(1)
            }
            return ((h + note) + tl)
        }
        @JvmStatic fun telegramBotDeepLink(): String? {
            // batch10-33: https link, no tg scheme hijack
            return TELEGRAM_BOT_URL
        }
        @JvmStatic fun githubIssueUrl(title: String?, report: String?): String? {
            var t: String? = (if (((title == null) || ((title)!!.trim { it <= ' ' })!!.isEmpty())) "IcyNG report" else oneLine(sanitize(title)))
            var prefix: String? = (("https://github.com/" + Updater.DEFAULT_REPO + "/issues/new?title=" + enc(t)) + "&body=")
            // Whole URL capped, title included (v2.78).
            var budget: Int = Math.max(200, (MAX_URL_ENCODED - (prefix)!!.length))
            return (prefix + enc(capForUrl(report, budget)))
        }
        @JvmStatic fun telegramShareUrl(report: String?): String? {
            var prefix: String? = (("https://t.me/share/url?url=" + enc(TELEGRAM_BOT_URL)) + "&text=")
            var budget: Int = Math.max(200, (MAX_URL_ENCODED - (prefix)!!.length))
            return (prefix + enc(capForUrl(report, budget)))
        }
        private @JvmStatic fun enc(s: String?): String? {
            try {
                return (URLEncoder.encode(s, (StandardCharsets.UTF_8)!!.name()))!!.replace("+", "%20")
            } catch (e: Exception) {
                return ""
            }
        }
        private @JvmStatic fun oneLine(s: String?): String? {
            var v: String = ((s)!!.trim { it <= ' ' })!!.replace(Regex("\\s+"), " ")
            var t: String? = if ((v)!!.length > 120) (v)!!.substring(0, 120) else v
            if ((t)!!.isNotEmpty() && Character.isHighSurrogate((t)!![(t)!!.length - 1])) {
                t = (t)!!.substring(0, (t)!!.length - 1)
            }
            return t
        }
        private @JvmStatic fun safe(s: String?): String? {
            return (if (((s == null) || ((s)!!.trim { it <= ' ' })!!.isEmpty())) "-" else oneLine(sanitize(s)))
        }
    }
}
