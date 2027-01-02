package com.ali.icyng

import android.content.Context
import android.content.SharedPreferences
import android.content.res.Configuration
import android.content.res.Resources
import android.os.Build
import java.util.Locale

/**
 * Language handling for IcyNG. Final languages only:
 * fa/en/ar/tr/ru. Preference values: "system" (first-run
 * default = phone language) or one of [SUPPORTED]. A stored
 * removed language resolves to system; region variants of a
 * shipped language match that language. System resolution
 * walks the device LocaleList and falls back to English.
 * Numbers are always English digits, even in RTL languages.
 */
class L10n {
    private constructor()
    companion object {
        const val PREF_KEY: String = "language"
        const val SYSTEM: String = "system"
        const val FA: String = "fa"
        const val EN: String = "en"

        /** Final languages only (item 5): fa/en/ar/tr/ru.
         *  A stored removed language resolves to system. */
        val SUPPORTED: Array<String> get() = arrayOf(
            "en", "fa", "ar", "ru", "tr")

        private val RTL: Set<String> = setOf("fa", "ar")

        /** Autonyms for the picker (never translated). */
        @JvmStatic fun nativeName(code: String?): String {
            return when (normalize(code)) {
                "fa" -> "فارسی"
                "ar" -> "العربية"
                "ru" -> "Русский"
                "tr" -> "Türkçe"
                else -> "English"
            }
        }

        /** Canonical shipped code for a tag, or null when no
         *  shipped language matches its primary subtag. */
        @JvmStatic fun canonical(tag: String?): String? {
            if (tag == null) return null
            val parts = tag.trim().lowercase(Locale.ROOT)
                .replace('_', '-').split('-').filter { it.isNotEmpty() }
            if (parts.isEmpty()) return null
            val primary = when (parts[0]) {
                "iw" -> "he"
                "in" -> "id"
                "ji" -> "yi"
                else -> parts[0]
            }
            return if (SUPPORTED.contains(primary)) primary else null
        }

        /** Canonical shipped code when one matches, otherwise
         *  the primary language subtag, lowercased. */
        @JvmStatic fun normalize(tag: String?): String {
            canonical(tag)?.let { return it }
            if (tag == null) return ""
            val primary = tag.trim().lowercase(Locale.ROOT)
                .replace('_', '-').substringBefore('-')
            return when (primary) {
                "iw" -> "he"
                "in" -> "id"
                "ji" -> "yi"
                else -> primary
            }
        }

        @JvmStatic fun isSupported(tag: String?): Boolean =
            SUPPORTED.contains(normalize(tag))

        @JvmStatic fun isRtlCode(code: String?): Boolean =
            RTL.contains(normalize(code))

        /** Pure resolution logic (unit-tested). */
        @JvmStatic fun resolve(pref: String?, systemLanguage: String?): String {
            return resolveList(pref, listOf(systemLanguage))
        }

        /** Walk the device locale list in order; first shipped
         *  language wins, otherwise explicit English fallback. */
        @JvmStatic fun resolveList(pref: String?, systemLanguages: List<String?>?): String {
            val p = normalize(pref)
            if (SUPPORTED.contains(p)) return p
            if (systemLanguages != null) {
                for (tag in systemLanguages) {
                    val n = normalize(tag)
                    if (SUPPORTED.contains(n)) return n
                }
            }
            return EN
        }

        /** All device locales as language tags, in preference order. */
        @JvmStatic fun systemLanguages(): List<String> {
            val out = ArrayList<String>()
            try {
                val c: Configuration = Resources.getSystem().configuration
                if (Build.VERSION.SDK_INT >= 24) {
                    val list = c.locales
                    for (i in 0 until list.size()) {
                        val loc = list.get(i)
                        if (loc != null) out.add(loc.toLanguageTag())
                    }
                } else {
                    @Suppress("DEPRECATION")
                    val loc = c.locale
                    if (loc != null) out.add(loc.toLanguageTag())
                }
            } catch (ignored: Throwable) {
            }
            if (out.isEmpty()) out.add(Locale.getDefault().toLanguageTag())
            return out
        }

        @JvmStatic fun systemLanguage(): String {
            val langs = systemLanguages()
            return if (langs.isEmpty()) EN else langs[0]
        }

        /** Stored choice in canonical form. A removed or
         *  unrecognized language reads as [SYSTEM], which
         *  follows the phone LocaleList. */
        @JvmStatic fun preference(ctx: Context?): String {
            if (ctx == null) return SYSTEM
            val sp: SharedPreferences =
                ctx.getSharedPreferences("icyng", Context.MODE_PRIVATE)
            val raw = try {
                sp.getString(PREF_KEY, SYSTEM) ?: SYSTEM
            } catch (e: ClassCastException) {
                SYSTEM
            }
            return canonical(raw) ?: SYSTEM
        }

        /** Per-app language set in Android 13+ system settings
         *  (LocaleManager applicationLocales), reaudit 76.
         *  Empty when unset or below API 33. */
        @JvmStatic fun appLocales(ctx: Context?): List<String> {
            if (ctx == null || Build.VERSION.SDK_INT < 33) {
                return emptyList()
            }
            return try {
                val lm = ctx.getSystemService(
                    android.app.LocaleManager::class.java)
                val list = lm?.applicationLocales
                val out = ArrayList<String>()
                if (list != null) {
                    for (i in 0 until list.size()) {
                        list.get(i)?.let { out.add(it.toLanguageTag()) }
                    }
                }
                out
            } catch (ignored: Throwable) { emptyList() }
        }

        @JvmStatic fun setPreference(ctx: Context?, pref: String?) {
            var v: String = canonical(pref) ?: SYSTEM
            // qa v3.04: commit + mirror to backup snapshot;
            // apply-only lost the change on wipe/kill.
            if (ctx == null) return
            ctx.getSharedPreferences("icyng", Context.MODE_PRIVATE)
                .edit().putString(PREF_KEY, v).commit()
            try {
                ctx!!.getSharedPreferences("icyng_backup", Context.MODE_PRIVATE)
                    .edit().putString(PREF_KEY, v).commit()
            } catch (ignored: Throwable) { }
            // Language is a snapshot setting (audit v3.04):
            // refresh the snapshot or a later restore resurrects
            // the previous language.
            try { Store(ctx).refreshSettingsSnapshot() }
            catch (ignored: Throwable) { }
            // Mirror to the system per-app language (reaudit
            // 76) so Android Settings and the app agree; SYSTEM
            // clears the per-app override.
            if (Build.VERSION.SDK_INT >= 33) {
                try {
                    val lm = ctx.getSystemService(
                        android.app.LocaleManager::class.java)
                    lm?.applicationLocales = if (v == SYSTEM)
                        android.os.LocaleList.getEmptyLocaleList()
                    else android.os.LocaleList.forLanguageTags(v)
                } catch (ignored: Throwable) { }
            }
        }

        /** Effective shipped language code. An explicit in-app
         *  choice wins; with "system", the Android per-app
         *  language (reaudit 76) wins over the device list. */
        @JvmStatic fun effective(ctx: Context?): String {
            val pref = preference(ctx)
            if (pref != SYSTEM) return pref
            val app = appLocales(ctx)
            return resolveList(SYSTEM,
                if (app.isNotEmpty()) app else systemLanguages())
        }

        @JvmStatic fun isRtl(ctx: Context?): Boolean = isRtlCode(effective(ctx))

        /** Owner: numbers always English digits, even in Persian. */
        @JvmStatic fun digits(ctx: Context?, s: String?): String? = s

        /** Persian/Arabic-Indic/fullwidth digits -> ASCII
         *  (audit v3.04 third pass): numeric inputs typed
         *  with a Persian keyboard were rejected by
         *  Integer.parseInt. Apply before every parse. */
        @JvmStatic fun normalizeDigits(s: String?): String {
            if (s == null) return ""
            val sb = StringBuilder(s.length)
            for (ch in s) {
                sb.append(when (ch) {
                    in '\u06F0'..'\u06F9' ->
                        ('0' + (ch - '\u06F0'))
                    in '\u0660'..'\u0669' ->
                        ('0' + (ch - '\u0660'))
                    in '\uFF10'..'\uFF19' ->
                        ('0' + (ch - '\uFF10'))
                    else -> ch
                })
            }
            return sb.toString()
        }

        @JvmStatic fun num(ctx: Context?, v: Long): String =
            java.text.NumberFormat.getIntegerInstance(Locale.US).format(v)

        @JvmStatic fun bytes(ctx: Context?, raw: Long): String {
            // Negative counters (overflow/reset races) display as
            // 0, never "-5 B" / "-0.1 KB" (audit v3.02).
            val v: Long = if (raw < 0L) 0L else raw
            // TB unit, rounding boundary and negative clamp
            // (batch3-6): never "1024.0 KB" or "-x B".
            val n: Long = Math.max(0L, v)
            val out: String = when {
                n < 1024L -> "$n B"
                n < 1024L * 1000L ->
                    String.format(Locale.US, "%.1f KB", n / 1024.0)
                n < 1024L * 1024L * 1000L ->
                    String.format(Locale.US, "%.1f MB", n / 1048576.0)
                n < 1024L * 1024L * 1024L * 1000L ->
                    String.format(Locale.US, "%.2f GB", n / 1073741824.0)
                else -> String.format(Locale.US, "%.2f TB", n / 1099511627776.0)
            }
            return digits(ctx, out) ?: out
        }

        @JvmStatic fun speed(ctx: Context?, bytesPerSec: Long): String =
            bytes(ctx, bytesPerSec) + "/s"

        @JvmStatic fun duration(ctx: Context?, rawSec: Long): String {
            // Clock/reset races must not render "-1:-1:-1".
            val sec: Long = if (rawSec < 0L) 0L else rawSec
            return digits(ctx, String.format(Locale.US, "%02d:%02d:%02d",
                sec / 3600, (sec % 3600) / 60, sec % 60)) ?: ""
        }

        /** Wrap a base context so resources/layout direction follow
         *  the choice. Widget/notification/tile entry points wrap
         *  too, so every surface renders in the same language. */
        /** English-only context (owner decision v3.02): the
         *  notification section — title, body, status, speed/
         *  ping labels and its buttons — is always fully
         *  English in every app language, including Persian.
         *  Numbers stay Latin digits. */
        @JvmStatic fun wrapEnglish(base: Context?): Context? {
            try {
                val locale = Locale.ENGLISH
                val config = Configuration(base!!.resources.configuration)
                config.setLocale(locale)
                config.setLayoutDirection(locale)
                return base.createConfigurationContext(config)
            } catch (e: Throwable) {
                return base
            }
        }

        @JvmStatic fun wrap(base: Context?): Context? {
            try {
                val lang = effective(base)
                val locale = when (lang) {
                            else -> Locale.forLanguageTag(lang)
                }
                // Never Locale.setDefault (audit v3.02): wrap()
                // runs for widget/notification/tile too and must
                // not mutate process-global state other code (and
                // the system-locale resolution above) relies on.
                val config = Configuration(base!!.resources.configuration)
                config.setLocale(locale)
                config.setLayoutDirection(locale)
                return base.createConfigurationContext(config)
            } catch (e: Throwable) {
                return base
            }
        }
    }
}
