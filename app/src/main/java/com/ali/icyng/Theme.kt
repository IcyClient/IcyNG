package com.ali.icyng

/**
 * IcyNG original blue-black identity: one palette, dark + light variants
 * (appearance system/dark/light). Pure data + pure resolution logic
 * (unit-tested, incl. contrast >= 4.5:1 for text/muted in both modes).
 */
class Theme {
    class Palette {
        @JvmField var bg: Int = 0
        @JvmField var surface: Int = 0
        @JvmField var surface2: Int = 0
        @JvmField var border: Int = 0
        @JvmField var amber: Int = 0
        @JvmField var green: Int = 0
        @JvmField var red: Int = 0
        @JvmField var text: Int = 0
        @JvmField var muted: Int = 0
        @JvmField var primary: Int = 0
        @JvmField var primaryLight: Int = 0
        @JvmField var teal: Int = 0
        @JvmField var onPrimary: Int = 0
        // dynamic override
        internal constructor(bg: Int, surface: Int, surface2: Int, border: Int, primary: Int, primaryLight: Int, teal: Int, amber: Int, green: Int, red: Int, text: Int, muted: Int, onPrimary: Int) {
            this.bg = bg
            this.surface = surface
            this.surface2 = surface2
            this.border = border
            this.primary = primary
            this.primaryLight = primaryLight
            this.teal = teal
            this.amber = amber
            this.green = green
            this.red = red
            this.text = text
            this.muted = muted
            this.onPrimary = onPrimary
        }
    }
    // [0=dark blue-black, 1=light]
    private constructor() {
    }
    companion object {
        @JvmField val IDS: Array<String?>? = arrayOf("blue", "amoled", "teal", "violet", "rose")
        const val APPEARANCE_SYSTEM: String = "system"
        const val APPEARANCE_DARK: String = "dark"
        const val APPEARANCE_LIGHT: String = "light"
        private @JvmStatic fun c(hex: String?): Int {
            return ((((java.lang.Long.parseLong((hex)!!.substring(1), 16)) as Number?)!!).toInt() or (0xFF000000).toInt())
        }
        private val PALETTES: Array<Theme.Palette?>? = arrayOf(Theme.Palette(c("#05070D"), c("#0B1220"), c("#101A2E"), c("#1D2B47"), c("#2563EB"), c("#6EA8FF"), c("#00C2A8"), c("#F5A524"), c("#4ADE80"), c("#F87171"), c("#F2F6FF"), c("#A9B8D0"), c("#FFFFFF")), Theme.Palette(c("#F4F7FC"), c("#FFFFFF"), c("#EAF0FA"), c("#D3DEEE"), c("#1D4ED8"), c("#1D4ED8"), c("#0E7490"), c("#92400E"), c("#166534"), c("#B91C1C"), c("#0A0F1A"), c("#44536B"), c("#FFFFFF")))
        /** Black or white, whichever contrasts better on bg. */
        @JvmStatic fun onColorFor(bg: Int): Int {
            var lum: Double = luminance(bg)
            var withWhite: Double = (1.05 / ((lum + 0.05)))
            var withBlack: Double = (((lum + 0.05)) / 0.05)
            return (if ((withBlack >= withWhite)) (0xFF000000).toInt() else (0xFFFFFFFF).toInt())
        }
        /** Dynamic color (vc32600 owner defect: toggle had no
         *  effect): it used to apply only to blue and picking a
         *  theme forced it off, so on 7 of 8 themes enabling it
         *  changed nothing. Dynamic is default-off; when the
         *  user explicitly enables it, system accents override
         *  primary/teal on every theme. */
        /** One resolver for app+widget (vc30700): empty theme
         *  must fall back to themeId, case/space normalized,
         *  unknown id is blue everywhere incl. dynamic. */
        @JvmStatic fun resolveId307(theme: String?, themeId: String?): String {
            // qa vc30700: an unknown stale theme must not mask a
            // valid themeId; first valid id wins, else blue.
            for (raw in arrayOf(theme, themeId)) {
                var v = raw?.trim()?.lowercase(java.util.Locale.ROOT)
                if (!v.isNullOrEmpty() && IDS!!.contains(v)) return v
            }
            return "blue"
        }
        /** AMOLED palette is black in both appearances, so the
         *  widget background must be the dark variant even in
         *  light appearance or status text is white-on-white. */
        @JvmStatic fun widgetDark307(themeId: String?, dark: Boolean): Boolean =
            dark || resolveId307(themeId, null) == "amoled"
        @JvmStatic fun dynamicApplies(themeId: String?,
                dynamicColor: Boolean): Boolean =
            dynamicColor && IDS!!.contains(
                resolveId307(themeId, null))
@JvmStatic fun dynamicApplies305(themeId: String?,
                dynamicColor: Boolean): Boolean =
            dynamicApplies(themeId, dynamicColor)
        /** qa v3.03 signature: dynamic color needs API 31+. */
        @JvmStatic fun dynamicApplies(themeId: String?,
                dynamicEnabled: Boolean, sdk: Int): Boolean =
            dynamicEnabled && sdk >= 31
                && dynamicApplies(themeId, true)
        /** Canonical appearance (audit v3.04 third pass):
         *  one resolver for palette AND UI selection, so an
         *  invalid stored value cannot show one option
         *  selected while the palette follows another. */
        @JvmStatic fun resolveAppearance(
                appearance: String?): String {
            val a = appearance?.trim()?.lowercase(
                java.util.Locale.ROOT) ?: ""
            return if (a == APPEARANCE_DARK
                || a == APPEARANCE_LIGHT
                || a == APPEARANCE_SYSTEM) a
                else APPEARANCE_SYSTEM
        }
        @JvmStatic fun isDark(appearance: String?, systemNight: Boolean): Boolean {
            val a = resolveAppearance(appearance)
            if ((APPEARANCE_DARK)!!.equals(a)) {
                return true
            }
            if ((APPEARANCE_LIGHT)!!.equals(a)) {
                return false
            }
            return systemNight
        }
        /** Effective dark for bars/chips (reaudit 36): AMOLED
         *  is a black palette in both appearances, so it counts
         *  as dark even when appearance resolves light. */
        @JvmStatic fun isDarkEffective(appearance: String?,
                systemNight: Boolean, themeId: String?): Boolean =
            isDark(appearance, systemNight)
                || resolveId307(themeId, null) == "amoled"
        // system default follows the phone
        /** Themes (owner): blue, amoled, teal, violet, rose. */
        @JvmStatic fun palette(themeIdIn: String?, dark: Boolean): Theme.Palette? {
            val themeId: String = resolveThemeId(themeIdIn, null)
            var base: Theme.Palette? = (PALETTES)!![(if (dark) 0 else 1)]
            if ((themeId)!!.equals("blue")) {
                // Copy: dynamic color mutates the palette; the shared
                // static must never be mutated (it leaked across toggles).
                return Theme.Palette((base)!!.bg, (base)!!.surface, (base)!!.surface2, (base)!!.border, (base)!!.primary, (base)!!.primaryLight, (base)!!.teal, (base)!!.amber, (base)!!.green, (base)!!.red, (base)!!.text, (base)!!.muted, (base)!!.onPrimary)
            }
            var primary: Int = 0
            var light: Int = 0
            var teal: Int = 0
            when (themeId) {
                "teal" -> {
                    primary = c("#0F766E")
                    light = c("#2DD4BF")
                    teal = c("#38BDF8")
                }
                "violet" -> {
                    primary = c("#7C3AED")
                    light = c("#A78BFA")
                    teal = c("#22D3EE")
                }
                "rose" -> {
                    primary = c("#E11D48")
                    light = c("#FB7185")
                    teal = c("#F59E0B")
                }
                "amoled" -> {
                    primary = c("#2563EB")
                    light = c("#6EA8FF")
                    teal = c("#00C2A8")
                }
                else -> {
                    return Theme.Palette((base)!!.bg, (base)!!.surface, (base)!!.surface2, (base)!!.border, (base)!!.primary, (base)!!.primaryLight, (base)!!.teal, (base)!!.amber, (base)!!.green, (base)!!.red, (base)!!.text, (base)!!.muted, (base)!!.onPrimary)
                }
            }
            if ((themeId)!!.equals("amoled")) {
                // AMOLED is a black theme in both appearances
                // (qa v3.05): in light appearance it silently
                // fell back to blue-light. Dark-base
                // foregrounds too (light text on black).
                var db: Theme.Palette? = (PALETTES)!![0]
                return Theme.Palette(c("#000000"), c("#000000"), c("#0A0A0A"), c("#262626"), primary, light, teal, (db)!!.amber, (db)!!.green, (db)!!.red, (db)!!.text, (db)!!.muted, (db)!!.onPrimary)
            }
            if (!(dark)) {
                // Light mode: dark-mode pastel accents are unreadable
                // as text on light surfaces (contrast 1.6-2.2). Use a
                // darkened primary for both accent roles.
                var lp: Int = primary
                if ((themeId)!!.equals("rose")) {
                    lp = c("#BE123C")
                }
                return Theme.Palette((base)!!.bg, (base)!!.surface, (base)!!.surface2, (base)!!.border, lp, lp, lp, (base)!!.amber, (base)!!.green, (base)!!.red, (base)!!.text, (base)!!.muted, (base)!!.onPrimary)
            }
            return Theme.Palette((base)!!.bg, (base)!!.surface, (base)!!.surface2, (base)!!.border, primary, light, teal, (base)!!.amber, (base)!!.green, (base)!!.red, (base)!!.text, (base)!!.muted, (base)!!.onPrimary)
        }
        /** Theme id resolution exactly as the UI (audit
         *  v3.04): "theme" wins, legacy "themeId" is the
         *  fallback, blue is the default. Widget/notification
         *  must resolve the same way, not theme-only. */
        @JvmStatic fun resolveThemeId(theme: String?,
                                      themeId: String?): String {
            // Canonical only (audit v3.04 third pass): an
            // invalid stored id fell back to the blue palette
            // while the UI highlighted nothing / a different
            // row. Invalid theme -> valid legacy -> blue.
            fun canon(v: String?): String? {
                val c = v?.trim()?.lowercase(
                    java.util.Locale.ROOT) ?: return null
                return if (IDS!!.contains(c)) c else null
            }
            return canon(theme) ?: canon(themeId) ?: "blue"
        }
        /** Dynamic-colour override exactly as the UI (audit
         *  v3.04): primary/primaryLight/onPrimary/teal follow
         *  the system accents when dynamic colour is on. */
        @JvmStatic fun applyDynamic(p: Palette?, primary: Int,
                                    teal: Int): Palette? {
            if (p == null) return p
            p.primary = primary
            p.primaryLight = primary
            p.onPrimary = onColorFor(primary)
            p.teal = teal
            return p
        }
        @JvmStatic fun palette(dark: Boolean): Theme.Palette? {
            var b: Theme.Palette? = (PALETTES)!![(if (dark) 0 else 1)]
            return Theme.Palette((b)!!.bg, (b)!!.surface, (b)!!.surface2, (b)!!.border, (b)!!.primary, (b)!!.primaryLight, (b)!!.teal, (b)!!.amber, (b)!!.green, (b)!!.red, (b)!!.text, (b)!!.muted, (b)!!.onPrimary)
        }
        /** WCAG contrast ratio between two opaque ARGB colors. */
        @JvmStatic fun contrast(a: Int, b: Int): Double {
            var la: Double = luminance(a)
            var lb: Double = luminance(b)
            var hi: Double = Math.max(la, lb)
            var lo: Double = Math.min(la, lb)
            return (((hi + 0.05)) / ((lo + 0.05)))
        }
        private @JvmStatic fun luminance(color: Int): Double {
            var r: Double = channel(((color shr 16) and 0xFF))
            var g: Double = channel(((color shr 8) and 0xFF))
            var b: Double = channel((color and 0xFF))
            return (((0.2126 * r) + (0.7152 * g)) + (0.0722 * b))
        }
        private @JvmStatic fun channel(v: Int): Double {
            var s: Double = (v / 255.0)
            return (if ((s <= 0.03928)) (s / 12.92) else Math.pow((((s + 0.055)) / 1.055), 2.4))
        }
    }
}
