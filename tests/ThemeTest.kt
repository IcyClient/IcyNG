package com.ali.icyng

/** Appearance tests: resolution + WCAG contrast, blue-black dark/light. */
open class ThemeTest {
    companion object {
        internal @JvmField var passed: Int = 0
        internal @JvmField var failed: Int = 0
        internal @JvmStatic fun check(name: String?, cond: Boolean) {
            if (cond) {
                passed++
                (System.out)!!.println(("PASS " + name))
            } else {
                failed++
                (System.out)!!.println(("FAIL " + name))
            }
        }
        @JvmStatic fun main(args: Array<String?>?) {
            check("system+night=dark", Theme.isDark("system", true))
            check("system+day=light", !(Theme.isDark("system", false)))
            check("dark override on day phone", Theme.isDark("dark", false))
            check("light override on night phone", !(Theme.isDark("light", true)))
            check("unknown appearance=system", (Theme.isDark("xx", true) && !(Theme.isDark("xx", false))))
            check("five themes", (((Theme.IDS)!!.size == 5) && "blue".equals((Theme.IDS)!![0])))
            check("unknown theme falls back to blue", ((Theme.palette("nope", true))!!.bg == (Theme.palette("blue", true))!!.bg))
            var i____loop1: Int = 0
            __loop1@ while ((i____loop1 < (Theme.IDS)!!.size)) {
                __loop2@ for (dark in booleanArrayOf(true, false)) {
                    var p: Theme.Palette? = Theme.palette((Theme.IDS)!![i____loop1], dark)
                    var tag: String? = (java.lang.String.valueOf((Theme.IDS)!![i____loop1]) + ((if (dark) "/dark" else "/light")))
                    var textBg: Double = Theme.contrast((p)!!.text, (p)!!.bg)
                    var textSurface: Double = Theme.contrast((p)!!.text, (p)!!.surface)
                    var mutedSurface: Double = Theme.contrast((p)!!.muted, (p)!!.surface)
                    var accentSurface: Double = Theme.contrast((p)!!.primaryLight, (p)!!.surface)
                    var onPrimary: Double = Theme.contrast((p)!!.onPrimary, (p)!!.primary)
                    (System.out)!!.printf("CONTRAST %s text/bg=%.2f text/surface=%.2f muted=%.2f accent=%.2f onPrimary=%.2f%n", tag, textBg, textSurface, mutedSurface, accentSurface, onPrimary)
                    check((tag + " text>=4.5"), ((textBg >= 4.5) && (textSurface >= 4.5)))
                    check((tag + " muted>=4.5"), (mutedSurface >= 4.5))
                    check((tag + " accent>=4.5"), (accentSurface >= 4.5))
                    check((tag + " onPrimary>=4.5"), (onPrimary >= 4.5))
                }
                i____loop1++
            }
            (System.out)!!.println(((("RESULT passed=" + passed) + " failed=") + failed))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
