package com.ali.icyng;

/** Appearance tests: resolution + WCAG contrast, blue-black dark/light. */
public class ThemeTest {
    static int passed = 0, failed = 0;
    static void check(String name, boolean cond) {
        if (cond) { passed++; System.out.println("PASS " + name); }
        else { failed++; System.out.println("FAIL " + name); }
    }

    public static void main(String[] args) {
        check("system+night=dark", Theme.isDark("system", true));
        check("system+day=light", !Theme.isDark("system", false));
        check("dark override on day phone", Theme.isDark("dark", false));
        check("light override on night phone", !Theme.isDark("light", true));
        check("unknown appearance=system", Theme.isDark("xx", true) && !Theme.isDark("xx", false));
        check("eight themes", Theme.IDS.length == 8 && "blue".equals(Theme.IDS[0]));
        check("unknown theme falls back to blue",
                Theme.palette("nope", true).bg == Theme.palette("blue", true).bg);

        for (int i = 0; i < Theme.IDS.length; i++) {
            for (boolean dark : new boolean[]{true, false}) {
                Theme.Palette p = Theme.palette(Theme.IDS[i], dark);
                String tag = Theme.IDS[i] + (dark ? "/dark" : "/light");
                double textBg = Theme.contrast(p.text, p.bg);
                double textSurface = Theme.contrast(p.text, p.surface);
                double mutedSurface = Theme.contrast(p.muted, p.surface);
                double accentSurface = Theme.contrast(p.primaryLight, p.surface);
                double onPrimary = Theme.contrast(p.onPrimary, p.primary);
                System.out.printf("CONTRAST %s text/bg=%.2f text/surface=%.2f muted=%.2f accent=%.2f onPrimary=%.2f%n",
                        tag, textBg, textSurface, mutedSurface, accentSurface, onPrimary);
                check(tag + " text>=4.5", textBg >= 4.5 && textSurface >= 4.5);
                check(tag + " muted>=4.5", mutedSurface >= 4.5);
                check(tag + " accent>=4.5", accentSurface >= 4.5);
                check(tag + " onPrimary>=4.5", onPrimary >= 4.5);
            }
        }
        System.out.println("RESULT passed=" + passed + " failed=" + failed);
        if (failed > 0) System.exit(1);
    }
}
