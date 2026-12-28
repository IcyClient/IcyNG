package com.ali.icyng;

/**
 * IcyNG original blue-black identity: one palette, dark + light variants
 * (appearance system/dark/light). Pure data + pure resolution logic
 * (unit-tested, incl. contrast >= 4.5:1 for text/muted in both modes).
 */
public final class Theme {
    public static final String[] IDS = {"blue", "amoled", "teal", "violet", "amber", "rose", "mono", "green"};
    public static final String APPEARANCE_SYSTEM = "system";
    public static final String APPEARANCE_DARK = "dark";
    public static final String APPEARANCE_LIGHT = "light";

    public static final class Palette {
        public final int bg, surface, surface2, border,
                amber, green, red, text, muted;
        public int primary, primaryLight, teal, onPrimary; // dynamic override
        Palette(int bg, int surface, int surface2, int border, int primary,
                int primaryLight, int teal, int amber, int green, int red,
                int text, int muted, int onPrimary) {
            this.bg = bg; this.surface = surface; this.surface2 = surface2;
            this.border = border; this.primary = primary; this.primaryLight = primaryLight;
            this.teal = teal; this.amber = amber; this.green = green; this.red = red;
            this.text = text; this.muted = muted; this.onPrimary = onPrimary;
        }
    }

    private static int c(String hex) { return (int) Long.parseLong(hex.substring(1), 16) | 0xFF000000; }

    // [0=dark blue-black, 1=light]
    private static final Palette[] PALETTES = {
            new Palette(c("#05070D"), c("#0B1220"), c("#101A2E"), c("#1D2B47"),
                    c("#2563EB"), c("#6EA8FF"), c("#00C2A8"), c("#F5A524"),
                    c("#4ADE80"), c("#F87171"), c("#F2F6FF"), c("#A9B8D0"), c("#FFFFFF")),
            new Palette(c("#F4F7FC"), c("#FFFFFF"), c("#EAF0FA"), c("#D3DEEE"),
                    c("#1D4ED8"), c("#1D4ED8"), c("#0E7490"), c("#B45309"),
                    c("#15803D"), c("#DC2626"), c("#0A0F1A"), c("#44536B"), c("#FFFFFF")),
    };

    private Theme() {}

    /** Black or white, whichever contrasts better on bg. */
    public static int onColorFor(int bg) {
        double lum = luminance(bg);
        double withWhite = 1.05 / (lum + 0.05);
        double withBlack = (lum + 0.05) / 0.05;
        return withBlack >= withWhite ? 0xFF000000 : 0xFFFFFFFF;
    }
    public static boolean isDark(String appearance, boolean systemNight) {
        if (APPEARANCE_DARK.equals(appearance)) return true;
        if (APPEARANCE_LIGHT.equals(appearance)) return false;
        return systemNight; // system default follows the phone
    }

    /** Themes (owner): blue-black default + teal/violet/amber/mono. */
    public static Palette palette(String themeId, boolean dark) {
        Palette base = PALETTES[dark ? 0 : 1];
        if (themeId == null || themeId.equals("blue")) {
            // Copy: dynamic color mutates the palette; the shared
            // static must never be mutated (it leaked across toggles).
            return new Palette(base.bg, base.surface, base.surface2,
                    base.border, base.primary, base.primaryLight, base.teal,
                    base.amber, base.green, base.red, base.text, base.muted,
                    base.onPrimary);
        }
        int primary, light, teal;
        switch (themeId) {
            case "teal": primary = c("#0F766E"); light = c("#2DD4BF"); teal = c("#38BDF8"); break;
            case "violet": primary = c("#7C3AED"); light = c("#A78BFA"); teal = c("#22D3EE"); break;
            case "amber": primary = c("#B45309"); light = c("#F5A524"); teal = c("#2DD4BF"); break;
            case "rose": primary = c("#E11D48"); light = c("#FB7185"); teal = c("#F59E0B"); break;
            case "amoled": primary = c("#2563EB"); light = c("#6EA8FF"); teal = c("#00C2A8"); break;
            case "mono": primary = c("#525252"); light = c("#D4D4D4"); teal = c("#A3A3A3"); break;
            case "green": primary = c("#15803D"); light = c("#4ADE80"); teal = c("#2DD4BF"); break;
            default: return new Palette(base.bg, base.surface, base.surface2,
                    base.border, base.primary, base.primaryLight, base.teal,
                    base.amber, base.green, base.red, base.text, base.muted,
                    base.onPrimary);
        }
        if (themeId.equals("amoled") && dark) {
            return new Palette(c("#000000"), c("#000000"), c("#0A0A0A"),
                    c("#262626"), primary, light, teal, base.amber, base.green,
                    base.red, base.text, base.muted, base.onPrimary);
        }
        if (!dark) {
            // Light mode: dark-mode pastel accents are unreadable
            // as text on light surfaces (contrast 1.6-2.2). Use a
            // darkened primary for both accent roles.
            int lp = primary;
            if (themeId.equals("amber")) lp = c("#92400E");
            else if (themeId.equals("rose")) lp = c("#BE123C");
            else if (themeId.equals("green")) lp = c("#166534");
            return new Palette(base.bg, base.surface, base.surface2,
                    base.border, lp, lp, lp,
                    base.amber, base.green, base.red, base.text,
                    base.muted, base.onPrimary);
        }
        return new Palette(base.bg, base.surface, base.surface2, base.border,
                primary, light, teal, base.amber, base.green,
                base.red, base.text, base.muted, base.onPrimary);
    }

    public static Palette palette(boolean dark) {
        Palette b = PALETTES[dark ? 0 : 1];
        return new Palette(b.bg, b.surface, b.surface2, b.border, b.primary,
                b.primaryLight, b.teal, b.amber, b.green, b.red, b.text,
                b.muted, b.onPrimary);
    }

    /** WCAG contrast ratio between two opaque ARGB colors. */
    public static double contrast(int a, int b) {
        double la = luminance(a), lb = luminance(b);
        double hi = Math.max(la, lb), lo = Math.min(la, lb);
        return (hi + 0.05) / (lo + 0.05);
    }

    private static double luminance(int color) {
        double r = channel((color >> 16) & 0xFF);
        double g = channel((color >> 8) & 0xFF);
        double b = channel(color & 0xFF);
        return 0.2126 * r + 0.7152 * g + 0.0722 * b;
    }

    private static double channel(int v) {
        double s = v / 255.0;
        return s <= 0.03928 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
    }
}
