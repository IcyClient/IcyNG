package com.ali.icyng;

import android.content.Context;
import android.content.SharedPreferences;
import android.content.res.Configuration;
import android.content.res.Resources;
import android.os.Build;
import android.os.LocaleList;
import java.util.Locale;

/**
 * Language handling for IcyNG.
 * Preference values: "fa" (first-run default, Persian-first), "system", "en".
 * An explicit "system" choice follows the device: fa* -> Persian (RTL),
 * en* -> English (LTR), any other locale -> English fallback. The first-run
 * default is Persian so a Persian user on an English phone is not greeted
 * in English; language can be changed in Settings > Appearance and language.
 */
public final class L10n {
    public static final String PREF_KEY = "language";
    public static final String SYSTEM = "system";
    public static final String FA = "fa";
    public static final String EN = "en";

    private L10n() {}

    /** Pure resolution logic (unit-tested). */
    public static String resolve(String pref, String systemLanguage) {
        if (FA.equals(pref)) return FA;
        if (EN.equals(pref)) return EN;
        // system default (also for null/unknown pref)
        if (systemLanguage != null && systemLanguage.toLowerCase(Locale.ROOT).startsWith(FA)) return FA;
        return EN; // en* and every other locale fall back to English
    }

    public static String systemLanguage() {
        Configuration c = Resources.getSystem().getConfiguration();
        Locale loc;
        if (Build.VERSION.SDK_INT >= 24) {
            LocaleList list = c.getLocales();
            loc = list.isEmpty() ? Locale.getDefault() : list.get(0);
        } else {
            loc = c.locale;
        }
        return loc == null ? EN : loc.getLanguage();
    }

    public static String preference(Context ctx) {
        SharedPreferences sp = ctx.getSharedPreferences("icyng", Context.MODE_PRIVATE);
        try { String v = sp.getString(PREF_KEY, FA); return v == null ? FA : v; }
        catch (ClassCastException e) { return FA; }
    }

    public static void setPreference(Context ctx, String pref) {
        ctx.getSharedPreferences("icyng", Context.MODE_PRIVATE)
                .edit().putString(PREF_KEY, pref).apply();
    }

    /** Effective language code ("fa" or "en") for the stored preference. */
    public static String effective(Context ctx) {
        return resolve(preference(ctx), systemLanguage());
    }

    public static boolean isRtl(Context ctx) {
        return FA.equals(effective(ctx));
    }

    /** Owner: numbers always English digits, even in Persian. */
    public static String digits(Context ctx, String s) { return s; }

    public static String num(Context ctx, long v) {
        return java.text.NumberFormat.getIntegerInstance(Locale.US).format(v);
    }

    public static String bytes(Context ctx, long v) {
        String out;
        if (v < 1024) out = v + " B";
        else if (v < 1024 * 1024) out = String.format(Locale.US, "%.1f KB", v / 1024.0);
        else if (v < 1024L * 1024 * 1024) out = String.format(Locale.US, "%.1f MB", v / 1048576.0);
        else out = String.format(Locale.US, "%.2f GB", v / 1073741824.0);
        return digits(ctx, out);
    }

    public static String speed(Context ctx, long bytesPerSec) {
        return bytes(ctx, bytesPerSec) + "/s";
    }

    public static String duration(Context ctx, long sec) {
        return digits(ctx, String.format(Locale.US, "%02d:%02d:%02d",
                sec / 3600, (sec % 3600) / 60, sec % 60));
    }

    /** Wrap a base context so resources/layout direction follow the choice. */
    public static Context wrap(Context base) {
      try {
        String lang = resolve(preference(base), systemLanguage());
        Locale locale = new Locale(lang);
        Locale.setDefault(locale);
        Configuration config = new Configuration(base.getResources().getConfiguration());
        config.setLocale(locale);
        config.setLayoutDirection(locale);
        return base.createConfigurationContext(config);
      } catch (Throwable e) { return base; }
    }
}
