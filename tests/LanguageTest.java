package com.ali.icyng;

import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.HashMap;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Language tests: locale resolution + fa/en string completeness. */
public class LanguageTest {
    static int passed = 0, failed = 0;
    static void check(String name, boolean cond) {
        if (cond) { passed++; System.out.println("PASS " + name); }
        else { failed++; System.out.println("FAIL " + name); }
    }

    static Map<String, String> parseStrings(String path) throws Exception {
        String xml = new String(Files.readAllBytes(Paths.get(path)), "UTF-8");
        Map<String, String> out = new HashMap<>();
        Matcher m = Pattern.compile("<string name=\"([^\"]+)\">(.*?)</string>", Pattern.DOTALL).matcher(xml);
        while (m.find()) out.put(m.group(1), m.group(2));
        return out;
    }

    static String specifiers(String s) {
        Matcher m = Pattern.compile("%\\d+\\$[sd]").matcher(s);
        StringBuilder sb = new StringBuilder();
        while (m.find()) sb.append(m.group()).append(' ');
        return sb.toString();
    }

    public static void main(String[] args) throws Exception {
        // System-default detection
        check("system fa -> fa", "fa".equals(L10n.resolve("system", "fa")));
        check("system fa-IR -> fa", "fa".equals(L10n.resolve("system", "fa-IR")));
        check("system en -> en", "en".equals(L10n.resolve("system", "en")));
        check("system en-US -> en", "en".equals(L10n.resolve("system", "en-US")));
        check("system de -> en fallback", "en".equals(L10n.resolve("system", "de")));
        check("system ar -> en fallback", "en".equals(L10n.resolve("system", "ar")));
        check("system null -> en", "en".equals(L10n.resolve("system", null)));
        // User override wins over phone language
        check("override fa on en phone", "fa".equals(L10n.resolve("fa", "en")));
        check("override en on fa phone", "en".equals(L10n.resolve("en", "fa")));
        check("unknown pref -> system", "fa".equals(L10n.resolve("xx", "fa")));
        check("null pref -> system", "en".equals(L10n.resolve(null, "fr")));

        // String completeness fa == en, same format specifiers
        Map<String, String> en = parseStrings(args[0]);
        Map<String, String> fa = parseStrings(args[1]);
        check("en strings present (" + en.size() + ")", en.size() >= 80);
        check("fa keys == en keys", en.keySet().equals(fa.keySet()));
        boolean specsOk = true, nonEmpty = true;
        for (String k : en.keySet()) {
            if (!specifiers(en.get(k)).equals(specifiers(fa.getOrDefault(k, "")))) {
                specsOk = false; System.out.println("  spec mismatch: " + k);
            }
            if (en.get(k).trim().isEmpty() || fa.getOrDefault(k, "").trim().isEmpty()) nonEmpty = false;
        }
        check("format specifiers match fa/en", specsOk);
        check("no empty strings", nonEmpty);
        // widget + notification + language keys exist in both
        for (String k : new String[]{"widget_name", "widget_desc", "widget_connect",
                "widget_disconnect", "notif_stop", "notif_restart",
                "lang_system", "lang_fa", "lang_en", "language_title"}) {
            check("key both: " + k, en.containsKey(k) && fa.containsKey(k));
        }
        System.out.println("RESULT passed=" + passed + " failed=" + failed
                + " enKeys=" + en.size() + " faKeys=" + fa.size());
        if (failed > 0) System.exit(1);
    }
}
