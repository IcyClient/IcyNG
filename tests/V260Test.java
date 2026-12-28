package com.ali.icyng;
public class V260Test {
    static int passed = 0, failed = 0;
    static void check(String n, boolean c) {
        if (c) { passed++; System.out.println("PASS " + n); }
        else { failed++; System.out.println("FAIL " + n); }
    }
    static Updater.Release rel(String... names) {
        Updater.Release r = new Updater.Release();
        for (String n : names) {
            Updater.Asset a = new Updater.Asset();
            a.name = n; a.url = "https://github.com/x/" + n;
            r.assets.add(a);
        }
        return r;
    }
    public static void main(String[] a) {
        check("installed-arm64", "arm64-v8a".equals(
            Updater.installedVariant("/data/app/x/lib/arm64")));
        check("installed-arm64-full", "arm64-v8a".equals(
            Updater.installedVariant("/data/app/x/lib/arm64-v8a")));
        check("installed-arm", "armeabi-v7a".equals(
            Updater.installedVariant("/data/app/x/lib/arm")));
        check("installed-x86", "x86".equals(
            Updater.installedVariant("/data/app/x/lib/x86")));
        check("installed-unknown", "".equals(
            Updater.installedVariant("/data/app/x/lib")));
        Updater.Release r = rel("IcyNG-v2.60-x86.apk",
            "IcyNG-v2.60-arm64-v8a.apk", "IcyNG-v2.60.apk",
            "IcyNG-v2.60-arm64-v8a.apk.sig", "public-key.asc");
        check("same-variant-arm64", "IcyNG-v2.60-arm64-v8a.apk".equals(
            Updater.selectAssetForInstalled(r, "arm64-v8a",
                new String[]{"arm64-v8a", "armeabi-v7a"}).name));
        check("device-abi-x86-not-x64", "IcyNG-v2.60-x86.apk".equals(
            Updater.selectAssetForInstalled(r, "",
                new String[]{"x86"}).name));
        check("universal-versioned-name", "IcyNG-v2.60.apk".equals(
            Updater.selectAssetForInstalled(r, "",
                new String[]{"mips"}).name));
        Updater.Release onlyUniversal = rel("IcyNG-v2.60.apk");
        check("only-universal", "IcyNG-v2.60.apk".equals(
            Updater.selectAssetForInstalled(onlyUniversal, "arm64-v8a",
                new String[]{"arm64-v8a"}).name));
        System.out.println("V260Test " + passed + " passed, " + failed + " failed");
        if (failed > 0) System.exit(1);
    }
}
