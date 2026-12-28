package com.ali.icyng;

import java.io.File;
import java.io.FileOutputStream;
import java.nio.file.Files;
import java.util.List;

/** Synthetic simple-update + geo pair + quota tests. No network. */
public class UpdateTest {
    static int passed = 0, failed = 0;
    static void check(String name, boolean cond) {
        if (cond) { passed++; System.out.println("PASS " + name); }
        else { failed++; System.out.println("FAIL " + name); }
    }

    static File write(File dir, String name, String content) throws Exception {
        File f = new File(dir, name);
        try (FileOutputStream out = new FileOutputStream(f)) {
            out.write(content.getBytes("UTF-8"));
        }
        return f;
    }
    static String read(File f) throws Exception {
        return new String(Files.readAllBytes(f.toPath()), "UTF-8");
    }

    public static void main(String[] args) throws Exception {
        // --- simple update check: latest release parse + version compare
        Updater.Release rel = Updater.parseRelease(
                "{\"tag_name\":\"v2.8.0\",\"body\":\"notes\",\"assets\":["
                + "{\"name\":\"IcyNG-v2.8-arm64-v8a.apk\","
                + "\"browser_download_url\":\"https://example.com/a.apk\",\"size\":10}]}");
        check("latest release parsed", "v2.8.0".equals(rel.tag)
                && rel.assets.size() == 1);
        check("newer version detected",
                Updater.compareVersions(rel.tag, "2.7") > 0
                && Updater.compareVersions("2.8", rel.tag) == 0);
        check("asset picked by abi",
                Updater.selectAsset(rel, "arm64-v8a") != null);

        // --- subscription quota math
        Subscription sub = new Subscription("https://example.com/sub");
        sub.uploadBytes = 25; sub.downloadBytes = 65; sub.totalBytes = 100;
        check("quota percent", sub.quotaPercent() == 90 && sub.isQuotaLow());
        check("quota remaining", sub.remainingBytes() == 10);
        sub.totalBytes = 0;
        check("quota unlimited unknown", sub.quotaPercent() == -1);
        long now = 1_700_000_000L;
        sub.expireAtSec = now + 3 * 86400;
        check("days left + expiring soon",
                sub.daysLeft(now) == 3 && sub.isExpiringSoon(now) && !sub.isExpired(now));
        sub.expireAtSec = now - 86400;
        check("expired", sub.isExpired(now) && sub.daysLeft(now) < 0);

        // --- geo pair transaction: bad second hash changes nothing
        File dir = Files.createTempDirectory("icyng-geo").toFile();
        write(dir, "geoip.dat", "OLD-GEOIP");
        write(dir, "geosite.dat", "OLD-GEOSITE");
        File dl1 = write(dir, "dl1", "NEW-GEOIP");
        File dl2 = write(dir, "dl2", "NEW-GEOSITE");
        String sha1 = Updater.sha256Hex(dl1);
        String sha2 = Updater.sha256Hex(dl2);
        check("pair bad hash refused",
                !GeoUpdate.installGeoPair(dir, dl1, sha1, dl2,
                        "0000000000000000000000000000000000000000000000000000000000000000"));
        check("pair bad hash untouched",
                "OLD-GEOIP".equals(read(new File(dir, "geoip.dat")))
                && "OLD-GEOSITE".equals(read(new File(dir, "geosite.dat"))));
        check("pair install ok", GeoUpdate.installGeoPair(dir, dl1, sha1, dl2, sha2));
        check("pair installed both",
                "NEW-GEOIP".equals(read(new File(dir, "geoip.dat")))
                && "NEW-GEOSITE".equals(read(new File(dir, "geosite.dat"))));
        check("geo markers present",
                GeoUpdate.isGeoUpdated(dir, "geoip.dat")
                && GeoUpdate.geoMarkerShort(dir, "geoip.dat").length() == 8);
        check("pair rollback ok", GeoUpdate.rollbackGeoPair(dir));
        check("pair rolled back both",
                "OLD-GEOIP".equals(read(new File(dir, "geoip.dat")))
                && "OLD-GEOSITE".equals(read(new File(dir, "geosite.dat")))
                && !GeoUpdate.isGeoUpdated(dir, "geoip.dat"));

        System.out.println("RESULT passed=" + passed + " failed=" + failed);
        if (failed > 0) System.exit(1);
    }
}
