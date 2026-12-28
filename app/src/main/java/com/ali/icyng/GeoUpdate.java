package com.ali.icyng;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;

/**
 * Simple geo data update (geoip/geosite pair): download with SHA-256
 * verification against the publisher checksum, atomic replace, and
 * rollback to the bundled copy. This is the only in-place data update;
 * native cores update with the app itself.
 */
public final class GeoUpdate {
    private GeoUpdate() {}

    // ------------------------------------------------------------ geo data

    public static final String GEOIP_URL =
            "https://github.com/v2fly/geoip/releases/latest/download/geoip.dat";
    public static final String GEOIP_SHA_URL = GEOIP_URL + ".sha256sum";
    public static final String GEOSITE_URL =
            "https://github.com/v2fly/domain-list-community/releases/latest/download/dlc.dat";
    public static final String GEOSITE_SHA_URL = GEOSITE_URL + ".sha256sum";

    /** Geo file sources (PattNG list). Default: Iran rules. */
    public static class Source {
        public final String id, label, base;
        Source(String id, String label, String base) {
            this.id = id; this.label = label; this.base = base;
        }
        public String url(String file) { return base + file; }
    }
    public static final Source[] SOURCES = {
        new Source("iran", "FDeghy/Iran-v2ray-rules",
            "https://github.com/FDeghy/Iran-v2ray-rules/releases/latest/download/"),
        new Source("loyalsoldier", "Loyalsoldier/v2ray-rules-dat",
            "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/"),
        new Source("russia", "runetfreedom/russia-v2ray-rules-dat",
            "https://github.com/runetfreedom/russia-v2ray-rules-dat/releases/latest/download/"),
    };
    public static final String[] GEO_FILES = {
        "geosite.dat", "geoip.dat", "geoip-only-cn-private.dat",
        "psiphon_servers.dat"};
    public static Source sourceById(String id) {
        for (Source src : SOURCES) if (src.id.equals(id)) return src;
        return SOURCES[0];
    }

    /** Download geoip+geosite (+cn-private when published) from the
     *  chosen source over HTTPS, verify published SHA-256 when the
     *  source provides one, install atomically. Returns files done. */
    public static int updateFromSource(File dir, Source src,
                                       Updater.Progress progress)
            throws Exception {
        // Stage + verify EVERY file before installing any: a later
        // checksum failure must not leave a half-updated set, and a
        // failed verification is an error, never silent success.
        String[] names = {"geoip.dat", "geosite.dat",
                "geoip-only-cn-private.dat"};
        java.util.List<String> staged = new java.util.ArrayList<>();
        java.util.Map<String, String> shas = new java.util.HashMap<>();
        try {
            for (String name : names) {
                File dl = new File(dir, name + ".download");
                Updater.Asset a = new Updater.Asset();
                a.name = name; a.url = src.url(name);
                try {
                    Updater.download(a, dl, progress, 64L * 1024 * 1024);
                } catch (Exception e) {
                    if (name.equals("geoip-only-cn-private.dat")) continue;
                    throw e;
                }
                if (dl.length() < 10240) {
                    if (name.equals("geoip-only-cn-private.dat")) continue;
                    throw new Exception("geo file too small: " + name);
                }
                String sha = publishedSha(src.url(name) + ".sha256sum", name);
                if (!Updater.verifySha256(dl, sha)) {
                    throw new Exception("geo checksum mismatch: " + name);
                }
                staged.add(name);
                shas.put(name, sha);
            }
            // Transactional set install (v2.56): sequential
            // install left a half-updated set when a later file
            // failed mid-install.
            java.util.List<File> dls = new java.util.ArrayList<>();
            java.util.List<String> shaList =
                    new java.util.ArrayList<>();
            for (String name : staged) {
                dls.add(new File(dir, name + ".download"));
                shaList.add(shas.get(name));
            }
            if (!installGeoSet(dir, staged, dls, shaList)) {
                throw new Exception("geo install failed");
            }
            return staged.size();
        } finally {
            for (String name : names) {
                new File(dir, name + ".download").delete();
            }
        }
    }

    static String markerName(String name) { return name + ".updated"; }
    static String backupName(String name) { return name + ".bundled.bak"; }

    /**
     * Atomically install a verified geo file: verify hash, back up the
     * current (bundled) copy once, rename tmp over target, write marker
     * so asset extraction never overwrites the update.
     */
    public static boolean installGeo(File dir, String name, File downloaded,
                                     String expectedSha256) throws Exception {
        if (!Updater.verifySha256(downloaded, expectedSha256)) return false;
        File target = new File(dir, name);
        File backup = new File(dir, backupName(name));
        if (target.isFile() && !backup.exists()) {
            // Atomic backup (v2.56): a partial copy left a
            // corrupt .bundled.bak that rollback then installed.
            File bakTmp = new File(dir, backupName(name) + ".tmp");
            copy(target, bakTmp);
            if (!bakTmp.renameTo(backup)) {
                bakTmp.delete();
                throw new Exception("geo backup failed: " + name);
            }
        }
        File tmp = new File(dir, name + ".tmp");
        copy(downloaded, tmp);
        // No copy-over fallback (v2.56): truncating the target
        // in place left a corrupt file on crash; same-dir
        // rename is atomic and must succeed or fail honestly.
        if (!tmp.renameTo(target)) {
            tmp.delete();
            throw new Exception("geo rename failed: " + name);
        }
        syncDir(dir);
        File markerTmp = new File(dir, markerName(name) + ".tmp");
        try (FileOutputStream out = new FileOutputStream(markerTmp)) {
            out.write(expectedSha256.getBytes("UTF-8"));
            out.getFD().sync();
        }
        if (!markerTmp.renameTo(new File(dir, markerName(name)))) {
            markerTmp.delete();
            throw new Exception("geo marker failed: " + name);
        }
        syncDir(dir);
        return true;
    }

    /** Roll back to the bundled geo copy; false when no backup exists. */
    public static boolean rollbackGeo(File dir, String name) throws Exception {
        File backup = new File(dir, backupName(name));
        if (!backup.exists()) return false;
        File target = new File(dir, name);
        File tmp = new File(dir, name + ".tmp");
        copy(backup, tmp);
        if (!tmp.renameTo(target)) {
            tmp.delete();
            throw new Exception("geo rollback rename failed: "
                    + name);
        }
        syncDir(dir);
        new File(dir, markerName(name)).delete();
        return true;
    }

    /**
     * Install geoip+geosite as a transactional pair: BOTH hashes are
     * verified before anything changes; if the second install fails the
     * first file is restored from its pre-update snapshot, so the pair
     * is never left half-updated (UPDATE-SPEC class D).
     */
    public static boolean installGeoPair(File dir, File geoipDl, String geoipSha,
                                         File geositeDl, String geositeSha)
            throws Exception {
        // Both files snapshotted (v2.56): the old pair code only
        // snapshotted geoip, so a geosite marker-write failure
        // left geosite new + geoip old.
        return installGeoSet(dir,
                java.util.Arrays.asList("geoip.dat", "geosite.dat"),
                java.util.Arrays.asList(geoipDl, geositeDl),
                java.util.Arrays.asList(geoipSha, geositeSha));
    }

    /**
     * Install a whole geo set transactionally (v2.56): every hash
     * is verified before anything changes; every target+marker is
     * snapshotted; if any install fails, ALL files are restored
     * to their pre-update state. Returns false (nothing changed)
     * on hash mismatch; throws after restoring on install error.
     */
    public static boolean installGeoSet(File dir,
            java.util.List<String> names,
            java.util.List<File> downloads,
            java.util.List<String> shas) throws Exception {
        if (names == null || downloads == null || shas == null
                || names.size() != downloads.size()
                || names.size() != shas.size()
                || names.isEmpty()) return false;
        for (int i = 0; i < names.size(); i++) {
            if (!Updater.verifySha256(downloads.get(i),
                    shas.get(i))) return false;
        }
        java.util.List<File> snapshots =
                new java.util.ArrayList<>();
        java.util.List<Boolean> had =
                new java.util.ArrayList<>();
        java.util.List<String> markers =
                new java.util.ArrayList<>();
        try {
            for (String name : names) {
                File target = new File(dir, name);
                File snapshot = new File(dir, name + ".setbak");
                boolean exists = target.isFile();
                if (exists) copy(target, snapshot);
                snapshots.add(snapshot);
                had.add(exists);
                markers.add(readMarker(dir, name));
            }
            for (int i = 0; i < names.size(); i++) {
                if (!installGeo(dir, names.get(i),
                        downloads.get(i), shas.get(i))) {
                    restoreGeoSet(dir, names, snapshots, had,
                            markers);
                    return false;
                }
            }
            return true;
        } catch (Exception e) {
            try {
                restoreGeoSet(dir, names, snapshots, had, markers);
            } catch (Exception restoreFailed) {
                e.addSuppressed(restoreFailed);
            }
            throw e;
        } finally {
            for (File snapshot : snapshots) snapshot.delete();
        }
    }

    private static void restoreGeoSet(File dir,
            java.util.List<String> names,
            java.util.List<File> snapshots,
            java.util.List<Boolean> had,
            java.util.List<String> markers) throws Exception {
        Exception first = null;
        for (int i = 0; i < names.size(); i++) {
            try {
                restorePairFile(dir, names.get(i),
                        snapshots.get(i), had.get(i),
                        markers.get(i));
            } catch (Exception e) {
                if (first == null) first = e;
            }
        }
        if (first != null) throw first;
    }

    private static String readMarker(File dir, String name) {
        File m = new File(dir, markerName(name));
        if (!m.exists()) return null;
        try {
            byte[] buf = new byte[(int) Math.min(m.length(), 256)];
            try (InputStream in = new FileInputStream(m)) {
                int n = in.read(buf);
                return n > 0 ? new String(buf, 0, n, "UTF-8") : "";
            }
        } catch (Exception e) { return null; }
    }

    private static void restorePairFile(File dir, String name, File snapshot,
                                        boolean hadTarget, String oldMarker)
            throws Exception {
        File target = new File(dir, name);
        if (hadTarget && snapshot.exists()) {
            File tmp = new File(dir, name + ".tmp");
            copy(snapshot, tmp);
            if (!tmp.renameTo(target)) {
                tmp.delete();
                throw new Exception("geo restore rename failed: "
                        + name);
            }
            syncDir(dir);
        } else if (!hadTarget) {
            target.delete();
        }
        File marker = new File(dir, markerName(name));
        if (oldMarker == null) marker.delete();
        else try (FileOutputStream out = new FileOutputStream(marker)) {
            out.write(oldMarker.getBytes("UTF-8"));
        }
    }

    /** Roll back BOTH geo files; true when at least one was restored. */
    public static boolean rollbackGeoPair(File dir) throws Exception {
        boolean a = rollbackGeo(dir, "geoip.dat");
        boolean b = rollbackGeo(dir, "geosite.dat");
        return a || b;
    }

    /** Short status: "updated <hash8>" per file, or "" when bundled. */
    public static String geoMarkerShort(File dir, String name) {
        String m = readMarker(dir, name);
        if (m == null || m.isEmpty()) return "";
        return m.length() > 8 ? m.substring(0, 8) : m;
    }

    /**
     * Download BOTH geo files to staging, verify BOTH published hashes,
     * then install as a transactional pair. Nothing is installed when
     * either download/hash fails.
     */
    public static boolean updateGeoPair(File dir, Updater.Progress progress)
            throws Exception {
        String geoipSha = publishedSha(GEOIP_SHA_URL, "geoip.dat");
        String geositeSha = publishedSha(GEOSITE_SHA_URL, "geosite.dat");
        File geoipDl = new File(dir, "geoip.dat.download");
        File geositeDl = new File(dir, "geosite.dat.download");
        try {
            Updater.Asset a1 = new Updater.Asset();
            a1.name = "geoip.dat"; a1.url = GEOIP_URL;
            Updater.download(a1, geoipDl, progress);
            Updater.Asset a2 = new Updater.Asset();
            a2.name = "geosite.dat"; a2.url = GEOSITE_URL;
            Updater.download(a2, geositeDl, progress);
            return installGeoPair(dir, geoipDl, geoipSha, geositeDl, geositeSha);
        } finally {
            geoipDl.delete();
            geositeDl.delete();
        }
    }

    static String publishedSha(String shaUrl, String name) throws Exception {
        String sums = fetchText(shaUrl, 15000);
        for (String line : sums.split("\\n")) {
            String[] parts = line.trim().split("\\s+");
            if (parts.length >= 2 && parts[0].matches("[0-9a-fA-F]{64}")
                    && parts[parts.length - 1].replace("*", "")
                            .endsWith(name)) {
                return parts[0];
            }
            if (parts.length == 1 && parts[0].matches("[0-9a-fA-F]{64}")) {
                return parts[0]; // single-file .sha256sum
            }
        }
        throw new Exception("no SHA-256 published for " + name);
    }

    public static boolean isGeoUpdated(File dir, String name) {
        // Marker must match the file hash (v2.56): existence
        // alone trusted a half-installed/corrupt update.
        String marker = readMarker(dir, name);
        if (marker == null || marker.trim().isEmpty()) return false;
        File target = new File(dir, name);
        if (!target.isFile()) return false;
        try {
            return Updater.verifySha256(target, marker.trim());
        } catch (Exception e) {
            return false;
        }
    }

    static void copy(File from, File to) throws Exception {
        try (InputStream in = new FileInputStream(from);
             FileOutputStream out = new FileOutputStream(to)) {
            byte[] buf = new byte[65536];
            int n;
            while ((n = in.read(buf)) >= 0) out.write(buf, 0, n);
            out.getFD().sync();
        }
    }

    /** Best-effort directory fsync so renames survive a crash. */
    static void syncDir(File dir) {
        try {
            java.io.FileInputStream fis =
                    new java.io.FileInputStream(dir);
            try { fis.getFD().sync(); } finally { fis.close(); }
        } catch (Exception ignored) {}
    }

    /** Crash recovery (v2.56): a leftover .setbak means an
     *  install died mid-set; restore the complete old set.
     *  Called before geo assets are used. */
    public static void recoverGeoSet(File dir) {
        for (String name : GEO_FILES) {
            File snapshot = new File(dir, name + ".setbak");
            if (!snapshot.isFile()) continue;
            try {
                File tmp = new File(dir, name + ".tmp");
                copy(snapshot, tmp);
                if (tmp.renameTo(new File(dir, name))) {
                    snapshot.delete();
                    syncDir(dir);
                } else {
                    tmp.delete();
                }
            } catch (Exception ignored) {}
        }
    }

    /** Download a geo file + its .sha256sum and install verified. */
    public static boolean updateGeo(File dir, String name, String url,
                                    String shaUrl, Updater.Progress progress)
            throws Exception {
        String expected = publishedSha(shaUrl, name);
        Updater.Asset asset = new Updater.Asset();
        asset.name = name;
        asset.url = url;
        File downloaded = new File(dir, name + ".download");
        try {
            Updater.download(asset, downloaded, progress);
            return installGeo(dir, name, downloaded, expected);
        } finally {
            downloaded.delete();
        }
    }

    static String fetchText(String url, int timeoutMs) throws Exception {
        String cur = url;
        for (int hop = 0; hop <= 5; hop++) {
            Updater.githubRedirect(cur, 200, null);
            Health.SocksHttpResponse r = Updater.fetchMaybeSocks(
                    cur, null, timeoutMs, 65536);
            String next = Updater.githubRedirect(cur, r.status,
                    r.header("location"));
            if (next != null) { cur = next; continue; }
            if (r.status != 200) {
                throw new Exception("HTTP " + r.status);
            }
            if (r.body.length >= 65536) {
                throw new Exception("checksum too large");
            }
            return new String(r.body, "UTF-8");
        }
        throw new Exception("too many redirects");
    }
}
