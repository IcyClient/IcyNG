package com.ali.icyng;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.URL;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Simple update check (original code): GitHub Releases of a
 * user-configured repo (owner/name). Default repo is EMPTY = check
 * disabled honestly until a repo is set; never a fake "up to date".
 * The app only reports a newer release and opens its page in the
 * browser after user confirmation; it never downloads or installs
 * APKs itself. SHA-256 helpers serve the geo data update.
 */
public final class Updater {
    private Updater() {}

    public static class Release {
        public String tag = "";
        public String name = "";
        public String notes = "";
        public boolean prerelease = false;
        public boolean draft = false;
        public String publishedAt = "";
        public final List<Asset> assets = new ArrayList<>();
    }

    public static class Asset {
        public String name = "";
        public String url = "";
        public long size = 0;
        public String digest = ""; // "sha256:<hex>" when GitHub provides it
    }

    public interface Progress {
        void onProgress(long done, long total);
        boolean isCancelled();
    }

    /** Compare dotted versions ("v2.1.0" > "2.0"); >0 when a newer. */
    public static int compareVersions(String a, String b) {
        int[] va = parseVersion(a), vb = parseVersion(b);
        for (int i = 0; i < Math.max(va.length, vb.length); i++) {
            int x = i < va.length ? va[i] : 0;
            int y = i < vb.length ? vb[i] : 0;
            if (x != y) return Integer.compare(x, y);
        }
        boolean aPre = a != null && a.contains("-");
        boolean bPre = b != null && b.contains("-");
        if (aPre != bPre) return aPre ? -1 : 1; // release > prerelease
        return 0;
    }

    static int[] parseVersion(String v) {
        if (v == null) return new int[0];
        String t = v.trim().toLowerCase(Locale.ROOT);
        if (t.startsWith("v")) t = t.substring(1);
        int dash = t.indexOf('-');
        if (dash >= 0) t = t.substring(0, dash);
        String[] parts = t.split("\\.");
        int[] out = new int[parts.length];
        for (int i = 0; i < parts.length; i++) {
            out[i] = Math.max(0, Profile.parseInt(parts[i].replaceAll("[^0-9]", "")));
        }
        return out;
    }

    /** Scheduled in-app check: due when never checked or the
     *  user-chosen interval (hours, clamped 1..720) has elapsed.
     *  Interval 0 = manual only. */
    public static boolean isDue(long lastCheckMs, long nowMs,
            long intervalHours) {
        if (intervalHours <= 0) return false;
        long hours = Math.max(1, Math.min(720, intervalHours));
        if (lastCheckMs <= 0) return true;
        return nowMs - lastCheckMs >= hours * 3600_000L;
    }

    public static boolean isValidRepo(String repo) {
        if (repo == null) return false;
        String r = repo.trim();
        if (!r.matches("[A-Za-z0-9_-]+/[A-Za-z0-9_.-]+")) return false;
        String name = r.substring(r.indexOf('/') + 1);
        return !name.startsWith(".") && !name.contains("..");
    }

    /** Parse GitHub /releases/latest JSON (pure, unit-tested). */
    @SuppressWarnings("unchecked")
    public static Release parseRelease(String json) {
        Release r = new Release();
        Map<String, Object> root = MiniJson.parseObject(json);
        r.tag = str(root.get("tag_name"));
        r.name = str(root.get("name"));
        r.notes = str(root.get("body"));
        r.prerelease = Boolean.TRUE.equals(root.get("prerelease"));
        r.draft = Boolean.TRUE.equals(root.get("draft"));
        r.publishedAt = str(root.get("published_at"));
        Object assets = root.get("assets");
        if (assets instanceof List) {
            for (Object o : (List<Object>) assets) {
                if (!(o instanceof Map)) continue;
                Map<String, Object> m = (Map<String, Object>) o;
                Asset a = new Asset();
                a.name = str(m.get("name"));
                a.url = str(m.get("browser_download_url"));
                Object size = m.get("size");
                a.size = size instanceof Number ? ((Number) size).longValue() : 0;
                a.digest = str(m.get("digest"));
                r.assets.add(a);
            }
        }
        return r;
    }

    private static String str(Object o) { return o == null ? "" : String.valueOf(o); }

    
    
    
    /**
     * Pick the APK asset for this device ABI: exact ABI asset first
     * (arm64-v8a), then universal, then any .apk. Null when none.
     */
    public static Asset selectAsset(Release r, String abi) {
        Asset universal = null, plain = null;
        for (Asset a : r.assets) {
            String n = a.name.toLowerCase(Locale.ROOT);
            if (!n.endsWith(".apk")) continue;
            if (abi != null && n.contains(abi.toLowerCase(Locale.ROOT))) return a;
            if (n.contains("universal")) universal = a;
            // A plain IcyNG.apk (no ABI marker) is our universal build.
            if (n.equals("icyng.apk")) plain = a;
        }
        return universal != null ? universal : plain;
    }

    /** Expected SHA-256 hex from asset digest or SHA256SUMS content. */
    public static String expectedSha256(Asset a, String sha256Sums) {
        if (a.digest != null && a.digest.toLowerCase(Locale.ROOT).startsWith("sha256:")) {
            return a.digest.substring(7).trim().toLowerCase(Locale.ROOT);
        }
        if (sha256Sums != null) {
            for (String line : sha256Sums.split("\\R")) {
                String[] parts = line.trim().split("\\s+");
                if (parts.length >= 2 && parts[1].replace("*", "").equals(a.name)
                        && parts[0].matches("[0-9a-fA-F]{64}")) {
                    return parts[0].toLowerCase(Locale.ROOT);
                }
            }
        }
        return "";
    }

    public static String sha256Hex(File f) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        try (InputStream in = new FileInputStream(f)) {
            byte[] buf = new byte[65536];
            int n;
            while ((n = in.read(buf)) >= 0) md.update(buf, 0, n);
        }
        StringBuilder sb = new StringBuilder();
        for (byte b : md.digest()) sb.append(String.format("%02x", b & 0xff));
        return sb.toString();
    }

    public static boolean verifySha256(File f, String expectedHex) throws Exception {
        if (expectedHex == null || expectedHex.isEmpty()) return false;
        return sha256Hex(f).equalsIgnoreCase(expectedHex.trim());
    }

    /** Own package bypasses TUN: ride the live session SOCKS
     *  when connected so update/geo fetches do not leak the
     *  real IP/DNS mid-session (audit v2.33). */
    /** Set by IcyVpnService while CONNECTED (0 = direct).
     *  Kept here so this class stays pure-JVM testable. */
    public static volatile int sessionSocksPort = 0;
    /** True while a VPN session is Connecting/Reconnecting: own
     *  package bypasses TUN, so a direct fetch would leak the
     *  real IP/DNS before the tunnel is proven (audit v2.38). */
    public static volatile boolean fetchBlockedConnecting = false;
    /** Pure fetch-gate decision (audit v2.39): while Connecting,
     *  fetch must defer; connected uses SOCKS; idle goes direct. */
    public static String fetchDecision(boolean connecting,
                                       int socksPort) {
        if (connecting) return "defer";
        return socksPort > 0 ? "socks" : "direct";
    }
    static HttpURLConnection openMaybeProxy(URL url) throws Exception {
        int port = sessionSocksPort;
        if (fetchBlockedConnecting)
            throw new Exception("fetch deferred while connecting");
        if (port > 0) {
            return (HttpURLConnection) url.openConnection(new Proxy(
                    Proxy.Type.SOCKS, new InetSocketAddress(
                            "127.0.0.1", port)));
        }
        return (HttpURLConnection) url.openConnection();
    }

    /** Fetch latest release; throws with a readable message on failure. */
    public static Release fetchLatest(String repo, int timeoutMs) throws Exception {
        if (!isValidRepo(repo)) throw new IllegalArgumentException("update repo not set");
        String url = "https://api.github.com/repos/" + repo.trim() + "/releases/latest";
        HttpURLConnection c = openMaybeProxy(new URL(url));
        c.setConnectTimeout(timeoutMs);
        c.setReadTimeout(timeoutMs);
        c.setRequestProperty("Accept", "application/vnd.github+json");
        c.setRequestProperty("User-Agent", "IcyNG-Updater");
        int code = c.getResponseCode();
        if (code != 200) throw new Exception("GitHub HTTP " + code);
        try (InputStream in = c.getInputStream()) {
            java.io.ByteArrayOutputStream buf = new java.io.ByteArrayOutputStream();
            byte[] chunk = new byte[16384];
            int n;
            while ((n = in.read(chunk)) >= 0) {
                buf.write(chunk, 0, n);
                if (buf.size() > 2 * 1024 * 1024) throw new Exception("release JSON too large");
            }
            return parseRelease(buf.toString("UTF-8"));
        }
    }

    
    /** Only https on GitHub hosts; redirects followed manually to
     *  the same allowlist (release assets redirect to
     *  *.githubusercontent.com). */
    static HttpURLConnection openGithub(String url) throws Exception {
        String cur = url;
        for (int hop = 0; hop <= 5; hop++) {
            URL u = new URL(cur);
            String host = u.getHost() == null ? ""
                    : u.getHost().toLowerCase(java.util.Locale.ROOT);
            boolean ok = "https".equals(u.getProtocol())
                    && (host.equals("github.com")
                        || host.equals("api.github.com")
                        || host.endsWith(".githubusercontent.com"));
            if (!ok) throw new Exception("download host not allowed: " + host);
            HttpURLConnection c = openMaybeProxy(u);
            c.setInstanceFollowRedirects(false);
            c.setConnectTimeout(15000);
            c.setReadTimeout(30000);
            c.setRequestProperty("User-Agent", "IcyNG-Updater");
            int code = c.getResponseCode();
            if (code >= 300 && code < 400) {
                String loc = c.getHeaderField("Location");
                c.disconnect();
                if (loc == null || loc.isEmpty()) {
                    throw new Exception("redirect without location");
                }
                cur = new URL(u, loc).toString();
                continue;
            }
            if (code != 200) throw new Exception("HTTP " + code);
            return c;
        }
        throw new Exception("too many redirects");
    }

    /** Download with progress + cancel; partial file deleted on cancel. */
    public static File download(Asset a, File dest, Progress progress) throws Exception {
        return download(a, dest, progress, 300L * 1024 * 1024);
    }
    public static File download(Asset a, File dest, Progress progress,
                                long maxBytes) throws Exception {
        HttpURLConnection c = openGithub(a.url);
        long total = c.getContentLengthLong();
        long done = 0;
        try (InputStream in = c.getInputStream();
             FileOutputStream out = new FileOutputStream(dest)) {
            byte[] buf = new byte[65536];
            int n;
            while ((n = in.read(buf)) >= 0) {
                if (progress != null && progress.isCancelled()) {
                    out.close();
                    dest.delete();
                    throw new Exception("cancelled");
                }
                out.write(buf, 0, n);
                done += n;
                if (done > maxBytes) {
                    out.close(); dest.delete();
                    throw new Exception("download too large");
                }
                if (progress != null) progress.onProgress(done, total);
            }
        }
        return dest;
    }
}
