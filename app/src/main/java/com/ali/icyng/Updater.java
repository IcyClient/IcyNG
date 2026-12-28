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
 * Simple update check (original code): GitHub Releases of the
 * project repo (owner/name, user-editable). The check button does
 * a real fetch; never a fake "up to date".
 * The app downloads the chosen asset itself, verifies SHA-256
 * (release digest / SHA256SUMS) and that the APK signer matches
 * the installed app (audit v2.62), then hands the verified file
 * to the system installer. It never installs silently.
 */
public final class Updater {
    private Updater() {}

    /** Fixed internal update repo (owner 2026-12-28): no repo
     *  field in the UI, never user-editable. */
    public static final String DEFAULT_REPO = "fittxni/IcyNG";

    /** Web (not API) latest-release URL: the unauthenticated
     *  api.github.com endpoint rate-limits with HTTP 403
     *  (owner screenshot); github.com redirects to the tag. */
    public static String latestUrl() {
        return "https://github.com/" + DEFAULT_REPO
                + "/releases/latest";
    }

    public static String atomUrl() {
        return "https://github.com/" + DEFAULT_REPO
                + "/releases.atom";
    }

    public static String expandedAssetsUrl(String tag) {
        return "https://github.com/" + DEFAULT_REPO
                + "/releases/expanded_assets/" + tag;
    }

    /** Tag from a /releases/latest redirect Location, or "". */
    public static String tagFromLocation(String location) {
        if (location == null) return "";
        String marker = "/releases/tag/";
        int i = location.indexOf(marker);
        if (i < 0) return "";
        String tag = location.substring(i + marker.length());
        int cut = tag.length();
        for (char c : new char[]{'/', '?', '#'}) {
            int j = tag.indexOf(c);
            if (j >= 0 && j < cut) cut = j;
        }
        tag = tag.substring(0, cut).trim();
        try {
            tag = java.net.URLDecoder.decode(tag, "UTF-8");
        } catch (Exception ignored) {}
        return tag.matches("[A-Za-z0-9._+-]+") ? tag : "";
    }

    /** Highest-version tag from releases.atom (includes
     *  pre-releases). Feed order is by updated time, so an
     *  edited old release must not shadow a newer version
     *  (audit v2.56). */
    public static String tagFromAtom(String xml) {
        return tagFromAtom(xml, true);
    }

    /** Highest VERSION tag (owner: GitHub update order must
     *  follow version order, not publish/edit time). Stable
     *  mode skips pre-release tags (containing '-'). */
    public static String tagFromAtom(String xml,
                                     boolean includePrerelease) {
        if (xml == null) return "";
        java.util.regex.Matcher m = java.util.regex.Pattern
                .compile("/releases/tag/([A-Za-z0-9._+-]+)")
                .matcher(xml);
        String best = "";
        while (m.find()) {
            String t = m.group(1);
            if (!includePrerelease && t.contains("-")) continue;
            if (best.isEmpty()
                    || compareVersions(t, best) > 0) best = t;
        }
        return best;
    }

    /** Assets from the expanded_assets HTML fragment. */
    public static List<Asset> parseExpandedAssets(String html,
            String tag) {
        List<Asset> out = new ArrayList<>();
        if (html == null) return out;
        java.util.regex.Matcher m = java.util.regex.Pattern
                .compile("href=\"(/" + DEFAULT_REPO
                        + "/releases/download/[^\"]+)\"")
                .matcher(html);
        java.util.LinkedHashSet<String> seen =
                new java.util.LinkedHashSet<>();
        while (m.find()) {
            String path = m.group(1);
            // Only this tag's assets: a fragment mentioning
            // another release must not offer its APK.
            if (tag != null && !tag.isEmpty() && !path.contains(
                    "/releases/download/" + tag + "/")) continue;
            if (!seen.add(path)) continue;
            Asset a = new Asset();
            a.url = "https://github.com" + path;
            String name = path.substring(path.lastIndexOf('/') + 1);
            try {
                name = java.net.URLDecoder.decode(name, "UTF-8");
            } catch (Exception ignored) {}
            a.name = name;
            out.add(a);
        }
        return out;
    }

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
        if (aPre) {
            // beta2 < beta10, alpha < beta < rc (audit v2.56:
            // equal suffixes hid newer pre-releases).
            return comparePreSuffix(preSuffix(a), preSuffix(b));
        }
        return 0;
    }

    static String preSuffix(String v) {
        if (v == null) return "";
        int d = v.indexOf('-');
        return d < 0 ? "" : v.substring(d + 1)
                .toLowerCase(Locale.ROOT);
    }

    static int comparePreSuffix(String a, String b) {
        String[] pa = a.split("[.-]"), pb = b.split("[.-]");
        for (int i = 0; i < Math.max(pa.length, pb.length); i++) {
            String x = i < pa.length ? pa[i] : "";
            String y = i < pb.length ? pb[i] : "";
            // Split alpha head / numeric tail: beta10 > beta2.
            String xa = x.replaceAll("[0-9]+$", "");
            String ya = y.replaceAll("[0-9]+$", "");
            int c = xa.compareTo(ya);
            if (c != 0) return c < 0 ? -1 : 1;
            int xn = Profile.parseInt(
                    x.substring(xa.length()));
            int yn = Profile.parseInt(
                    y.substring(ya.length()));
            if (xn != yn) return Integer.compare(xn, yn);
        }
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
            if (abi != null && abiToken(n, abi.toLowerCase(Locale.ROOT))) return a;
            if (universal == null && abiToken(n, "universal"))
                universal = a;
            // Plain universal is EXACTLY IcyNG-v<version>.apk
            // (audit v2.62: any no-ABI apk, last-wins, could
            // pick a lite/extra APK). First exact match wins.
            if (plain == null && n.matches(
                    "icyng-v[0-9]+(\\.[0-9]+)*\\.apk"))
                plain = a;
        }
        return universal != null ? universal : plain;
    }

    /** Installed variant from nativeLibraryDir (.../lib/arm64-v8a
     *  or .../lib/arm64). "" = universal/unknown. */
    public static String installedVariant(String nativeLibDir) {
        if (nativeLibDir == null) return "";
        String d = nativeLibDir.toLowerCase(Locale.ROOT);
        if (d.endsWith("arm64-v8a") || d.endsWith("/arm64")) return "arm64-v8a";
        if (d.endsWith("armeabi-v7a") || d.endsWith("/arm")) return "armeabi-v7a";
        if (d.endsWith("x86_64")) return "x86_64";
        if (d.endsWith("/x86")) return "x86";
        return "";
    }

    /** Same variant as installed first (owner v2.60: detect
     *  which version/ABI is installed and update that one),
     *  then device ABIs in order, then universal. */
    public static Asset selectAssetForInstalled(Release r,
            String installedAbi, String[] deviceAbis) {
        if (installedAbi != null && !installedAbi.isEmpty()) {
            Asset a = selectAsset(r, installedAbi);
            // selectAsset falls back to universal; accept only
            // exact installed-ABI hit here.
            if (a != null && abiToken(a.name.toLowerCase(Locale.ROOT),
                    installedAbi.toLowerCase(Locale.ROOT))) return a;
        }
        if (deviceAbis != null) {
            for (String abi : deviceAbis) {
                Asset a = selectAsset(r, abi);
                if (a != null && abiToken(a.name.toLowerCase(Locale.ROOT),
                        abi.toLowerCase(Locale.ROOT))) return a;
            }
        }
        return selectAsset(r, "");
    }

    /** Token match so x86 never matches an x86_64 asset;
     *  mixed separators (-arm64-v8a_) match too (audit v2.62). */
    static boolean abiToken(String name, String abi) {
        if (name == null || abi == null || abi.isEmpty())
            return false;
        return java.util.regex.Pattern.compile(
                "(?<![a-z0-9])" + java.util.regex.Pattern.quote(abi)
                        + "(?![a-z0-9]|_64(?![a-z0-9]))")
                .matcher(name).find();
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

    /** SHA-256 hex of a signing certificate (DER bytes). */
    public static String certSha256Hex(byte[] certDer) throws Exception {
        if (certDer == null || certDer.length == 0) return "";
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        StringBuilder sb = new StringBuilder();
        for (byte b : md.digest(certDer))
            sb.append(String.format("%02x", b & 0xff));
        return sb.toString();
    }

    /** Update may install only over the same signer (owner:
     *  same signature, no uninstall/reinstall). Empty = reject. */
    public static boolean sameSigner(String installedCertHex,
                                     String archiveCertHex) {
        return installedCertHex != null && archiveCertHex != null
                && !installedCertHex.isEmpty()
                && installedCertHex.equalsIgnoreCase(
                        archiveCertHex.trim());
    }

    /** Archive must be this package and strictly newer. */
    public static boolean archiveAcceptable(String ownPackage,
            String archivePackage, long installedVersionCode,
            long archiveVersionCode) {
        return ownPackage != null && ownPackage.equals(archivePackage)
                && archiveVersionCode > installedVersionCode;
    }

    /** Own package bypasses TUN: ride the live session SOCKS
     *  when connected so update/geo fetches do not leak the
     *  real IP/DNS mid-session (audit v2.33). */
    /** Set by IcyVpnService while CONNECTED (0 = direct).
     *  Kept here so this class stays pure-JVM testable. */
    public static volatile int sessionSocksPort = 0;
    /** Ephemeral loopback pair for the session SOCKS (never
     *  logged; cleared with the port on teardown). */
    public static volatile String sessionSocksUser = "";
    public static volatile String sessionSocksPass = "";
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
        if (fetchBlockedConnecting)
            throw new Exception("fetch deferred while connecting");
        if (sessionSocksPort > 0) {
            // Connected: never java.net.Proxy (local DNS +
            // no ephemeral auth). Callers use fetchMaybeSocks.
            throw new Exception("use socks fetch while connected");
        }
        return (HttpURLConnection) url.openConnection();
    }

    /** GET with redirect handling done by caller; connected
     *  state rides the session SOCKS in domain form with the
     *  ephemeral pair, idle state is a plain direct fetch. */
    static Health.SocksHttpResponse fetchMaybeSocks(String url,
            java.util.Map<String,String> headers, int timeoutMs,
            int maxBodyBytes) throws Exception {
        if (fetchBlockedConnecting)
            throw new Exception("fetch deferred while connecting");
        int port = sessionSocksPort;
        if (port > 0) {
            return Health.fetchViaSocks(port, sessionSocksUser,
                    sessionSocksPass, url, headers, timeoutMs,
                    maxBodyBytes);
        }
        HttpURLConnection c = (HttpURLConnection)
                new URL(url).openConnection();
        Runnable cancelFetch = Health.registerDirectFetch(
                () -> { try { c.disconnect(); }
                        catch (Throwable ignored) {} });
        if (fetchBlockedConnecting) {
            Health.unregisterDirectFetch(cancelFetch);
            c.disconnect();
            throw new Exception("fetch deferred while connecting");
        }
        c.setInstanceFollowRedirects(false);
        c.setConnectTimeout(timeoutMs);
        c.setReadTimeout(timeoutMs);
        if (headers != null) {
            for (Map.Entry<String,String> e : headers.entrySet()) {
                c.setRequestProperty(e.getKey(), e.getValue());
            }
        }
        try {
            int code = c.getResponseCode();
            java.util.Map<String,String> rh =
                    new java.util.LinkedHashMap<>();
            for (Map.Entry<String,List<String>> e
                    : c.getHeaderFields().entrySet()) {
                if (e.getKey() != null && e.getValue() != null
                        && !e.getValue().isEmpty()) {
                    rh.put(e.getKey().toLowerCase(Locale.ROOT),
                            e.getValue().get(0));
                }
            }
            java.io.ByteArrayOutputStream buf =
                    new java.io.ByteArrayOutputStream();
            if (code >= 200 && code < 300) {
                try (InputStream in = c.getInputStream()) {
                    byte[] chunk = new byte[16384];
                    int n;
                    while ((n = in.read(chunk)) >= 0) {
                        int room = maxBodyBytes - buf.size();
                        if (room <= 0) break;
                        buf.write(chunk, 0, Math.min(n, room));
                    }
                }
            }
            return new Health.SocksHttpResponse(code, rh,
                    buf.toByteArray());
        } finally {
            Health.unregisterDirectFetch(cancelFetch);
            c.disconnect();
        }
    }

    /** Fetch latest release from the fixed repo via github.com
     *  web endpoints (no api.github.com, so no 403 rate limit).
     *  Pre-release mode reads releases.atom (newest overall);
     *  stable mode follows the /releases/latest redirect tag.
     *  Throws with a readable message on failure; a repo with
     *  no release yet is an honest error, never fake latest. */
    public static Release fetchLatest(boolean includePrerelease,
            int timeoutMs) throws Exception {
        java.util.Map<String,String> headers =
                new java.util.LinkedHashMap<>();
        headers.put("User-Agent", "IcyNG-Updater");
        String tag = "";
        {
            // Version order, not publish order (owner): read the
            // feed and pick the highest version tag in both
            // modes; /releases/latest is by creation date and
            // an older version published later would win.
            Health.SocksHttpResponse r = fetchMaybeSocks(atomUrl(),
                    headers, timeoutMs, 2 * 1024 * 1024);
            if (r.status == 200) {
                tag = tagFromAtom(new String(r.body, "UTF-8"),
                        includePrerelease);
            }
        }
        if (tag.isEmpty() && !includePrerelease) {
            Health.SocksHttpResponse r = fetchMaybeSocks(latestUrl(),
                    headers, timeoutMs, 64 * 1024);
            if (r.status >= 300 && r.status < 400) {
                tag = tagFromLocation(r.header("location"));
            } else if (r.status == 404) {
                throw new Exception("no release published yet");
            } else {
                throw new Exception("GitHub HTTP " + r.status);
            }
        }
        if (tag.isEmpty()) throw new Exception(
                "no release published yet");
        Release rel = new Release();
        rel.tag = tag;
        rel.name = tag;
        rel.prerelease = tag.contains("-");
        Health.SocksHttpResponse assets = fetchMaybeSocks(
                expandedAssetsUrl(tag), headers, timeoutMs,
                2 * 1024 * 1024);
        if (assets.status != 200) throw new Exception(
                "GitHub HTTP " + assets.status);
        rel.assets.addAll(parseExpandedAssets(
                new String(assets.body, "UTF-8"), tag));
        return rel;
    }

    /** Only https on GitHub hosts; redirects followed manually to
     *  the same allowlist (release assets redirect to
     *  *.githubusercontent.com). Connected state streams through
     *  the session SOCKS in domain form; idle is direct. */
    static String githubRedirect(String url, int status,
            String location) throws Exception {
        URL u = new URL(url);
        String host = u.getHost() == null ? ""
                : u.getHost().toLowerCase(Locale.ROOT);
        boolean ok = "https".equals(u.getProtocol())
                && (host.equals("github.com")
                    || host.equals("api.github.com")
                    || host.endsWith(".githubusercontent.com"));
        if (!ok) throw new Exception("download host not allowed: " + host);
        if (status >= 300 && status < 400) {
            if (location == null || location.isEmpty()) {
                throw new Exception("redirect without location");
            }
            return new URL(u, location).toString();
        }
        return null;
    }

    /** Download with progress + cancel; partial file deleted on cancel. */
    public static File download(Asset a, File dest, Progress progress) throws Exception {
        return download(a, dest, progress, 300L * 1024 * 1024);
    }
    public static File download(Asset a, File dest, Progress progress,
                                long maxBytes) throws Exception {
        if (fetchBlockedConnecting)
            throw new Exception("fetch deferred while connecting");
        String cur = a.url;
        for (int hop = 0; hop <= 5; hop++) {
            // Gate rechecked per redirect hop (audit v2.52):
            // connecting between hops left the next hop direct.
            if (fetchBlockedConnecting)
                throw new Exception("fetch deferred while connecting");
            githubRedirect(cur, 200, null); // host allowlist check
            final long[] done = {0};
            final long[] total = {-1};
            final boolean[] tooLarge = {false};
            final boolean[] cancelled = {false};
            File tmp = new File(dest.getAbsolutePath() + ".part");
            Health.SocksHttpResponse head;
            try {
            int port = sessionSocksPort;
            try (FileOutputStream out = new FileOutputStream(tmp)) {
                Health.SocksBodySink sink = (buf, off, len) -> {
                    if (progress != null && progress.isCancelled()) {
                        cancelled[0] = true;
                        return false;
                    }
                    done[0] += len;
                    if (done[0] > maxBytes) {
                        tooLarge[0] = true;
                        return false;
                    }
                    out.write(buf, off, len);
                    if (progress != null) {
                        progress.onProgress(done[0], total[0]);
                    }
                    return true;
                };
                java.util.Map<String,String> headers =
                        new java.util.LinkedHashMap<>();
                headers.put("User-Agent", "IcyNG-Updater");
                if (port > 0) {
                    head = Health.streamViaSocks(port,
                            sessionSocksUser, sessionSocksPass, cur,
                            headers, 120_000, null, sink);
                } else {
                    HttpURLConnection c = (HttpURLConnection)
                            new URL(cur).openConnection();
                    Runnable cancelDl = Health.registerDirectFetch(
                            () -> { try { c.disconnect(); }
                                    catch (Throwable ignored) {} });
                    if (fetchBlockedConnecting) {
                        Health.unregisterDirectFetch(cancelDl);
                        c.disconnect();
                        throw new Exception(
                                "fetch deferred while connecting");
                    }
                    c.setInstanceFollowRedirects(false);
                    c.setConnectTimeout(15000);
                    c.setReadTimeout(30000);
                    c.setRequestProperty("User-Agent",
                            "IcyNG-Updater");
                    try {
                        int code = c.getResponseCode();
                        total[0] = c.getContentLengthLong();
                        java.util.Map<String,String> rh =
                                new java.util.LinkedHashMap<>();
                        String loc = c.getHeaderField("Location");
                        if (loc != null) rh.put("location", loc);
                        if (code >= 200 && code < 300) {
                            try (InputStream in =
                                    c.getInputStream()) {
                                byte[] chunk = new byte[65536];
                                int n;
                                while ((n = in.read(chunk)) >= 0) {
                                    if (!sink.write(chunk, 0, n)) {
                                        break;
                                    }
                                }
                            }
                        }
                        head = new Health.SocksHttpResponse(
                                code, rh, new byte[0]);
                    } finally {
                        Health.unregisterDirectFetch(cancelDl);
                        c.disconnect();
                    }
                }
            }
            } catch (Health.SinkStopped e) {
                tmp.delete();
                throw new Exception(cancelled[0] ? "cancelled"
                        : tooLarge[0] ? "download too large"
                        : "download stopped");
            } catch (Exception e) {
                tmp.delete(); // no .part leak (audit v2.62)
                throw e;
            }
            String next = githubRedirect(cur, head.status,
                    head.header("location"));
            if (next != null) {
                tmp.delete();
                cur = next;
                continue;
            }
            if (cancelled[0]) {
                tmp.delete();
                throw new Exception("cancelled");
            }
            if (tooLarge[0]) {
                tmp.delete();
                throw new Exception("download too large");
            }
            if (head.status != 200) {
                tmp.delete();
                throw new Exception("HTTP " + head.status);
            }
            if (dest.exists()) dest.delete();
            if (!tmp.renameTo(dest)) {
                tmp.delete();
                throw new Exception("download rename failed");
            }
            return dest;
        }
        throw new Exception("too many redirects");
    }
}
