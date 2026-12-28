package com.ali.icyng;

import java.io.BufferedReader;
import java.io.File;
import java.io.InputStreamReader;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Aether child-process engine (Aether v2.5.0, AGPL-3.0, bundled as
 * libaether.so + libpsiphon.so (GPL-3.0) in jniLibs).
 * Runs from nativeLibraryDir, state in filesDir/aether, exposes SOCKS
 * on 127.0.0.1:1819; Xray TUN hops through it (XrayConfig.buildSocksHop).
 * Own package is disallowed from the TUN, so engine traffic never loops.
 * No x86 build exists upstream: available() is false there, honestly.
 */
public final class AetherEngine {
    public static final int SOCKS_PORT = 1819;
    /** Chain shapes serve on their own bind (engine help):
     *  --psiphon -> --psiphon-bind 1821. */
    public static final int PSIPHON_SOCKS_PORT = 1821;

    /** Live session binds (audit v2.49): the engine SOCKS has no
     *  auth flag upstream, so a FIXED loopback port let any app
     *  ride the tunnel. Each engine start now binds fresh random
     *  high ports (--bind / --psiphon-bind); only this process
     *  knows them. 0 = no live session (defaults above). This is
     *  mitigation, not auth: a local port scan could still find
     *  the listener while connected. */
    private static volatile int sessionSocksPort = 0;
    private static volatile int sessionPsiphonPort = 0;
    /** Owner of the static session ports (audit v2.50): a late
     *  stop() from an old scan/connect must not clear a newer
     *  session's ports and drop lookups to the fixed defaults. */
    private static volatile Object sessionOwner = null;
    private int mySocksPort = 0;
    private int myPsiphonPort = 0;
    /** Pure ownership check, JVM-tested. */
    static boolean ownsSession(Object owner, Object self) {
        return owner != null && owner == self;
    }
    public static int sessionSocksPort() { return sessionSocksPort; }
    /** User inbound ports the allocator must never take (set by
     *  the service before engine start). */
    public static volatile java.util.Set<Integer> avoidPorts =
            java.util.Collections.emptySet();
    public static int sessionPsiphonPort() {
        return sessionPsiphonPort;
    }

    /** Pick a free random high port (never the fixed engine /
     *  sing-box / default proxy ports). */
    public static int allocateSessionPort(
            java.util.Set<Integer> avoid) {
        java.security.SecureRandom rnd =
                new java.security.SecureRandom();
        for (int i = 0; i < 64; i++) {
            int port = 40000 + rnd.nextInt(20000);
            if (port == SOCKS_PORT || port == PSIPHON_SOCKS_PORT
                    || port == 1820 || port == 10808
                    || port == 10809 || port == 10810) continue;
            if (avoid != null && avoid.contains(port)) continue;
            if (portFree(port)) return port;
        }
        return 0;
    }

    /** SOCKS port that actually exits through the chosen shape:
     *  the live random session bind when running, else default. */
    public static int socksPortFor(Profile p) {
        String psi = p.paramAny("psiphon", "psiphon_shape")
                .toLowerCase(Locale.ROOT);
        if (psi.equals("chain") || psi.equals("inside")
                || psi.equals("true") || psi.equals("1")) {
            return sessionPsiphonPort > 0
                    ? sessionPsiphonPort : PSIPHON_SOCKS_PORT;
        }
        return sessionSocksPort > 0 ? sessionSocksPort : SOCKS_PORT;
    }

    /** Reverse carrier (Psiphon carries the tunnel) runs MASQUE
     *  over h2. Handshake-through-Psiphon is NOT reverse: it is the
     *  engine --handshake-via <CC> HTTP/3 path, independent of the
     *  Psiphon shape, and the engine refuses it with --h2/reverse. */
    public static boolean reverseCarrier(Profile p) {
        String psi = p.paramAny("psiphon", "psiphon_shape")
                .toLowerCase(Locale.ROOT);
        return psi.equals("reverse");
    }
    public static boolean handshakePsiphon(Profile p) {
        return truthy(p.paramAny("handshake_psiphon", "handshakePsiphon"));
    }
    static boolean overMasque(String proto) {
        return proto.equals("masque") || proto.equals("mim")
                || proto.equals("gool") || proto.isEmpty();
    }
    public static final String VERSION = "2.5.0";
    /** Candidate exit countries tested for lowest ping when the
     *  user leaves Psiphon country on Any (owner). */
    public static final String[] BEST_COUNTRY_CANDIDATES =
            {"DE", "NL", "GB", "FR", "FI"};
    /** Lowest measured ping wins; -1/unmeasured never wins. */
    public static String chooseLowestPingCountry(
            java.util.Map<String, Long> pingByCountry) {
        String best = ""; long bestMs = Long.MAX_VALUE;
        for (java.util.Map.Entry<String, Long> e : pingByCountry.entrySet()) {
            long v = e.getValue() == null ? -1 : e.getValue();
            if (v >= 0 && v < bestMs) { bestMs = v; best = e.getKey(); }
        }
        return best;
    }

    public interface LogSink { void log(String line); }

    private Process process;
    private Thread logThread;
    private volatile boolean running = false;
    private File tacticsFile;
    private volatile long generation = 0;
    private final java.util.ArrayDeque<String> lastLines =
            new java.util.ArrayDeque<>();

    /** Last redacted engine log line, for a clear error message. */
    /** Identity files in the engine state dir. The engine runs
     *  with AETHER_CONFIG=<state>/config, so the base identity is
     *  the extensionless "config" file and derivatives are
     *  "config-*.toml" — archiving/success-checking only "*.toml"
     *  missed the base identity, so a successful registration was
     *  reported failed and rollback was incomplete (audit v2.46:
     *  "WARP key cannot be obtained"). */
    public static boolean isIdentityFile(String name) {
        if (name == null) return false;
        String n = name.trim().toLowerCase(Locale.ROOT);
        return n.equals("config") || n.endsWith(".toml");
    }

    /** Single transport normalization (audit v2.46): the editor's
     *  "transport" wins over imported httpVersion aliases, every
     *  spelling (h3/http3/http/3) is accepted, and stale h2/h3
     *  booleans only apply when no explicit transport is stored.
     *  Returns "h2", "h3" or "" (engine default). */
    public static String transportOf(Profile p) {
        if (p == null) return "";
        String t = p.paramAny("transport", "httpVersion", "http_version")
                .trim().toLowerCase(Locale.ROOT);
        if (t.equals("h2") || t.equals("http2") || t.equals("http/2")) return "h2";
        if (t.equals("h3") || t.equals("http3") || t.equals("http/3")) return "h3";
        if (!t.isEmpty()) return "";
        if (truthy(p.param("h2"))) return "h2";
        if (truthy(p.param("h3"))) return "h3";
        return "";
    }

    // ------------------------------------------------ WARP editor keys
    // The editor's private/public key fields are wired to the engine
    // identity (audit v2.46/v2.47): on engine start, validated keys
    // replace the matching fields of the existing identity file(s)
    // in the state dir (wg_private_key / wg_peer_public_key for
    // WireGuard, key_pem for MASQUE — field names from the pinned
    // engine's PersistedIdentity). No identity is ever fabricated:
    // keys with no registered identity are a clear error, and key
    // material never appears in logs, previews or error text.

    /** "" when both keys are empty or well-formed, else an error
     *  code: warp-private-key / warp-public-key / warp-key-pair.
     *  Accepted: WireGuard X25519 base64 (32 bytes), MASQUE P-256
     *  PKCS#8/SPKI base64, or PEM (EC/PRIVATE/PUBLIC KEY). A WG pair
     *  must actually match (public derived from private). */
    public static String warpKeyError(String priv, String pub) {
        String pr = priv == null ? "" : priv.trim();
        String pu = pub == null ? "" : pub.trim();
        boolean privWg = Profile.validWgKey(pr);
        boolean pubWg = Profile.validWgKey(pu);
        if (!pr.isEmpty() && !privWg && !isMasquePrivateKey(pr)) {
            return "warp-private-key";
        }
        if (!pu.isEmpty() && !pubWg && !isMasquePublicKey(pu)) {
            return "warp-public-key";
        }
        // Mixed WG/MASQUE pair: one half would be silently
        // inert in the identity (audit v2.52).
        if ((privWg && !pu.isEmpty() && !pubWg)
                || (pubWg && !pr.isEmpty() && !privWg)) {
            return "warp-key-pair";
        }
        if (privWg && pubWg) {
            String derived = X25519.fromPrivate(
                    B64.decodeCanonical(pr)).publicKeyB64();
            if (!derived.equals(pu)) return "warp-key-pair";
        }
        return "";
    }

    static boolean isMasquePrivateKey(String v) {
        if (v.contains("-----BEGIN")
                && v.contains("PRIVATE KEY-----")) {
            return pemBodyBytes(v) >= 50;
        }
        byte[] b = B64.decodeCanonical(v);
        // P-256 PKCS#8 is 67-121 bytes; never a 32-byte WG key.
        return b != null && b.length >= 60 && b.length <= 200;
    }

    static boolean isMasquePublicKey(String v) {
        if (v.contains("-----BEGIN")
                && v.contains("PUBLIC KEY-----")) {
            return pemBodyBytes(v) >= 60;
        }
        byte[] b = B64.decodeCanonical(v);
        // P-256 SubjectPublicKeyInfo is 91 bytes.
        return b != null && b.length >= 60 && b.length <= 200;
    }

    private static int pemBodyBytes(String pem) {
        StringBuilder sb = new StringBuilder();
        for (String line : pem.split("\\R")) {
            String t = line.trim();
            if (t.startsWith("-----")) continue;
            sb.append(t);
        }
        byte[] b = B64.decodeCanonical(sb.toString());
        return b == null ? -1 : b.length;
    }

    /** PEM form of a MASQUE private key (input PEM kept, PKCS#8
     *  base64 wrapped). Caller validated the format first. */
    static String masquePrivatePem(String priv) {
        String v = priv.trim();
        if (v.contains("-----BEGIN")) return v;
        StringBuilder sb = new StringBuilder(
                "-----BEGIN PRIVATE KEY-----\n");
        for (int i = 0; i < v.length(); i += 64) {
            sb.append(v, i, Math.min(v.length(), i + 64)).append('\n');
        }
        return sb.append("-----END PRIVATE KEY-----").toString();
    }

    /**
     * Replace the key fields of one identity file's content.
     * Returns the new content, the unchanged content when this file
     * carries none of the fields for the given keys, or null when a
     * field is present in a format we cannot rewrite safely (never
     * a partial/guessed write). Only single-line quoted TOML values
     * (with \n escapes for PEM) are rewritten.
     */
    public static String applyWarpKeysToIdentity(String content,
            String priv, String pub) {
        if (content == null) return null;
        String pr = priv == null ? "" : priv.trim();
        String pu = pub == null ? "" : pub.trim();
        String out = content;
        if (Profile.validWgKey(pr)) {
            out = replaceTomlString(out, "wg_private_key", pr);
            if (out == null) return null;
        } else if (!pr.isEmpty()) {
            out = replaceTomlString(out, "key_pem",
                    masquePrivatePem(pr).replace("\n", "\\n"));
            if (out == null) return null;
        }
        if (Profile.validWgKey(pu)) {
            out = replaceTomlString(out, "wg_peer_public_key", pu);
            if (out == null) return null;
        }
        // A MASQUE public key has no identity field (the peer cert
        // is enrolled server-side); it is validated and stored in
        // the profile only, never faked into the identity.
        return out;
    }

    /** Replace `key = "..."` (single line). Unchanged when the key
     *  is absent; null when present but not single-line quoted. */
    private static String replaceTomlString(String content, String key,
            String value) {
        java.util.regex.Matcher m = java.util.regex.Pattern.compile(
                "(?m)^(\\s*" + key + "\\s*=\\s*)(\"[^\"]*\"|'[^']*')"
                        + "(\\s*(?:#.*)?)$").matcher(content);
        if (m.find()) {
            return m.replaceFirst(java.util.regex.Matcher.quoteReplacement(
                    m.group(1) + "\"" + value + "\"" + m.group(3)));
        }
        if (java.util.regex.Pattern.compile(
                "(?m)^\\s*" + key + "\\s*=").matcher(content).find()) {
            return null; // present, unrewritable format
        }
        return content;
    }

    static boolean identityHasKeyField(String content, String priv,
            String pub) {
        if (content == null) return false;
        String pr = priv == null ? "" : priv.trim();
        String pu = pub == null ? "" : pub.trim();
        if (Profile.validWgKey(pr)
                && content.contains("wg_private_key")) return true;
        if (!pr.isEmpty() && !Profile.validWgKey(pr)
                && content.contains("key_pem")) return true;
        return Profile.validWgKey(pu)
                && content.contains("wg_peer_public_key");
    }

    /**
     * Apply the profile's editor WARP keys to the identity files in
     * stateDir. Returns "" on success (or when no keys are set), or
     * an error code with no key material: a warpKeyError code,
     * "warp-identity-missing" (keys set but no registered identity
     * carries them — register first), or "warp-identity-format".
     * Writes are atomic (tmp+rename) and owner-only.
     */
    public static String applyWarpKeys(File stateDir, Profile p) {
        if (p == null) return "";
        String priv = p.paramAny("privateKey", "private_key");
        if (priv.isEmpty() && p.credential != null) {
            // Editor saves the private key as the credential too.
            String cred = p.credential.trim();
            if (Profile.validWgKey(cred) || isMasquePrivateKey(cred)) {
                priv = cred;
            }
        }
        String pub = p.paramAny("publicKey", "public_key");
        if (priv.trim().isEmpty() && pub.trim().isEmpty()) return "";
        String err = warpKeyError(priv, pub);
        if (!err.isEmpty()) return err;
        if (stateDir == null) return "warp-identity-missing";
        File[] files = stateDir.listFiles();
        if (files == null) return "warp-identity-missing";
        // Two-phase apply (audit v2.52): compute every file's
        // new content first; a format error in a later file
        // must not leave earlier identity files already
        // rewritten with the new keys (partial apply).
        java.util.List<Object[]> planned = new java.util.ArrayList<>();
        boolean applied = false;
        for (File f : files) {
            if (!f.isFile() || !isIdentityFile(f.getName())) continue;
            if (f.length() > 262144) return "warp-identity-format";
            String content;
            try {
                content = new String(java.nio.file.Files.readAllBytes(
                        f.toPath()), java.nio.charset.StandardCharsets.UTF_8);
            } catch (Exception e) {
                return "warp-identity-format";
            }
            if (!identityHasKeyField(content, priv, pub)) continue;
            // WG pair must land both fields in one identity;
            // a single-field file is partial success (v2.52).
            if (Profile.validWgKey(priv.trim())
                    && Profile.validWgKey(pub.trim())
                    && !(content.contains("wg_private_key")
                        && content.contains("wg_peer_public_key"))) {
                return "warp-identity-format";
            }
            String next = applyWarpKeysToIdentity(content, priv, pub);
            if (next == null) return "warp-identity-format";
            planned.add(new Object[]{f, content, next});
            applied = true;
        }
        java.util.List<Object[]> written = new java.util.ArrayList<>();
        for (Object[] plan : planned) {
            File f = (File) plan[0];
            String content = (String) plan[1];
            String next = (String) plan[2];
            if (next.equals(content)) continue;
            File tmp = new File(stateDir, f.getName() + ".tmp");
            try {
                tmp.delete();
                try (java.io.FileOutputStream fos =
                        new java.io.FileOutputStream(tmp)) {
                    tmp.setReadable(false, false);
                    tmp.setReadable(true, true);
                    tmp.setWritable(false, false);
                    tmp.setWritable(true, true);
                    fos.write(next.getBytes(
                            java.nio.charset.StandardCharsets.UTF_8));
                    fos.getFD().sync();
                }
                if (!tmp.renameTo(f)) throw new java.io.IOException();
                written.add(plan);
            } catch (Exception e) {
                tmp.delete();
                // Roll back files already rewritten.
                for (Object[] w : written) {
                    try {
                        java.nio.file.Files.write(((File) w[0]).toPath(),
                                ((String) w[1]).getBytes(
                                    java.nio.charset.StandardCharsets.UTF_8));
                    } catch (Exception ignored) {}
                }
                return "warp-identity-format";
            }
        }
        // MASQUE public-only: nothing to write, but still require a
        // registered identity so the key is not silently inert.
        if (!applied && Profile.validWgKey(pub.trim())) {
            return "warp-identity-missing";
        }
        if (!applied && !priv.trim().isEmpty()) {
            return "warp-identity-missing";
        }
        return "";
    }

    /** Exit country may be routed through Psiphon egress only when
     *  Psiphon is the exit (chain/only, or off -> chain is added).
     *  In reverse, Psiphon only carries the WARP tunnel: the exit
     *  is the WARP side, so deriving the carrier region from the
     *  chosen exit country would fake the exit (audit v2.47). */
    public static boolean psiphonRegionFromExitLoc(String shape) {
        String s = shape == null ? "" : shape.trim()
                .toLowerCase(Locale.ROOT);
        return !s.equals("reverse");
    }

    public String lastLog() {
        synchronized (lastLines) {
            return lastLines.isEmpty() ? "" : lastLines.peekLast();
        }
    }

    public static boolean available(String nativeLibDir) {
        return nativeLibDir != null
                && new File(nativeLibDir, "libaether.so").canExecute();
    }

    /** Delete ALL Psiphon data under the Aether state dir:
     *  the psiphon/ directory tree plus the tactics file and
     *  its temp. No confirmation here; the caller decides.
     *  Only local state is removed; the official Psiphon gate
     *  (binary/server/key/Sponsor) is untouched and nothing is
     *  copied from any other app.
     *  Returns true only when nothing Psiphon remains. Symlinks
     *  are unlinked, never followed outside the state dir. */
    public static boolean clearPsiphonData(File stateDir) {
        if (stateDir == null) return false;
        boolean ok = true;
        ok &= deleteTree(new File(stateDir, "psiphon"));
        ok &= deleteTree(new File(stateDir, "psiphon-tactics.json"));
        ok &= deleteTree(new File(stateDir, "psiphon-tactics.json.tmp"));
        return ok
                && !new File(stateDir, "psiphon").exists()
                && !new File(stateDir, "psiphon-tactics.json").exists()
                && !new File(stateDir, "psiphon-tactics.json.tmp").exists();
    }

    private static boolean deleteTree(File f) {
        if (f == null || !f.exists()) return true;
        boolean ok = true;
        try {
            if (f.isDirectory()
                    && !java.nio.file.Files.isSymbolicLink(f.toPath())) {
                File[] kids = f.listFiles();
                if (kids != null) {
                    for (File k : kids) ok &= deleteTree(k);
                }
            }
        } catch (Exception e) {
            ok = false;
        }
        return f.delete() && ok;
    }

    public boolean isRunning() {
        if (!running || process == null) return false;
        try { process.exitValue(); return false; }
        catch (IllegalThreadStateException e) { return true; }
    }

    /** Pure aether:// / psiphon:// params -> CLI args (unit-tested). */
    public static List<String> buildArgs(Profile p, String nativeLibDir, String stateDir) {
        return buildArgs(p, nativeLibDir, stateDir,
                SOCKS_PORT, PSIPHON_SOCKS_PORT);
    }

    public static List<String> buildArgs(Profile p,
            String nativeLibDir, String stateDir,
            int socksPort, int psiphonPort) {
        List<String> args = new ArrayList<>();
        args.add(new File(nativeLibDir, "libaether.so").getAbsolutePath());
        args.add("--bind");
        args.add("127.0.0.1:" + socksPort);
        if (psiphonPort > 0) {
            args.add("--psiphon-bind");
            args.add("127.0.0.1:" + psiphonPort);
        }
        args.add("--native-lib-dir");
        args.add(nativeLibDir);
        args.add("--psiphon-bin");
        args.add(new File(nativeLibDir, "libpsiphon.so").getAbsolutePath());
        if (stateDir != null && !stateDir.isEmpty()) {
            args.add("--psiphon-dir");
            args.add(new File(stateDir, "psiphon").getAbsolutePath());
        }

        String psiShape = p.paramAny("psiphon", "psiphon_shape")
                .toLowerCase(Locale.ROOT);
        if ("psiphon".equals(p.protocol) || psiShape.equals("only")) {
            args.add("--psiphon-only");
            addOpt(args, "--psiphon-region", p.paramAny("region", "psiphon_region", "psiphon-region"));
            addOpt(args, "--psiphon-mode", p.paramAny("mode", "psiphon_mode", "psiphon-mode"));
            addOpt(args, "--psiphon-cdn-ips", p.paramAny("cdnIps", "psiphon_cdn_ips"));
            addOpt(args, "--psiphon-cdn-sni", p.paramAny("cdnSni", "psiphon_cdn_sni"));
            addOpt(args, "--psiphon-cdn-sets", p.paramAny("cdnSets", "psiphon_cdn_sets"));
            addPsiphonConfig(args, p, stateDir);
            addOpt(args, "--upstream", p.param("upstream"));
            // IPv4/IPv6 choice, DNS and scan mode must also apply
            // in Psiphon-only (audit v2.28: silently dropped).
            addOpt(args, "--ip", p.paramAny("ip", "ipFamily",
                    "ipVersion", "ip_version"));
            addOpt(args, "--dns", p.param("dns"));
            addOpt(args, "--scan", p.paramAny("scan", "scanMode"));
            // Consent flags apply in Psiphon-only too; the early
            // return used to drop them (audit v2.32).
            if (truthy(p.param("user_allow_insecure"))
                    && !p.hasValidPin())
                args.add("--insecure");
            if (truthy(p.param("tls_verify"))
                    || truthy(p.param("tlsVerify")))
                args.add("--tls-verify");
            return args;
        }

        String proto = p.param("protocol").toLowerCase(Locale.ROOT);
        if (proto.equals("gool-classic") || proto.equals("wiw")) {
            args.add("--gool-classic"); // WARP-in-WARP (WG in WG)
        } else if (!proto.isEmpty() && !proto.equals("psiphon")
                && !proto.equals("aether")) {
            // Psiphon is a shape (--psiphon*), never a --protocol
            // value; sending it made the engine refuse to start.
            args.add("--protocol");
            args.add(proto.equals("wireguard") ? "wg" : proto);
        }
        addOpt(args, "--api-address", p.paramAny("api_address", "apiAddress", "api-address"));
        addOpt(args, "--api-sni", p.paramAny("api_sni", "apiSni", "api-sni"));
        addOpt(args, "--api-host", p.paramAny("api_host", "apiHost", "api-host"));
        addOpt(args, "--scan", p.paramAny("scan", "scanMode"));
        // Owner 2026-12-28 (v2.56): the previous endpoint is
        // preserved across internet changes; scanning is manual
        // only. Never let the engine auto-rescan or silently
        // replace the endpoint (quick-reconnect did exactly
        // that when the cached gateway stopped working).
        args.add("--no-quick-reconnect");
        String obf = p.paramAny("obfuscation", "noize", "noise")
                .toLowerCase(Locale.ROOT);
        // "automatic" = engine default: omit --noize (not a CLI value).
        if (!obf.isEmpty() && !obf.equals("automatic") && !obf.equals("auto")) {
            addOpt(args, "--noize", obf);
        }
        boolean om = overMasque(proto);
        // Endpoint: two-hop protocols take outer/inner hops, the rest
        // one peer (editor Address/Port or scanned endpoint). Empty =
        // the engine scans for endpoints itself.
        String outer = p.paramAny("outer_hop", "outerHop", "wiw_outer",
                "mim_outer", "gool_outer");
        String inner = p.paramAny("inner_hop", "innerHop", "wiw_inner",
                "mim_inner", "gool_peer", "gool_inner");
        if (proto.equals("gool-classic") || proto.equals("wiw")) {
            addOpt(args, "--wiw-outer", outer);
            addOpt(args, "--wiw-inner", inner);
        } else if (proto.equals("mim")) {
            addOpt(args, "--mim-outer", outer);
            addOpt(args, "--mim-inner", inner);
        } else {
            String peer = !outer.isEmpty() ? outer
                    : p.paramAny("peer", "endpoint");
            // Empty port = scan: a typed address with no port is
            // not a fixed peer, the engine scans for endpoints.
            if (peer.isEmpty() && p.port > 0 && p.address != null
                    && !p.address.trim().isEmpty()) {
                String a = p.address.trim();
                boolean ipv4WithPort = a.matches(
                        "\\d{1,3}(?:\\.\\d{1,3}){3}:\\d{1,5}");
                // host:port already carries a port: never append a
                // second one or bracket it (audit v2.38).
                boolean hostWithPort = a.matches(
                        "[A-Za-z0-9._-]+:\\d{1,5}");
                if (ipv4WithPort || hostWithPort) {
                    peer = a;
                } else {
                    if (a.contains(":") && !a.startsWith("["))
                        a = "[" + a + "]";
                    peer = a + (p.port > 0 ? ":" + p.port : "");
                }
            }
            addOpt(args, "--peer", peer);
            if (proto.equals("gool")) {
                addOpt(args, "--gool-peer", inner);
                // NAT64 only exists on WireGuard-over-MASQUE (gool).
                addOpt(args, "--nat64", p.param("nat64"));
            }
        }
        addOpt(args, "--exit-loc", p.paramAny("exit_loc", "exitLoc", "exit-loc"));
        addOpt(args, "--team", p.param("team"));
        // Handshake through Psiphon: independent switch + country.
        // The manual handshake-via field (CC|url) is the fallback.
        String handshakeVia = "";
        if (om && handshakePsiphon(p)) {
            handshakeVia = p.paramAny("handshake_region",
                    "handshakeRegion");
            if (handshakeVia.isEmpty()) {
                // Legacy link: region was shared with Psiphon.
                handshakeVia = p.paramAny("psiphon_region",
                        "psiphonRegion", "region");
            }
        }
        if (handshakeVia.isEmpty() && om) {
            handshakeVia = p.paramAny("handshake_via", "handshakeVia",
                    "handshake-via");
        }
        if (!reverseCarrier(p)) addOpt(args, "--handshake-via", handshakeVia);
        if (om && !reverseCarrier(p)
                && !p.param("opener").equalsIgnoreCase("off")) {
            addOpt(args, "--opener", p.param("opener"));
        }
        if (om) {
            String sni = p.paramAny("masque_sni", "masqueSni",
                    "masque-sni", "sni");
            if (!sni.equalsIgnoreCase("auto")) {
                addOpt(args, "--masque-sni", sni);
            }
            if (!p.param("ech").equalsIgnoreCase("off")) {
                addOpt(args, "--ech", p.param("ech"));
            }
        }
        addOpt(args, "--dns", p.param("dns"));
        addOpt(args, "--upstream", p.param("upstream"));
        addOpt(args, "--keepalive", p.param("keepalive"));
        addOpt(args, "--tls-ciphers", p.paramAny("tls_ciphers", "cipherSuites"));
        addOpt(args, "--ip", p.paramAny("ip", "ipFamily", "ipVersion", "ip_version"));

        String http = transportOf(p);
        if (!om) {
            // WireGuard / WARP-in-WARP have no MASQUE transport.
        } else if (reverseCarrier(p)) {
            // Psiphon carries TCP only: the engine runs MASQUE over
            // HTTP/2 there and refuses/conflicts with --h3.
            args.add("--h2");
        } else if (handshakePsiphon(p)) {
            // Handshake through Psiphon is MASQUE over HTTP/3 only;
            // the engine refuses it with --h2. Force h3 even for an
            // imported profile that stored h2 (editor normalizes
            // too, but imports bypass the editor).
            args.add("--h3");
        } else if (http.equals("h2")) {
            args.add("--h2");
        } else if (http.equals("h3")) {
            args.add("--h3");
        }
        // Fragment is HTTP/2-only; never combine it with the
        // handshake HTTP/3 path.
        boolean explicitH3 = http.equals("h3");
        if (om && !handshakePsiphon(p) && !explicitH3
                && (truthy(p.param("fragment"))
                || truthy(p.param("frag")))) {
            args.add("--fragment");
            addOpt(args, "--fragment-size", p.paramAny("fragment_size", "fragmentSize"));
            addOpt(args, "--fragment-delay", p.paramAny("fragment_delay", "fragmentDelay"));
        }
        if (truthy(p.param("user_allow_insecure")) && !p.hasValidPin())
            args.add("--insecure");
        if (truthy(p.param("tls_verify")) || truthy(p.param("tlsVerify"))) args.add("--tls-verify");
        if (truthy(p.param("dual"))) args.add("--dual");

        // Psiphon chain shapes: chain (inside) | reverse | only.
        // Handshake-through-Psiphon is separate (--handshake-via
        // above) and never turns into reverse.
        String psi = p.paramAny("psiphon", "psiphon_shape").toLowerCase(Locale.ROOT);
        boolean psiOn = psi.equals("chain") || psi.equals("inside")
                || psi.equals("true") || psi.equals("1")
                || psi.equals("reverse") || psi.equals("only");
        if (psi.equals("chain") || psi.equals("inside") || psi.equals("true") || psi.equals("1")) {
            args.add("--psiphon");
        } else if (psi.equals("reverse")) {
            args.add("--psiphon-reverse");
        } else if (psi.equals("only")) {
            args.add("--psiphon-only");
        }
        // Psiphon detail flags only when Psiphon actually runs (a
        // shape, or the handshake helper): a stored region/mode must
        // not leak into a plain WARP run.
        if (psiOn || handshakePsiphon(p)) {
            addOpt(args, "--psiphon-mode", p.paramAny("psiphon_mode", "psiphonMode", "psiphon-mode"));
            if (psiOn) {
                addOpt(args, "--psiphon-region", p.paramAny("psiphon_region", "psiphonRegion", "psiphon-region", "region"));
            }
            addOpt(args, "--psiphon-cdn-ips", p.paramAny("psiphon_cdn_ips", "cdnIps"));
            addOpt(args, "--psiphon-cdn-sni", p.paramAny("psiphon_cdn_sni", "cdnSni"));
            addOpt(args, "--psiphon-cdn-sets", p.paramAny("psiphon_cdn_sets", "cdnSets"));
            addPsiphonConfig(args, p, stateDir);
        }
        return args;
    }

    /** Psiphon tactics JSON overlay file (written by start()).
     *  Tactics mode: automatic = engine tactics (no overlay unless a
     *  JSON is set), on = overlay file, off = explicit empty overlay
     *  so no stored tactics ride along. */
    private static void addPsiphonConfig(List<String> args, Profile p, String stateDir) {
        String mode = p.paramAny("psiphon_tactics_mode", "tactics_mode")
                .toLowerCase(Locale.ROOT);
        String tactics = p.paramAny("psiphon_tactics", "psiphonTactics", "psiphon_config");
        boolean use = mode.equals("off") || mode.equals("on")
                || !tactics.trim().isEmpty();
        if (use && stateDir != null && !stateDir.isEmpty()) {
            args.add("--psiphon-config");
            args.add(new File(stateDir, "psiphon-tactics.json").getAbsolutePath());
        }
    }

    /** Get-new-WARP-keys modes (PattNG selection) -> --register value. */
    public static final String[] WARP_KEY_MODES =
            {"all", "wg", "masque", "gool-classic", "mim", "gool"};
    public static String warpKeyRegisterValue(String mode) {
        for (String m : WARP_KEY_MODES) if (m.equals(mode)) return m;
        return "";
    }
    /** Editor protocol a key mode belongs to ("" for all). */
    public static String warpKeyProtocol(String mode) {
        switch (mode == null ? "" : mode) {
            case "wg": return "wg";
            case "masque": return "masque";
            case "gool-classic": return "gool-classic";
            case "mim": return "mim";
            case "gool": return "gool";
            default: return "";
        }
    }
    /** Official engine identity registration command (unit-tested). */
    public static List<String> registerArgs(String mode, String nativeLibDir,
                                            Profile apiSource) {
        List<String> args = new ArrayList<>();
        args.add(new File(nativeLibDir, "libaether.so").getAbsolutePath());
        args.add("--native-lib-dir");
        args.add(nativeLibDir);
        args.add("--register");
        args.add(warpKeyRegisterValue(mode));
        if (apiSource != null) {
            addOpt(args, "--api-address", apiSource.paramAny("api_address", "apiAddress"));
            addOpt(args, "--api-sni", apiSource.paramAny("api_sni", "apiSni"));
            addOpt(args, "--api-host", apiSource.paramAny("api_host", "apiHost"));
            if (truthy(apiSource.param("fragment"))) args.add("--fragment");
            if (!apiSource.param("ech").equalsIgnoreCase("off")) {
                addOpt(args, "--ech", apiSource.param("ech"));
            }
        }
        return args;
    }

    /**
     * Endpoint the engine actually selected and data-plane validated
     * on the user's current network, parsed from its log. Returns
     * "host:port" or "" — never a guessed/TCP-only candidate.
     */
    public static String parseEndpointLog(String line) {
        if (line == null) return "";
        // Only terminal, data-plane-validated marks: cached/assigned/
        // inner/last-known-good lines can be stale or the wrong hop.
        // Marks verified against the shipped engine binary
        // strings (v2.43): WireGuard rounds log "selected
        // WireGuard endpoint", which was missing here, so a WG
        // scan connected yet recorded no endpoint and reported
        // "none found". "best gateway"/"candidate ok" are the
        // engine's other data-plane-validated terminal marks.
        String[] marks = {"selected MASQUE gateway ",
                "selected WireGuard endpoint ", "wg candidate ok ",
                "candidate ok ", "best gateway ",
                "ironclad verified "};
        for (String m : marks) {
            int i = line.indexOf(m);
            if (i < 0) continue;
            String rest = line.substring(i + m.length()).trim();
            java.util.regex.Matcher mm = java.util.regex.Pattern
                    .compile("(\\[[0-9a-fA-F:]+(?:%[^\\]]+)?\\]|\\d{1,3}(?:\\.\\d{1,3}){3}):(\\d{1,5})(?!\\d)")
                    .matcher(rest);
            if (mm.find()) {
                int port = Integer.parseInt(mm.group(2));
                if (port < 1 || port > 65535) return "";
                String host = mm.group(1);
                if (!host.startsWith("[")) {
                    for (String oct : host.split("\\.")) {
                        if (Integer.parseInt(oct) > 255) return "";
                    }
                }
                return host + ":" + port;
            }
        }
        return "";
    }

    /** Endpoint scan in progress (audit v2.18): scan and connect
     *  share engine ports 1819/1821, so they are mutually exclusive. */
    public static final java.util.concurrent.atomic.AtomicBoolean
            SCAN_ACTIVE = new java.util.concurrent.atomic.AtomicBoolean(false);
    private static volatile ScanSession activeScanSession;
    private static volatile AetherEngine activeScanEngine;
    /** Owner token of the SCAN_ACTIVE claim (a ScanSession for a
     *  scan, a unique token for WARP registration). Only the owner
     *  may release it: a cancelled scan's late cleanup must never
     *  clear a NEW scan/connect claim (audit v2.47). */
    private static volatile Object scanClaimOwner;

    /** Atomically claim the scan/engine ports for owner. */
    public static synchronized boolean claimScan(Object owner) {
        if (owner == null || scanClaimOwner != null
                || !SCAN_ACTIVE.compareAndSet(false, true)) {
            return false;
        }
        scanClaimOwner = owner;
        return true;
    }

    /** Release the claim only if owner still holds it. Returns
     *  true when this call released it. */
    public static synchronized boolean releaseScanClaim(Object owner) {
        if (owner == null || scanClaimOwner != owner) return false;
        scanClaimOwner = null;
        if (activeScanSession == owner) {
            activeScanSession = null; activeScanEngine = null;
        }
        SCAN_ACTIVE.set(false);
        return true;
    }

    public static void registerScan(ScanSession s, AetherEngine e) {
        activeScanSession = s; activeScanEngine = e;
        // No total time cap (owner 2026-12-28: remove the scan
        // timer so the scan actually completes): rounds continue
        // until the first healthy endpoint is found or the user
        // cancels instantly. Per-round timeouts only restart a
        // dead round fresh; they never end the scan.
    }
    public static void unregisterScan(ScanSession s) {
        if (activeScanSession == s) {
            activeScanSession = null; activeScanEngine = null;
        }
    }
    /** Cancel a running scan from outside its sheet (activity
     *  destroy / sheet close) so it never orphans. The claim is
     *  released as soon as the engine has really stopped (ports
     *  verified free by stop()), so a new scan/connect can start
     *  immediately instead of waiting for the scan thread's late
     *  cleanup; the cancelled session records no late result. */
    public static void cancelActiveScan() {
        ScanSession s = activeScanSession;
        AetherEngine e = activeScanEngine;
        if (s != null) s.cancel();
        if (e == null) {
            if (s != null) releaseScanClaim(s);
            return;
        }
        new Thread(() -> {
            try { e.stop(); } catch (Exception ignored) {}
            if (s != null) releaseScanClaim(s);
        }, "aether-scan-cancel").start();
    }

    /**
     * Round-by-round endpoint scan state (owner rule): the scan
     * keeps starting fresh engine rounds until an endpoint is
     * found or the user cancels — it never gives up after one
     * round. A round only counts when the engine itself selected
     * a data-plane-validated endpoint (parseEndpointLog) AND real
     * traffic through the engine SOCKS succeeded while that same
     * endpoint was active; the caller records that (endpoint,
     * measured ping) pair here. TCP-only candidates, endpoints
     * with no successful traffic, and failed probes (-1) are
     * rejected. The FIRST healthy endpoint wins (owner
     * 2026-12-28): no lowest-ping hunt. Pure state, JVM-tested; the
     * Android side owns threads/processes and the cancel button.
     */
    public static final class ScanSession {
        /** Extra traffic samples taken in the successful round so
         *  a reselection to a lower-ping endpoint is still seen. */
        public static final int MAX_SAMPLES_PER_ROUND = 3;
        /** No total budget: scan runs until the first healthy endpoint
         *  found or user cancels (owner). Kept for tests that
         *  construct a bounded session. */
        public static final long TOTAL_BUDGET_MS = Long.MAX_VALUE / 4;
        /** Cap on that settle sampling, so finding an endpoint
         *  stays short instead of scanning on and on. */
        public static final long SETTLE_MS = 1_000;
        /** Pause between probes inside a round (was 150ms; the
         *  probe RTT itself is the real pacing). */
        public static final long PROBE_INTERVAL_MS = 25;
        /** Per-probe timeout: a candidate needing >1.2s for one
         *  HTTPS request is not a low-ping endpoint; the next
         *  probe/round retries, so a slow handshake is not lost,
         *  it just cannot stall the whole scan (was 2.5s/5s). */
        public static long probeTimeoutMs(boolean psiphon) {
            return probeTimeoutMs(psiphon, 1);
        }
        /** Later rounds wait longer per probe: on a filtered/slow
         *  network the engine may select a healthy endpoint whose
         *  first HTTPS probe needs >1.2s; rejecting it forever
         *  made the scan report "no healthy endpoint" (owner
         *  screenshot). Escalation keeps early rounds fast for
         *  low ping and later rounds able to prove a slow one. */
        public static long probeTimeoutMs(boolean psiphon, int round) {
            long base = psiphon ? 2_500 : 1_200;
            if (round >= 5) return base * 4;
            if (round >= 3) return base * 2;
            return base;
        }

        private final long deadlineMs;
        public ScanSession() {
            this(TOTAL_BUDGET_MS);
        }
        ScanSession(long budgetMs) {
            deadlineMs = System.currentTimeMillis()
                    + Math.max(1, budgetMs);
        }
        public long deadlineMs() { return deadlineMs; }
        public long remainingMs() {
            return Math.max(0,
                    deadlineMs - System.currentTimeMillis());
        }
        public boolean deadlineReached() { return remainingMs() <= 0; }

        private volatile boolean cancelled = false;
        private int round = 0;
        private int firstCandidateRound = -1;
        private final java.util.LinkedHashMap<String, List<Long>> samples =
                new java.util.LinkedHashMap<>();

        public void cancel() { cancelled = true; }
        public boolean isCancelled() { return cancelled; }
        public synchronized int nextRound() { return ++round; }
        public synchronized int round() { return round; }

        /** Record one really-connected endpoint + its measured
         *  ping. Returns false (records nothing) for an empty
         *  endpoint, a failed/absent ping, or after cancel. */
        public synchronized boolean record(String endpoint, long pingMs) {
            if (cancelled || endpoint == null || endpoint.trim().isEmpty()
                    || pingMs <= 0) {
                return false;
            }
            List<Long> list = samples.get(endpoint.trim());
            if (list == null) {
                list = new ArrayList<>();
                samples.put(endpoint.trim(), list);
                if (firstCandidateRound < 0)
                    firstCandidateRound = Math.max(1, round);
            }
            list.add(pingMs);
            // Cap samples per endpoint: an endless scan must not
            // accumulate unbounded samples (audit v2.45).
            while (list.size() > 9) list.remove(0);
            return true;
        }

        public synchronized boolean hasResult() { return !samples.isEmpty(); }
        public synchronized int candidateCount() { return samples.size(); }
        /** First healthy endpoint wins (owner 2026-12-28,
         *  v2.56): the scan stops at the first endpoint with
         *  real traffic and does NOT hunt for a lower ping.
         *  With none yet there is no time/round cap: rounds
         *  continue until one really connects or the user
         *  cancels (instant, late results never recorded). */
        public synchronized boolean enoughCandidates(int roundNow) {
            return !samples.isEmpty();
        }
        public synchronized int sampleCount() {
            int n = 0;
            for (List<Long> l : samples.values()) n += l.size();
            return n;
        }

        /** First healthy endpoint recorded, or "" (owner
         *  v2.56: first wins, no lowest-ping hunt). Name kept
         *  for callers; selection is insertion order. */
        public synchronized String bestEndpoint() {
            for (String ep : samples.keySet()) return ep;
            return "";
        }

        /** Measured ping of bestEndpoint(), or -1 when none. */
        public synchronized long bestPingMs() {
            String best = bestEndpoint();
            if (best.isEmpty()) return Health.PING_FAILED;
            return Health.medianPingMs(samples.get(best));
        }

        /** One round's budget by engine scan mode; later rounds
         *  get a little more time (slow/filtered networks), capped
         *  so a dead round never hangs the scan forever. */
        public static long roundTimeoutMs(String scanMode, int round) {
            long base;
            // Per-round budget ONLY (audit v2.48): there is no
            // overall scan cap. A round that has not proven an
            // endpoint restarts fresh; rounds continue until a
            // healthy endpoint, user cancel, or definite engine
            // failure. Cancel is immediate and late results are
            // not recorded (scan-cancel token).
            switch (scanMode == null ? "" : scanMode.toLowerCase(Locale.ROOT)) {
                case "balanced": base = 20_000; break;
                case "thorough": base = 30_000; break;
                case "verified": base = 40_000; break;
                case "ironclad": base = 60_000; break;
                default: base = 15_000; break; // turbo / unknown
            }
            long extra = Math.min(10_000L,
                    Math.max(0, round - 1) * 1_000L);
            return base + extra;
        }

        /** Pause between failed rounds: grows, then caps, so an
         *  endless scan on a dead network does not spin the radio
         *  and battery at full rate. Cancel interrupts the pause. */
        public static long backoffMs(int round) {
            int r = Math.max(1, round);
            return Math.min(200L, 50L << Math.min(r - 1, 2));
        }
    }

    private static void addOpt(List<String> args, String flag, String value) {
        if (value != null && !value.trim().isEmpty()
                && !value.trim().startsWith("-")) {
            args.add(flag);
            args.add(value.trim());
        }
    }
    static boolean truthy(String v) {
        return v != null && (v.equalsIgnoreCase("true") || v.equals("1")
                || v.equalsIgnoreCase("yes") || v.equalsIgnoreCase("on"));
    }

    /** A saved/manual endpoint exists (peer, hop, or
     *  address+port). Preserved across network changes. */
    public static boolean hasFixedEndpoint(Profile p) {
        if (p == null) return false;
        String proto = p.param("protocol").toLowerCase(Locale.ROOT);
        String outer = p.paramAny("outer_hop", "outerHop",
                "wiw_outer", "mim_outer", "gool_outer").trim();
        String inner = p.paramAny("inner_hop", "innerHop",
                "wiw_inner", "mim_inner", "gool_peer",
                "gool_inner").trim();
        // Two-hop shapes: one hop set and the other empty made
        // the engine auto-scan for the missing hop on connect
        // (v2.57). Both hops must be fixed, else manual scan.
        if (proto.equals("gool-classic") || proto.equals("wiw")
                || proto.equals("mim"))
            return !outer.isEmpty() && !inner.isEmpty();
        String peer = !outer.isEmpty() ? outer
                : p.paramAny("peer", "endpoint").trim();
        if (proto.equals("gool"))
            return !peer.isEmpty() && !inner.isEmpty();
        if (!peer.isEmpty()) return true;
        return p.port > 0 && p.address != null
                && !p.address.trim().isEmpty();
    }

    /** Connect would auto-scan (forbidden, owner): no fixed
     *  endpoint and this is not the manual scan itself. The
     *  scan mode (turbo/balanced/...) never grants permission,
     *  and neither does an imported scan_fresh param. */
    public static boolean needsManualScan(Profile p) {
        if (p == null) return true;
        if (isPsiphonOnly(p)) return false;
        if (p.manualScan) return false;
        return !hasFixedEndpoint(p);
    }

    public static boolean isPsiphonOnly(Profile p) {
        if (p == null) return false;
        String shape = p.paramAny("psiphon", "psiphon_shape")
                .toLowerCase(Locale.ROOT);
        return "psiphon".equals(p.protocol) || shape.equals("only");
    }

    public synchronized void start(Profile p, String nativeLibDir, File stateDir,
                                   LogSink sink) throws Exception {
        stop();
        // No auto scan on connect (owner v2.56): without a saved
        // endpoint the engine would scan by itself and silently
        // pick one. Only the manual scan (transient flag) may
        // search; otherwise fail honestly and suggest it.
        if (needsManualScan(p)) {
            throw new IllegalStateException("NO_ENDPOINT_SAVED");
        }
        if (!available(nativeLibDir)) {
            throw new IllegalStateException(
                    "Aether engine unavailable on this CPU (no upstream x86 build)");
        }
        stateDir.mkdirs();
        String tacticsMode = p.paramAny("psiphon_tactics_mode", "tactics_mode")
                .toLowerCase(Locale.ROOT);
        String tactics = p.paramAny("psiphon_tactics", "psiphonTactics", "psiphon_config");
        if (tacticsMode.equals("off")) tactics = "{}";
        else if (tacticsMode.equals("on") && tactics.trim().isEmpty()) tactics = "{}";
        File tacticsFile = new File(stateDir, "psiphon-tactics.json");
        if (!tactics.trim().isEmpty()) {
            byte[] tb = tactics.trim().getBytes(
                    java.nio.charset.StandardCharsets.UTF_8);
            if (tb.length > 256 * 1024)
                throw new IllegalArgumentException("psiphon tactics too large");
            File tmp = new File(stateDir, "psiphon-tactics.json.tmp");
            tmp.delete();
            try (java.io.FileOutputStream fos =
                    new java.io.FileOutputStream(tmp)) {
                tmp.setReadable(false, false); tmp.setReadable(true, true);
                tmp.setWritable(false, false); tmp.setWritable(true, true);
                fos.write(tb); fos.getFD().sync();
            }
            if (!tmp.renameTo(tacticsFile)) {
                tmp.delete();
                throw new IllegalStateException("tactics write failed");
            }
            this.tacticsFile = tacticsFile;
        } else {
            tacticsFile.delete();
        }
        // Editor WARP keys really apply to the engine identity
        // before launch; an invalid key or a missing registered
        // identity is a clear error, never silently ignored and
        // never logged with key material (audit v2.47).
        String keyErr = applyWarpKeys(stateDir, p);
        if (!keyErr.isEmpty()) {
            throw new IllegalStateException(
                    "WARP key not applied: " + keyErr
                    + " (register WARP keys first, or clear the"
                    + " editor key fields)");
        }
        // Refuse to start over a squatter/orphan listener: its
        // SOCKS would otherwise pass waitSocks/probe and claim
        // Connected with the wrong exit (audit v2.33).
        java.util.Set<Integer> avoid =
                new java.util.HashSet<>(avoidPorts);
        int newSocks = allocateSessionPort(avoid);
        if (newSocks > 0) avoid.add(newSocks);
        int newPsiphon = allocateSessionPort(avoid);
        if (newSocks <= 0 || newPsiphon <= 0) {
            throw new IllegalStateException(
                    "no free engine session port");
        }
        for (int port : new int[]{newSocks, newPsiphon}) {
            try (Socket probe = new Socket()) {
                probe.connect(new InetSocketAddress("127.0.0.1", port), 300);
                throw new IllegalStateException(
                        "engine port " + port + " already in use");
            } catch (java.io.IOException free) { /* expected */ }
        }
        mySocksPort = newSocks;
        myPsiphonPort = newPsiphon;
        sessionOwner = this;
        sessionSocksPort = newSocks;
        sessionPsiphonPort = newPsiphon;
        List<String> args = buildArgs(p, nativeLibDir,
                stateDir.getAbsolutePath(), newSocks, newPsiphon);
        ProcessBuilder pb = new ProcessBuilder(args);
        pb.directory(stateDir);
        pb.redirectErrorStream(true);
        pb.environment().clear();
        pb.environment().put("PATH", "/system/bin:/bin");
        pb.environment().put("HOME", stateDir.getAbsolutePath());
        pb.environment().put("AETHER_CONFIG",
                new File(stateDir, "config").getAbsolutePath());
        final long gen = ++generation;
        process = pb.start();
        final Process proc = process;
        running = true;
        logThread = new Thread(() -> {
            try (BufferedReader r = new BufferedReader(
                    new InputStreamReader(proc.getInputStream()))) {
                String line;
                while ((line = Health.readBoundedLine(r, 4096)) != null) {
                    String clean = Health.redact(line);
                    synchronized (lastLines) {
                        lastLines.addLast(clean);
                        while (lastLines.size() > 20) lastLines.pollFirst();
                    }
                    if (gen == generation && sink != null) sink.log(clean);
                }
            } catch (Exception ignored) {}
            if (gen == generation) running = false;
        }, "aether-log");
        logThread.setDaemon(true);
        logThread.start();
    }

    /** Wait until the engine SOCKS accepts TCP (scan/handshake may take a while).
     *  Generation-cancelled: stop()/start() bump generation, so a
     *  wait from a stopped session returns at once instead of
     *  succeeding against the NEXT session's listener (same port)
     *  and resurrecting the old session (start-after-stop). */
    public boolean waitSocks(long timeoutMs) {
        return waitSocks(sessionSocksPort > 0
                ? sessionSocksPort : SOCKS_PORT, timeoutMs);
    }

    public boolean waitSocks(int port, long timeoutMs) {
        final long gen = generation;
        final Process proc = process;
        // timeout<=0: no overall cap (v2.46) — cancel/engine-death only.
        long deadline = timeoutMs <= 0 ? Long.MAX_VALUE
                : System.currentTimeMillis() + timeoutMs;
        while (System.currentTimeMillis() < deadline) {
            if (gen != generation || !isRunning(proc)) return false;
            try (Socket s = new Socket()) {
                s.connect(new InetSocketAddress("127.0.0.1", port), 400);
                // A squatter/orphan listener must not count:
                // our own process (this generation's) must still
                // be alive after, and no stop/start may have
                // landed while connecting.
                Thread.sleep(20);
                boolean ok = gen == generation && isRunning(proc);
                if (ok) rememberTree(proc);
                return ok;
            } catch (Exception e) {
                if (gen != generation) return false;
                // Short poll: a 500ms poll added up to half a second
                // of dead time to every connect after SOCKS was up.
                try { Thread.sleep(25); } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                    return false;
                }
            }
        }
        return false;
    }

    private boolean isRunning(Process proc) {
        if (proc == null) return false;
        try { proc.exitValue(); return false; }
        catch (IllegalThreadStateException e) { return true; }
    }

    /** Real-traffic probe targets, rotated per attempt so one
     *  blocked host cannot fail an otherwise working tunnel. */
    static final String[] PROBE_URLS = {
        "https://www.google.com/generate_204",
        "https://connectivitycheck.gstatic.com/generate_204",
        "https://www.cloudflare.com/cdn-cgi/trace"
    };

    /**
     * One real traffic probe through the engine SOCKS: a full
     * HTTPS request to the internet, timed alone (never including
     * earlier failed attempts), rounded up to whole ms so the
     * reported ping is never below the time that elapsed.
     * Returns measured ms (> 0) or exactly -1 on any failure.
     */
    /** In-flight probe connection, disconnected by stop() so a
     *  cancel lands immediately instead of after the probe
     *  timeout (owner: cancel must really cut probes now).
     *  Generation-tagged so a stale probe can neither clear nor
     *  be mistaken for the next session's probe. */
    private volatile Health.SocketHolder activeProbe;
    private volatile long activeProbeGen = -1;

    public long probeSocksOnce(int port, int timeoutMs, int attempt) {
        final long gen = generation;
        long ms = probeUrlOnce(port, timeoutMs,
                PROBE_URLS[Math.abs(attempt) % PROBE_URLS.length], this, gen);
        // A stop/start during the probe invalidates its result:
        // it may have ridden the next session's engine.
        if (gen == generation && ms > 0 && process != null) {
            // Scan path uses probe-once: remember the child tree
            // here too or stop() cannot reap an orphan (v2.48).
            rememberTree(process);
        }
        return gen == generation ? ms : Health.PING_FAILED;
    }

    /** probeSocksOnce with an explicit target; production always
     *  uses the HTTPS PROBE_URLS above. */
    static long probeUrlOnce(int port, int timeoutMs, String url) {
        return probeUrlOnce(port, timeoutMs, url, null, -1);
    }
    static long probeUrlOnce(int port, int timeoutMs, String url,
                             AetherEngine owner, long gen) {
        long t0 = System.nanoTime();
        Health.SocketHolder holder = new Health.SocketHolder();
        try {
            if (owner != null) {
                if (gen != owner.generation) return Health.PING_FAILED;
                owner.activeProbe = holder;
                owner.activeProbeGen = gen;
                if (gen != owner.generation) {
                    holder.close();
                    return Health.PING_FAILED;
                }
            }
            int t = Math.max(1000, timeoutMs);
            // Domain-form SOCKS (audit v2.49): java.net.Proxy
            // resolved the probe hostname locally, leaking DNS
            // outside the tunnel on every engine probe.
            Health.SocksHttpResponse r = Health.fetchViaSocks(
                    port, "", "", url, null, t, 65536, holder);
            if (r.status >= 200 && r.status < 400) {
                return Health.pingMsFromNanos(
                        System.nanoTime() - t0);
            }
            return Health.PING_FAILED;
        } catch (Exception e) {
            return Health.PING_FAILED;
        } finally {
            if (owner != null && owner.activeProbe == holder) {
                owner.activeProbe = null;
                owner.activeProbeGen = -1;
            }
            holder.close();
        }
    }

    /**
     * Real traffic probe through the engine SOCKS, retried until the
     * tunnel actually carries traffic. The SOCKS listener can accept
     * TCP long before registration/scan/handshake finish, so a TCP
     * accept alone must never count as connected. Returns ms or -1.
     * Generation-cancelled like waitSocks.
     */
    public long probeSocks(int port, long timeoutMs) {
        final long gen = generation;
        final Process proc = process;
        // timeout<=0: no overall cap (v2.46) — cancel/engine-death only;
        // each probe attempt stays bounded (6s) and rotates targets.
        long deadline = timeoutMs <= 0 ? Long.MAX_VALUE
                : System.currentTimeMillis() + timeoutMs;
        int attempt = 0;
        while (System.currentTimeMillis() < deadline) {
            if (gen != generation || !isRunning(proc)) {
                return Health.PING_FAILED;
            }
            long ms = probeSocksOnce(port, 6000, attempt++);
            if (gen != generation) return Health.PING_FAILED;
            if (ms > 0) { rememberTree(proc); return ms; }
            // 500ms between attempts (was 2000): the tunnel is
            // usually ready long before the next 2s tick, and that
            // dead time was felt as slow connect / slow scan.
            try { Thread.sleep(50); } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
                return Health.PING_FAILED;
            }
        }
        return Health.PING_FAILED;
    }

    /** Process.waitFor(timeout) is API 26+; minSdk is 24. */
    static boolean waitExit(Process proc, long timeoutMs) {
        long deadline = System.currentTimeMillis() + timeoutMs;
        while (System.currentTimeMillis() < deadline) {
            try { proc.exitValue(); return true; }
            catch (IllegalThreadStateException e) {
                try { Thread.sleep(50); }
                catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                    return false;
                }
            }
        }
        return false;
    }

    // ------------------------------------------------ process-tree kill
    // The engine spawns libpsiphon.so as a CHILD process. Killing
    // only the engine orphaned Psiphon, which kept proxying on
    // 1821 after disconnect and squatted the port for the next
    // session. ProcessHandle/descendants() is API 26+ (and absent
    // on Android), so the tree is read from /proc (API24-safe):
    // snapshot descendants BEFORE killing the parent (afterwards
    // they reparent to init and are unfindable), SIGTERM the
    // tree, then SIGKILL survivors, then a background reaper
    // force-kills (not just SIGTERM) until the tree is gone.
    // Every pid is paired with its /proc starttime so a reused
    // pid is never killed by mistake.

    /** Last known {pid,starttime} descendants, refreshed while the
     *  engine is proven up, so stop() can still kill the tree if
     *  the parent died on its own just before. */
    private volatile List<long[]> knownTree = new ArrayList<>();

    private void rememberTree(Process proc) {
        try {
            int pid = pidOf(proc);
            if (pid > 0) {
                List<long[]> tree = treeSnapshot(pid);
                if (!tree.isEmpty()) knownTree = tree;
            }
        } catch (Exception ignored) {}
    }

    static int pidOf(Process proc) {
        if (proc == null) return -1;
        // Process.pid() is API 26+ on Android (reflection keeps
        // minSdk 24 compiling); the pid field is the API24/25
        // fallback. Field-only reflection is blocked on modular
        // JVMs, which silently emptied the tree snapshot.
        try {
            Object pid = Process.class.getMethod("pid").invoke(proc);
            if (pid instanceof Number) return ((Number) pid).intValue();
        } catch (Exception ignored) {}
        try {
            java.lang.reflect.Field pf =
                    proc.getClass().getDeclaredField("pid");
            pf.setAccessible(true);
            return pf.getInt(proc);
        } catch (Exception e) {
            return -1;
        }
    }

    /** Parse one /proc/<pid>/stat line to {pid, ppid, starttime},
     *  or null. comm may contain spaces/parens: fields after the
     *  LAST ')' are state(3) ppid(4) ... starttime(22). */
    static long[] parseProcStat(String line) {
        if (line == null) return null;
        int close = line.lastIndexOf(')');
        int open = line.indexOf('(');
        if (close < 0 || open < 0 || close < open) return null;
        try {
            long pid = Long.parseLong(line.substring(0, open).trim());
            String[] rest = line.substring(close + 1).trim().split("\\s+");
            if (rest.length < 20) return null;
            long ppid = Long.parseLong(rest[1]);
            long starttime = Long.parseLong(rest[19]);
            return new long[]{pid, ppid, starttime};
        } catch (Exception e) {
            return null;
        }
    }

    /** All descendants of root (BFS, deepest last) from a
     *  pid->ppid map. Pure, JVM-tested. */
    static List<Integer> descendantsOf(int root,
            java.util.Map<Integer, Integer> ppidByPid) {
        List<Integer> out = new ArrayList<>();
        java.util.ArrayDeque<Integer> queue = new java.util.ArrayDeque<>();
        java.util.Set<Integer> seen = new java.util.HashSet<>();
        queue.add(root);
        seen.add(root);
        while (!queue.isEmpty()) {
            int cur = queue.poll();
            for (java.util.Map.Entry<Integer, Integer> e
                    : ppidByPid.entrySet()) {
                if (e.getValue() != null && e.getValue() == cur
                        && seen.add(e.getKey())) {
                    out.add(e.getKey());
                    queue.add(e.getKey());
                }
            }
        }
        return out;
    }

    /** {pid,starttime} for root's descendants right now, via /proc. */
    static List<long[]> treeSnapshot(int rootPid) {
        java.util.Map<Integer, Integer> ppid = new java.util.HashMap<>();
        java.util.Map<Integer, Long> start = new java.util.HashMap<>();
        File[] entries = new File("/proc").listFiles();
        if (entries == null) return new ArrayList<>();
        for (File f : entries) {
            String name = f.getName();
            if (name.isEmpty() || !Character.isDigit(name.charAt(0))) {
                continue;
            }
            try {
                String line = new String(java.nio.file.Files.readAllBytes(
                        new File(f, "stat").toPath()),
                        java.nio.charset.StandardCharsets.UTF_8);
                long[] st = parseProcStat(line);
                if (st == null) continue;
                ppid.put((int) st[0], (int) st[1]);
                start.put((int) st[0], st[2]);
            } catch (Exception ignored) { /* raced exit / no perm */ }
        }
        List<long[]> out = new ArrayList<>();
        for (int pid : descendantsOf(rootPid, ppid)) {
            Long st = start.get(pid);
            if (st != null) out.add(new long[]{pid, st});
        }
        return out;
    }

    /** True only if pid still is the same process (starttime match)
     *  and not a zombie. */
    static boolean sameProcessAlive(long pid, long starttime) {
        try {
            String line = new String(java.nio.file.Files.readAllBytes(
                    new File("/proc/" + pid + "/stat").toPath()),
                    java.nio.charset.StandardCharsets.UTF_8);
            long[] st = parseProcStat(line);
            if (st == null || st[2] != starttime) return false;
            int close = line.lastIndexOf(')');
            String state = line.substring(close + 1).trim()
                    .split("\\s+")[0];
            return !"Z".equals(state) && !"X".equals(state);
        } catch (Exception e) {
            return false;
        }
    }

    /** Signal one pid, API24-safe: Os.kill (API21+, reflection so
     *  the JVM build compiles), else the system kill applet. */
    static void killPid(long pid, int sig) {
        if (pid <= 1) return;
        try {
            Class.forName("android.system.Os")
                    .getMethod("kill", int.class, int.class)
                    .invoke(null, (int) pid, sig);
            return;
        } catch (Exception ignored) {}
        try {
            new ProcessBuilder("/system/bin/kill", "-" + sig,
                    String.valueOf(pid))
                    .redirectErrorStream(true).start();
            return;
        } catch (Exception ignored) {}
        try {
            new ProcessBuilder("kill", "-" + sig, String.valueOf(pid))
                    .redirectErrorStream(true).start();
        } catch (Exception ignored) {}
    }

    private static void signalTree(List<long[]> tree, int sig) {
        // Deepest first (BFS order reversed): children die before
        // parents can respawn/reparent them.
        for (int i = tree.size() - 1; i >= 0; i--) {
            long[] e = tree.get(i);
            if (sameProcessAlive(e[0], e[1])) killPid(e[0], sig);
        }
    }

    private static boolean treeAlive(List<long[]> tree) {
        for (long[] e : tree) {
            if (sameProcessAlive(e[0], e[1])) return true;
        }
        return false;
    }

    private static void forceKillProcess(Process proc) {
        // destroyForcibly is API26+ via reflection so minSdk 24
        // still compiles; API24/25 fall back to Os.kill SIGKILL.
        try {
            Process.class.getMethod("destroyForcibly").invoke(proc);
            return;
        } catch (Exception ignored) {}
        int pid = pidOf(proc);
        if (pid > 0) killPid(pid, 9);
        else proc.destroy();
    }

    /** Real check: no listener holds 127.0.0.1:port now. A bind
     *  probe (SO_REUSEADDR) distinguishes a live listener from
     *  TIME_WAIT remnants of the just-stopped engine, which a
     *  connect probe cannot and which must not block restart. */
    public static boolean portFree(int port) {
        try (java.net.ServerSocket probe = new java.net.ServerSocket()) {
            probe.setReuseAddress(true);
            probe.bind(new InetSocketAddress("127.0.0.1", port));
            return true;
        } catch (java.io.IOException busy) {
            return false;
        }
    }

    /** Bounded wait until every port is really free (polled with
     *  real bind checks, never a fixed sleep alone). Returns
     *  true when all ports are free before the deadline. */
    public static boolean waitPortsFree(int[] ports, long timeoutMs) {
        long deadline = System.currentTimeMillis()
                + Math.max(0, timeoutMs);
        while (true) {
            boolean allFree = true;
            for (int port : ports) {
                if (!portFree(port)) { allFree = false; break; }
            }
            if (allFree) return true;
            if (System.currentTimeMillis() >= deadline) return false;
            try { Thread.sleep(50); }
            catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
                return false;
            }
        }
    }

    public synchronized void stop() {
        generation++;
        running = false;
        Health.SocketHolder probe = activeProbe;
        if (probe != null) {
            probe.close();
            activeProbe = null;
            activeProbeGen = -1;
        }
        final int[] sessionPorts = enginePorts(mySocksPort, myPsiphonPort);
        if (tacticsFile != null) { tacticsFile.delete(); tacticsFile = null; }
        final Process proc = process;
        process = null;
        // Snapshot the Psiphon child tree BEFORE the parent dies
        // and the children reparent beyond finding; merge the
        // last remembered tree in case the parent already died.
        List<long[]> tree = new ArrayList<>();
        if (proc != null) {
            int pid = pidOf(proc);
            if (pid > 0) tree.addAll(treeSnapshot(pid));
        }
        for (long[] e : knownTree) {
            boolean dup = false;
            for (long[] t : tree) if (t[0] == e[0]) { dup = true; break; }
            if (!dup) tree.add(e);
        }
        knownTree = new ArrayList<>();
        if (proc == null && tree.isEmpty()) {
            // Orphan child may still hold a port even with no
            // known tree (audit v2.48): verify, never claim clean
            // blind. Free ports return at once.
            if (ownsSession(sessionOwner, this)) {
                sessionSocksPort = 0;
                sessionPsiphonPort = 0;
                sessionOwner = null;
            }
            mySocksPort = 0; myPsiphonPort = 0;
            if (!waitPortsFree(sessionPorts, 3000)) {
                synchronized (lastLines) {
                    lastLines.addLast(
                        "engine port still busy after stop");
                }
            }
            return;
        }
        signalTree(tree, 15); // SIGTERM children first
        if (proc != null) {
            try { proc.destroy(); } catch (Exception ignored) {}
        }
        boolean rootDead = proc == null || waitExit(proc, 600);
        if (!rootDead) {
            forceKillProcess(proc);
            rootDead = waitExit(proc, 600);
        }
        // Children may ignore SIGTERM or outlive the parent:
        // SIGKILL whatever of the tree is still the same process.
        if (treeAlive(tree)) {
            signalTree(tree, 9);
            long deadline = System.currentTimeMillis() + 600;
            while (treeAlive(tree)
                    && System.currentTimeMillis() < deadline) {
                try { Thread.sleep(50); }
                catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                    break;
                }
            }
        }
        if (!rootDead || treeAlive(tree)) {
            // Death unconfirmed: reap in background with FORCE
            // kill (the old reaper only repeated SIGTERM, so a
            // SIGTERM-deaf Psiphon proxied forever). Starttime
            // checks keep a reused pid safe; a fresh snapshot of
            // a still-living root catches children spawned late.
            final List<long[]> reapTree = tree;
            Thread reaper = new Thread(() -> {
                for (int i = 0; i < 60; i++) {
                    boolean rootAlive = proc != null && isRunning(proc);
                    if (rootAlive) {
                        int pid = pidOf(proc);
                        if (pid > 0) {
                            for (long[] e : treeSnapshot(pid)) {
                                boolean dup = false;
                                for (long[] t : reapTree) {
                                    if (t[0] == e[0]) { dup = true; break; }
                                }
                                if (!dup) reapTree.add(e);
                            }
                        }
                        forceKillProcess(proc);
                    }
                    signalTree(reapTree, 9);
                    if (!rootAlive && !treeAlive(reapTree)) return;
                    try { Thread.sleep(1000); }
                    catch (InterruptedException ie) { return; }
                }
            }, "engine-reaper");
            reaper.setDaemon(true);
            reaper.start();
        }
        // Restart/connect reuses these loopback ports at once:
        // verify with real bind checks that the listener is
        // actually gone before returning (bounded; a foreign
        // squatter is not waited on forever) (audit v2.47).
        // Result honoured (audit v2.52): a still-busy port is
        // logged, never silently claimed clean.
        if (!waitPortsFree(sessionPorts, 3000)) {
            synchronized (lastLines) {
                lastLines.addLast(
                    "engine port still busy after stop");
            }
        }
        if (ownsSession(sessionOwner, this)) {
            sessionSocksPort = 0;
            sessionPsiphonPort = 0;
            sessionOwner = null;
        }
        mySocksPort = 0; myPsiphonPort = 0;
    }

    /** Ports this session may hold: random session binds plus
     *  the legacy fixed defaults (orphan from an older build). */
    static int[] enginePorts() {
        return enginePorts(sessionSocksPort, sessionPsiphonPort);
    }
    static int[] enginePorts(int socks, int psiphon) {
        java.util.LinkedHashSet<Integer> ports =
                new java.util.LinkedHashSet<>();
        if (socks > 0) ports.add(socks);
        if (psiphon > 0) ports.add(psiphon);
        // Legacy fixed ports only for the no-session orphan check:
        // waiting on a squatter there delayed every disconnect of
        // a random-port session (audit v2.50).
        if (ports.isEmpty()) {
            ports.add(SOCKS_PORT);
            ports.add(PSIPHON_SOCKS_PORT);
        }
        int[] out = new int[ports.size()];
        int i = 0;
        for (int p : ports) out[i++] = p;
        return out;
    }
}
