package com.ali.icyng;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStreamReader;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * sing-box second engine (SagerNet sing-box v1.14.11, GPL-3.0, official
 * android release binary bundled unmodified as libsingbox.so child
 * process; no official libbox AAR is published in the release assets).
 * Exposes SOCKS on a fresh random loopback port per start (v2.56,
 * like Aether; 1820 is only the legacy default for tests/config
 * building) with session credentials; the Xray TUN hops through it
 * (XrayConfig.buildSocksHop), exactly like the Aether engine. Own package
 * is disallowed from the TUN, so engine traffic never loops.
 *
 * Protocols served here are only those the official core actually
 * supports (verified offline with `sing-box check`): TUIC, NaiveProxy,
 * AnyTLS and ShadowTLS (with a Shadowsocks detour). Mieru/Sudoku/
 * TrustTunnel/Juicity/ShadowQUIC/SSTP are NOT in the official core
 * (fork-only) and are never shown as connectable.
 */
public final class SingBoxEngine {
    public static final int SOCKS_PORT = 1820;
    public static final String VERSION = "1.14.11";

    public interface LogSink { void log(String line); }

    private Process process;
    private Thread logThread;
    private volatile boolean running = false;
    private File configFile;
    private volatile long generation = 0;
    /** Honoured waitPortsFree result (audit v2.52). */
    public volatile boolean lastStopPortFree = true;
    /** Live session bind (v2.56): a FIXED loopback port let any
     *  app squat 1820 (DoS) or find the authenticated inbound
     *  trivially. Each start binds a fresh random high port;
     *  only this process knows it, and the inbound still
     *  requires the session credentials. 0 = no live session. */
    private static volatile int sessionPort = 0;
    private static volatile Object sessionOwner = null;
    private int myPort = 0;
    private volatile String myUser = "";
    private volatile String myPass = "";
    public static int sessionPort() { return sessionPort; }
    /** Port this instance actually bound (legacy default when
     *  not started, for config-building tests only). */
    public int socksPort() {
        return myPort > 0 ? myPort : SOCKS_PORT;
    }

    public static boolean isSingBoxProtocol(String protocol) {
        return "tuic".equals(protocol) || "naive".equals(protocol)
                || "anytls".equals(protocol) || "shadowtls".equals(protocol);
    }

    public static boolean available(String nativeLibDir) {
        return nativeLibDir != null
                && new File(nativeLibDir, "libsingbox.so").canExecute();
    }

    public boolean isRunning() {
        if (!running || process == null) return false;
        try { process.exitValue(); return false; }
        catch (IllegalThreadStateException e) { return true; }
    }

    // ---------------------------------------------------------- config

    private static Map<String, Object> obj(Object... kv) {
        Map<String, Object> m = new LinkedHashMap<>();
        for (int i = 0; i + 1 < kv.length; i += 2) {
            if (kv[i + 1] != null) m.put(String.valueOf(kv[i]), kv[i + 1]);
        }
        return m;
    }

    private static String firstNonEmpty(String... vals) {
        for (String v : vals) if (v != null && !v.trim().isEmpty()) return v.trim();
        return "";
    }

    private static boolean truthy(String v) {
        return v != null && (v.equalsIgnoreCase("true") || v.equals("1")
                || v.equalsIgnoreCase("yes") || v.equalsIgnoreCase("on"));
    }

    /** TLS block shared by the sing-box protocols. Insecure is only
     *  emitted when the user config explicitly asks for it. */
    static Map<String, Object> tlsBlock(Profile p, String defaultAlpn) {
        Map<String, Object> tls = obj("enabled", Boolean.TRUE);
        String sni = firstNonEmpty(p.paramAny("sni", "server_name", "serverName", "peer"), p.address);
        tls.put("server_name", sni);
        String alpn = firstNonEmpty(p.param("alpn"), defaultAlpn);
        if (!alpn.isEmpty()) {
            List<Object> list = new ArrayList<>();
            for (String a : alpn.split(",")) if (!a.trim().isEmpty()) list.add(a.trim());
            if (!list.isEmpty()) tls.put("alpn", list);
        }
        // Only explicit user toggle (owner), never imported value,
        // and never together with a valid pin (insecure would
        // defeat it). Invalid pins are dropped below.
        if (truthy(p.param("user_allow_insecure"))
                && !p.hasValidPin()) {
            tls.put("insecure", Boolean.TRUE);
        }
        if (truthy(p.param("disable_sni"))) {
            tls.put("disable_sni", Boolean.TRUE);
        }
        String ech = p.param("ech");
        if (!ech.isEmpty() && !ech.equalsIgnoreCase("off")
                && !ech.equalsIgnoreCase("auto")) {
            // sing-box schema: ech.config is a LIST of config
            // strings, not a bare string.
            java.util.List<Object> echCfg = new ArrayList<>();
            echCfg.add(ech);
            tls.put("ech", obj("enabled", Boolean.TRUE, "config", echCfg));
        }
        // Reality + certificate pin must survive into sing-box TLS;
        // dropping them silently weakened the hop/main TLS.
        if ("reality".equalsIgnoreCase(p.param("security"))) {
            tls.put("reality", obj("enabled", Boolean.TRUE,
                    "public_key", p.param("pbk"),
                    "short_id", p.param("sid")));
        }
        // SPKI pin only (base64): a DER cert pin is a different
        // hash; converting its encoding does not make it an SPKI
        // pin, so it is never emitted here.
        String pin = p.spkiPin();
        if (!pin.isEmpty()) {
            tls.put("certificate_public_key_sha256",
                    java.util.Collections.singletonList(pin));
        }
        String fp = p.paramAny("fp", "fingerprint", "utls");
        if (!fp.isEmpty() && !"none".equalsIgnoreCase(fp)) {
            tls.put("utls", obj("enabled", Boolean.TRUE, "fingerprint", fp));
        }
        return tls;
    }

    /** One sing-box outbound for a sing-box profile (pure, unit-tested). */
    public static Map<String, Object> outbound(Profile p, String tag) {
        switch (p.protocol) {
            case "tuic": {
                String uuid = p.credential;
                String password = p.param("password");
                int colon = uuid.indexOf(':');
                if (colon > 0 && password.isEmpty()) {
                    password = uuid.substring(colon + 1);
                    uuid = uuid.substring(0, colon);
                }
                Map<String, Object> o = obj(
                        "type", "tuic", "tag", tag,
                        "server", p.address, "server_port", (long) p.port,
                        "uuid", uuid,
                        "congestion_control",
                            firstNonEmpty(p.paramAny("congestion_control", "congestionControl"), "bbr"),
                        "udp_relay_mode",
                            firstNonEmpty(p.paramAny("udp_relay_mode", "udpRelayMode"), "native"),
                        "tls", tlsBlock(p, "h3"));
                if (!password.isEmpty()) o.put("password", password);
                if (truthy(p.paramAny("zero_rtt_handshake", "zeroRtt", "reduce_rtt"))) {
                    o.put("zero_rtt_handshake", Boolean.TRUE);
                }
                if (truthy(p.param("udp_over_stream"))) {
                    o.put("udp_over_stream", Boolean.TRUE);
                }
                String hb = p.paramAny("heartbeat", "heartbeat_interval");
                if (!hb.isEmpty()) o.put("heartbeat", hb);
                return o;
            }
            case "naive": {
                Map<String, Object> o = obj(
                        "type", "naive", "tag", tag,
                        "server", p.address, "server_port", (long) p.port,
                        "tls", tlsBlock(p, ""));
                String user = firstNonEmpty(p.param("username"), splitUser(p.credential)[0]);
                String pass = firstNonEmpty(p.param("password"), splitUser(p.credential)[1]);
                if (!user.isEmpty()) o.put("username", user);
                if (!pass.isEmpty()) o.put("password", pass);
                if (truthy(p.paramAny("insecure_concurrency", "insecureConcurrency"))) {
                    o.put("insecure_concurrency", 4L);
                }
                if (truthy(p.param("quic"))) {
                    o.put("quic", Boolean.TRUE);
                    String cc = p.param("quic_congestion_control");
                    if (!cc.isEmpty()) o.put("quic_congestion_control", cc);
                }
                return o;
            }
            case "anytls": {
                Map<String, Object> o = obj(
                        "type", "anytls", "tag", tag,
                        "server", p.address, "server_port", (long) p.port,
                        "password", firstNonEmpty(p.param("password"), p.credential),
                        "tls", tlsBlock(p, ""));
                String idleCheck = p.paramAny("idle_session_check_interval", "idleCheck");
                if (!idleCheck.isEmpty()) o.put("idle_session_check_interval", idleCheck);
                String idleTimeout = p.paramAny("idle_session_timeout", "idleTimeout");
                if (!idleTimeout.isEmpty()) o.put("idle_session_timeout", idleTimeout);
                int minIdle = Profile.parseInt(p.paramAny("min_idle_session", "minIdle"));
                if (minIdle > 0) o.put("min_idle_session", (long) minIdle);
                return o;
            }
            case "shadowtls": {
                int version = Profile.parseInt(p.param("version"));
                if (version < 1 || version > 3) version = 3;
                Map<String, Object> o = obj(
                        "type", "shadowtls", "tag", tag,
                        "server", p.address, "server_port", (long) p.port,
                        "version", (long) version,
                        "tls", tlsBlock(p, ""));
                String password = firstNonEmpty(p.param("password"), p.credential);
                if (!password.isEmpty()) o.put("password", password);
                // The real proxy outbound rides through ShadowTLS via detour.
                o.put("detour", tag + "-ss");
                return o;
            }
            default:
                throw new IllegalArgumentException("not a sing-box protocol: " + p.protocol);
        }
    }

    private static String[] splitUser(String credential) {
        if (credential == null) return new String[]{"", ""};
        int c = credential.indexOf(':');
        if (c < 0) return new String[]{credential, ""};
        return new String[]{credential.substring(0, c), credential.substring(c + 1)};
    }

    /** Shadowsocks detour outbound required by ShadowTLS. */
    static Map<String, Object> shadowTlsDetour(Profile p, String tag) {
        String method = firstNonEmpty(p.paramAny("ss_method", "ssMethod", "method"),
                "2022-blake3-aes-128-gcm");
        String password = p.paramAny("ss_password", "ssPassword");
        String server = firstNonEmpty(p.paramAny("ss_server", "ssServer"), p.address);
        int port = Profile.parseInt(p.paramAny("ss_port", "ssPort"));
        if (port <= 0) port = p.port;
        return obj("type", "shadowsocks", "tag", tag,
                "server", server, "server_port", (long) port,
                "method", method, "password", password);
    }

    /** sing-box outbound for an imported detour hop, or null. */
    static Map<String, Object> detourOutbound(Profile hop, String tag) {
        switch (hop.protocol) {
            case "socks": case "http": {
                Map<String, Object> o = obj(
                        "type", hop.protocol, "tag", tag,
                        "server", hop.address, "server_port", (long) hop.port);
                if (!hop.credential.isEmpty()) o.put("username", hop.credential);
                if (!hop.param("pass").isEmpty()) o.put("password", hop.param("pass"));
                if ("http".equals(hop.protocol)
                        && "tls".equals(hop.param("security"))) {
                    o.put("tls", tlsBlock(hop, ""));
                }
                return o;
            }
            case "shadowsocks":
                if (!hop.param("plugin").isEmpty()) return null;
                return obj("type", "shadowsocks", "tag", tag,
                        "server", hop.address, "server_port", (long) hop.port,
                        "method", firstNonEmpty(hop.param("method"),
                                "2022-blake3-aes-128-gcm"),
                        "password", hop.credential);
            case "trojan": case "vless": case "vmess": {
                Map<String, Object> o = obj(
                        "type", hop.protocol, "tag", tag,
                        "server", hop.address, "server_port", (long) hop.port);
                if ("trojan".equals(hop.protocol)) {
                    o.put("password", hop.credential);
                } else {
                    o.put("uuid", hop.credential);
                    if (!hop.param("flow").isEmpty()) o.put("flow", hop.param("flow"));
                }
                // Trojan defaults to TLS (as in Xray): a hop with
                // no security field must not dial plaintext and
                // leak its password (audit v2.38).
                String hopSec = hop.param("security");
                if ("trojan".equals(hop.protocol) && hopSec.isEmpty())
                    hopSec = "tls";
                if (!hopSec.isEmpty() && !"none".equals(hopSec)) {
                    o.put("tls", tlsBlock(hop, ""));
                }
                // Fields sing-box hop cannot carry: explicit
                // rejection instead of silent drop (audit v2.38).
                if ("vmess".equals(hop.protocol)
                        && (!hop.param("scy").isEmpty()
                            && !"auto".equals(hop.param("scy"))
                            || !hop.param("encryption").isEmpty()
                            && !"auto".equals(hop.param("encryption"))))
                    return null;
                // Carry transport (ws/grpc/httpupgrade) into the hop;
                // dropping it silently changed how the hop is dialed.
                String ht = hop.param("type", "tcp")
                        .toLowerCase(java.util.Locale.ROOT);
                if ("websocket".equals(ht)) ht = "ws";
                if ("ws".equals(ht) || "httpupgrade".equals(ht)) {
                    Map<String, Object> tr = obj("type", ht,
                            "path", hop.param("path", "/"));
                    if (!hop.param("host").isEmpty()) {
                        tr.put("headers", obj("Host", hop.param("host")));
                    }
                    o.put("transport", tr);
                } else if ("grpc".equals(ht)) {
                    o.put("transport", obj("type", "grpc",
                            "service_name", hop.paramAny("serviceName",
                                    "path")));
                } else if (!ht.isEmpty() && !"tcp".equals(ht)
                        && !"raw".equals(ht)) {
                    return null; // unsupported hop transport: explicit
                }
                return o;
            }
            default:
                return null;
        }
    }

    /**
     * Full sing-box config: loopback SOCKS inbound -> profile outbound.
     * DNS stays with the Xray TUN layer; sing-box only dials the server,
     * resolving its hostname with the system resolver (own package is
     * outside the TUN, so no loop and no TUN DNS leak for app traffic).
     */
    public static String buildConfig(Profile p) {
        return buildConfig(p, "", "");
    }

    /** With session credentials the loopback SOCKS inbound
     *  requires username/password (audit v2.44A): any other app
     *  on the device could otherwise ride the loopback inbound
     *  unauthenticated. The Xray hop authenticates with the
     *  same pair (XrayConfig.Options.engineSocks*). */
    public static String buildConfig(Profile p, String user,
                                     String pass) {
        return buildConfig(p, user, pass, SOCKS_PORT);
    }

    /** Config bound to the random session port (v2.56). An
     *  out-of-range port is an explicit error, never a silent
     *  fallback to the fixed legacy port. */
    public static String buildConfig(Profile p, String user,
                                     String pass, int port) {
        if (port < 1 || port > 65535) {
            throw new IllegalArgumentException(
                    "bad sing-box socks port: " + port);
        }
        if (!isSingBoxProtocol(p.protocol)) {
            throw new IllegalArgumentException("not a sing-box protocol: " + p.protocol);
        }
        List<Object> outbounds = new ArrayList<>();
        Map<String, Object> main = outbound(p, "proxy");
        outbounds.add(main);
        if ("shadowtls".equals(p.protocol)) {
            // Generic detour on ShadowTLS was silently ignored
            // (audit v2.30): explicit error, never direct dial.
            if (!p.param("detour_protocol").isEmpty()
                    || p.detourProfile() != null) {
                throw new IllegalArgumentException(
                        "unsupported detour for shadowtls");
            }
            outbounds.add(shadowTlsDetour(p, "proxy-ss"));
        } else {
            // Generic detour chain folded in at JSON import (row 36):
            // the sing-box outbound dials through the hop outbound.
            Profile hop = p.detourProfile();
            if (hop != null) {
                Map<String, Object> hopOut = detourOutbound(hop, "proxy-detour");
                if (hopOut == null) {
                    // Never silently dial direct past a configured hop.
                    throw new IllegalArgumentException(
                            "unsupported detour protocol: " + hop.protocol);
                }
                main.put("detour", "proxy-detour");
                outbounds.add(hopOut);
            }
        }
        outbounds.add(obj("type", "direct", "tag", "direct"));
        Map<String, Object> inbound = obj(
                "type", "socks", "tag", "socks-in",
                "listen", "127.0.0.1", "listen_port", (long) port);
        if (Health.loopbackCredsUsable(user, pass)) {
            inbound.put("users", Arrays.asList(obj(
                    "username", user, "password", pass)));
        }
        Map<String, Object> cfg = obj(
                "log", obj("level", "warn", "timestamp", Boolean.TRUE),
                "inbounds", Arrays.asList(inbound),
                "outbounds", outbounds,
                "route", obj("final", "proxy"));
        return MiniJson.stringify(cfg);
    }

    // ---------------------------------------------------------- process

    public synchronized void start(Profile p, String nativeLibDir, File stateDir,
                                   LogSink sink) throws Exception {
        start(p, nativeLibDir, stateDir, sink, "", "");
    }

    public synchronized void start(Profile p, String nativeLibDir,
                                   File stateDir, LogSink sink,
                                   String user, String pass)
            throws Exception {
        stop();
        int port = AetherEngine.allocateSessionPort(
                AetherEngine.avoidPorts);
        if (port <= 0) {
            throw new IllegalStateException(
                    "no free sing-box socks port");
        }
        myPort = port;
        myUser = user == null ? "" : user;
        myPass = pass == null ? "" : pass;
        sessionPort = port;
        sessionOwner = this;
        try {
            startConfig(buildConfig(p, user, pass, port),
                    nativeLibDir, stateDir, sink, port);
        } catch (Exception e) {
            if (sessionOwner == this) {
                sessionPort = 0;
                sessionOwner = null;
            }
            myPort = 0;
            throw e;
        }
    }


    private synchronized void startConfig(String config, String nativeLibDir,
                                          File stateDir, LogSink sink,
                                          int port) throws Exception {
        if (!available(nativeLibDir)) {
            throw new IllegalStateException(
                    "sing-box engine unavailable on this CPU");
        }
        stateDir.mkdirs();
        File cfgFile = new File(stateDir, "config.json");
        // Credential config: owner-only tmp file, fsync, atomic rename.
        File tmp = new File(stateDir, "config.json.tmp");
        tmp.delete();
        try (FileOutputStream fos = new FileOutputStream(tmp)) {
            tmp.setReadable(false, false); tmp.setReadable(true, true);
            tmp.setWritable(false, false); tmp.setWritable(true, true);
            fos.write(config.getBytes(StandardCharsets.UTF_8));
            fos.getFD().sync();
        }
        if (!tmp.renameTo(cfgFile)) {
            tmp.delete();
            throw new IllegalStateException("sing-box config write failed");
        }
        cfgFile.setReadable(false, false); cfgFile.setReadable(true, true);
        cfgFile.setWritable(false, false); cfgFile.setWritable(true, true);
        // Validate with the official binary before run (pre-TUN error).
        Process check = new ProcessBuilder(
                new File(nativeLibDir, "libsingbox.so").getAbsolutePath(),
                "check", "-c", cfgFile.getAbsolutePath())
                .directory(stateDir).redirectErrorStream(true).start();
        // Drain on a thread and enforce the timeout BEFORE reading
        // to EOF: a hung check must not block start/stop forever
        // (startConfig/stop are synchronized) (audit v2.23).
        final StringBuilder checkOut = new StringBuilder();
        Thread drain = new Thread(() -> {
            try (BufferedReader r = new BufferedReader(
                    new InputStreamReader(check.getInputStream()))) {
                String line; int guard = 0;
                while ((line = Health.readBoundedLine(r, 4096)) != null && guard++ < 50)
                    synchronized (checkOut) {
                        checkOut.append(line).append('\n');
                    }
            } catch (Exception ignored) {}
        });
        drain.setDaemon(true); drain.start();
        boolean checkDone = waitExit(check, 15000);
        if (!checkDone) check.destroy();
        try { drain.join(1000); } catch (Exception ignored) {}
        if (!checkDone || check.exitValue() != 0) {
            cfgFile.delete();
            throw new IllegalStateException("sing-box check failed: "
                    + Health.redact(checkOut.toString().trim()));
        }
        try (Socket probe = new Socket()) {
            probe.connect(new InetSocketAddress("127.0.0.1", port), 300);
            cfgFile.delete();
            throw new IllegalStateException(
                    "engine port " + port + " already in use");
        } catch (java.io.IOException free) { /* expected */ }
        this.configFile = cfgFile;
        List<String> args = Arrays.asList(
                new File(nativeLibDir, "libsingbox.so").getAbsolutePath(),
                "run", "-c", cfgFile.getAbsolutePath(),
                "-D", stateDir.getAbsolutePath());
        ProcessBuilder pb = new ProcessBuilder(args);
        pb.directory(stateDir);
        pb.redirectErrorStream(true);
        pb.environment().clear();
        pb.environment().put("HOME", stateDir.getAbsolutePath());
        pb.environment().put("PATH", "/system/bin:/bin");
        final long gen = ++generation;
        process = pb.start();
        final Process proc = process;
        running = true;
        logThread = new Thread(() -> {
            try (BufferedReader r = new BufferedReader(
                    new InputStreamReader(proc.getInputStream()))) {
                String line;
                while ((line = Health.readBoundedLine(r, 4096)) != null) {
                    if (gen == generation && sink != null)
                        sink.log(Health.redact(line));
                }
            } catch (Exception ignored) {}
            if (gen == generation) running = false;
        }, "singbox-log");
        logThread.setDaemon(true);
        logThread.start();
    }

    public boolean waitSocks(long timeoutMs) {
        // timeout<=0: no overall cap (v2.46) — a slow-but-healthy
        // engine is never cut; only cancel (stop/start bumps
        // generation) or engine death ends the wait.
        final long gen = generation;
        final Process proc = process;
        final int port = socksPort();
        long deadline = timeoutMs <= 0 ? Long.MAX_VALUE
                : System.currentTimeMillis() + timeoutMs;
        while (System.currentTimeMillis() < deadline) {
            if (gen != generation || proc != process || !isRunning()) return false;
            try (Socket s = new Socket()) {
                s.connect(new InetSocketAddress("127.0.0.1", port), 1000);
                // Verify it is really our SOCKS inbound, not a
                // squatter that won the bind race: greeting must
                // select username/password when creds are set
                // (v2.56 audit).
                s.setSoTimeout(1000);
                java.io.OutputStream out = s.getOutputStream();
                out.write(new byte[]{5, 2, 0, 2});
                out.flush();
                java.io.InputStream in = s.getInputStream();
                int ver = in.read();
                int method = in.read();
                boolean wantAuth = Health.loopbackCredsUsable(
                        myUser, myPass);
                if (ver != 5 || method != (wantAuth ? 2 : 0)) {
                    throw new java.io.IOException(
                            "not the sing-box socks inbound");
                }
                Thread.sleep(250);
                return gen == generation && proc == process && isRunning();
            } catch (Exception e) {
                if (gen != generation) return false;
                try { Thread.sleep(300); } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                    return false;
                }
            }
        }
        return false;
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

    public synchronized void stop() {
        generation++;
        running = false;
        final int port = myPort;
        myPort = 0;
        // Only the owning instance clears the static session
        // port (v2.56, mirrors Aether v2.50 ownership).
        if (sessionOwner == this) {
            sessionPort = 0;
            sessionOwner = null;
        }
        if (configFile != null) { configFile.delete(); configFile = null; }
        if (process != null) {
            process.destroy();
            try {
                if (!waitExit(process, 600)) { // owner: stop is immediate
                    // SIGTERM ignored: force-kill (API26+ via reflection
                    // so minSdk 24 still compiles) or the engine keeps
                    // proxying on loopback after disconnect (audit v2.25).
                    try {
                        process.getClass().getMethod("destroyForcibly")
                                .invoke(process);
                    } catch (Exception e) {
                        // API 24/25 have no destroyForcibly: SIGKILL
                        // via Os.kill (API 21+) so a SIGTERM-deaf
                        // engine cannot keep proxying (audit v2.36).
                        try {
                            java.lang.reflect.Field pf =
                                    process.getClass().getDeclaredField("pid");
                            pf.setAccessible(true);
                            Class.forName("android.system.Os")
                                    .getMethod("kill", int.class, int.class)
                                    .invoke(null, pf.getInt(process), 9);
                        } catch (Exception e2) { process.destroy(); }
                    }
                    if (!waitExit(process, 600)) {
                        // Death unconfirmed: keep the reference and
                        // reap in background instead of dropping the
                        // only handle that can kill it.
                        final Process orphan = process;
                        new Thread(() -> {
                            for (int i = 0; i < 30; i++) {
                                try { orphan.exitValue(); return; }
                                catch (IllegalThreadStateException alive) {}
                                try { orphan.destroy(); } catch (Exception ignored) {}
                                try { Thread.sleep(1000); }
                                catch (InterruptedException ie) { return; }
                            }
                        }, "engine-reaper").start();
                    }
                }
            } catch (Exception ignored) {}
            process = null;
            // Verify the loopback SOCKS port is really free before
            // a restart/connect reuses it (bounded real check).
            lastStopPortFree = AetherEngine.waitPortsFree(
                    port > 0 ? new int[]{port, SOCKS_PORT}
                            : new int[]{SOCKS_PORT}, 3000);
        }
    }
}
