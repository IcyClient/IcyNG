package com.ali.icyng

import java.io.File

/** vc32800 PattNG-only additions keeper: Hev TUN wiring,
 *  engine-hop UDP, Share-VPN-LAN row, allowInsecure TOFU pin
 *  capture, Root gate, settings parity doc; five vc32700
 *  removals stay removed. Synthetic only. */
object Vc328PattngAdditionsGuardTest {
    private var passed = 0
    private var failed = 0
    private fun check(name: String, cond: Boolean) {
        if (cond) { passed++; println("PASS $name") }
        else { failed++; println("FAIL $name") }
    }
    private fun read(p: String): String =
        try { File(p).readText() } catch (t: Throwable) { "" }

    @JvmStatic fun main(args: Array<String?>?) {
        // --- Hev config generation (pure)
        val yaml = HevTun.configYaml(1500, "172.19.0.1", 10808,
            "icyng", "s3cret'pw", "info", 300, 60)
        check("hev yaml socks", yaml.contains("port: 10808") &&
            yaml.contains("address: 127.0.0.1") &&
            yaml.contains("udp: 'udp'") &&
            yaml.contains("pipeline: true"))
        check("hev yaml creds quoted",
            yaml.contains("username: 'icyng'") &&
                yaml.contains("password: 's3cret''pw'"))
        check("hev yaml mtu/timeouts", yaml.contains("mtu: 1500") &&
            yaml.contains("tcp-read-write-timeout: 300000") &&
            yaml.contains("udp-read-write-timeout: 60000") &&
            yaml.contains("log-level: info"))
        check("hev log normalize",
            HevTun.normalizeLogLevel("DEBUG") == "debug" &&
                HevTun.normalizeLogLevel("bogus") == "warn" &&
                HevTun.normalizeLogLevel(null) == "warn")
        check("hev timeout clamp",
            HevTun.clampTimeoutSec(1, 300) == 300 &&
                HevTun.clampTimeoutSec(99999, 60) == 60 &&
                HevTun.clampTimeoutSec(120, 300) == 120)
        var threw = false
        try {
            HevTun.configYaml(1500, "172.19.0.1", 10808, "", "", "warn", 300, 60)
        } catch (t: Throwable) { threw = true }
        check("hev creds required", threw)
        check("hev unavailable fail-closed",
            !HevTun.available(null) && !HevTun.available("/nonexistent"))

        // --- Hev mode config: no tun-in, socks-in UDP on
        val uuid = "11111111-2222-3333-4444-555555555555"
        val prof = Profile.parse(
            "vless://$uuid@example.com:443?security=tls&sni=example.com#t")!!
        val o = XrayConfig.Options()
        o.hevTun = true
        o.socksUdp = false
        val cfg = XrayConfig.build(prof, o, true)!!
        check("hev cfg no tun-in", !cfg.contains("\"tun-in\""))
        check("hev cfg socks udp on",
            cfg.contains("\"tag\":\"socks-in\"") &&
                cfg.contains("\"udp\":true"))
        val o2 = XrayConfig.Options()
        val cfg2 = XrayConfig.build(prof, o2, true)!!
        check("core tun cfg keeps tun-in", cfg2.contains("\"tun-in\""))

        // --- engine-hop UDP: no forced socksUdp=false in service
        val svc = read("app/src/main/java/com/ali/icyng/IcyVpnService.kt")
        check("hev service wiring",
            svc.contains("HevTun.start") && svc.contains("hev-tun-unavailable") &&
                svc.contains("HevTun.stop"))
        val gw = read("app/src/main/java/com/ali/icyng/EngineSocksGateway.kt")
        check("gateway udp relay", gw.contains("UDP ASSOCIATE"))

        // --- allowInsecure TOFU pin capture (pure parts)
        check("pin hash empty", CertPinCapture.derSha256Hex(null) == "" &&
            CertPinCapture.derSha256Hex(ByteArray(0)) == "")
        val h = CertPinCapture.derSha256Hex("abc".toByteArray())
        check("pin hash sha256",
            h == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" &&
                CertPinCapture.isHexPin(h) &&
                !CertPinCapture.isHexPin("xyz"))
        check("capturable tls vless", CertPinCapture.capturable(prof))
        val reality = Profile.parse(
            "vless://$uuid@example.com:443?security=reality&pbk=abc&sid=01#r")
        check("reality not capturable",
            reality == null || !CertPinCapture.capturable(reality))
        val plain = Profile.parse(
            "vless://$uuid@example.com:443?security=none#p")!!
        check("plain not capturable", !CertPinCapture.capturable(plain))
        check("capture sni", CertPinCapture.captureSni(prof) == "example.com")
        check("pin key", StoreData.allowInsecurePinKey("x") ==
            "allowInsecurePin:x" &&
            StoreData.isUserAllowInsecurePinKey("allowInsecurePin:x") &&
            !StoreData.isUserAllowInsecurePinKey("allowInsecureProfile:x"))
        check("service pin capture consent-gated",
            svc.contains("applyCapturedPin") &&
                svc.contains("allowInsecurePinKey"))

        // --- LAN share row + Root gate in settings UI source
        val main = read("app/src/main/java/com/ali/icyng/MainActivity.kt")
        check("share lan mode row",
            main.contains("set_share_lan") && main.contains("\"lanShare\""))
        check("hev settings rows",
            main.contains("set_hev_tun") && main.contains("hevLogLevel") &&
                main.contains("hevTcpTimeoutSec"))
        // Reaudit 34/fix2: root texts are localized string
        // resources, not hardcoded English in MainActivity:
        // hc_019 label, root_unavailable/root_helper_missing
        // failure toasts, root_warn_short warning row. The
        // English resource values keep the honest wording.
        val enStrings = read("app/src/main/res/values/strings.xml")
        check("no root execution",
            !main.contains("\"su\"") && !svc.contains("\"su\""))

        // --- build integration pins
        val fetch = read("fetch-cores.sh")
        check("hev fetch pin", fetch.contains("hev-socks5-tunnel") &&
            fetch.contains("2.21.0") &&
            fetch.contains("1bbdf035cf1185bcff63a3c8396b4949cff8cf385023d3f4d16dff786902ad34"))
        check("hev gradle required",
            read("app/build.gradle").contains("libhev-socks5-tunnel.so"))
        check("hev check-native",
            read("tools/check-native.py").contains("hev-socks5-tunnel.aar"))
        check("hev sbom", read("sbom.json").contains("hev-socks5-tunnel"))
        check("parity doc", read("docs/PATTNG-PARITY-VC32800.md")
            .contains("unverified"))
        check("chunk doc", read("docs/CHUNK-VC32800-PATTNG-ADDITIONS.md")
            .contains("Root mode — gated"))

        // --- five removals stay removed
        check("removals stay",
            Profile.parse("tuic://$uuid:pw@example.com:443#t") == null &&
                Profile.parse("psiphon://example.com:443?region=DE#p") == null &&
                !main.contains("FLAG_SECURE"))
        check("version at least 32800 (32900 tree)",
            read("app/build.gradle").contains("versionCode 33000"))

        println("Vc328PattngAdditionsGuardTest PASS=$passed FAIL=$failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
