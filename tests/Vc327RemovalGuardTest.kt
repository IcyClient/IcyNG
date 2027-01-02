package com.ali.icyng

import java.io.File

/** vc32700 removals keeper: sing-box engine/library,
 *  TUIC/Naive/AnyTLS/ShadowTLS, standalone Psiphon, Clash YAML
 *  import, typed-outbound JSON import and FLAG_SECURE are gone;
 *  Psiphon inside Aether, Xray JSON, Serverless/MITM custom,
 *  SIP008 and Hysteria2 via Xray stay. Stored removed profiles
 *  are retained fail-closed, never auto-deleted. Synthetic only. */
object Vc327RemovalGuardTest {
    private var passed = 0
    private var failed = 0
    private fun check(name: String, cond: Boolean) {
        if (cond) { passed++; println("PASS $name") }
        else { failed++; println("FAIL $name") }
    }

    @JvmStatic fun main(args: Array<String?>?) {
        // --- removed share-link schemes rejected
        val uuid = "11111111-2222-3333-4444-555555555555"
        check("tuic link rejected",
            Profile.parse("tuic://$uuid:synthetic-pass@example.com:443#t") == null)
        check("naive link rejected",
            Profile.parse("naive://user:synthetic-pass@example.com:443#n") == null)
        check("naive+https link rejected",
            Profile.parse("naive+https://user:synthetic-pass@example.com:443#n") == null)
        check("anytls link rejected",
            Profile.parse("anytls://synthetic-pass@example.com:8443#a") == null)
        check("shadowtls link rejected",
            Profile.parse("shadowtls://synthetic-pass@example.com:443#s") == null)
        check("standalone psiphon link rejected",
            Profile.parse("psiphon://example.com:443?region=DE#p") == null)
        check("removed schemes not imported",
            Profile.parseImport(
                "tuic://$uuid:pw@example.com:443\n" +
                    "anytls://pw@example.com:443\n" +
                    "psiphon://example.com:443?region=DE").isNullOrEmpty())
        check("isRemovedProtocol",
            Profile.isRemovedProtocol("tuic") &&
                Profile.isRemovedProtocol(" Naive ") &&
                Profile.isRemovedProtocol("anytls") &&
                Profile.isRemovedProtocol("shadowtls") &&
                !Profile.isRemovedProtocol("psiphon") &&
                !Profile.isRemovedProtocol("aether") &&
                !Profile.isRemovedProtocol("hysteria2") &&
                !Profile.isRemovedProtocol(null))
        check("isRemovedLink",
            Profile.isRemovedLink("tuic://x") &&
                Profile.isRemovedLink("naive+https://x") &&
                Profile.isRemovedLink("anytls://x") &&
                Profile.isRemovedLink("shadowtls://x") &&
                !Profile.isRemovedLink("psiphon://x") &&
                !Profile.isRemovedLink("hysteria2://x"))

        // --- typed-outbound JSON: ALL types rejected unsupported
        val typed = "{\"outbounds\":[" +
            "{\"type\":\"tuic\",\"tag\":\"t\",\"server\":\"example.com\",\"server_port\":443,\"uuid\":\"$uuid\",\"password\":\"pw\"}," +
            "{\"type\":\"naive\",\"tag\":\"n\",\"server\":\"example.com\",\"server_port\":443,\"username\":\"u\",\"password\":\"pw\"}," +
            "{\"type\":\"anytls\",\"tag\":\"a\",\"server\":\"example.com\",\"server_port\":443,\"password\":\"pw\"}," +
            "{\"type\":\"shadowtls\",\"tag\":\"s\",\"server\":\"example.com\",\"server_port\":443,\"version\":3,\"password\":\"pw\"}," +
            "{\"type\":\"hysteria2\",\"tag\":\"h\",\"server\":\"example.com\",\"server_port\":443,\"password\":\"pw\",\"tls\":{\"enabled\":true,\"server_name\":\"example.com\"}}," +
            "{\"type\":\"vless\",\"tag\":\"v\",\"server\":\"example.net\",\"server_port\":443,\"uuid\":\"$uuid\",\"tls\":{\"enabled\":true,\"server_name\":\"example.net\"}}" +
            "]}"
        val report = Profile.parseJsonImportReport(typed)!!
        val protos = report.profiles!!.map { it!!.protocol }
        check("typed all types rejected incl kept protocols",
            protos.isEmpty() && report.rejectedUnsupported == 6)
        // Xray JSON (protocol key) still imports.
        val xray = Profile.parseImport(
            "{\"outbounds\":[{\"protocol\":\"vless\",\"tag\":\"v\"," +
                "\"settings\":{\"address\":\"example.net\",\"port\":443," +
                "\"id\":\"$uuid\"},\"streamSettings\":{\"network\":\"tcp\"," +
                "\"security\":\"tls\",\"tlsSettings\":{\"serverName\":\"example.net\"}}}]}")!!
        check("xray json vless still imports",
            xray.size == 1 && xray[0]!!.protocol == "vless")
        // Serverless/MITM full Xray config still imports as custom.
        val serverless = Profile.parseImport(
            "[{\"remarks\":\"Serverless-test\"," +
                "\"inbounds\":[{\"tag\":\"mixed-in\",\"protocol\":\"mixed\",\"port\":10808}]," +
                "\"outbounds\":[{\"tag\":\"direct\",\"protocol\":\"freedom\"}]}]")!!
        check("serverless custom still imports",
            serverless.size == 1 && serverless[0]!!.protocol == "custom")
        // SIP008 shadowsocks still imports direct.
        val sip008 = Profile.parseImport(
            "{\"servers\":[{\"server\":\"example.com\",\"server_port\":8388," +
                "\"method\":\"aes-256-gcm\",\"password\":\"pw\"," +
                "\"remarks\":\"sip008\"}]}")!!
        check("sip008 still imports",
            sip008.size == 1 && sip008[0]!!.protocol == "shadowsocks")

        // --- Clash YAML not imported, marked truncated+invalid
        val yaml = "proxies:\n" +
            "  - name: h1\n    type: hysteria2\n    server: 1.2.3.4\n" +
            "    port: 443\n    password: secret\n" +
            "  - name: v1\n    type: vless\n    server: 5.6.7.8\n" +
            "    port: 443\n    uuid: $uuid\n"
        val clash = Profile.parseImportResult(yaml)!!
        check("clash yaml not imported", clash.profiles!!.isEmpty())
        check("clash yaml truncated+invalid protects subscription",
            clash.truncated && clash.invalid >= 1)

        // --- FLAG_SECURE removed from MainActivity
        val main = File(
            "app/src/main/java/com/ali/icyng/MainActivity.kt").readText()
        check("flag-secure absent", !main.contains("FLAG_SECURE"))

        // --- Aether Psiphon-only still connectable, args carry region
        val psiOnly = Profile.parse(
            "aether://?protocol=masque&psiphon=only&psiphon_region=DE#psi")
        check("aether psiphon-only parses",
            psiOnly != null && psiOnly.protocol == "aether" &&
                psiOnly.param("psiphon") == "only")
        check("aether psiphon-only connectable",
            psiOnly != null && psiOnly.isConnectable())
        val psiArgs = if (psiOnly == null) emptyList<String?>()
            else AetherEngine.buildArgs(psiOnly, "/tmp", "/tmp")!!
        check("aether psiphon-only args",
            psiArgs.contains("--psiphon-only") &&
                psiArgs.contains("--psiphon-region") &&
                psiArgs.contains("DE"))

        // --- Hysteria2 still parses and is connectable (via Xray)
        val hy2 = Profile.parse(
            "hysteria2://synthetic-pass@example.com:443?sni=example.com#hy2")
        check("hysteria2 parses", hy2 != null && hy2.protocol == "hysteria2")
        check("hysteria2 connectable", hy2 != null && hy2.isConnectable())
        val hy2Cfg = if (hy2 == null) "" else
            XrayConfig.build(hy2, XrayConfig.Options()) ?: ""
        check("hysteria2 xray config", hy2Cfg.contains("hysteria"))

        // --- stored removed profiles retained fail-closed
        val stored = "{\"version\":2,\"profiles\":[" +
            "{\"name\":\"keep\",\"protocol\":\"vless\",\"address\":\"example.com\",\"port\":443,\"credential\":\"$uuid\",\"params\":{\"security\":\"tls\",\"sni\":\"example.com\"}}," +
            "{\"name\":\"t\",\"protocol\":\"tuic\",\"address\":\"example.com\",\"port\":443,\"credential\":\"$uuid:pw\",\"params\":{}}," +
            "{\"name\":\"n\",\"protocol\":\"naive\",\"address\":\"example.com\",\"port\":443,\"credential\":\"u:pw\",\"params\":{}}," +
            "{\"name\":\"a\",\"protocol\":\"anytls\",\"address\":\"example.com\",\"port\":8443,\"credential\":\"pw\",\"params\":{}}," +
            "{\"name\":\"s\",\"protocol\":\"shadowtls\",\"address\":\"example.com\",\"port\":443,\"credential\":\"pw\",\"params\":{\"version\":\"3\"}}," +
            "{\"name\":\"psi\",\"protocol\":\"psiphon\",\"address\":\"\",\"port\":0,\"credential\":\"\",\"params\":{\"region\":\"DE\",\"psiphon_mode\":\"cdn\",\"customKeep\":\"yes\"}}" +
            "],\"subscriptions\":[{\"url\":\"https://sub.example.com/link\"}]," +
            "\"selectedId\":\"\",\"rules\":[]}"
        val data = StoreData.decode(stored)!!
        val keptProtos = data.profiles!!.map { it!!.protocol }
        check("stored removed retained not auto-deleted",
            keptProtos.containsAll(
                listOf("tuic", "naive", "anytls", "shadowtls")) &&
                !keptProtos.contains("psiphon"))
        val retained = data.profiles!!.filter {
            Profile.isRemovedProtocol(it!!.protocol)
        }
        check("stored removed fail-closed unsupported:protocol",
            retained.size == 4 && retained.all {
                it!!.connectability() == "unsupported:protocol" &&
                    !it.isConnectable()
            })
        check("stored removed no ping/auto-delete",
            retained.all { !it!!.pingApplicable() && !it.tcpPingApplicable() })
        check("badge shows protocol unsupported",
            main.contains("unsupported_badge") &&
                main.contains("connectability()"))
        check("removedProfiles counts retained",
            data.removedProfiles == 4 && data.droppedRecords == 0)
        check("stored other data preserved",
            keptProtos.contains("vless") &&
                data.subscriptions!!.size == 1)
        check("save not blocked by removed profiles",
            !StoreData.saveWouldWipe(data, data.copy(), false))
        val roundTrip = StoreData.decode(StoreData.encode(data))!!
        check("save preserves retained removed profiles",
            roundTrip.profiles!!.map { it!!.protocol }.containsAll(
                listOf("tuic", "naive", "anytls", "shadowtls", "vless")) &&
                roundTrip.removedProfiles == 4 &&
                roundTrip.subscriptions!!.size == 1)

        // --- stored standalone Psiphon migrates to Aether only-shape
        val migrated = data.profiles!!.firstOrNull {
            it!!.protocol == "aether"
        }
        check("stored psiphon migrated to aether", migrated != null)
        check("migration psiphon=only param",
            migrated != null && migrated.param("psiphon") == "only")
        check("migration preserves region/params",
            migrated != null &&
                migrated.paramAny("psiphon_region", "region") == "DE" &&
                migrated.param("psiphon_mode") == "cdn" &&
                migrated.param("customKeep") == "yes")
        check("migration transient migratedFromId",
            migrated != null && !migrated.migratedFromId.isNullOrEmpty() &&
                migrated.migratedFromId != migrated.id)
        check("migrated connectable + region arg",
            migrated != null && migrated.isConnectable() &&
                AetherEngine.buildArgs(migrated, "/tmp", "/tmp")!!
                    .contains("--psiphon-region"))

        // Link-only legacy psiphon record migrates too.
        val linkOnly = StoreData.decode(
            "{\"version\":2,\"profiles\":[{\"name\":\"old-psi\"," +
                "\"link\":\"psiphon://example.com:443?region=FR&psiphon_mode=direct#old\"}]}")!!
        val linkMigrated = linkOnly.profiles!!.firstOrNull()
        check("link-only psiphon migrated",
            linkMigrated != null && linkMigrated.protocol == "aether" &&
                linkMigrated.param("psiphon") == "only" &&
                linkMigrated.paramAny("psiphon_region", "region") == "FR")

        println("Vc327RemovalGuardTest passed=$passed failed=$failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
