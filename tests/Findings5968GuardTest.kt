package com.ali.icyng

import java.io.File

/** Findings 59-67 (vc32900, part D): root DNS/DoT, bypass
 *  ranges, helper/probe validation, boot permission, hev
 *  stop/address, detour cycle signature, drag guards, unique
 *  log share, resource strings. Static/JVM only. */
object Findings5968GuardTest {
    private var passed = 0
    private var failed = 0
    private fun check(name: String, cond: Boolean) {
        if (cond) { passed++; println("PASS $name") }
        else { failed++; println("FAIL $name") }
    }
    private fun read(p: String): String =
        try { File(p).readText() } catch (t: Throwable) { "" }
    private fun throws(f: () -> Unit): Boolean =
        try { f(); false } catch (e: Throwable) { true }

    @JvmStatic fun main(args: Array<String?>?) {
        val k = "app/src/main/java/com/ali/icyng/"
        // 59/60 root script: CGNAT bypass, DoT drop before bypass.
        val svc = read(k + "IcyVpnService.kt")
        check("60 dns /32 route under bypass-lan",
            svc.contains("addRoute(dnsRoute59, 32)"))
        val routesBlock = svc.substringAfter("@JvmField val PUBLIC_V4_ROUTES")
            .substringBefore("ACTION_START")
        check("60 routes exclude cgnat loopback linklocal multicast",
            !routesBlock.contains("\"100.64.") &&
            !routesBlock.contains("\"127.") &&
            !routesBlock.contains("\"169.254.") &&
            !routesBlock.contains("\"224.") &&
            routesBlock.contains("\"100.128.0.0/9\"") &&
            routesBlock.contains("\"126.0.0.0/8\""))
        // 62 boot receiver: no signature permission.
        val manifest = read("app/src/main/AndroidManifest.xml")
        check("62 no boot signature permission",
            !manifest.contains("permission.BOOT") &&
            manifest.contains(".BootReceiver") &&
            manifest.contains("BOOT_COMPLETED"))
        // 63 hev address validation + checked stop.
        check("63 hev bad addr refused", throws {
            HevTun.configYaml(1400, "999.1.1.1", 10808, "u", "p",
                "warn", 300, 60)
        })
        check("63 hev good addr ok",
            HevTun.configYaml(1400, "172.19.0.1", 10808, "u", "p",
                "warn", 300, 60).contains("172.19.0.1"))
        check("63 hev stop checked",
            svc.contains("hev TUN stop unconfirmed"))
        // 64 detour signature: same endpoint/credential, diff SNI
        // is not a cycle; identical hops are.
        fun trojanHop(sni: String): Profile {
            val p = Profile()
            p.protocol = "trojan"; p.address = "hop.example.com"
            p.port = 443; p.credential = "secret"; p.name = "hop"
            p.params!!["security"] = "tls"; p.params!!["sni"] = sni
            p.refreshId(); return p
        }
        val inner = trojanHop("b.example.com")
        val outer = trojanHop("a.example.com")
        Profile.foldDetourProfile(outer, inner)
        val main = Profile()
        main.protocol = "vless"; main.address = "main.example.com"
        main.port = 443
        main.credential = "00000000-0000-4000-8000-000000000002"
        main.name = "main"; main.refreshId()
        Profile.foldDetourProfile(main, outer)
        check("64 diff-sni hops not cycle",
            main.detourChainProfiles()!!.size == 2)
        val innerSame = trojanHop("a.example.com")
        val outerSame = trojanHop("a.example.com")
        Profile.foldDetourProfile(outerSame, innerSame)
        val mainSame = Profile()
        mainSame.protocol = "vless"
        mainSame.address = "main.example.com"; mainSame.port = 443
        mainSame.credential = "00000000-0000-4000-8000-000000000003"
        mainSame.name = "main"; mainSame.refreshId()
        Profile.foldDetourProfile(mainSame, outerSame)
        check("64 identical hops cycle", throws {
            mainSame.detourChainProfiles()
        })
        // 65 duplicate-id drag refusal (pure helpers).
        fun named(id: String): Profile {
            val p = Profile(); p.id = id; p.name = id
            p.protocol = "vless"; return p
        }
        val dup = arrayListOf<Profile?>(named("a"), named("a"),
            named("b"))
        check("65 dup profile id refused",
            !Organize.moveProfileToIndex(dup, "a", 2))
        fun namedRule(id: String): Routing.Rule {
            val r = Routing.Rule(id, "direct"); r.id = id; return r
        }
        val dupRules = arrayListOf<Routing.Rule?>(namedRule("r"),
            namedRule("r"), namedRule("x"))
        check("65 dup rule id refused",
            !Routing.moveRuleToIndex(dupRules, "r", 2))
        val ma = read(k + "MainActivity.kt")
        check("65 drag autoscroll + locked feedback",
            ma.contains("ACTION_DRAG_LOCATION") &&
            ma.contains("dragAutoScroll") &&
            ma.contains("R.string.drag_locked_refused") &&
            ma.contains("setStrCommit(\"serverSort\", \"manual\")"))
        // 66 unique log share name + revoke of previous.
        check("66 unique log share",
            ma.contains("icyng-log-\" +") &&
            ma.contains("revokeUriPermission") &&
            !ma.contains("File(dir, \"icyng-log.txt\")"))
        // 67 new keys in all 16 values folders, translated
        // (no translation-debt marker remains).
        val keys = listOf("drag_reorder", "drag_locked_refused",
            "drag_duplicate_id", "log_search_hint", "log_share_file",
            "log_raw_logcat", "log_logcat_button",
            "log_share_filtered", "log_copy_filtered",
            "user_assets_title", "user_assets_add",
            "user_assets_sha256_invalid")
        val res = File("app/src/main/res")
        val folders = res.listFiles()!!.filter {
            it.isDirectory && it.name.startsWith("values") }
        check("67 five values folders", folders.size == 5)
        for (folder in folders) {
            val xml = read("app/src/main/res/" + folder.name +
                "/strings.xml")
            check("67 keys " + folder.name,
                keys.all { xml.contains("name=\"" + it + "\"") })
            if (folder.name != "values" &&
                    folder.name != "values-fa") {
                check("67 translated " + folder.name,
                    !xml.contains("translation debt (finding 67)"))
            }
        }
        println("Findings5968GuardTest passed=$passed failed=$failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
