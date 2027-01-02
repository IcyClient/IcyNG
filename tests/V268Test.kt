package com.ali.icyng

open class V268Test {
    companion object {
        internal @JvmField var passed: Int = 0
        internal @JvmField var failed: Int = 0
        internal @JvmStatic fun check(n: String?, c: Boolean) {
            if (c) {
                passed++
                (System.out)!!.println(("PASS " + n))
            } else {
                failed++
                (System.out)!!.println(("FAIL " + n))
            }
        }
        @JvmStatic fun main(a: Array<String?>?) {
            // sing-box removed (vc32700): no NOTICE/SBOM references remain.
            var root: java.nio.`file`.Path? = (java.nio.file.Paths.`get`("."))!!.toAbsolutePath()
            if (!(java.nio.file.Files.exists((root)!!.resolve("NOTICE.md")))) {
                root = java.nio.file.Paths.`get`("/home/hatch/workspace/projects/icyng/source")
            }
            var notice: String? = String((java.nio.file.Files.readAllBytes((root)!!.resolve("NOTICE.md")))!!, charset("UTF-8"))
            var sbomGen: String? = String((java.nio.file.Files.readAllBytes((root)!!.resolve("tools/generate-sbom.py")))!!, charset("UTF-8"))
            check("notice-no-singbox", !((notice)!!.contains("sing-box")))
            check("sbom-gen-no-singbox", !((sbomGen)!!.contains("\"libsingbox.so\"")))
            // LAN/local port collisions are clamped to free ports instead of
            // throwing in validatePorts at connect time.
            var o: XrayConfig.Options? = XrayConfig.Options()
            (o)!!.socksPort = 10810
            (o)!!.httpPort = 10810
            (o)!!.lanSocksPort = 10810
            (o)!!.lanHttpPort = 10810
            (o)!!.lanShare = true
            (o)!!.proxyUser = "u"
            (o)!!.proxyPass = "p"
            XrayConfig.clampOptions(o)
            var ports: MutableSet<Int?>? = java.util.HashSet<Int?>(java.util.Arrays.asList((o)!!.socksPort, (o)!!.httpPort, (o)!!.lanSocksPort, (o)!!.lanHttpPort))
            check("clamp-ports-all-distinct", ((ports)!!.size == 4))
            var ok: Boolean = true
            try {
                XrayConfig.validatePorts(o)
            } catch (e: RuntimeException) {
                ok = false
            }
            check("clamp-ports-validate-ok", ok)
            // Reserved engine ports are never landed on, even via +1 moves.
            var r: XrayConfig.Options? = XrayConfig.Options()
            (r)!!.socksPort = 1818
            (r)!!.httpPort = 1818
            (r)!!.lanSocksPort = 1819
            (r)!!.lanHttpPort = 1820
            (r)!!.lanShare = true
            (r)!!.proxyUser = "u"
            (r)!!.proxyPass = "p"
            XrayConfig.clampOptions(r)
            check("clamp-ports-never-reserved", ((!((java.util.Arrays.asList(1819, 1820, 1821))!!.contains(((r)!!.httpPort)!!)) && !((java.util.Arrays.asList(1819, 1820, 1821))!!.contains(((r)!!.lanSocksPort)!!))) && !((java.util.Arrays.asList(1819, 1820, 1821))!!.contains(((r)!!.lanHttpPort)!!))))
            ok = true
            try {
                XrayConfig.validatePorts(r)
            } catch (e: RuntimeException) {
                ok = false
            }
            check("clamp-reserved-validate-ok", ok)
            // Defaults unchanged.
            var d: XrayConfig.Options? = XrayConfig.clampOptions(XrayConfig.Options())
            check("clamp-defaults-unchanged", (((((d)!!.socksPort == 10808) && ((d)!!.httpPort == 10809)) && ((d)!!.lanSocksPort == 10810)) && ((d)!!.lanHttpPort == 10811)))
            // Scan/Psiphon conflict stays explicit, no settled attribution.
            var code: String? = String((java.nio.file.Files.readAllBytes((root)!!.resolve("app/src/main/java/com/ali/icyng/AetherEngine.kt")))!!, charset("UTF-8"))
            check("scan-pattng-like", (code)!!.contains("PattNG scan gate"))
            check("psiphon-present-unchanged", (code)!!.contains("libpsiphon.so"))
            // Status-bar data icon: idle icon has no data mark, data icon
            // has it, service switches on measured speed only.
            var idle: String? = String((java.nio.file.Files.readAllBytes((root)!!.resolve("app/src/main/res/drawable/ic_stat_icyng_idle.xml")))!!, charset("UTF-8"))
            var `data`: String? = String((java.nio.file.Files.readAllBytes((root)!!.resolve("app/src/main/res/drawable/ic_stat_icyng_updown.xml")))!!, charset("UTF-8"))
            check("status-icon-idle-no-data-mark", !((idle)!!.contains("M 19.5")))
            check("status-icon-data-has-mark", (`data`)!!.contains("M 19.5"))
            var svc: String? = String((java.nio.file.Files.readAllBytes((root)!!.resolve("app/src/main/java/com/ali/icyng/IcyVpnService.kt")))!!, charset("UTF-8"))
            check("status-icon-switches-on-speed", ((svc)!!.contains("R.drawable.ic_stat_icyng_updown") && (svc)!!.contains("Health.trafficDirection(")))
            (System.out)!!.println((((("V268Test " + passed) + " PASS ") + failed) + " FAIL"))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
