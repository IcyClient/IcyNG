package com.ali.icyng

open class V259Test {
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
        internal @JvmStatic fun read(name: String?): String? {
            __loop1@ for (base in arrayOf(".", "source", (java.lang.String.valueOf(System.getProperty("user.home")) + "/workspace/projects/icyng/source"))) {
                var f: java.io.File? = java.io.File(((base + "/app/src/main/java/com/ali/icyng/") + name))
                if ((f)!!.exists()) {
                    return String((java.nio.file.Files.readAllBytes((f)!!.toPath()))!!, charset("UTF-8"))
                }
            }
            return ""
        }
        @JvmStatic fun main(a: Array<String?>?) {
            // Two-hop scan fills both hops (no deadlock).
            var f: AetherEditor.Fields? = AetherEditor.Fields()
            (f)!!.protocol = "mim"
            check("twohop-scan-applies", AetherEditor.applyScannedEndpoint(f, "192.0.2.1:443", (50).toLong(), "mim"))
            check("twohop-no-fake-inner", ("192.0.2.1:443".equals((f)!!.outerHop) && ((f)!!.innerHop)!!.isEmpty()))
            // Existing inner kept.
            var g: AetherEditor.Fields? = AetherEditor.Fields()
            (g)!!.protocol = "gool"
            (g)!!.innerHop = "198.51.100.2:443"
            AetherEditor.applyScannedEndpoint(g, "192.0.2.9:443", (40).toLong(), "gool")
            check("twohop-stale-inner-cleared", ((g)!!.innerHop)!!.isEmpty())
            // Protocol changed mid-scan: result rejected.
            var h: AetherEditor.Fields? = AetherEditor.Fields()
            (h)!!.protocol = "wg"
            check("scan-protocol-mismatch-rejected", !(AetherEditor.applyScannedEndpoint(h, "192.0.2.1:443", (50).toLong(), "masque")))
            check("scan-mismatch-no-write", (((h)!!.address == null) || ((h)!!.address)!!.isEmpty()))
            // Host header IPv6 brackets.
            check("host-v6-bracket", "[2001:db8::1]".equals(Health.hostHeader("2001:db8::1")))
            check("host-v4-plain", "192.0.2.1".equals(Health.hostHeader("192.0.2.1")))
            check("host-name-plain", "example.org".equals(Health.hostHeader("example.org")))
            check("host-already-bracket", "[::1]".equals(Health.hostHeader("[::1]")))
            var main: String? = read("MainActivity.kt")
            check("pending-prerelease-cleared", (main)!!.contains("!((store)!!.getBool(\"updatePrerelease\", false))"))
            check("scan-protocol-captured", (main)!!.contains("(scanFields)!!.protocol"))
            var boot: String? = read("BootReceiver.kt")
            check("wasconnected-expiry", (boot)!!.contains("(wasAge < 3600000L)"))
            var manifest: String? = ""
            __loop2@ for (base in arrayOf(".", "source", (java.lang.String.valueOf(System.getProperty("user.home")) + "/workspace/projects/icyng/source"))) {
                var mf: java.io.File? = java.io.File((base + "/app/src/main/AndroidManifest.xml"))
                if ((mf)!!.exists()) {
                    manifest = String((java.nio.file.Files.readAllBytes((mf)!!.toPath()))!!, charset("UTF-8"))
                }
            }
            check("single-top", (manifest)!!.contains("launchMode=\"singleTop\""))
            (System.out)!!.println((((("V259Test " + passed) + " passed, ") + failed) + " failed"))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
