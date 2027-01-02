package com.ali.icyng

open class V288Test {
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
            var warp: Profile? = Profile.parse("aether://x?protocol=masque#x")
            var chain: Profile? = Profile.parse("aether://x?protocol=masque&psiphon=chain#x")
            check("socks-fail-closed", ((AetherEngine.socksPortFor(warp) == -(1)) && (AetherEngine.socksPortFor(chain) == -(1))))
            check("psiphon-bind-shape", (!(AetherEngine.needsPsiphonBind(warp)) && AetherEngine.needsPsiphonBind(chain)))
            check("oob-bounds", (((!(AntiDpi.isValidDialMode("oob.5-1")) && !(AntiDpi.isValidDialMode("oob.99999999999999999999"))) && AntiDpi.isValidDialMode("oob.0")) && AntiDpi.isValidDialMode("oob.4.1-3")))
            check("psiphon-off-ready", ((Profile.psiphonShapeIssue("masque", "off"))!!.isEmpty() && (Profile.psiphonShapeIssue("masque", "bogus"))!!.equals("unknown-psiphon-shape")))
            check("iso-region", ((((Profile.validIsoCountry("SE") && Profile.validIsoCountry(" se ")) && !(Profile.validIsoCountry("XX"))) && !(Profile.validIsoCountry("FRANCE"))) && !(Profile.validIsoCountry("ZZ"))))
            var bad: Profile? = Profile.parse("aether://x?protocol=masque&psiphon=only&psiphon_region=XX#x")
            check("psiphon-bad-region", ((bad == null) || !((bad)!!.isConnectable())))
            var good: Profile? = Profile.parse("aether://x?protocol=masque&psiphon=only&psiphon_region=SE#x")
            check("psiphon-good-region", ((good != null) && (good)!!.isConnectable()))
            check("speed-http-status", (((SpeedTest.httpStatus("HTTP/1.1 200 OK\r\n\r\n") == 200) && (SpeedTest.httpStatus("HTTP/1.1 429 No\r\n\r\n") == 429)) && (SpeedTest.httpStatus("garbage") == -(1))))
            var san: String? = Feedback.sanitize("host server.example.com phone ۰۹۱۲۳۴۵۶۷۸۹ user @abc")
            check("fb-sanitize", ((!((san)!!.contains("server.example.com")) && !((san)!!.contains("09123456789"))) && !((san)!!.contains("@abc"))))
            var sb: StringBuilder? = StringBuilder()
            var i____loop1: Int = 0
            __loop1@ while ((i____loop1 < 1199)) {
                (sb)!!.append('x')
                i____loop1++
            }
            (sb)!!.append("\ud83d\ude00")
            var i____loop2: Int = 0
            __loop2@ while ((i____loop2 < 4000)) {
                (sb)!!.append('y')
                i____loop2++
            }
            var capped: String? = Feedback.capForTelegram((sb)!!.toString())
            var surrogateOk: Boolean = true
            var i____loop3: Int = 0
            __loop3@ while ((i____loop3 < (capped)!!.length)) {
                var c: Char = (capped)!![i____loop3]
                if ((java.lang.Character.isHighSurrogate(c) && ((((i____loop3 + 1) >= (capped)!!.length) || !(java.lang.Character.isLowSurrogate((capped)!![(i____loop3 + 1)])))))) {
                    surrogateOk = false
                }
                if ((java.lang.Character.isLowSurrogate(c) && (((i____loop3 == 0) || !(java.lang.Character.isHighSurrogate((capped)!![(i____loop3 - 1)])))))) {
                    surrogateOk = false
                }
                i____loop3++
            }
            check("fb-surrogate", (surrogateOk && ((capped)!!.length <= 4096)))
            var manifest: String? = String((java.nio.file.Files.readAllBytes(java.nio.file.Paths.`get`("app/src/main/AndroidManifest.xml")))!!, charset("UTF-8"))
            var gradle: String? = String((java.nio.file.Files.readAllBytes(java.nio.file.Paths.`get`("app/build.gradle")))!!, charset("UTF-8"))
            check("extract-native-lock", ((manifest)!!.contains("extractNativeLibs=\"true\"") && (gradle)!!.contains("useLegacyPackaging true")))
            check("version-at-least-28800", (gradle)!!.contains("versionCode 33000"))
            var chainDe: Profile? = Profile.parse("aether://x?protocol=masque&psiphon=chain&psiphon_region=DE&exit_loc=DE#x")
            var chainArgs: String? = java.lang.String.join(" ", AetherEngine.buildArgs(chainDe, "/n", "/s"))
            check("exit-loc-not-on-warp-chain", (!((chainArgs)!!.contains("--exit-loc")) && (chainArgs)!!.contains("--psiphon-region DE")))
            var revDe: Profile? = Profile.parse("aether://x?protocol=masque&psiphon=reverse&psiphon_region=DE&exit_loc=DE#x")
            var revArgs: String? = java.lang.String.join(" ", AetherEngine.buildArgs(revDe, "/n", "/s"))
            check("exit-loc-not-on-warp-reverse", !((revArgs)!!.contains("--exit-loc")))
            var warpDe: Profile? = Profile.parse("aether://x?protocol=masque&exit_loc=DE#x")
            check("exit-loc-plain-warp", (java.lang.String.join(" ", AetherEngine.buildArgs(warpDe, "/n", "/s")))!!.contains("--exit-loc DE"))
            // Serverless oob: lowercase dialmode catch-all builds;
            // plain direct catch-all still rejected.
            var oobCfg: String? = ((((("[{\"remarks\":\"oob\",\"inbounds\":[{\"tag\":\"mixed-in\",\"protocol\":\"mixed\",\"port\":10808}]," + "\"outbounds\":[{\"tag\":\"block\",\"protocol\":\"block\"},") + "{\"tag\":\"tcp-direct\",\"protocol\":\"direct\",\"streamSettings\":{\"finalmask\":{\"tcp\":[{\"type\":\"merge\"}]}}},") + "{\"tag\":\"tcp-oob\",\"protocol\":\"direct\",\"streamSettings\":{\"sockopt\":{\"dialmode\":\"oob.1\"}}}]") + ",\"routing\":{\"rules\":[{\"inboundTag\":[\"domestic-dns\"],\"network\":\"tcp\",\"ip\":[\"0.0.0.0/0\",\"::/0\"],\"outboundTag\":\"tcp-direct\"},") + "{\"network\":\"tcp\",\"ip\":[\"0.0.0.0/0\",\"::/0\"],\"outboundTag\":\"tcp-oob\"}]}}]")
            var oobOk: Boolean = true
            try {
                var ps: MutableList<Profile?>? = Profile.parseImport(oobCfg)
                var oo: XrayConfig.Options? = XrayConfig.Options()
                (oo)!!.socksPort = 10808
                (oo)!!.loopbackUser = "u"
                (oo)!!.loopbackPass = "p123456789"
                XrayConfig.build((ps)!!.`get`(0), oo, true)
            } catch (e: Exception) {
                oobOk = false
                (System.out)!!.println(("oob err " + e))
            }
            check("serverless-oob-builds", oobOk)
            var plainRejected: Boolean = false
            try {
                var ps: MutableList<Profile?>? = Profile.parseImport((oobCfg)!!.replace("tcp-oob", "tcp-direct"))
                var oo: XrayConfig.Options? = XrayConfig.Options()
                (oo)!!.socksPort = 10808
                (oo)!!.loopbackUser = "u"
                (oo)!!.loopbackPass = "p123456789"
                XrayConfig.build((ps)!!.`get`(0), oo, true)
            } catch (e: Exception) {
                plainRejected = true
            }
            check("plain-direct-catchall-rejected", plainRejected)
            var zeus: MutableList<Profile?>? = Profile.parseImport("dmxlc3M6Ly8xMTExMTExMS0yMjIyLTMzMzMtNDQ0NC01NTU1NTU1NTU1NTVAZXhhbXBsZS5jb206NDQzP3R5cGU9d3Mmc2VjdXJpdHk9dGxzJnNuaT1leGFtcGxlLmNvbSZob3N0PWV4YW1wbGUuY29tJnBhdGg9JTJGd3MjWmV1cy1XUwp2bGVzczovLzExMTExMTExLTIyMjItMzMzMy00NDQ0LTU1NTU1NTU1NTU1NUBleGFtcGxlLmNvbTo0NDM/dHlwZT14aHR0cCZzZWN1cml0eT10bHMmc25pPWV4YW1wbGUuY29tJnBhdGg9JTJGeGgmbW9kZT1hdXRvI1pldXMtWEhUVFAKdmxlc3M6Ly8xMTExMTExMS0yMjIyLTMzMzMtNDQ0NC01NTU1NTU1NTU1NTVAZXhhbXBsZS5jb206NDQzP3R5cGU9Z3JwYyZzZWN1cml0eT10bHMmc25pPWV4YW1wbGUuY29tJnNlcnZpY2VOYW1lPWdycGMjWmV1cy1nUlBDCnRyb2phbjovL3Bhc3N3b3JkMTIzQGV4YW1wbGUuY29tOjQ0Mz90eXBlPXdzJnNlY3VyaXR5PXRscyZzbmk9ZXhhbXBsZS5jb20maG9zdD1leGFtcGxlLmNvbSZwYXRoPSUyRnRqI1pldXMtVHJvamFuCnNzOi8vWVdWekxUSTFOaTFuWTIwNmNHRnpjM2R2Y21ReE1qTT1AZXhhbXBsZS5jb206NDQzP3BsdWdpbj12MnJheS1wbHVnaW4lM0J0bHMlM0Job3N0JTNEZXhhbXBsZS5jb20lM0JwYXRoJTNEJTJGc3MjWmV1cy1TUw==")
            var zeusOk: Int = 0
            __loop4@ for (zp in (zeus)!!) {
                if ((zp)!!.isConnectable()) {
                    zeusOk++
                }
            }
            check("zeus-subscription", (((zeus)!!.size == 5) && (zeusOk == 5)))
            (System.out)!!.println(((("RESULT passed=" + passed) + " failed=") + failed))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
