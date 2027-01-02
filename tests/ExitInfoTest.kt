package com.ali.icyng

/** Exit IP/country parsing: real response only, never guessed. */
class ExitInfoTest {
    companion object {
        internal @JvmField var passed: Int = 0
        internal @JvmField var failed: Int = 0
        internal @JvmStatic fun ok(name: String?, cond: Boolean) {
            if (cond) {
                passed++
            } else {
                failed++
                (System.out)!!.println(("FAIL " + name))
            }
        }
        @JvmStatic fun main(args: Array<String?>?) {
            var cf: ExitInfo.Result? = ExitInfo.parse("fl=1\nip=203.0.113.7\nloc=NL\ntls=TLSv1.3\n")
            ok("cf ip", "203.0.113.7".equals((cf)!!.ip))
            ok("cf country code", "NL".equals((cf)!!.country))
            ok("cf display", (((cf)!!.display())!!.contains("203.0.113.7") && ((cf)!!.display())!!.contains("NL")))
            var json: ExitInfo.Result? = ExitInfo.parse("{\"ip\":\"198.51.100.9\",\"country_name\":\"Germany\"}")
            ok("json ip", "198.51.100.9".equals((json)!!.ip))
            ok("json country", "Germany".equals((json)!!.country))
            var ipOnly: ExitInfo.Result? = ExitInfo.parse("192.0.2.5")
            ok("ip only", ("192.0.2.5".equals((ipOnly)!!.ip) && ((ipOnly)!!.country)!!.isEmpty()))
            ok("ip only display", "192.0.2.5".equals((ipOnly)!!.display()))
            var unknown: ExitInfo.Result? = ExitInfo.parse("ip=192.0.2.5\nloc=XX\n")
            ok("XX country dropped", ((unknown)!!.country)!!.isEmpty())
            var junk: ExitInfo.Result? = ExitInfo.parse("not an ip at all")
            ok("junk empty", (((junk)!!.ip)!!.isEmpty() && ((junk)!!.display())!!.isEmpty()))
            var badIp: ExitInfo.Result? = ExitInfo.parse("ip=999.999.999.999\nloc=NL\n")
            ok("bad ip dropped", ((badIp)!!.ip)!!.isEmpty())
            var city: ExitInfo.Result? = ExitInfo.parse(("{\"ip\":\"192.0.2.9\",\"city\":\"New York\"," + "\"country_code\":\"US\"}"))
            ok("measured city", ("New York".equals((city)!!.city) && ((city)!!.display())!!.equals("192.0.2.9 (New York, US)")))
            // v2.22: no cross-response merge; single response only.
            var traceOnly: ExitInfo.Result? = ExitInfo.parse("ip=192.0.2.9\nloc=US\n")
            ok("single-response display", (((traceOnly)!!.display())!!.equals("192.0.2.9 (US)") && ((traceOnly)!!.city)!!.isEmpty()))
            (System.out)!!.println((((("ExitInfoTest: " + passed) + " passed, ") + failed) + " failed"))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
