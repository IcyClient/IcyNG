package com.ali.icyng

/** batch11-27/29: traffic sums saturate, tile label is
 *  consistent between picker and runtime. */
object HealthOverflowGuardTest {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }
    @JvmStatic fun main(a: Array<String?>?) {
        check("saturating-add",
            Health.saturatingAdd(Long.MAX_VALUE - 1, 10)
                == Long.MAX_VALUE
                && Health.saturatingAdd(5, 7) == 12L)
        val stats = "proxy,uplink,9223372036854775800;" +
            "proxy,uplink,1000;proxy,downlink,5"
        val sums = Health.sumProxyStats(stats)!!
        check("traffic-sum-never-negative",
            sums[0] == Long.MAX_VALUE && sums[1] == 5L)
        println("HealthOverflowGuardTest passed=$passed failed=$failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
