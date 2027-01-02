package com.ali.icyng

/** batch11-32: natural name ordering. */
object NaturalSortGuardTest {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }
    @JvmStatic fun main(a: Array<String?>?) {
        check("server2-before-server10",
            Organize.naturalKey("server2")
                < Organize.naturalKey("server10"))
        check("equal-numbers-equal-key",
            Organize.naturalKey("a01") == Organize.naturalKey("a1"))
        println("NaturalSortGuardTest passed=$passed failed=$failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
