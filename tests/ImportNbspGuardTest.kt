package com.ali.icyng

/** batch11-10: NBSP separates pasted links. */
object ImportNbspGuardTest {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }
    @JvmStatic fun main(a: Array<String?>?) {
        val a1 = "vless://11111111-1111-4111-8111-111111111111" +
            "@a.example.com:443#a"
        val a2 = "vless://22222222-2222-4222-8222-222222222222" +
            "@b.example.com:443#b"
        val out = Profile.parseMany(a1 + "\u00A0" + a2)!!
        check("nbsp-separates-links", out.size == 2)
        println("ImportNbspGuardTest passed=$passed failed=$failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
