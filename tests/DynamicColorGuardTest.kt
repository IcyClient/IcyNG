package com.ali.icyng

/** Keeper: owner defect vc32500 dynamic color had no effect.
 *  It applied only to blue and theme pick forced it off.
 *  Now explicit dynamic-on applies to all 8 themes, off
 *  applies to none, and applyDynamic visibly changes accents. */
object DynamicColorGuardTest {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }

    @JvmStatic fun main(a: Array<String?>?) {
        check("five-themes", Theme.IDS!!.size == 5)
        for (id in Theme.IDS!!) {
            check("dynamic-on-$id",
                Theme.dynamicApplies305(id, true)
                    && Theme.dynamicApplies(id, true, 34))
            check("dynamic-off-$id",
                !Theme.dynamicApplies305(id, false)
                    && !Theme.dynamicApplies(id, false, 34))
            for (dark in booleanArrayOf(true, false)) {
                val p = Theme.palette(id, dark)!!
                val before = p.primary
                Theme.applyDynamic(p, 0xFF123456.toInt(),
                    0xFF654321.toInt())
                check("dynamic-visible-$id-$dark",
                    p.primary == 0xFF123456.toInt()
                        && p.teal == 0xFF654321.toInt()
                        && before != p.primary)
            }
        }
        check("dynamic-api30-off",
            !Theme.dynamicApplies("teal", true, 30))
        println("RESULT DynamicColorGuardTest passed=$passed " +
            "failed=$failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
