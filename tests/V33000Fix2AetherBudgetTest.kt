package com.ali.icyng

import java.io.File

// vc33000 fix2 guard (th floor patch, adapted: explicit -1L
// no-cap instead of 0L so an exhausted shared budget can
// never turn into an unbounded wait): Aether MASQUE connect
// must not die on a total wall-clock budget while the engine
// is alive and progressing (phone log: connect budget
// exhausted). The engine serves SOCKS only after handshake
// + data-plane validation and may rescan, so readiness can
// take many minutes on a filtered network. Waits end on
// ready, user cancel, or engine death.
object V33000Fix2AetherBudgetTest {
    @JvmStatic fun main(args: Array<String>) {
        var passed = 0; var failed = 0
        fun check(name: String, ok: Boolean) {
            if (ok) passed++ else { failed++; println("FAIL $name") }
        }
        val svc = File("app/src/main/java/com/ali/icyng/IcyVpnService.kt").readText()
        val eng = File("app/src/main/java/com/ali/icyng/AetherEngine.kt").readText()
        // R3-16: no overall connect budget anywhere.
        check("no-connect-budget",
            !svc.contains("CONNECT_BUDGET") &&
            !svc.contains("budget exhausted") &&
            !svc.contains("cappedWaitMs") &&
            !svc.contains("connectDeadlineMs"))
        check("probe-cause-named",
            svc.contains("probe failed cause="))
        check("wait-semantics-cancel-or-death",
            eng.contains("Only a negative timeout keeps the no-cap meaning"))
        check("probe-not-hammering",
            eng.contains("do not hammer a handshaking"))
        println("V33000Fix2AetherBudgetTest: $passed passed, $failed failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
