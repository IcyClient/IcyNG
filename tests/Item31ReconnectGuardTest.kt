package com.ali.icyng

import java.io.File

/** Item 31 keeper: a long outage must not end in
 *  GIVE_UP after the retry cap, proxy-only gets a
 *  physical-network watcher, and a network loss/switch
 *  shows Connecting then reconnects. Source evidence
 *  only; no phone evidence is claimed here. */
object Item31ReconnectGuardTest {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }
    private fun read(p: String): String =
        File(p).readText(Charsets.UTF_8)

    @JvmStatic fun main(a: Array<String?>?) {
        val svc = read(
            "app/src/main/java/com/ali/icyng/" +
                "IcyVpnService.kt")
        // Established sessions never auto-disconnect on
        // the retry cap; never-connected on a present
        // network still gives up so the error surfaces.
        check("established-past-cap-reconnects",
            Health.decideInitial(999, 3, true, true) ==
                Health.Decision.RECONNECT_SAME)
        check("initial-past-cap-gives-up",
            Health.decideInitial(4, 3, true, false) ==
                Health.Decision.GIVE_UP)
        check("auto-reconnect-off-bounded",
            Health.decideInitial(999, 3, false, true) ==
                Health.Decision.GIVE_UP)
        // everConnected is really threaded through, not
        // hard-coded false at the decision.
        check("ever-connected-threaded",
            svc.contains("everConnected: Boolean = false") &&
                svc.contains(
                    "Health.decideInitial(failures,") &&
                svc.contains(
                    "maxRetries, autoReconnect, " +
                        "everConnected)") &&
                !svc.contains(
                    "decideInitial(failures, maxRetries, " +
                        "autoReconnect, false)"))
        check("established-entries-pass-true",
            svc.split("runRecovery(cur, gen, true)")
                .size - 1 >= 1 &&
                svc.contains("newGen, true)") &&
                svc.contains(
                    "runRecovery(p, gen, wasRunning)") &&
                svc.contains(
                    "runRecovery(target, gen, wasRunning)"))
        // Offline start / long outage waits instead of
        // GIVE_UP, with Connecting surfaced.
        check("wait-for-network",
            svc.contains("waitForNetwork31") &&
                svc.contains(
                    "everConnected || " +
                        "!physicalPresent31") &&
                svc.contains(
                    "hasValidatedPhysicalNetwork31()") &&
                svc.contains(
                    "Health.Decision.RECONNECT_SAME"))
        check("connecting-while-waiting",
            svc.contains("statusCode = ST_CONNECTING\n" +
                "            statusArg = error"))
        // Watcher registered from the first attempt and
        // on every recovery, not only after connect.
        check("watcher-from-first-attempt",
            svc.split("watchNetwork()").size - 1 >= 4 &&
                svc.contains("reconnectIntent31 = true"))
        // Proxy-only: physical events handled without a
        // TUN/underlying claim.
        check("proxy-only-physical-watcher",
            svc.contains("onPhysicalNetwork31(network, true)") &&
                svc.contains(
                    "onPhysicalNetwork31(network, false)") &&
                svc.contains("scheduleNetworkCheck31") &&
                svc.contains("networkWake31 = true"))
        // Loss shows Connecting; return wakes backoff and
        // reconnects; a proven-alive tunnel restores
        // Connected only after a probe.
        check("loss-shows-connecting",
            svc.contains("networkLossConnecting31 = true") &&
                svc.contains(
                    "physical network lost: Connecting"))
        check("return-wakes-backoff",
            svc.contains(
                "network returned: reconnecting now") &&
                svc.contains("if (networkWake31)"))
        check("alive-restores-connected",
            svc.contains("networkLossConnecting31 = false") &&
                svc.contains("statusCode = ST_CONNECTED"))
        // Explicit stop/revoke clears the intent so a
        // later network return cannot resurrect it.
        check("stop-clears-intent",
            svc.split("reconnectIntent31 = false")
                .size - 1 >= 4)
        // The two callbacks register independently.
        check("callbacks-independent",
            svc.contains("if ((netCallback == null))") &&
                svc.contains(
                    "if ((underlyingCallback == null))"))
        println("RESULT Item31ReconnectGuardTest " +
            "passed=$passed failed=$failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
