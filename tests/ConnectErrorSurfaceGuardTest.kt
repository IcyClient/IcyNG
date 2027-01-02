package com.ali.icyng

import java.nio.file.Files
import java.nio.file.Paths

/** Keeper: vc32500 silent no-connect. Retryable failures hid
 *  in ST_CONNECTING with statusArg cleared and the home error
 *  card rendered only on ST_ERROR. Pin immediate surfacing. */
object ConnectErrorSurfaceGuardTest {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }
    private fun read(p: String): String =
        String(Files.readAllBytes(Paths.get(p)), Charsets.UTF_8)

    @JvmStatic fun main(a: Array<String?>?) {
        val svc = read(
            "app/src/main/java/com/ali/icyng/IcyVpnService.kt")
        val main = read(
            "app/src/main/java/com/ali/icyng/MainActivity.kt")
        check("retry-surfaces-error",
            svc.contains("Surface the stage error immediately"))
        check("retry-keeps-statusarg",
            svc.contains("statusCode = ST_CONNECTING\n" +
                "            statusArg = error"))
        check("retry-logs-error",
            svc.split("log_connection_error").size - 1 >= 2)
        check("home-error-while-connecting",
            main.contains("ST_CONNECTING))\n" +
                "                && !((IcyVpnService.statusArg)"))
        check("stages-present",
            svc.contains("stage = \"core-init\"")
                && svc.contains("stage = \"tun\"")
                && svc.contains("stage = \"probe\""))
        check("initial-cap-gives-up",
            Health.decideInitial(4, 3, true, false)
                == Health.Decision.GIVE_UP)
        check("initial-within-budget-retries",
            Health.decideInitial(3, 3, true, false)
                == Health.Decision.RECONNECT_SAME)
        check("established-never-auto-disconnect",
            Health.decideInitial(999, 3, true, true)
                == Health.Decision.RECONNECT_SAME)
        check("probe-budget-not-divided",
            Health.probeRacePerTryMs(9000, 4) == 9000
                && svc.contains(
                    "Health.probeRacePerTryMs(timeoutMs"))
        check("raw-lines-redacted",
            svc.contains("capLog(Health.redact(s))")
                && svc.contains("logRawRedacted(msg)"))
        check("single-log-copy-sanitized",
            main.contains(
                "copy(Feedback.sanitize(Health.redact(")
                && !main.contains("copy(logText())")
                && !main.contains("settingsLog"))
        check("stage-line-no-profile-name",
            svc.contains(
                "log(\"log_stage_core_init\", (p)!!.badge())"))
        check("ticker-rebuilds-on-arg",
            main.contains("argNow != lastSvcArg"))
        println("RESULT ConnectErrorSurfaceGuardTest " +
            "passed=$passed failed=$failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
