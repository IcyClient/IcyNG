package com.ali.icyng
import java.io.File
// Items 2,3,6,7,8,9,10,13,19,21,23,24b,27,29 UI tidy guards.
object Items32UiTidyGuardTest {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }
    @JvmStatic fun main(a: Array<String?>?) {
        val s = File("app/src/main/java/com/ali/icyng/MainActivity.kt").readText()
        // 2: help trimmed to 12 essential sections
        val help = s.substringAfter("internal open fun helpCard()")
            .substringBefore("internal open fun speedTestSheet()")
        check("item2-help-12-sections",
            help.split("intArrayOf((R.string.help_").size - 1 == 12)
        check("item2-help-extras-gone",
            !help.contains("help_socks_title") &&
            !help.contains("help_faq_title") &&
            !help.contains("help_backup2_title"))
        // 3: one logcat surface
        check("item3-one-logcat-button",
            !s.contains("log_logcat_button") &&
            s.contains("log_raw_logcat"))
        // 6: per-app first, count once in list card
        val perApp = s.substringAfter("internal open fun showPerApp()")
        check("item6-apps-order",
            perApp.indexOf("perAppCard()") <
            perApp.indexOf("adultBlockCard()"))
        // 7: add-subscription not duplicated on servers head
        val servers = s.substringAfter("internal open fun showServers()")
            .substringBefore("internal open fun addFreeSectionCard()")
        check("item7-no-dup-add-sub",
            !servers.contains("promptSubscription()"))
        check("item7-free-after-manage",
            servers.indexOf("addFreeSectionCard()") >
            servers.indexOf("addView(manageRow)"))
        // 8: cancelled batch never notifies
        check("item8-cancel-no-notify",
            s.contains("if (!(pingCancel)) notifyPingFinished(results, tcp)"))
        // 9: dial manual+preset one control
        check("item9-dial-one-control",
            s.contains("(exitDm)!!.setOnLongClickListener") &&
            !s.contains("var dmBtn"))
        // 10: API inside key sheet
        check("item10-api-in-keys",
            s.contains("aeCollapsible(keysInner, getString(R.string.ae_api_address)") &&
            s.contains("aeCollapsible(keysInner, getString(R.string.ae_api_host)") &&
            !s.contains("aeCollapsible(box, getString(R.string.ae_api_"))
        // 13: exit node selector wired
        check("item13-exit-selector",
            s.contains("AetherEditor.exitNodeOptions(profiles, existing?.id") &&
            s.contains("aeChooser(box, R.string.ae_exit_node"))
        // 19/29: subscription details collapsed
        check("item19-sub-details-collapsed",
            s.contains("var subDetails: LinearLayout? = aeCollapsible(c,"))
        // 21/29: home chips collapsed
        check("item21-home-chips-collapsed",
            s.contains("var chipsBox: LinearLayout? = aeCollapsible(content,"))
        // 23/27: version once, dup repo buttons gone, links collapsed
        val about = s.substringAfter("internal open fun aboutCard()")
            .substringBefore("internal open fun openTelegram()")
        check("item23-version-once",
            !about.contains("hc_041") &&
            about.contains("update_current"))
        check("item23-27-dup-links-gone",
            !about.contains("hc_044") && !about.contains("hc_045") &&
            about.contains("https://github.com/IcyClient/IcyNG"))
        check("item29-links-collapsed",
            about.contains("var linksBox: LinearLayout? = aeCollapsible(about,"))
        // 24b/29: feedback details collapsed
        check("item24b-feedback-collapsed",
            s.contains("var fbDetails: LinearLayout? = aeCollapsible(box,"))
        println("Items32UiTidyGuardTest passed=$passed failed=$failed")
        if (failed > 0) throw AssertionError("failed=$failed")
    }
}
