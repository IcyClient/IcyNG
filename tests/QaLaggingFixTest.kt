import com.ali.icyng.AetherEditor
import java.io.File
fun main() {
    // Shortcuts: switch/scan/start/stop, wired in MainActivity.
    val sc = File("app/src/main/res/xml/shortcuts.xml").readText()
    for (id in listOf("switch", "scan", "start", "stop")) {
        check(sc.contains("android:shortcutId=\"$id\"")) { id }
    }
    val ma = File("app/src/main/java/com/ali/icyng/MainActivity.kt").readText()
    for (a in listOf("SHORTCUT_SWITCH", "SHORTCUT_SCAN", "SHORTCUT_START", "SHORTCUT_STOP")) {
        check(ma.contains(a) && sc.contains(a)) { a }
    }
    check(ma.contains("fun handleShortcut"))
    // Raw logcat: own-process, explicit raw mode, share stays sanitized.
    check(ma.contains("ProcessBuilder(\"logcat\", \"-d\""))
    check(ma.contains("--pid="))
    check(ma.contains("copy(Feedback.sanitize(Health.redact(") && !ma.contains("settingsLog"))
    // Update notify-only: release page, no download path/names.
    check(!ma.contains("openUpdateDownload"))
    check(!ma.contains("update_download"))
    check(ma.contains("openUpdateReleasePage"))
    val up = File("app/src/main/java/com/ali/icyng/Updater.kt").readText()
    check(up.contains("fun releasePageUrl"))
    check(up.contains("/releases/tag/"))
    // gool PattNG meaning at the link boundary; stored names unchanged.
    check(AetherEditor.protocolFromLink("gool") == "gool-classic")
    check(AetherEditor.protocolFromLink("wg-over-masque") == "gool")
    check(AetherEditor.protocolFromLink("warp-in-warp") == "gool-classic")
    check(AetherEditor.protocolToLink("gool") == "wg-over-masque")
    check(AetherEditor.protocolToLink("gool-classic") == "gool")
    check(AetherEditor.protocolToLink(AetherEditor.protocolFromLink("gool")) == "gool")
    check(!AetherEditor.PROTOCOLS!!.contains("wg-over-masque"))
    // IPv6 switch + Bypass LAN route exclusion in the TUN builder.
    val vs = File("app/src/main/java/com/ali/icyng/IcyVpnService.kt").readText()
    check(vs.contains("PUBLIC_V4_ROUTES"))
    check(vs.contains("if ((o)!!.lanBypass)"))
    check(vs.contains("addRoute(\"2000::\", 3)"))
    check(vs.contains("IPv6 always routed into TUN"))
    // Finding 60: multicast/reserved stay off the TUN.
    check(!vs.substringAfter("@JvmField val PUBLIC_V4_ROUTES").substringBefore("ACTION_START").contains("\"224."))
    check(vs.contains("100.128.0.0/9"))
    // No LAN range is routed into the TUN under Bypass LAN.
    for (lan in listOf("\"10.", "\"172.16.", "\"192.168.")) {
        check(!vs.substringAfter("@JvmField val PUBLIC_V4_ROUTES").substringBefore("ACTION_START").contains(lan)) { lan }
    }
    println("QaLaggingFixTest OK")
}
