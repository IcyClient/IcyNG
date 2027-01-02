package com.ali.icyng

/** batch11-1: raw emoji pairs round-trip; lone
 *  surrogates never emit invalid JSON. */
object MiniJsonEmojiGuardTest {
    @JvmStatic fun main(args: Array<String>) {
        var passed = 0; var failed = 0
        fun check(name: String, cond: Boolean) {
            if (cond) passed++ else { failed++
                println("FAIL: " + name) }
        }
        val emoji = "\uD83D\uDE00"
        val m = MiniJson.parseObject(
            "{\"name\":\"" + emoji + "\"}")!!
        check("raw pair parsed",
            MiniJson.str(m, "name", "") == emoji)
        val out = MiniJson.stringify(m)!!
        check("raw pair written", out.contains(emoji))
        val lone = MiniJson.stringify(
            mapOf("x" to "\uD83D"))!!
        check("lone surrogate replaced",
            !lone.contains("\uD83D") &&
            lone.contains("\uFFFD"))
        println("MiniJsonEmojiGuardTest passed=" + passed +
            " failed=" + failed)
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
