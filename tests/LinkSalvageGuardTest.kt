package com.ali.icyng
object LinkSalvageGuardTest {
    @JvmStatic fun main(args: Array<String>) {
        val u = "11111111-2222-3333-4444-555555555555"
        val text = "<vless://$u@1.2.3.4:443?security=none#a>,`trojan://secret@5.6.7.8:443#b`"
        val list = Profile.parseMany(text)
        check(list!!.size == 2)
    }
}
