package com.ali.icyng
object DataUriGuardTest {
    @JvmStatic fun main(args: Array<String>) {
        val link = "trojan://secret@1.2.3.4:443#x"
        val b64 = java.util.Base64.getEncoder().encodeToString(link.toByteArray())
        check(Profile.decodeSubscription("data:text/plain;base64,$b64")!!.contains("trojan://"))
    }
}
