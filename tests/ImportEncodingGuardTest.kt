package com.ali.icyng
object ImportEncodingGuardTest {
    @JvmStatic fun main(args: Array<String>) {
        val le = byteArrayOf(0xFF.toByte(), 0xFE.toByte()) + "a\rb".toByteArray(Charsets.UTF_16LE)
        check(Profile.decodeImportBytes(le)!!.contains("a\nb"))
    }
}
