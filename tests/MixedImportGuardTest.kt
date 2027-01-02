package com.ali.icyng
object MixedImportGuardTest {
    @JvmStatic fun main(args: Array<String>) {
        val a = "trojan://secret@1.2.3.4:443#a"
        val b = "trojan://secret@5.6.7.8:443#b"
        val blob = java.util.Base64.getEncoder().encodeToString(b.toByteArray())
        check(Profile.parseImport("$a\n$blob")!!.size == 2)
    }
}
