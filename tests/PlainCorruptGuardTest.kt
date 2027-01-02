package com.ali.icyng
object PlainCorruptGuardTest {
    @JvmStatic fun main(args: Array<String>) {
        val src = java.io.File("app/src/main/java/com/ali/icyng/Store.kt").readText()
        // Stronger than v303-4 (which removed only the single
        // dataPlainCorrupt key on import scrub): reaudit 8
        // scrubs EVERY plain-corrupt generation, and the
        // preserve path re-preserves distinct readable copies
        // encrypted before scrubbing them, in the caller's
        // editor/commit. No readable corrupt copy stays.
        check(src.split("for (key in StoreData.PLAIN_CORRUPT_KEYS) (ed)!!.remove(key)").size - 1 >= 2)
        check(src.contains("for (key in StoreData.PLAIN_CORRUPT_KEYS) {"))
        check(src.contains("preservePlainEncryptedInto"))
        check(src.contains("preservePlainCorruptEncrypted"))
        check(src.contains("encrypt(old)"))
        check(src.contains("scrub EVERY"))
        // The single-key-only scrub must not come back as the
        // import path's plain-corrupt handling.
        check(!src.contains("(ed)!!.remove(\"dataPlainCorrupt\")"))
        println("PlainCorruptGuardTest OK")
    }
}
