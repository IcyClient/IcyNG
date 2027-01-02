package com.ali.icyng

/** Keeper: saveWouldWipe identity guard (vc31900 gap).
 *  Same-size replacement with different ids in a degraded
 *  or dropped-record view is a wipe; healthy replacement
 *  and degraded superset saves stay allowed. */
object SaveWipeIdentityGuardTest {
    @JvmStatic fun main(a: Array<String?>?) {
        var f = 0
        fun check(n: String, c: Boolean) {
            println((if (c) "PASS " else "FAIL ") + n); if (!c) f++
        }
        fun data(ids: List<String>): StoreData.Data {
            val d = StoreData.Data()
            for (id in ids) { val p = Profile(); p.id = id; d.profiles!!.add(p) }
            return d
        }
        check("wipe-same-size-swap-degraded",
            StoreData.saveWouldWipe(data(listOf("a", "b")), data(listOf("c", "d")), true))
        check("wipe-same-size-swap-dropped",
            StoreData.saveWouldWipe(
                data(listOf("a", "b")).apply { droppedRecords = 1 },
                data(listOf("c", "d")), false))
        check("wipe-same-ids-degraded-ok",
            !StoreData.saveWouldWipe(data(listOf("a", "b")), data(listOf("a", "b")), true))
        check("wipe-superset-degraded-ok",
            !StoreData.saveWouldWipe(data(listOf("a", "b")), data(listOf("a", "b", "c")), true))
        check("wipe-healthy-replacement-ok",
            !StoreData.saveWouldWipe(data(listOf("a", "b")), data(listOf("c", "d")), false))
        check("wipe-healthy-delete-ok",
            !StoreData.saveWouldWipe(data(listOf("a", "b")), data(emptyList()), false))
        println("SaveWipeIdentityGuardTest failed=$f")
        if (f > 0) kotlin.system.exitProcess(1)
    }
}
