package com.ali.icyng

/** QA v3.01 guard: snapshot replace decision must compare
 *  snapshot-eligible entries only. Raw main-prefs size includes
 *  data blobs/secrets/consent keys that are never copied, so a
 *  partial reset could look "as rich as" a healthy snapshot and
 *  overwrite it. */
object V301QaTest {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }

    @JvmStatic fun main(a: Array<String?>?) {
        val main = HashMap<String?, Any?>()
        // 6 eligible settings
        main["theme"] = "dark"
        main["language"] = "fa"
        main["killSwitch"] = true
        main["socksPort"] = 10808
        main["iranBypass"] = true
        main["fontSize"] = "medium"
        // never copied: blobs, secrets, consent, wrong type
        main["dataEnc"] = "blob"
        main["dataEncBackup"] = "blob"
        main["dataEncPrev"] = "blob"
        main["proxyPass"] = "secret"
        main["proxyUser"] = "user"
        main["allowInsecureProfile:x"] = true
        main["subUrl"] = "https://example.invalid/sub"
        main["profiles"] = "[]"
        main["mtu"] = "1500" // wrong type for an Int key
        check("snapshot-eligible-count",
            StoreData.snapshotEligibleCount(main) == 6)
        check("snapshot-bypass-settings-allowed",
            StoreData.snapshotKeyAllowed("iranBypass")
                && StoreData.snapshotKeyAllowed("lanBypass")
                && !StoreData.snapshotKeyAllowed("proxyPass")
                && !StoreData.snapshotKeyAllowed("userPassword"))
        check("snapshot-eligible-null",
            StoreData.snapshotEligibleCount(null) == 0)
        // Partial reset: raw size 15 >= snapshot 12 would have
        // replaced it; eligible 6 < 12 must not.
        check("snapshot-partial-reset-blocked",
            !StoreData.snapshotShouldReplace(
                StoreData.snapshotEligibleCount(main), 12))
        check("snapshot-healthy-replace-kept",
            StoreData.snapshotShouldReplace(20, 12)
                && StoreData.snapshotShouldReplace(12, 12))
        println("V301QaTest passed=$passed failed=$failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
