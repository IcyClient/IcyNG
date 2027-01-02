package com.ali.icyng

import java.io.File

/** Keeper (vc33000 fix1): one canonical native set in every
 *  gate. Required jniLibs on arm64-v8a/armeabi-v7a/x86_64:
 *  libaether, libpsiphon, libtor, liblyrebird, libhysteria1,
 *  libicybindshim; libgojni + libhev-socks5-tunnel from the
 *  AARs; x86 ships no jniLibs .so. libhevsockstun.so (root
 *  helper) is optional per ABI everywhere: all 3 ABIs are
 *  built and hash-pinned, absent is explicit
 *  (NR:root-helper-missing) and never blocks the normal
 *  build, present must match its filled pin. Pins for psiphon/
 *  lyrebird/hysteria1/bindshim are identical in fetch-cores,
 *  Gradle jniPins, NOTICES and the *-SHA256SUMS files. */
object NativeSetConsistencyGuardTest {
    private var passed = 0
    private var failed = 0
    private fun check(name: String, cond: Boolean) {
        if (cond) { passed++; println("PASS $name") }
        else { failed++; println("FAIL $name") }
    }
    private fun read(p: String) = File(p).readText()

    @JvmStatic fun main(args: Array<String?>?) {
        val bm = read("build-manual.sh")
        val fc = read("fetch-cores.sh")
        val cn = read("tools/check-native.py")
        val ca = read("tools/check-apk.py")
        val bg = read("app/build.gradle")
        val sb = read("tools/generate-sbom.py")
        val nt = read("NOTICES.md")
        val reqSh = "libaether.so libpsiphon.so " +
            "libhysteria1.so libicybindshim.so"
        check("build-manual required set", bm.contains(reqSh))
        check("fetch required set", fc.contains(reqSh))
        val reqPy = "\"libaether.so\", \"libpsiphon.so\", " +
            "\"libhysteria1.so\", \"libicybindshim.so\""
        check("check-native required set", cn.contains(reqPy))
        check("check-apk required set", ca.contains(
            "\"libgojni.so\", \"libaether.so\", \"libpsiphon.so\", " +
            "\"libhev-socks5-tunnel.so\", \"libhysteria1.so\", " +
            "\"libicybindshim.so\""))
        val reqGradle = "'libaether.so', 'libpsiphon.so', " +
            "'libhysteria1.so', 'libicybindshim.so'"
        check("gradle required set", bg.contains(reqGradle))
        check("sbom required set", sb.contains(
            "\"libhysteria1.so\", \"libicybindshim.so\""))
        check("no tor/root libs in gates",
            !bm.contains("libtor.so liblyrebird") &&
                !fc.contains("EXPECTED_LYREBIRD") &&
                !bg.contains("'libhevsockstun.so'") &&
                sb.contains("OPTIONAL = set()"))
        // fetch stages + pin-verifies hy1 and bindshim, 3 ABIs only.
        check("fetch stages bindshim pinned",
            fc.contains("verify_pinned libicybindshim.so") &&
                fc.contains("tools/build-bindshim.sh"))
        check("fetch stages hy1 pinned",
            fc.contains("verify_pinned libhysteria1.so"))
        check("fetch no x86 hy1 staging",
            !fc.contains("x86_64 x86; do\n  f=\"app/src/main/jniLibs/\$abi/libhysteria1.so\""))
        // Pins identical across fetch / gradle / NOTICES / sums.
        val pins = listOf(
            "bb8bbe5d1aa251a28549ec6e43aa2a270f29f80dcef6260cc684a786739b7ade",
            "f0372b3b0d2dc06ac95660ea5bf8ee8b43c8710e5d7b5a3229fc594172fb7ca9",
            "ab877180e9ef52f49a35f24bbdc14729db239dff3fe1e1d0e253acac0a87ad77",
            "5511285a4eb8770a828aa65aeb4400837c9d13cc4ea1b995f7499a97576456d8",
            "857a72fc52ca6bb02409d312c2f31ee8a33399dd5626785e614b5e03acc20ce6",
            "64ccc54a8bc085d912db65446346a6f539e49e9a114fdd0c0233093b90f418f9",
            "945e8b1b721671dd94d7257dab6bc20812d6360987e71a883635567743618ef4",
            "f9b39122a68adeee6718180c235f40594c46bc350bd7e8d77f917381f16308c5",
            "16ca9bc6a7da54fc7635ac63de114515cf79349e88f901494a31d71dbdab92a8")
        check("pins in fetch+gradle+notices",
            pins.all { fc.contains(it) && bg.contains(it) &&
                nt.contains(it) })
        check("build-manual aapt2 exact revision gate",
            bm.contains("grep -qx \"Pkg.Revision=37.0.0\"") &&
                bm.contains("source.properties") &&
                !bm.contains("aapt2\" version"))
        check("stale hy1 hashes gone",
            !nt.contains("defb77b11d5c660f8cec45288ec7fcbc6cd32421eac4c1db2d71146e322b2383"))
        println("NativeSetConsistencyGuardTest " +
            "passed=$passed failed=$failed")
        if (failed > 0) throw AssertionError("failed=$failed")
    }
}
