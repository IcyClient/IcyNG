package com.ali.icyng

import java.nio.file.Files
import java.nio.file.Paths

/**
 * Keeper: vc33000 fix7 native slice (bind shim, Go
 * unix-socks patches, UnixSocket/BindShim, build hygiene).
 * Source guards only; the shim behavior itself is proven
 * by tools/test-bindshim-host.sh (fix7-probes mode).
 */
object Fix7NativeGuardTest {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }
    private fun read(path: String): String =
        String(Files.readAllBytes(Paths.get(path)), Charsets.UTF_8)

    @JvmStatic fun main(a: Array<String?>?) {
        val shim = read("tools/native/icybindshim.c")
        val hostTest = read("tools/native/bindshim-host-test.c")
        val hostScript = read("tools/test-bindshim-host.sh")
        val unix = read(
            "app/src/main/java/com/ali/icyng/UnixSocket.kt")
        val bindShim = read(
            "app/src/main/java/com/ali/icyng/BindShim.kt")
        val psiphonPatch =
            read("tools/patches/psiphon-unix-socks.patch")
        val hy1Patch =
            read("tools/patches/hysteria1-unix-socks.patch")
        val buildPsiphon = read("tools/build-psiphon-16kb.sh")
        val buildHy1 = read("tools/build-hysteria1.sh")
        val buildBindshim = read("tools/build-bindshim.sh")
        val fetch = read("fetch-cores.sh")

        // 1. close_range constants + validation before forget.
        check("close-range-flags",
            shim.contains("CLOSE_RANGE_UNSHARE=2") &&
                shim.contains("CLOSE_RANGE_CLOEXEC=4") &&
                shim.contains("(flags & ~(2 | 4)) != 0") &&
                shim.contains("first > last") &&
                shim.contains("int actual_close = (flags & 4) == 0"))
        // 2. Inode-verified unlink everywhere.
        check("unlink-verified",
            shim.contains("unlink_verified") &&
                shim.contains("path_dev") &&
                shim.contains("ino == 0 = unknown: never unlink"))
        // 3. Converted-fd bind/connect state checks.
        check("converted-bind-einval",
            shim.contains("Already converted: a second bind is EINVAL"))
        check("converted-connect-preserves",
            shim.contains("Preserve own path (relay or cli") &&
                shim.contains("AF_UNSPEC"))
        // 4. convert_fresh_dgram rejects any pre-bound fd.
        check("fresh-dgram-prebound-rejected",
            shim.contains("Only a truly fresh unbound INET/INET6") &&
                shim.contains("bound.ss_family == AF_UNIX"))
        // 5. No fixed caps in close_range/closefrom fallback.
        check("close-range-no-caps",
            !shim.contains("MAX_FORGET_PATHS") &&
                shim.contains("proc_fd_sweep") &&
                shim.contains("scrub_range"))
        // 6. getsockname synthetic own port, UDP conn included.
        check("getsockname-own-port",
            shim.contains("All converted kinds, UDP conns included") &&
                shim.contains("alloc_own_port"))
        // 7. Disjoint synthetic namespaces + retired peers.
        check("port-namespaces",
            shim.contains("32768-44999") &&
                shim.contains("45000-54999") &&
                shim.contains("55000-60999") &&
                shim.contains("61000-65535") &&
                shim.contains("g_retired"))
        // 8. dup2/dup3 validate before forget, restore on fail.
        check("dup-validate-restore",
            shim.contains("Validate BEFORE forgetting") &&
                shim.contains("restore_conv(newfd, &saved)"))
        // 13. Nonzero wildcard/specific datagram bind refused.
        check("wildcard-dgram-refused",
            shim.contains("Nonzero-port wildcard/specific datagram bind") &&
                shim.contains("Port-0 wildcard/specific datagram"))
        // Host probes cover 1,2,3,4,13 and run in the script.
        check("host-probes",
            hostTest.contains("fix7_probes") &&
                hostTest.contains("FIX7-PROBES PASS") &&
                hostScript.contains("fix7-probes 18899"))
        // 9. UnixSocket retry accounting + fail-closed timeout
        //    + closed recheck + dev/ino identity, lstat.
        check("unix-retry-accounting",
            unix.contains("RETRY_SUFFIX_CHARS = 17") &&
                unix.contains("padStart(16, '0')") &&
                bindShim.contains(
                    "gw-123456789012-0123456789abcdef.sock"))
        check("unix-rcvtimeo-fail-closed",
            unix.contains("SO_RCVTIMEO") &&
                unix.contains("Fail-closed:") &&
                !unix.contains("Best-effort:"))
        check("unix-recv-closed-recheck",
            unix.contains("Recheck after recv returns"))
        check("unix-identity-dev-ino-lstat",
            unix.contains("statIdentity") &&
                unix.contains("\"st_dev\"") &&
                unix.contains("\"lstat\"") &&
                !unix.contains("statInode"))
        // 14. BindShim.available full ELF check, unknown arch too.
        check("bindshim-available-elf",
            bindShim.contains("ET_DYN") &&
                bindShim.contains("EI_DATA") &&
                bindShim.contains("canExecute alone never suffices") &&
                !bindShim.contains("?: return true"))
        // 10/11. Go patches: LookupEnv, validated dir,
        // close-before-unlink idempotent wrappers, identity
        // failure fail-closed, relay namespace.
        for ((name, patch) in listOf(
            "psiphon" to psiphonPatch, "hy1" to hy1Patch)) {
            check("$name-lookupenv-validated-dir",
                patch.contains("os.LookupEnv") &&
                    patch.contains("icyValidatedUnixDir") &&
                    patch.contains("ModeSymlink") &&
                    patch.contains("filepath.IsAbs"))
            check("$name-close-before-unlink-idempotent",
                patch.contains("icyRemoveOwnSocket") &&
                    patch.contains("closeOnce") &&
                    patch.contains("os.SameFile"))
            check("$name-identity-fail-closed",
                patch.contains("icySocketFileInfo") &&
                    patch.contains("identity: %w"))
            check("$name-relay-namespace",
                patch.contains("big.NewInt(12232)"))
            check("$name-no-getenv-fallback",
                !patch.contains("os.Getenv(\"ICY_UNIX_DIR\")"))
        }
        // 12. Build hygiene: exact Go, env scrub, buildid,
        // ELF gate all ABIs, hy1 module-cache note.
        check("build-exact-go",
            buildPsiphon.contains("EXPECTED_GO_VERSION=\"go1.26.4\"") &&
                buildHy1.contains("[ \"\$GO_VER\" = \"go1.20.14\" ]"))
        check("build-env-scrub-repro",
            buildPsiphon.contains("unset CGO_CFLAGS") &&
                buildHy1.contains("unset CGO_CFLAGS") &&
                buildBindshim.contains("unset CGO_CFLAGS") &&
                buildPsiphon.contains("-buildid=") &&
                buildHy1.contains("-buildid=") &&
                buildBindshim.contains("--build-id=none") &&
                buildPsiphon.contains("SOURCE_DATE_EPOCH"))
        check("build-elf-gate-all-abis",
            buildPsiphon.contains("armeabi-v7a\": (1, 40)") &&
                buildHy1.contains("armeabi-v7a\": (1, 40)") &&
                buildPsiphon.contains("congruent mod p_align"))
        check("hy1-module-cache-documented",
            buildHy1.contains("local Go module cache") &&
                buildHy1.contains("GOPROXY=off"))
        check("hy1-not-shimmed-comment",
            bindShim.contains("NOT") &&
                bindShim.contains("effectively LD_PRELOAD-shimmed") &&
                !buildHy1.contains("build-lyrebird"))
        // 15. fetch-cores assets gate catches symlink/fifo.
        check("fetch-assets-gate",
            fetch.contains("find app/src/main/assets ! -type d"))

        println("Fix7NativeGuardTest: $passed passed, $failed failed")
        if (failed > 0) kotlin.system.exitProcess(1)
    }
}
