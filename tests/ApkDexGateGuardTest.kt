package com.ali.icyng

import java.nio.file.Files
import java.nio.file.Paths

/** Keeper: the vc32500 manifest-component APK gate searched the
 *  concatenated dex bytes for each descriptor. That can pass when
 *  the descriptor is only a string/reference, or only inside an
 *  unloaded classesfoo.dex, while no class_def_item defines the
 *  component Android will instantiate by name. The gate must parse
 *  root classes.dex/classesN.dex class_defs and require an actual
 *  definition for every manifest component. */
object ApkDexGateGuardTest {
    private var passed = 0
    private var failed = 0
    private fun check(n: String, c: Boolean) {
        if (c) { passed++; println("PASS $n") }
        else { failed++; println("FAIL $n") }
    }
    private fun read(p: String): String =
        String(Files.readAllBytes(Paths.get(p)), Charsets.UTF_8)

    @JvmStatic fun main(a: Array<String?>?) {
        val gate = read("tools/check-apk.py")

        check("apk-dex-root-name-only",
            gate.contains("DEX_NAME = re.compile(")
                && gate.contains(
                    "^classes(?:[2-9]|[1-9][0-9]+)?")
                && gate.contains("DEX_NAME.match(n)"))
        check("apk-dex-parses-class-defs",
            gate.contains("def defined_classes(data):")
                && gate.contains("class_count = _u32(data, 96)")
                && gate.contains("class_off = _u32(data, 100)")
                && gate.contains("defined.add(types[class_idx])"))
        check("apk-dex-component-must-be-defined",
            gate.contains("defined.update(defined_classes(")
                && gate.contains("if comp not in defined:"))
        check("apk-dex-no-substring-pass",
            !gate.contains("dex_bytes")
                && !gate.contains("comp.encode() not in"))
        check("apk-dex-parse-fails-closed",
            gate.contains("\"DEX-PARSE-FAIL\"")
                && gate.contains("dex file_size mismatch")
                && gate.contains("dex table out of range"))

        println("ApkDexGateGuardTest $passed passed, $failed failed")
        if (failed > 0) throw AssertionError("ApkDexGateGuardTest")
    }
}
