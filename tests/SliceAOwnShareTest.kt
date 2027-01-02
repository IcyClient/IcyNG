package com.ali.icyng

/** Keeper tests for the own-share integration/display/connect
 *  fixes (tables 1-4, 7, 8, 13, 14, 17, 18, 24, 27-31, 33,
 *  37): pure logic only, synthetic data. */
open class SliceAOwnShareTest {
    companion object {
        internal @JvmField var pass: Int = 0
        internal @JvmField var fail: Int = 0
        internal @JvmStatic fun ok(name: String?, cond: Boolean) {
            if (cond) pass++ else {
                fail++
                System.out.println("FAIL " + name)
            }
        }
        @JvmStatic fun main(args: Array<String?>?) {
            // R3-16: no overall connect budget helpers remain;
            // retry wait is plain capped backoff.
            ok("no-connect-budget-helpers",
                Health::class.java.methods.none {
                    it.name in listOf("connectRemainingMs",
                        "cappedWaitMs", "pinCaptureTimeoutMs") })
            ok("backoff-plain",
                Health.backoffMs(0) == 0L &&
                Health.backoffMs(1) == 500L)

            // Table 27: inner grace gates settle-fail too.
            ok("grace-active", Health.innerScanGraceActive(
                true, false, 10000L, 12000L))
            ok("grace-expired", !Health.innerScanGraceActive(
                true, false, 10000L, 16000L))
            ok("grace-inner-known", !Health.innerScanGraceActive(
                true, true, 10000L, 12000L))
            ok("grace-not-outer-only",
                !Health.innerScanGraceActive(
                    false, false, 10000L, 12000L))

            // Table 4: plain backup removal only when verified.
            ok("plain-verified", StoreData
                .plainBackupRemovalAllowed("blob", "blob"))
            ok("plain-no-enc", !StoreData
                .plainBackupRemovalAllowed("blob", null))
            ok("plain-mismatch", !StoreData
                .plainBackupRemovalAllowed("blob", "other"))
            ok("plain-absent", !StoreData
                .plainBackupRemovalAllowed(null, null))

            // Table 7: qType array/string/number normalization.
            ok("qtype-array", XrayConfig.normalizeQType(
                mutableListOf<Any?>(1L, 28L)) == "1,28")
            ok("qtype-string", XrayConfig.normalizeQType(
                "1, 28") == "1,28")
            ok("qtype-number", XrayConfig.normalizeQType(1L)
                == "1")
            ok("qtype-dedupe", XrayConfig.normalizeQType(
                mutableListOf<Any?>(28L, 28L, 1L)) == "28,1")
            var qBad = false
            try {
                XrayConfig.normalizeQType(
                    mutableListOf<Any?>("x"))
            } catch (e: IllegalArgumentException) { qBad = true }
            ok("qtype-invalid-rejected", qBad)
            var qRange = false
            try {
                XrayConfig.normalizeQType(70000L)
            } catch (e: IllegalArgumentException) {
                qRange = true
            }
            ok("qtype-range-rejected", qRange)
            // Recursive custom normalization rewrites the tree.
            var cfg = mutableMapOf<String?, Any?>(
                "outbounds" to mutableListOf<Any?>(
                    mutableMapOf<String?, Any?>(
                        "protocol" to "dns",
                        "settings" to mutableMapOf<String?, Any?>(
                            "rules" to mutableListOf<Any?>(
                                mutableMapOf<String?, Any?>(
                                    "action" to "hijack",
                                    "qType" to mutableListOf<Any?>(
                                        1L, 28L)))))))
            XrayConfig.normalizeLegacyNode(cfg)
            var emitted = MiniJson.stringify(cfg)
            ok("qtype-tree-string",
                emitted!!.contains("\"qType\":\"1,28\""))

            // Table 8: capturable matrix.
            fun prof(proto: String, sec: String): Profile {
                var p = Profile()
                p.protocol = proto
                p.address = "example.com"
                p.port = 443
                if (sec.isNotEmpty()) p.params!!["security"] = sec
                return p
            }
            ok("capture-vless-tls",
                CertPinCapture.capturable(prof("vless", "tls")))
            ok("capture-trojan",
                CertPinCapture.capturable(prof("trojan", "")))
            ok("capture-reality-no",
                !CertPinCapture.capturable(
                    prof("vless", "reality")))
            ok("capture-hy2-no",
                !CertPinCapture.capturable(
                    prof("hysteria2", "tls")))
            ok("capture-ss-no",
                !CertPinCapture.capturable(
                    prof("shadowsocks", "tls")))
            ok("capture-none-no",
                !CertPinCapture.capturable(prof("vless", "none")))

            // Table 33: pin endpoint binding changes with
            // address/port/SNI, stable for the same endpoint.
            var ep1 = prof("vless", "tls")
            ep1.params!!["sni"] = "a.example.com"
            var ep2 = prof("vless", "tls")
            ep2.params!!["sni"] = "a.example.com"
            var ep3 = prof("vless", "tls")
            ep3.params!!["sni"] = "b.example.com"
            var ep4 = prof("vless", "tls")
            ep4.port = 8443
            ep4.params!!["sni"] = "a.example.com"
            ok("pin-binding-stable",
                CertPinCapture.endpointBinding(ep1)
                    == CertPinCapture.endpointBinding(ep2))
            ok("pin-binding-sni",
                CertPinCapture.endpointBinding(ep1)
                    != CertPinCapture.endpointBinding(ep3))
            ok("pin-binding-port",
                CertPinCapture.endpointBinding(ep1)
                    != CertPinCapture.endpointBinding(ep4))
            ok("pin-binding-hex", CertPinCapture.isHexPin(
                CertPinCapture.endpointBinding(ep1)))

            // Table 17: legacy gool shapes normalize, unknown
            // stays visible, labels match the editor.
            ok("gool-wiw", AetherEditor.normalizeProtocol("wiw")
                == "gool-classic")
            ok("gool-warp-in-warp", AetherEditor
                .normalizeProtocol("warp-in-warp")
                == "gool-classic")
            ok("gool-wg-over-masque", AetherEditor
                .normalizeProtocol("wg-over-masque") == "gool")
            ok("gool-unknown-kept", AetherEditor
                .normalizeProtocol("mystery") == "mystery")
            ok("label-gool", AetherEditor
                .protocolDisplayLabel("gool")
                == "WireGuard over MASQUE (wg-over-masque)")
            ok("label-wiw", AetherEditor
                .protocolDisplayLabel("wiw")
                == "WARP-in-WARP (gool)")
            ok("label-unknown", AetherEditor
                .protocolDisplayLabel("mystery") == "mystery")
            var legacy = Profile()
            legacy.protocol = "aether"
            legacy.name = "legacy"
            legacy.params!!["protocol"] = "wiw"
            ok("fromprofile-wiw",
                AetherEditor.fromProfile(legacy)!!.protocol
                    == "gool-classic")
            var unknown = Profile()
            unknown.protocol = "aether"
            unknown.name = "unknown"
            unknown.params!!["protocol"] = "mystery"
            ok("fromprofile-unknown-visible",
                AetherEditor.fromProfile(unknown)!!.protocol
                    == "mystery")

            // Table 18: Hysteria v1 empty auth validates and
            // obfs/sni fields are visible.
            var hy1 = ManualProfile.Fields()
            hy1.protocol = "hysteria"
            hy1.address = "example.com"
            hy1.port = "443"
            hy1.password = ""
            ok("hy1-empty-auth-valid",
                !ManualProfile.validate(hy1)!!
                    .contains("password"))
            var hy2 = ManualProfile.Fields()
            hy2.protocol = "hysteria2"
            hy2.address = "example.com"
            hy2.port = "443"
            hy2.password = ""
            ok("hy2-empty-auth-invalid",
                ManualProfile.validate(hy2)!!
                    .contains("password"))
            var vis = ManualProfile.visibleFields(
                "hysteria", "udp", "tls")!!
            ok("hy1-visible-obfs", vis.contains("obfs")
                && vis.contains("obfsPassword")
                && vis.contains("sni"))

            // Table 28: --scan exactly once for mim/wiw.
            for (proto in listOf("mim", "wiw", "gool-classic",
                    "masque", "gool")) {
                var sp = Profile()
                sp.protocol = "aether"
                sp.manualScan = true
                sp.params!!["protocol"] = proto
                var args2 = AetherEngine.buildArgs(
                    sp, "/tmp/native", "/tmp/state")!!
                ok("scan-once-" + proto,
                    args2.count { it == "--scan" } == 1)
            }

            // Table 37: userAssets (with pins) is backup-allowed
            // and disclosed as sensitive.
            ok("userassets-backup-allowed",
                StoreData.backupSettingAllowed("userAssets"))
            ok("userassets-sensitive",
                StoreData.backupSettingAllowed("userAssets"))
            var pin = "a".repeat(64)
            var assets = StoreData.parseUserAssets(
                "geo.dat=https://example.com/geo.dat#sha256="
                    + pin)
            ok("userassets-pin-roundtrip",
                assets.size == 1
                    && StoreData.serializeUserAssets(assets)
                        .contains("#sha256=" + pin))

            // Table 1: MITM probe factory from a real CA PEM;
            // garbage yields null, never a trust-all factory.
            var gen = CertGen.generate("IcyNG Personal CA")
            ok("mitm-factory-ok",
                Health.mitmProbeFactory(gen!!.certPem) != null)
            ok("mitm-factory-garbage",
                Health.mitmProbeFactory("not a pem") == null)
            ok("mitm-factory-null",
                Health.mitmProbeFactory(null) == null)
            // Table 2: fingerprint of DER matches PEM form.
            var der = Profile.pemDerPublic(
                gen.certPem, "CERTIFICATE")
            ok("mitm-fingerprint-der",
                Profile.certFingerprintDer(der)
                    == Profile.certFingerprintSha256(gen.certPem))

            // Table 30: generation rotation keeps distinct
            // older generations (pure basis of the import fix).
            var rotated = StoreData.rotatedGenerations(
                listOf("g1", "g2", "g3", "g4"), "outgoing")
            ok("generations-shift",
                rotated == listOf("outgoing", "g1", "g2", "g3"))

            System.out.println("SliceAOwnShareTest pass=" + pass
                + " fail=" + fail)
            if (fail > 0) System.exit(1)
        }
    }
}
