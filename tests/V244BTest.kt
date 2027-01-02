package com.ali.icyng

import java.util.*

open class V244BTest {
    companion object {
        internal @JvmField var passed: Int = 0
        internal @JvmField var failed: Int = 0
        internal @JvmStatic fun check(n: String?, c: Boolean) {
            if (c) {
                passed++
                (System.out)!!.println(("PASS " + n))
            } else {
                failed++
                (System.out)!!.println(("FAIL " + n))
            }
        }
        internal @JvmStatic fun prof(proto: String?, addr: String?, port: Int, name: String?): Profile? {
            var p: Profile? = Profile()
            (p)!!.protocol = proto
            (p)!!.address = addr
            (p)!!.port = port
            (p)!!.name = name
            (p)!!.credential = "synthetic"
            (p)!!.refreshId()
            return p
        }
        @JvmStatic fun main(a: Array<String?>?) {
            // 1) Race: Aether save / delete / cleanup / addFree on fresh data.
            var keep: Profile? = prof("vless", "keep.example.com", 443, "keep")
            var edited: Profile? = prof("aether", "", 0, "edited")
            ((edited)!!.params)!!.put("protocol", "masque")
            (edited)!!.refreshId()
            var addedMeanwhile: Profile? = prof("trojan", "new.example.com", 443, "new")
            var fresh: MutableList<Profile?>? = ArrayList<Profile?>(java.util.Arrays.asList(keep, addedMeanwhile))
            // Editor opened when list was [keep, edited]; edited was
            // deleted and addedMeanwhile arrived meanwhile. Saving the
            // edit must not drop addedMeanwhile or keep.
            var saved: Profile? = prof("aether", "", 0, "edited2")
            ((saved)!!.params)!!.put("protocol", "masque")
            (saved)!!.refreshId()
            Organize.upsertById(fresh, saved, (edited)!!.id)
            check("race-aether-save-keeps-fresh", (((((fresh)!!.size == 3) && (fresh)!!.contains((keep)!!)) && (fresh)!!.contains((addedMeanwhile)!!)) && (fresh)!!.contains((saved)!!)))
            // Replace in place by pre-edit id even when id changes.
            var saved2: Profile? = prof("aether", "", 0, "edited3")
            ((saved2)!!.params)!!.put("protocol", "wg")
            (saved2)!!.refreshId()
            Organize.upsertById(fresh, saved2, (saved)!!.id)
            check("race-aether-replace-by-old-id", ((((fresh)!!.size == 3) && (fresh)!!.contains((saved2)!!)) && !((fresh)!!.contains((saved)!!))))
            // Delete by id on fresh data only removes that id.
            check("race-delete-by-id", (((Organize.removeByIds(fresh, HashSet<String?>(java.util.Arrays.asList((keep)!!.id))) == 1) && ((fresh)!!.size == 2)) && (fresh)!!.contains((addedMeanwhile)!!)))
            // Cleanup: confirmed plan applied to fresh data keeps the
            // duplicate keeper and never deletes a profile that was
            // added after the preview.
            var dup1: Profile? = prof("vless", "dup.example.com", 443, "dup")
            (dup1)!!.credential = "11111111-1111-1111-1111-111111111111"
            ((dup1)!!.params)!!.put("security", "tls")
            (dup1)!!.refreshId()
            var dup2: Profile? = prof("vless", "dup.example.com", 443, "dup")
            (dup2)!!.credential = (dup1)!!.credential
            ((dup2)!!.params)!!.put("security", "tls")
            (dup2)!!.refreshId()
            var invalid: Profile? = prof("vless", "", 0, "invalid")
            var preview: MutableList<Profile?>? = ArrayList<Profile?>(java.util.Arrays.asList(dup1, dup2, invalid))
            var plan: Organize.CleanupPlan? = Organize.planCleanup(preview)
            var lateInvalid: Profile? = prof("trojan", "", 0, "late-invalid")
            var fresh2: MutableList<Profile?>? = ArrayList<Profile?>(java.util.Arrays.asList((dup2)!!.copy(), (dup1)!!.copy(), (invalid)!!.copy(), lateInvalid))
            var removed: Int = Organize.applyCleanupFresh(fresh2, plan)
            var dupLeft: Long = (((fresh2)!!.stream())!!.filter({ p -> ((p)!!.id)!!.equals((dup1)!!.id) }))!!.count()
            check("race-cleanup-fresh", (((removed == 2) && (dupLeft == (1).toLong())) && (fresh2)!!.contains((lateInvalid)!!)))
            // addFree on fresh data dedupes against what is there now.
            var fresh3: MutableList<Profile?>? = ArrayList<Profile?>(java.util.Arrays.asList((keep)!!.copy()))
            var ar: FreeConfigs.AddResult? = FreeConfigs.addChosen(fresh3, java.util.Arrays.asList((keep)!!.copy(), (addedMeanwhile)!!.copy()))
            check("race-addfree-fresh", ((((ar)!!.added == 1) && ((ar)!!.duplicates == 1)) && ((fresh3)!!.size == 2)))
            // 2) finalMask exact screenshot presets.
            check("fm-order", Arrays.equals(AetherEditor.FINALMASK_PRESETS, arrayOf("default", "tlshello-0-len", "tlshello", "udp-noise", "merge", "empty")))
            check("fm-default", ((AetherEditor.finalMaskPresetJson("default"))!!.isEmpty() && "default".equals(AetherEditor.finalMaskPresetOf(""))))
            check("fm-empty", ("{}".equals(AetherEditor.finalMaskPresetJson("empty")) && "empty".equals(AetherEditor.finalMaskPresetOf("{}"))))
            var zero: String? = AetherEditor.finalMaskPresetJson("tlshello-0-len")
            check("fm-tlshello-0-len", ((((((((zero)!!.contains("\"lengths\":[\"0\",\"104\",\"1\"]") && (zero)!!.contains("\"delays\":[\"0\"]")) && (zero)!!.contains("\"maxSplit\":\"0\"")) && (zero)!!.contains("\"packets\":\"1-1\"")) && (zero)!!.contains("\"lengths\":[\"114\",\"1\"]")) && (zero)!!.contains("\"delays\":[\"1\"]")) && (zero)!!.contains("\"maxSplit\":\"11\"")) && "tlshello-0-len".equals(AetherEditor.finalMaskPresetOf(zero))))
            var hello: String? = AetherEditor.finalMaskPresetJson("tlshello")
            check("fm-tlshello", (((hello)!!.contains("\"lengths\":[\"6\",\"98\",\"1\"]") && (hello)!!.contains("\"lengths\":[\"114\",\"1\"]")) && "tlshello".equals(AetherEditor.finalMaskPresetOf(hello))))
            var udp: String? = AetherEditor.finalMaskPresetJson("udp-noise")
            var noiseCount: Int = ((java.util.regex.Pattern.compile("\"rand\":\"1200-1230\"").split((udp)!!, -(1)))!!.size - 1)
            check("fm-udp-noise-24", ((((noiseCount == 24) && (udp)!!.contains("\"reset\":\"28\"")) && (udp)!!.contains("\"delay\":\"10\"")) && "udp-noise".equals(AetherEditor.finalMaskPresetOf(udp))))
            check("fm-merge", ((AetherEditor.finalMaskPresetJson("merge"))!!.contains("\"type\":\"merge\"") && "merge".equals(AetherEditor.finalMaskPresetOf(AetherEditor.finalMaskPresetJson("merge")))))
            __loop1@ for (preset in (AetherEditor.FINALMASK_PRESETS)!!) {
                var json: String? = AetherEditor.finalMaskPresetJson(preset)
                check(("fm-valid-" + preset), ((json)!!.isEmpty() || !((XrayConfig.validatedFinalMask(json))!!.isEmpty())))
            }
            // Reordered keys still recognize the preset, not "custom".
            check("fm-preset-reordered", "merge".equals(AetherEditor.finalMaskPresetOf("{\"tcp\":[{\"settings\":{},\"type\":\"merge\"}]}")))
            var fragEmpty: Profile? = prof("vless", "example.com", 443, "frag-empty")
            (fragEmpty)!!.credential = "11111111-1111-1111-1111-111111111111"
            ((fragEmpty)!!.params)!!.put("security", "tls")
            ((fragEmpty)!!.params)!!.put("finalMask", "{}")
            ((fragEmpty)!!.params)!!.put("fragment", "tlshello,10-20,10-20")
            check("fm-empty-with-fragment", (XrayConfig.build(fragEmpty, XrayConfig.Options()))!!.contains("\"type\":\"fragment\""))
            // 3) Empty port = scan in Aether save.
            var f: AetherEditor.Fields? = AetherEditor.Fields()
            (f)!!.address = "example.com"
            (f)!!.port = 0
            check("port-empty-valid", !((AetherEditor.validate(f))!!.contains("port")))
            (f)!!.port = -(1)
            check("port-garbage-invalid", (AetherEditor.validate(f))!!.contains("port"))
            (f)!!.port = 0
            var scan: Profile? = AetherEditor.toProfile(f, null)
            check("port-empty-saved-scan", (((scan)!!.port == 0) && ((AetherEditor.fromProfile(scan))!!.port == 0)))
            var args: String? = java.lang.String.join(" ", AetherEngine.buildArgs(scan, "/n", "/s"))
            check("port-empty-engine-scans", !((args)!!.contains("--peer")))
            var reparsed: Profile? = Profile.parse((scan)!!.toLink())
            check("port-empty-link-roundtrip", ((reparsed != null) && ((reparsed)!!.port == 0)))
            check("port-empty-needs-engine", XrayConfig.needsEngine(scan))
            (f)!!.port = 8443
            var fixed: Profile? = AetherEditor.toProfile(f, null)
            var args2: String? = java.lang.String.join(" ", AetherEngine.buildArgs(fixed, "/n", "/s"))
            check("port-fixed-peer", (args2)!!.contains("--peer example.com:8443"))
            // 4) Exit-node UI options + freedom default.
            check("exit-default-freedom", "freedom".equals(AetherEditor.Fields().exitNode))
            var exitOk: Profile? = prof("vless", "exit.example.com", 443, "exit")
            (exitOk)!!.credential = "11111111-1111-1111-1111-111111111111"
            ((exitOk)!!.params)!!.put("security", "tls")
            (exitOk)!!.refreshId()
            var exitSing: Profile? = prof("tuic", "exit2.example.com", 443, "exit2")
            var exitAether: Profile? = prof("aether", "", 0, "exit3")
            var opts: MutableList<String?>? = AetherEditor.exitNodeOptions(java.util.Arrays.asList(exitOk, exitSing, exitAether, scan), (scan)!!.id, "")
            check("exit-options", ((((((opts)!!.`get`(0))!!.equals("freedom") && (opts)!!.contains(((exitOk)!!.id)!!)) && !((opts)!!.contains(((exitSing)!!.id)!!))) && !((opts)!!.contains(((exitAether)!!.id)!!))) && !((opts)!!.contains(((scan)!!.id)!!))))
            var optsMissing: MutableList<String?>? = AetherEditor.exitNodeOptions(java.util.Arrays.asList(exitOk), (scan)!!.id, "missing-id")
            check("exit-missing-visible", ((optsMissing)!!.contains("missing-id") && ((optsMissing)!!.`get`(0))!!.equals("freedom")))
            var ef: AetherEditor.Fields? = AetherEditor.Fields()
            (ef)!!.exitNode = ""
            check("exit-empty-is-freedom", (!((AetherEditor.validate(ef))!!.contains("exit-node")) && "freedom".equals((AetherEditor.toProfile(ef, null))!!.`param`("exit_node")))) // v3.04 explicit field persistence
            // 5) Subscription DNS rebinding gate.
            check("rebind-public-ok", Subscription.resolvedAddressesAllowed(java.util.Arrays.asList("93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946")))
            check("rebind-private-refused", !(Subscription.resolvedAddressesAllowed(java.util.Arrays.asList("93.184.216.34", "192.168.1.1"))))
            check("rebind-loopback-refused", !(Subscription.resolvedAddressesAllowed(java.util.Arrays.asList("127.0.0.1"))))
            check("rebind-mapped-refused", !(Subscription.resolvedAddressesAllowed(java.util.Arrays.asList("::ffff:127.0.0.1"))))
            check("rebind-ula-refused", !(Subscription.resolvedAddressesAllowed(java.util.Arrays.asList("fd00::1"))))
            check("rebind-empty-refused", !(Subscription.resolvedAddressesAllowed(ArrayList<String?>())))
            check("rebind-doc-refused", !(Subscription.isPublicResolvedAddress("203.0.113.9")))
            // 6) Cert pin vs SPKI pin are never conflated.
            var certHex: String? = "a".repeat(64)
            var spkiB64: String? = B64.encode(ByteArray(32))
            var certOnly: Profile? = prof("vless", "example.com", 443, "cert")
            (certOnly)!!.credential = "11111111-1111-1111-1111-111111111111"
            ((certOnly)!!.params)!!.put("security", "tls")
            ((certOnly)!!.params)!!.put("pcs", certHex)
            check("pin-cert-kind", (((certHex)!!.equals((certOnly)!!.certPin()) && ((certOnly)!!.spkiPin())!!.isEmpty()) && !((certOnly)!!.pinDecorative())))
            var xray: String? = XrayConfig.build(certOnly, XrayConfig.Options())
            check("pin-cert-xray-emitted", (xray)!!.contains(((("\"pinnedPeerCertSha256\":\"" + certHex) + "\""))!!))
            check("pin-cert-not-spki", ((certOnly)!!.spkiPin())!!.isEmpty())
            var spkiOnly: Profile? = prof("trojan", "example.com", 443, "spki")
            ((spkiOnly)!!.params)!!.put("security", "tls")
            ((spkiOnly)!!.params)!!.put("pinSHA256", spkiB64)
            check("pin-spki-kind", (((spkiB64)!!.equals((spkiOnly)!!.spkiPin()) && ((spkiOnly)!!.certPin())!!.isEmpty()) && (spkiOnly)!!.pinDecorative()))
                        var spkiOnXray: Profile? = prof("vless", "example.com", 443, "spki-xray")
            (spkiOnXray)!!.credential = (certOnly)!!.credential
            ((spkiOnXray)!!.params)!!.put("security", "tls")
            ((spkiOnXray)!!.params)!!.put("pinSHA256", spkiB64)
            ((spkiOnXray)!!.params)!!.put("user_allow_insecure", "1")
            var spkiThrew = false
            try { XrayConfig.build(spkiOnXray, XrayConfig.Options()) }
            catch (e: IllegalArgumentException) { spkiThrew = (e.message ?: "").contains("allowInsecure removed") }
            check("pin-spki-not-cert", (spkiThrew && (spkiOnXray)!!.pinDecorative()))
            // Import kinds: typed JSON rejected; Xray JSON pin is cert.
            var sbImp: MutableList<Profile?>? = Profile.parseImport((((((("{\"outbounds\":[{\"type\":\"trojan\",\"tag\":\"proxy\"," + "\"server\":\"example.com\",\"server_port\":443,") + "\"uuid\":\"11111111-1111-1111-1111-111111111111\",") + "\"password\":\"pw\",\"tls\":{\"enabled\":true,") + "\"certificate_public_key_sha256\":[\"") + spkiB64) + "\"]}}]}"))
            check("pin-import-typed-rejected", (sbImp)!!.isEmpty())
            var xrImp: MutableList<Profile?>? = Profile.parseImport((((((("{\"outbounds\":[{\"protocol\":\"vless\",\"tag\":\"proxy\"," + "\"settings\":{\"address\":\"example.com\",\"port\":443,") + "\"id\":\"11111111-1111-1111-1111-111111111111\"},") + "\"streamSettings\":{\"security\":\"tls\",\"tlsSettings\":{") + "\"pinnedPeerCertSha256\":\"") + certHex) + "\"}}}]}"))
            check("pin-import-cert", ((!((xrImp)!!.isEmpty()) && (certHex)!!.equals(((xrImp)!!.`get`(0))!!.certPin())) && (((xrImp)!!.`get`(0))!!.spkiPin())!!.isEmpty()))
            // Manual editor: SPKI link pin is not loaded as cert fingerprint.
            var mf: ManualProfile.Fields? = ManualProfile.fromProfile(spkiOnXray)
            check("pin-manual-spki-not-cert", (((mf)!!.certFingerprint)!!.isEmpty() && (spkiB64)!!.equals(((mf)!!.extraParams)!!.`get`("pinSHA256"))))
            (System.out)!!.println((((("V244B: " + passed) + " passed, ") + failed) + " failed"))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
