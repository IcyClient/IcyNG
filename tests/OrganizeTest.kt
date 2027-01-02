package com.ali.icyng

import java.util.ArrayList
import java.util.Arrays

/** Synthetic-only tests for Organize (search/sort/cleanup/merge). */
open class OrganizeTest {
    companion object {
        internal @JvmField var passed: Int = 0
        internal @JvmField var failed: Int = 0
        internal @JvmStatic fun check(name: String?, cond: Boolean) {
            if (cond) {
                passed++
                (System.out)!!.println(("PASS " + name))
            } else {
                failed++
                (System.out)!!.println(("FAIL " + name))
            }
        }
        internal const val UUID: String = "11111111-2222-3333-4444-555555555555"
        internal @JvmStatic fun vless(host: String?, name: String?): Profile? {
            return Profile.parse(((((((("vless://" + UUID) + "@") + host) + ":443?security=tls&sni=") + host) + "#") + name))
        }
        internal @JvmStatic fun names(list: MutableList<Profile?>?): MutableList<String?>? {
            var `out`: MutableList<String?>? = ArrayList<String?>()
            __loop1@ for (p in (list)!!) {
                (`out`)!!.add((p)!!.name)
            }
            return `out`
        }
        @JvmStatic fun main(args: Array<String?>?) {
            var ams: Profile? = vless("ams.example.com", "Amsterdam")
            (ams)!!.subscriptionId = "s-main"
            (ams)!!.pingMs = (120).toLong()
            var fra: Profile? = Profile.parse(("hysteria2://authpass@fra.example.com:8446" + "?sni=fra.example.com#Frankfurt"))
            (fra)!!.subscriptionId = "s-main"
            (fra)!!.pingMs = (40).toLong()
            var ber: Profile? = vless("ber.example.com", "Berlin")
            (ber)!!.pingMs = (-(1)).toLong()
            var all: MutableList<Profile?>? = java.util.Arrays.asList(ams, fra, ber)
            check("search by name", ((Organize.searchProfiles(all, "amster"))!!.size == 1))
            check("search by protocol", ((Organize.searchProfiles(all, "hysteria2"))!!.size == 1))
            check("search multi term", ((Organize.searchProfiles(all, "vless berlin"))!!.size == 1))
            check("search empty returns all", ((Organize.searchProfiles(all, ""))!!.size == 3))
            check("search no match", (Organize.searchProfiles(all, "zzz"))!!.isEmpty())
            check("sort ping fastest first, unknown last", (names(Organize.sortProfiles(all, Organize.SORT_PING)))!!.equals(java.util.Arrays.asList("Frankfurt", "Amsterdam", "Berlin")))
            check("sort name", (names(Organize.sortProfiles(all, Organize.SORT_NAME)))!!.equals(java.util.Arrays.asList("Amsterdam", "Berlin", "Frankfurt")))
            check("sort protocol", (((Organize.sortProfiles(all, Organize.SORT_PROTOCOL))!!.`get`(0))!!.protocol)!!.equals("hysteria2"))
            // Cleanup: duplicates + invalid removed, keeper = manual/best ping
            var dup1: Profile? = vless("dup.example.com", "dup-a")
            (dup1)!!.pingMs = (200).toLong()
            var dup2: Profile? = vless("dup.example.com", "dup-b")
            (dup2)!!.pingMs = (50).toLong()
            var broken: Profile? = Profile()
            (broken)!!.protocol = "vless"
            (broken)!!.name = "broken"
            (broken)!!.address = ""
            (broken)!!.port = 0
            (broken)!!.refreshId()
            var messy: MutableList<Profile?>? = ArrayList<Profile?>(java.util.Arrays.asList(dup1, dup2, broken, ams))
            var plan: Organize.CleanupPlan? = Organize.planCleanup(messy)
            check("cleanup plan finds dup+invalid", ((plan)!!.size() == 2))
            var removed: Int = Organize.applyCleanup(messy, plan)
            check("cleanup applied", ((((removed == 2) && ((messy)!!.size == 2)) && (names(messy))!!.contains("dup-b")) && (names(messy))!!.contains("Amsterdam")))
            // Unsafe-but-working profile is NOT cleanup-invalid
            var unsafe: Profile? = Profile.parse((("vless://" + UUID) + "@unsafe.example.com:443?security=none&type=tcp#unsafe"))
            var unsafeList: MutableList<Profile?>? = ArrayList<Profile?>(java.util.Arrays.asList(unsafe))
            check("unsafe kept by cleanup", ((Organize.planCleanup(unsafeList))!!.size() == 0))
            // Backup import merge: dedupe by id, manual wins
            var existing: Profile? = vless("keep.example.com", "keep-old")
            (existing)!!.manual = false
            var incomingSame: Profile? = vless("keep.example.com", "keep-new")
            (incomingSame)!!.manual = true
            var incomingNew: Profile? = vless("new.example.com", "new-one")
            var merged: Organize.MergeResult? = Organize.mergeImport(java.util.Arrays.asList(existing), java.util.Arrays.asList(incomingSame, incomingNew))
            check("merge dedupes", (((merged)!!.profiles)!!.size == 2))
            check("merge adds new", (names((merged)!!.profiles))!!.contains("new-one"))
            // Sort: real-delay group before TCP-only group (kinds never mixed)
            var tcpOnly: Profile? = vless("tcp.example.com", "TcpOnly")
            (tcpOnly)!!.pingMs = (-(2)).toLong()
            (tcpOnly)!!.tcpPingMs = (30).toLong()
            var slowReal: Profile? = vless("slow.example.com", "SlowReal")
            (slowReal)!!.pingMs = (900).toLong()
            (slowReal)!!.tcpPingMs = (10).toLong()
            var none: Profile? = vless("none.example.com", "None")
            (none)!!.pingMs = (-(1)).toLong()
            (none)!!.tcpPingMs = (-(1)).toLong()
            check("sort ping real group before tcp, failed last", (names(Organize.sortProfiles(java.util.Arrays.asList(none, slowReal, tcpOnly), Organize.SORT_PING)))!!.equals(java.util.Arrays.asList("SlowReal", "TcpOnly", "None")))
            check("anyMeasured true", Organize.anyMeasured(java.util.Arrays.asList(tcpOnly)))
            check("anyMeasured false", !(Organize.anyMeasured(java.util.Arrays.asList(none))))
            // Grouping modes really regroup
            var g1: Profile? = vless("g1.example.com", "G1")
            (g1)!!.subscriptionId = "s1"
            var g2: Profile? = Profile.parse("trojan://s3cret-synthetic@g2.example.com:443#G2")
            (g2)!!.subscriptionId = "s1"
            var g3: Profile? = vless("g3.example.com", "G3")
            // manual
            var gall: MutableList<Profile?>? = java.util.Arrays.asList(g1, g2, g3)
            var bySub: MutableMap<String?, MutableList<Profile?>?>? = Organize.groupProfiles(gall, "subscription", java.util.HashSet<String?>(), java.util.Arrays.asList("s1"))
            check("group subscription", ((((bySub)!!.`get`("s1"))!!.size == 2) && (((bySub)!!.`get`(""))!!.size == 1)))
            var byProto: MutableMap<String?, MutableList<Profile?>?>? = Organize.groupProfiles(gall, "protocol", java.util.HashSet<String?>(), java.util.Arrays.asList("s1"))
            check("group protocol", (((byProto)!!.size == 2) && (((byProto)!!.values)!!.stream())!!.anyMatch({ l -> ((l)!!.size == 2) })))
            var fav: MutableSet<String?>? = java.util.HashSet<String?>()
            (fav)!!.add((g3)!!.id)
            var byFav: MutableMap<String?, MutableList<Profile?>?>? = Organize.groupProfiles(gall, "favorites", fav, java.util.Arrays.asList("s1"))
            check("group favorites first", (((((((byFav)!!.keys)!!.iterator())!!.next())!!.equals("__fav") && (((byFav)!!.`get`("__fav"))!!.size == 1)) && (((byFav)!!.`get`("s1"))!!.size == 2)) && ((byFav)!!.`get`(""))!!.isEmpty()))
            // Cleanup counts split duplicate vs invalid
            check("cleanup counts", ((((plan)!!.duplicates)!!.size >= 1) && (((plan)!!.invalid)!!.size >= 1)))
            (System.out)!!.println(((("RESULT passed=" + passed) + " failed=") + failed))
            if ((failed > 0)) {
                System.exit(1)
            }
        }
    }
}
