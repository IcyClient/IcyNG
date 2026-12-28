package com.ali.icyng;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/** Synthetic-only tests for Organize (search/sort/cleanup/merge). */
public class OrganizeTest {
    static int passed = 0, failed = 0;
    static void check(String name, boolean cond) {
        if (cond) { passed++; System.out.println("PASS " + name); }
        else { failed++; System.out.println("FAIL " + name); }
    }
    static final String UUID = "11111111-2222-3333-4444-555555555555";
    static Profile vless(String host, String name) {
        return Profile.parse("vless://" + UUID + "@" + host
                + ":443?security=tls&sni=" + host + "#" + name);
    }
    static List<String> names(List<Profile> list) {
        List<String> out = new ArrayList<>();
        for (Profile p : list) out.add(p.name);
        return out;
    }

    public static void main(String[] args) {
        Profile ams = vless("ams.example.com", "Amsterdam");
        ams.subscriptionId = "s-main"; ams.pingMs = 120;
        Profile fra = Profile.parse("hysteria2://authpass@fra.example.com:8446"
                + "?sni=fra.example.com#Frankfurt");
        fra.subscriptionId = "s-main"; fra.pingMs = 40;
        Profile ber = vless("ber.example.com", "Berlin");
        ber.pingMs = -1;
        List<Profile> all = Arrays.asList(ams, fra, ber);

        check("search by name", Organize.searchProfiles(all, "amster").size() == 1);
        check("search by protocol", Organize.searchProfiles(all, "hysteria2").size() == 1);
        check("search multi term", Organize.searchProfiles(all, "vless berlin").size() == 1);
        check("search empty returns all", Organize.searchProfiles(all, "").size() == 3);
        check("search no match", Organize.searchProfiles(all, "zzz").isEmpty());

        check("sort ping fastest first, unknown last",
                names(Organize.sortProfiles(all, Organize.SORT_PING))
                        .equals(Arrays.asList("Frankfurt", "Amsterdam", "Berlin")));
        check("sort name", names(Organize.sortProfiles(all, Organize.SORT_NAME))
                .equals(Arrays.asList("Amsterdam", "Berlin", "Frankfurt")));
        check("sort protocol", Organize.sortProfiles(all, Organize.SORT_PROTOCOL)
                .get(0).protocol.equals("hysteria2"));

        // Cleanup: duplicates + invalid removed, keeper = manual/best ping
        Profile dup1 = vless("dup.example.com", "dup-a"); dup1.pingMs = 200;
        Profile dup2 = vless("dup.example.com", "dup-b"); dup2.pingMs = 50;
        Profile broken = new Profile();
        broken.protocol = "vless"; broken.name = "broken";
        broken.address = ""; broken.port = 0; broken.refreshId();
        List<Profile> messy = new ArrayList<>(Arrays.asList(dup1, dup2, broken, ams));
        Organize.CleanupPlan plan = Organize.planCleanup(messy);
        check("cleanup plan finds dup+invalid", plan.size() == 2);
        int removed = Organize.applyCleanup(messy, plan);
        check("cleanup applied", removed == 2 && messy.size() == 2
                && names(messy).contains("dup-b") && names(messy).contains("Amsterdam"));

        // Unsafe-but-working profile is NOT cleanup-invalid
        Profile unsafe = Profile.parse("vless://" + UUID
                + "@unsafe.example.com:443?security=none&type=tcp#unsafe");
        List<Profile> unsafeList = new ArrayList<>(Arrays.asList(unsafe));
        check("unsafe kept by cleanup",
                Organize.planCleanup(unsafeList).size() == 0);

        // Backup import merge: dedupe by id, manual wins
        Profile existing = vless("keep.example.com", "keep-old");
        existing.manual = false;
        Profile incomingSame = vless("keep.example.com", "keep-new");
        incomingSame.manual = true;
        Profile incomingNew = vless("new.example.com", "new-one");
        Organize.MergeResult merged = Organize.mergeImport(
                Arrays.asList(existing), Arrays.asList(incomingSame, incomingNew));
        check("merge dedupes", merged.profiles.size() == 2);
        check("merge adds new", names(merged.profiles).contains("new-one"));

        // Sort: real-delay group before TCP-only group (kinds never mixed)
        Profile tcpOnly = vless("tcp.example.com", "TcpOnly");
        tcpOnly.pingMs = -2; tcpOnly.tcpPingMs = 30;
        Profile slowReal = vless("slow.example.com", "SlowReal");
        slowReal.pingMs = 900; slowReal.tcpPingMs = 10;
        Profile none = vless("none.example.com", "None");
        none.pingMs = -1; none.tcpPingMs = -1;
        check("sort ping real group before tcp, failed last",
                names(Organize.sortProfiles(
                        Arrays.asList(none, slowReal, tcpOnly), Organize.SORT_PING))
                        .equals(Arrays.asList("SlowReal", "TcpOnly", "None")));
        check("anyMeasured true", Organize.anyMeasured(Arrays.asList(tcpOnly)));
        check("anyMeasured false", !Organize.anyMeasured(Arrays.asList(none)));

        // Grouping modes really regroup
        Profile g1 = vless("g1.example.com", "G1"); g1.subscriptionId = "s1";
        Profile g2 = Profile.parse("trojan://s3cret-synthetic@g2.example.com:443#G2");
        g2.subscriptionId = "s1";
        Profile g3 = vless("g3.example.com", "G3"); // manual
        List<Profile> gall = Arrays.asList(g1, g2, g3);
        java.util.Map<String, List<Profile>> bySub = Organize.groupProfiles(
                gall, "subscription", new java.util.HashSet<>(),
                Arrays.asList("s1"));
        check("group subscription", bySub.get("s1").size() == 2
                && bySub.get("").size() == 1);
        java.util.Map<String, List<Profile>> byProto = Organize.groupProfiles(
                gall, "protocol", new java.util.HashSet<>(), Arrays.asList("s1"));
        check("group protocol", byProto.size() == 2
                && byProto.values().stream().anyMatch(l -> l.size() == 2));
        java.util.Set<String> fav = new java.util.HashSet<>();
        fav.add(g3.id);
        java.util.Map<String, List<Profile>> byFav = Organize.groupProfiles(
                gall, "favorites", fav, Arrays.asList("s1"));
        check("group favorites first", byFav.keySet().iterator().next().equals("__fav")
                && byFav.get("__fav").size() == 1
                && byFav.get("s1").size() == 2 && byFav.get("").isEmpty());
        // Cleanup counts split duplicate vs invalid
        check("cleanup counts", plan.duplicates.size() >= 1
                && plan.invalid.size() >= 1);

        System.out.println("RESULT passed=" + passed + " failed=" + failed);
        if (failed > 0) System.exit(1);
    }
}
