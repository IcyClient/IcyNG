package com.ali.icyng;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/** Synthetic-only data layer tests: subscriptions, merge, migration, HWID. */
public class DataTest {
    static int passed = 0, failed = 0;
    static void check(String name, boolean cond) {
        if (cond) { passed++; System.out.println("PASS " + name); }
        else { failed++; System.out.println("FAIL " + name); }
    }
    static Profile vless(String host, String name) {
        return Profile.parse("vless://11111111-2222-3333-4444-555555555555@"
                + host + ":443?security=tls&sni=" + host + "#" + name);
    }

    public static void main(String[] args) {
        // Headers: quota/expiry/title/announce/support/interval/quota-period
        Subscription sub = new Subscription("https://sub.example.com/link");
        Map<String, String> h = new HashMap<>();
        h.put("Subscription-Userinfo", "upload=100; download=200; total=1000; expire=1893456000");
        h.put("Profile-Title", "base64:" + java.util.Base64.getEncoder()
                .encodeToString("My Sub".getBytes(java.nio.charset.StandardCharsets.UTF_8)));
        h.put("Announce", "Hello users");
        h.put("Support-Url", "https://support.example.com");
        h.put("Profile-Update-Interval", "12");
        h.put("Quota-Period", "monthly");
        h.put("Device-Limit", "3");
        sub.applyHeaders(h);
        check("userinfo quota", sub.usedBytes() == 300 && sub.remainingBytes() == 700);
        check("userinfo expire", sub.expireAtSec == 1893456000L && !sub.isExpired(1700000000L)
                && sub.isExpired(2000000000L));
        check("profile-title base64", "My Sub".equals(sub.title));
        check("announce/support/interval", "Hello users".equals(sub.announce)
                && sub.supportUrl.contains("support") && sub.updateIntervalHours == 12);
        check("quota period + device limit", "monthly".equals(sub.quotaPeriod) && sub.deviceLimit == 3);

        // Due logic
        long now = 1_700_000_000_000L;
        sub.lastUpdatedAt = now - 13 * 3600_000L;
        check("due after interval", sub.isDue(now));
        sub.lastUpdatedAt = now - 3600_000L;
        check("not due before interval", !sub.isDue(now));
        sub.autoUpdate = false;
        check("auto off never due", !sub.isDue(now + 999_999_999L));
        sub.autoUpdate = true;

        Subscription s2 = new Subscription("https://other.example.com/x");

        // Non-destructive merge: manual/selected/other-sub survive
        Profile manual = vless("manual.example.com", "manual");
        manual.manual = true;
        Profile selectedP = vless("selected.example.com", "selected");
        selectedP.subscriptionId = sub.id; selectedP.manual = false;
        Profile stale = vless("stale.example.com", "stale");
        stale.subscriptionId = sub.id; stale.manual = false;
        Profile otherSub = vless("other.example.com", "other");
        otherSub.subscriptionId = s2.id; otherSub.manual = false;
        Profile survivorOld = vless("survivor.example.com", "old-name");
        survivorOld.subscriptionId = sub.id; survivorOld.manual = false; survivorOld.pingMs = 42;
        List<Profile> current = new ArrayList<>(Arrays.asList(
                manual, selectedP, stale, otherSub, survivorOld));
        Profile survivorNew = vless("survivor.example.com", "new-name");
        Profile fresh1 = vless("fresh.example.com", "fresh");
        Profile freshDup = vless("fresh.example.com", "fresh-dup");
        Subscription.MergeResult merged = Subscription.merge(current, sub,
                Arrays.asList(survivorNew, fresh1, freshDup), selectedP.id);
        check("merge manual survives", contains(merged.profiles, manual.id));
        check("merge selected survives", contains(merged.profiles, selectedP.id)
                && merged.selectedId.equals(selectedP.id));
        check("merge other sub survives", contains(merged.profiles, otherSub.id));
        check("merge stale removed", !contains(merged.profiles, stale.id) && merged.removed == 1);
        check("merge fresh added once", merged.added == 1 && merged.duplicates == 1);
        Profile survivor = find(merged.profiles, survivorOld.id);
        check("merge survivor ping cleared, adopts name",
                survivor != null && survivor.pingMs == -2 && "new-name".equals(survivor.name));

        // Dedupe + cleanup preview
        List<Profile> dupes = new ArrayList<>(Arrays.asList(
                vless("dup.example.com", "a"), vless("dup.example.com", "b")));
        check("dedupe by canonical id", Subscription.dedupe(dupes).size() == 1);
        Profile orphan = vless("orphan.example.com", "orphan");
        orphan.subscriptionId = "s-gone"; orphan.manual = false;
        List<Profile> cleanup = Subscription.cleanupCandidates(
                Arrays.asList(orphan, manual), Arrays.asList(sub), manual.id);
        check("cleanup orphan only", cleanup.size() == 1 && cleanup.get(0) == orphan);

        // URL validation + caps
        check("validate https ok", Subscription.validateUrl("https://example.com/sub").isEmpty());
        check("validate file rejected", !Subscription.validateUrl("file:///etc/passwd").isEmpty());
        check("http flagged", new Subscription("http://example.com/sub").isHttp());

        // Store codec round-trip (profiles/subs/rules/per-app)
        StoreData.Data d = new StoreData.Data();
        Profile p1 = vless("codec.example.com", "codec");
        p1.pingMs = 77;
        d.profiles.add(p1);
        d.subscriptions.add(sub);
        Routing.Rule rule = new Routing.Rule("mine", Routing.ACTION_DIRECT);
        rule.domains.add("domain:example.org");
        d.rules.add(rule);
        d.perApp.mode = Routing.PER_APP_DISALLOW;
        d.perApp.packages.add("com.example.app");
        StoreData.Data back = StoreData.decode(StoreData.encode(d));
        check("codec profiles", back.profiles.size() == 1
                && back.profiles.get(0).pingMs == 77
                && back.profiles.get(0).id.equals(p1.id));
        check("codec subs", back.subscriptions.size() == 1
                && "monthly".equals(back.subscriptions.get(0).quotaPeriod));
        check("codec rules/perapp", back.rules.size() == 1
                && Routing.PER_APP_DISALLOW.equals(back.perApp.mode)
                && back.perApp.packages.contains("com.example.app"));
        String encoded = StoreData.encode(d);
        check("codec drops deleted keys", !encoded.contains("pinned")
                && !encoded.contains("protected") && !encoded.contains("hwid")
                && !encoded.contains("lanPass"));

        // v1.1 migration: profiles + single sub + selected mapping
        String link1 = "vless://11111111-2222-3333-4444-555555555555@a.example.com:8443?security=tls#one";
        String link2 = "hysteria2://auth@b.example.com:8446?sni=b.example.com#two";
        String legacyJson = "[{\"link\":\"" + link1 + "\",\"sub\":\"https://sub.example.com/link\",\"ping\":55},"
                + "{\"link\":\"" + link2 + "\",\"sub\":\"https://sub.example.com/link\",\"ping\":-1}]";
        String legacySelected = Integer.toHexString(link2.hashCode()) + "-8446";
        StoreData.Data migrated = StoreData.migrateLegacy(
                legacyJson, "https://sub.example.com/link", legacySelected);
        check("migration profiles preserved", migrated.profiles.size() == 2);
        check("migration sub created", migrated.subscriptions.size() == 1);
        check("migration ping preserved", migrated.profiles.get(0).pingMs == 55);
        check("migration selected mapped", migrated.selectedId.equals(migrated.profiles.get(1).id));
        check("migration ownership", migrated.profiles.get(0).subscriptionId
                .equals(migrated.subscriptions.get(0).id) && !migrated.profiles.get(0).manual);

        System.out.println("RESULT passed=" + passed + " failed=" + failed);
        if (failed > 0) System.exit(1);
    }

    static boolean contains(List<Profile> list, String id) { return find(list, id) != null; }
    static Profile find(List<Profile> list, String id) {
        for (Profile p : list) if (p.id.equals(id)) return p;
        return null;
    }
}
