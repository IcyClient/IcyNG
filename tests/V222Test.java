package com.ali.icyng;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/** v2.22 regression tests from the two read-only audits:
 *  cleanup must not delete custom MITM/Serverless or consent-state
 *  profiles, exit info single-response validation, probe 0ms,
 *  subscription header clamps + lastPingKind, free sources off,
 *  backup settings round-trip, updater host allowlist. Synthetic. */
public class V222Test {
    static int passed = 0, failed = 0;
    static void check(String name, boolean cond) {
        if (cond) { passed++; System.out.println("PASS " + name); }
        else { failed++; System.out.println("FAIL " + name); }
    }

    static Profile prof(String proto, String addr, int port) {
        Profile p = new Profile();
        p.protocol = proto;
        p.address = addr;
        p.port = port;
        p.name = proto + "-test";
        p.id = p.computeId();
        return p;
    }

    public static void main(String[] args) {
        // Cleanup: custom MITM/Serverless (no address/port) survive.
        Profile mitm = prof("custom", "", 0);
        mitm.params.put("customKind", "mitm");
        mitm.id = mitm.computeId();
        Profile serverless = prof("custom", "", 0);
        serverless.params.put("customKind", "serverless");
        serverless.id = serverless.computeId();
        List<Profile> list = new ArrayList<>();
        list.add(mitm); list.add(serverless);
        Organize.CleanupPlan plan = Organize.planCleanup(list);
        check("cleanup-keeps-custom", plan.invalid.isEmpty());

        // Cleanup: consent-state (insecure without consent) survives.
        Profile ins = prof("vless", "example.com", 443);
        ins.params.put("security", "tls");
        ins.params.put("insecure", "1");
        ins.id = ins.computeId();
        List<Profile> list2 = new ArrayList<>();
        list2.add(ins);
        check("cleanup-keeps-consent-state",
                Organize.planCleanup(list2).invalid.isEmpty());

        // Cleanup: structurally broken still planned.
        Profile broken = prof("vless", "", 0);
        List<Profile> list3 = new ArrayList<>();
        list3.add(broken);
        check("cleanup-plans-broken",
                Organize.planCleanup(list3).invalid.size() == 1);

        // ExitInfo validation.
        ExitInfo.Result bad = ExitInfo.parse(
                "{\"ip\":\"1::2::3\",\"country_name\":\"Nowhere\",\"city\":\"X\"}");
        check("exit-invalid-ip-drops-place",
                !bad.hasIp() && bad.country.isEmpty() && bad.city.isEmpty());
        ExitInfo.Result good = ExitInfo.parse(
                "{\"ip\":\"203.0.113.7\",\"country_name\":\"Netherlands\","
                        + "\"city\":\"Amsterdam\"}");
        check("exit-good", good.hasIp()
                && "Netherlands".equals(good.country)
                && "Amsterdam".equals(good.city));
        ExitInfo.Result longCountry = ExitInfo.parse(
                "{\"ip\":\"203.0.113.7\",\"country_name\":\""
                        + "A".repeat(80) + "\",\"country_code\":\"NL\"}");
        check("exit-country-name-validated",
                "NL".equals(longCountry.country));
        check("exit-leading-zero-ipv4-rejected",
                !ExitInfo.parse("{\"ip\":\"010.1.2.3\"}").hasIp());
        check("exit-valid-ipv6",
                ExitInfo.parse("{\"ip\":\"2001:db8::1\"}").hasIp());

        // Probe never 0 ms on success.
        check("probe-min-1ms", Health.firstSuccessfulAttemptMs(
                new long[]{0}, new boolean[]{true}) == 1);
        check("probe-failed-minus1", Health.firstSuccessfulAttemptMs(
                new long[]{5}, new boolean[]{false}) == Health.PING_FAILED);

        // Subscription headers: negative/malformed keep prior, clamps.
        Subscription sub = new Subscription();
        sub.uploadBytes = 100; sub.totalBytes = 1000;
        Map<String, String> h = new HashMap<>();
        h.put("subscription-userinfo",
                "upload=-5; download=abc; total=-1; expire=-9");
        h.put("support-url", "http://example.com/support");
        h.put("device-limit", "999999999999");
        h.put("quota-period", "x".repeat(200));
        sub.applyHeaders(h);
        check("sub-headers-negative-ignored",
                sub.uploadBytes == 100 && sub.totalBytes == 1000);
        check("sub-support-https-only", sub.supportUrl.isEmpty());
        check("sub-device-limit-clamped", sub.deviceLimit == 100000);
        check("sub-quota-period-capped", sub.quotaPeriod.length() == 64);
        // Absent fields keep prior values (audit v2.26: omission
        // must not wipe announce/support/quota/device-limit).
        sub.applyHeaders(new HashMap<>());
        check("sub-headers-absent-preserved",
                sub.quotaPeriod.length() == 64
                        && sub.deviceLimit == 100000);

        // Subscription merge preserves lastPingKind.
        Profile old = prof("vless", "example.com", 443);
        old.subscriptionId = "sub1";
        old.pingMs = 50; old.tcpPingMs = 30; old.lastPingKind = "tcp";
        Profile fresh = prof("vless", "example.com", 443);
        Subscription owner = new Subscription();
        owner.id = "sub1"; owner.url = "https://example.com/sub";
        List<Profile> cur = new ArrayList<>(); cur.add(old);
        List<Profile> fr = new ArrayList<>(); fr.add(fresh);
        Subscription.MergeResult mr = Subscription.merge(
                cur, owner, fr, "", false);
        check("sub-merge-ping-cleared",
                mr.profiles.size() == 1
                        && mr.profiles.get(0).pingMs == -2
                        && mr.profiles.get(0).lastPingKind.isEmpty());

        // Free sources: all off is representable and stays off.
        check("free-csv-off", "off".equals(
                FreeConfigs.enabledCsv(new ArrayList<>())));
        check("free-off-stays-off",
                FreeConfigs.enabledSources("off").isEmpty());
        check("free-default-on",
                !FreeConfigs.enabledSources("").isEmpty());

        // Backup settings round-trip through StoreData encode/decode.
        StoreData.Data d = new StoreData.Data();
        d.settings.put("theme", "s:teal");
        d.settings.put("allowInsecureUser", "b:true");
        d.settings.put("socksPort", "i:10809");
        StoreData.Data back = StoreData.decode(StoreData.encode(d));
        // Corrected v2.24 (audit): backup settings are allowlisted;
        // allowInsecureUser/socksPort never round-trip in a backup.
        check("backup-settings-roundtrip",
                "s:teal".equals(back.settings.get("theme"))
                        && !back.settings.containsKey("allowInsecureUser")
                        && !back.settings.containsKey("socksPort"));

        // Updater host allowlist rejects before any network use.
        boolean rejectedHttp = false, rejectedHost = false;
        try { Updater.githubRedirect("http://github.com/x",200,null); }
        catch (Exception e) { rejectedHttp = true; }
        try { Updater.githubRedirect("https://evil.example.com/x",200,null); }
        catch (Exception e) { rejectedHost = true; }
        check("updater-https-only", rejectedHttp);
        check("updater-host-allowlist", rejectedHost);

        System.out.println("V222: " + passed + " passed, " + failed + " failed");
        if (failed > 0) System.exit(1);
    }
}
