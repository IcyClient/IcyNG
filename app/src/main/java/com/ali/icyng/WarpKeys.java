package com.ali.icyng;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;

/**
 * WARP key material generation (app-side, original code):
 *  - WireGuard/WARP: X25519 keypair (see X25519) + reserved bytes.
 *  - MASQUE/WARP: P-256 (secp256r1) keypair via platform crypto,
 *    base64 PKCS#8 private / SubjectPublicKeyInfo public, matching the
 *    core masqueSettings.warp shape.
 * Honest limit: generating keys does NOT register a WARP device with
 * Cloudflare; the public key must be enrolled (warp_enabled) before
 * the endpoint accepts it. No account is created silently here.
 */
public final class WarpKeys {
    private WarpKeys() {}

    /** Well-known WARP WireGuard peer public key (public constant from
     *  Cloudflare WARP client configs / Xray docs). */
    public static final String WARP_WG_PUBLIC_KEY =
            "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=";
    public static final String WARP_WG_ENDPOINT = "engage.cloudflareclient.com:2408";
    public static final String WARP_MASQUE_ENDPOINT = "162.159.198.2:443";

    public static class MasqueKeyPair {
        public final String privateKeyB64;
        public final String publicKeyB64;
        MasqueKeyPair(String priv, String pub) { privateKeyB64 = priv; publicKeyB64 = pub; }
    }

    public static MasqueKeyPair generateMasque() throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("EC");
        gen.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair kp = gen.generateKeyPair();
        return new MasqueKeyPair(
                B64.encode(kp.getPrivate().getEncoded()),
                B64.encode(kp.getPublic().getEncoded()));
    }

    /**
     * Build a WARP WireGuard profile with a fresh keypair.
     * @param reserved 3 bytes from registration (client_id), or null
     * @param address  tunnel addresses from registration, e.g. "172.16.0.2/32"
     */
    public static Profile warpWireGuardProfile(String endpoint, int[] reserved, String address) {
        X25519.KeyPair kp = X25519.generate();
        Profile p = new Profile();
        p.protocol = "wireguard";
        p.name = "WARP (WireGuard)";
        String ep = endpoint == null || endpoint.isEmpty() ? WARP_WG_ENDPOINT : endpoint;
        Profile.UriParts u = Profile.splitUri("wg://x@" + ep);
        p.address = u.host;
        p.port = u.port > 0 ? u.port : 2408;
        p.credential = kp.privateKeyB64();
        p.params.put("publicKey", WARP_WG_PUBLIC_KEY);
        p.params.put("address", address == null || address.isEmpty() ? "172.16.0.2/32" : address);
        p.params.put("allowedIPs", "0.0.0.0/0,::/0");
        p.params.put("mtu", "1280");
        p.params.put("dns", "1.1.1.1");
        if (reserved != null && reserved.length == 3) {
            p.params.put("reserved", reserved[0] + "," + reserved[1] + "," + reserved[2]);
        }
        p.params.put("warpPublicKeySelf", kp.publicKeyB64());
        p.rawLink = "wireguard://" + Profile.pctEncode(p.credential) + "@" + ep
                + "?publicKey=" + Profile.pctEncode(WARP_WG_PUBLIC_KEY)
                + "&address=" + Profile.pctEncode(p.param("address"))
                + "&mtu=1280"
                + (p.param("reserved").isEmpty() ? "" : "&reserved=" + p.param("reserved"))
                + "#WARP";
        p.refreshId();
        return p;
    }

    /** Build a WARP MASQUE profile with a fresh P-256 keypair. */
    public static Profile warpMasqueProfile(String endpoint, String address,
                                            String endpointPublicKey) throws Exception {
        MasqueKeyPair kp = generateMasque();
        Profile p = new Profile();
        p.protocol = "masque";
        p.name = "WARP (MASQUE)";
        String ep = endpoint == null || endpoint.isEmpty() ? WARP_MASQUE_ENDPOINT : endpoint;
        Profile.UriParts u = Profile.splitUri("masque://x@" + ep);
        p.address = u.host;
        p.port = u.port > 0 ? u.port : 443;
        p.params.put("privateKey", kp.privateKeyB64);
        if (endpointPublicKey != null && !endpointPublicKey.isEmpty()) {
            p.params.put("publicKey", endpointPublicKey);
        }
        p.params.put("address", address == null || address.isEmpty() ? "172.16.0.2/32" : address);
        p.params.put("httpVersion", "h2");
        p.params.put("warpPublicKeySelf", kp.publicKeyB64);
        p.rawLink = "masque://" + ep + "?privateKey=" + Profile.pctEncode(kp.privateKeyB64)
                + (endpointPublicKey == null || endpointPublicKey.isEmpty() ? ""
                        : "&publicKey=" + Profile.pctEncode(endpointPublicKey))
                + "&address=" + Profile.pctEncode(p.param("address"))
                + "&httpVersion=h2#WARP-MASQUE";
        p.refreshId();
        return p;
    }
}
