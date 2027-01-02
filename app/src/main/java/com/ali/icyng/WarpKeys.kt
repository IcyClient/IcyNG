package com.ali.icyng

import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec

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
class WarpKeys {
    private constructor() {
    }
    /** Well-known WARP WireGuard peer public key (public constant from
         *  Cloudflare WARP client configs / Xray docs). */
    open class MasqueKeyPair {
        @JvmField var privateKeyB64: String? = null
        @JvmField var publicKeyB64: String? = null
        internal constructor(priv: String?, pub: String?) {
            privateKeyB64 = priv
            publicKeyB64 = pub
        }
    }
    companion object {
        const val WARP_WG_PUBLIC_KEY: String = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
        const val WARP_WG_ENDPOINT: String = "engage.cloudflareclient.com:2408"
        const val WARP_MASQUE_ENDPOINT: String = "162.159.198.2:443"
        @JvmStatic fun generateMasque(): WarpKeys.MasqueKeyPair? {
            var gen: KeyPairGenerator? = KeyPairGenerator.getInstance("EC")
            (gen)!!.initialize(ECGenParameterSpec("secp256r1"))
            var kp: KeyPair? = (gen)!!.generateKeyPair()
            return WarpKeys.MasqueKeyPair(B64.encode(((kp)!!.getPrivate())!!.getEncoded()), B64.encode(((kp)!!.getPublic())!!.getEncoded()))
        }
        /**
             * Build a WARP WireGuard profile with a fresh keypair.
             * @param reserved 3 bytes from registration (client_id), or null
             * @param address  tunnel addresses from registration, e.g. "172.16.0.2/32"
             */
        // v2.92 audit: builders validated nothing; invalid endpoint/
        // reserved/CIDR produced ready profiles with broken rawLinks.
        private @JvmStatic fun validEndpoint(ep: String?): Boolean {
            // Same host rule as every other protocol (P3-49):
            // canonicalHost via validHost, no path/query/userinfo,
            // port 1..65535 when present.
            if ((ep == null) || (ep)!!.isEmpty()
                    || (ep)!!.trim { it <= ' ' } != ep) return false
            if ((ep)!!.any { it.code <= 0x20 || it.code == 0x7f
                    || it in "?#@/\\" }) return false
            var u: Profile.UriParts? = Profile.splitUri(("wg://x@" + ep))
            if ((u == null) || ((u)!!.host)!!.isEmpty()) return false
            if (!Profile.validHost((u)!!.host)) return false
            if (((u)!!.portPresent && (((u)!!.port < 1) || ((u)!!.port > 65535)))) return false
            // No trailing junk after host[:port] (splitUri path).
            if (!(((u)!!.path ?: "").isEmpty()
                    || "/".equals((u)!!.path))) return false
            return true
        }
        private @JvmStatic fun validCidrList(a: String?): Boolean {
            if ((a == null) || (a)!!.isEmpty()) return false
            for (part in (a)!!.split(",")) {
                var t: String = (part)!!.trim { it <= ' ' }
                if ((t)!!.isEmpty()) return false
                var slash: Int = (t)!!.lastIndexOf('/')
                if (slash <= 0) return false
                var bitsText: String = (t)!!.substring(slash + 1)
                if (!(bitsText)!!.matches(Regex("[0-9]{1,3}"))) return false
                var bits: Int = java.lang.Integer.parseInt(bitsText)
                var addr: String = (t)!!.substring(0, slash)
                if ((addr)!!.contains(":")) {
                    // Real IPv6 literal, not any colon string;
                    // no zone id (P3-49).
                    if ((addr)!!.contains("%")) return false
                    if ((bits < 0) || (bits > 128)) return false
                    if (Routing.expandIpv6(
                            (addr)!!.lowercase(java.util.Locale.ROOT))
                            == null) return false
                } else {
                    if ((bits < 0) || (bits > 32)) return false
                    if (Routing.ipv4ToLong(addr) < 0) return false
                }
            }
            return true
        }
        @JvmStatic fun warpWireGuardProfile(endpoint: String?, reserved: IntArray?, address: String?): Profile? {
            var kp: X25519.KeyPair? = X25519.generate()
            var p: Profile? = Profile()
            (p)!!.protocol = "wireguard"
            (p)!!.name = "WARP (WireGuard)"
            var ep: String? = (if (((endpoint == null) || (endpoint)!!.isEmpty())) WARP_WG_ENDPOINT else endpoint)
            if (!validEndpoint(ep)) throw IllegalArgumentException("warp endpoint")
            if (((address != null) && !(address)!!.isEmpty() && !validCidrList(address))) throw IllegalArgumentException("warp address")
            if ((reserved != null)) {
                if ((reserved)!!.size != 3) throw IllegalArgumentException("warp reserved")
                for (rv in (reserved)!!) if ((rv < 0) || (rv > 255)) throw IllegalArgumentException("warp reserved")
            }
            var u: Profile.UriParts? = Profile.splitUri(("wg://x@" + ep))
            (p)!!.address = Profile.normalizeHost((u)!!.host)
            (p)!!.port = (if (((u)!!.port > 0)) (u)!!.port else 2408)
            (p)!!.credential = (kp)!!.privateKeyB64()
            ((p)!!.params)!!.put("publicKey", WARP_WG_PUBLIC_KEY)
            ((p)!!.params)!!.put("address", (if (((address == null) || (address)!!.isEmpty())) "172.16.0.2/32" else address))
            ((p)!!.params)!!.put("allowedIPs", "0.0.0.0/0,::/0")
            ((p)!!.params)!!.put("mtu", "1280")
            ((p)!!.params)!!.put("dns", "1.1.1.1")
            if (((reserved != null) && ((reserved)!!.size == 3))) {
                ((p)!!.params)!!.put("reserved", ((((java.lang.String.valueOf((reserved)!![0]) + ",") + (reserved)!![1]) + ",") + (reserved)!![2]))
            }
            ((p)!!.params)!!.put("warpPublicKeySelf", (kp)!!.publicKeyB64())
            (p)!!.rawLink = (((((((((("wireguard://" + Profile.pctEncode((p)!!.credential)) + "@") + ep) + "?publicKey=") + Profile.pctEncode(WARP_WG_PUBLIC_KEY)) + "&address=") + Profile.pctEncode((p)!!.`param`("address"))) + "&mtu=1280") + ((if (((p)!!.`param`("reserved"))!!.isEmpty()) "" else ("&reserved=" + (p)!!.`param`("reserved"))))) + "#WARP")
            (p)!!.refreshId()
            return p
        }
        /** Build a WARP MASQUE profile with a fresh P-256 keypair. */
        @JvmStatic fun warpMasqueProfile(endpoint: String?, address: String?, endpointPublicKey: String?): Profile? {
            var kp: WarpKeys.MasqueKeyPair? = generateMasque()
            var p: Profile? = Profile()
            (p)!!.protocol = "masque"
            (p)!!.name = "WARP (MASQUE)"
            var ep: String? = (if (((endpoint == null) || (endpoint)!!.isEmpty())) WARP_MASQUE_ENDPOINT else endpoint)
            if (!validEndpoint(ep)) throw IllegalArgumentException("warp endpoint")
            if (((address != null) && !(address)!!.isEmpty() && !validCidrList(address))) throw IllegalArgumentException("warp address")
            // Endpoint key must be canonical base64 of a real
            // P-256 SPKI (91 bytes) or raw uncompressed point
            // (65 bytes), not any decodable blob (P3-49).
            if ((endpointPublicKey != null)
                    && !(endpointPublicKey)!!.isEmpty()) {
                var keyRaw: ByteArray? = B64.decodeCanonical(
                    (endpointPublicKey)!!.trim { it <= ' ' })
                if (keyRaw == null || ((keyRaw)!!.size != 91
                        && (keyRaw)!!.size != 65)) {
                    throw IllegalArgumentException("warp public key")
                }
            }
            var u: Profile.UriParts? = Profile.splitUri(("masque://x@" + ep))
            (p)!!.address = Profile.normalizeHost((u)!!.host)
            (p)!!.port = (if (((u)!!.port > 0)) (u)!!.port else 443)
            ((p)!!.params)!!.put("privateKey", (kp)!!.privateKeyB64)
            if (((endpointPublicKey != null) && !((endpointPublicKey)!!.isEmpty()))) {
                ((p)!!.params)!!.put("publicKey", endpointPublicKey)
            }
            ((p)!!.params)!!.put("address", (if (((address == null) || (address)!!.isEmpty())) "172.16.0.2/32" else address))
            ((p)!!.params)!!.put("httpVersion", "h2")
            ((p)!!.params)!!.put("warpPublicKeySelf", (kp)!!.publicKeyB64)
            (p)!!.rawLink = ((((((("masque://" + ep) + "?privateKey=") + Profile.pctEncode((kp)!!.privateKeyB64)) + ((if (((endpointPublicKey == null) || (endpointPublicKey)!!.isEmpty())) "" else ("&publicKey=" + Profile.pctEncode(endpointPublicKey))))) + "&address=") + Profile.pctEncode((p)!!.`param`("address"))) + "&httpVersion=h2#WARP-MASQUE")
            (p)!!.refreshId()
            return p
        }
    }
}
