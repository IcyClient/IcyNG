package com.ali.icyng;

import java.math.BigInteger;
import java.security.SecureRandom;

/**
 * Original X25519 (RFC 7748) implementation for WireGuard/WARP key
 * generation on every Android version (platform X25519 needs API 33+,
 * minSdk is 24). Montgomery ladder over GF(2^255-19) with BigInteger;
 * constant-time is NOT claimed (key generation only, no decryption
 * oracle exposure in this app). Verified against RFC 7748 vectors in
 * tests.
 */
public final class X25519 {
    private X25519() {}

    private static final BigInteger P =
            BigInteger.ONE.shiftLeft(255).subtract(BigInteger.valueOf(19));
    private static final BigInteger A24 = BigInteger.valueOf(121665);

    public static class KeyPair {
        public final byte[] privateKey; // 32 bytes, clamped form stored raw
        public final byte[] publicKey;  // 32 bytes
        KeyPair(byte[] priv, byte[] pub) { privateKey = priv; publicKey = pub; }
        public String privateKeyB64() { return B64.encode(privateKey); }
        public String publicKeyB64() { return B64.encode(publicKey); }
    }

    public static KeyPair generate() {
        byte[] priv = new byte[32];
        new SecureRandom().nextBytes(priv);
        return fromPrivate(priv);
    }

    public static KeyPair fromPrivate(byte[] priv) {
        if (priv == null || priv.length != 32) throw new IllegalArgumentException("32-byte key required");
        byte[] base = new byte[32];
        base[0] = 9;
        return new KeyPair(priv.clone(), scalarMult(priv, base));
    }

    /** RFC 7748 X25519(scalar, u). */
    public static byte[] scalarMult(byte[] scalar, byte[] u) {
        if (scalar == null || scalar.length != 32
                || u == null || u.length != 32)
            throw new IllegalArgumentException("32-byte scalar and u required");
        byte[] k = scalar.clone();
        k[0] &= 248;
        k[31] &= 127;
        k[31] |= 64;
        BigInteger x1 = decodeU(u);
        BigInteger x2 = BigInteger.ONE, z2 = BigInteger.ZERO;
        BigInteger x3 = x1, z3 = BigInteger.ONE;
        int swap = 0;
        for (int t = 254; t >= 0; t--) {
            int bit = (k[t >> 3] >> (t & 7)) & 1;
            swap ^= bit;
            if (swap == 1) {
                BigInteger tmp = x2; x2 = x3; x3 = tmp;
                tmp = z2; z2 = z3; z3 = tmp;
            }
            swap = bit;
            BigInteger a = mod(x2.add(z2));
            BigInteger aa = mod(a.multiply(a));
            BigInteger b = mod(x2.subtract(z2));
            BigInteger bb = mod(b.multiply(b));
            BigInteger e = mod(aa.subtract(bb));
            BigInteger c = mod(x3.add(z3));
            BigInteger d = mod(x3.subtract(z3));
            BigInteger da = mod(d.multiply(a));
            BigInteger cb = mod(c.multiply(b));
            x3 = mod(mod(da.add(cb)).multiply(mod(da.add(cb))));
            z3 = mod(x1.multiply(mod(mod(da.subtract(cb)).multiply(mod(da.subtract(cb))))));
            x2 = mod(aa.multiply(bb));
            z2 = mod(e.multiply(mod(aa.add(mod(A24.multiply(e))))));
        }
        if (swap == 1) {
            BigInteger tmp = x2; x2 = x3; x3 = tmp;
            tmp = z2; z2 = z3; z3 = tmp;
        }
        BigInteger result = mod(x2.multiply(z2.modPow(P.subtract(BigInteger.valueOf(2)), P)));
        byte[] out = encodeU(result);
        boolean allZero = true;
        for (byte b : out) if (b != 0) { allZero = false; break; }
        if (allZero) throw new IllegalArgumentException("all-zero X25519 output rejected");
        return out;
    }

    private static BigInteger mod(BigInteger v) {
        BigInteger r = v.mod(P);
        return r;
    }

    private static BigInteger decodeU(byte[] u) {
        byte[] copy = u.clone();
        copy[31] &= 127; // mask top bit per RFC 7748
        BigInteger v = BigInteger.ZERO;
        for (int i = 31; i >= 0; i--) {
            v = v.shiftLeft(8).or(BigInteger.valueOf(copy[i] & 0xff));
        }
        return v.mod(P);
    }

    private static byte[] encodeU(BigInteger v) {
        byte[] out = new byte[32];
        BigInteger x = v.mod(P);
        for (int i = 0; i < 32; i++) {
            out[i] = (byte) x.and(BigInteger.valueOf(0xff)).intValue();
            x = x.shiftRight(8);
        }
        return out;
    }
}
