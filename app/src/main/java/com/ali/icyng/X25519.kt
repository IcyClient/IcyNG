package com.ali.icyng

import java.math.BigInteger
import java.security.SecureRandom

/**
 * Original X25519 (RFC 7748) implementation for WireGuard/WARP key
 * generation on every Android version (platform X25519 needs API 33+,
 * minSdk is 24). Montgomery ladder over GF(2^255-19) with BigInteger;
 * constant-time is NOT claimed (key generation only, no decryption
 * oracle exposure in this app). Verified against RFC 7748 vectors in
 * tests.
 */
class X25519 {
    private constructor() {
    }
    open class KeyPair {
        @JvmField var privateKey: ByteArray? = null
        // 32 bytes, clamped form stored raw
        @JvmField var publicKey: ByteArray? = null
        // 32 bytes
        internal constructor(priv: ByteArray?, pub: ByteArray?) {
            privateKey = priv
            publicKey = pub
        }
        open fun privateKeyB64(): String? {
            return B64.encode(privateKey)
        }
        open fun publicKeyB64(): String? {
            return B64.encode(publicKey)
        }
    }
    companion object {
        private val P: BigInteger? = ((BigInteger.ONE)!!.shiftLeft(255))!!.subtract(java.math.BigInteger.valueOf((19).toLong()))
        private val A24: BigInteger? = java.math.BigInteger.valueOf((121665).toLong())
        @JvmStatic fun generate(): X25519.KeyPair? {
            var priv: ByteArray? = ByteArray(32)
            SecureRandom().nextBytes(priv)
            return fromPrivate(priv)
        }
        @JvmStatic fun fromPrivate(priv: ByteArray?): X25519.KeyPair? {
            if (((priv == null) || ((priv)!!.size != 32))) {
                throw IllegalArgumentException("32-byte key required")
            }
            var base: ByteArray? = ByteArray(32)
            (base)!![0] = (9).toByte()
            return X25519.KeyPair((priv)!!.clone(), scalarMult(priv, base))
        }
        /** RFC 7748 X25519(scalar, u). */
        @JvmStatic fun scalarMult(scalar: ByteArray?, u: ByteArray?): ByteArray? {
            if (((((scalar == null) || ((scalar)!!.size != 32)) || (u == null)) || ((u)!!.size != 32))) {
                throw IllegalArgumentException("32-byte scalar and u required")
            }
            var k: ByteArray? = (scalar)!!.clone()
            (k)!![0] = ((((k)!![0]).toInt() and 248)).toByte()
            (k)!![31] = ((((k)!![31]).toInt() and 127)).toByte()
            (k)!![31] = ((((k)!![31]).toInt() or 64)).toByte()
            var x1: BigInteger? = decodeU(u)
            var x2: BigInteger? = BigInteger.ONE
            var z2: BigInteger? = BigInteger.ZERO
            var x3: BigInteger? = x1
            var z3: BigInteger? = BigInteger.ONE
            var swap: Int = 0
            var t____loop1: Int = 254
            __loop1@ while ((t____loop1 >= 0)) {
                var bit: Int = ((((k)!![(t____loop1 shr 3)]).toInt() shr ((t____loop1 and 7))) and 1)
                swap = (swap xor bit)
                if ((swap == 1)) {
                    var tmp: BigInteger? = x2
                    x2 = x3
                    x3 = tmp
                    tmp = z2
                    z2 = z3
                    z3 = tmp
                }
                swap = bit
                var a: BigInteger? = mod((x2)!!.add(z2))
                var aa: BigInteger? = mod((a)!!.multiply(a))
                var b: BigInteger? = mod((x2)!!.subtract(z2))
                var bb: BigInteger? = mod((b)!!.multiply(b))
                var e: BigInteger? = mod((aa)!!.subtract(bb))
                var c: BigInteger? = mod((x3)!!.add(z3))
                var d: BigInteger? = mod((x3)!!.subtract(z3))
                var da: BigInteger? = mod((d)!!.multiply(a))
                var cb: BigInteger? = mod((c)!!.multiply(b))
                x3 = mod((mod((da)!!.add(cb)))!!.multiply(mod((da)!!.add(cb))))
                z3 = mod((x1)!!.multiply(mod((mod((da)!!.subtract(cb)))!!.multiply(mod((da)!!.subtract(cb))))))
                x2 = mod((aa)!!.multiply(bb))
                z2 = mod((e)!!.multiply(mod((aa)!!.add(mod((A24)!!.multiply(e))))))
                t____loop1--
            }
            if ((swap == 1)) {
                var tmp: BigInteger? = x2
                x2 = x3
                x3 = tmp
                tmp = z2
                z2 = z3
                z3 = tmp
            }
            var result: BigInteger? = mod((x2)!!.multiply((z2)!!.modPow((P)!!.subtract(java.math.BigInteger.valueOf((2).toLong())), P)))
            var `out`: ByteArray? = encodeU(result)
            var allZero: Boolean = true
            __loop2@ for (b in (`out`)!!) {
                if (((b).toInt() != 0)) {
                    allZero = false
                    break@__loop2
                }
            }
            if (allZero) {
                throw IllegalArgumentException("all-zero X25519 output rejected")
            }
            return `out`
        }
        private @JvmStatic fun mod(v: BigInteger?): BigInteger? {
            var r: BigInteger? = (v)!!.mod(P)
            return r
        }
        private @JvmStatic fun decodeU(u: ByteArray?): BigInteger? {
            var copy: ByteArray? = (u)!!.clone()
            (copy)!![31] = ((((copy)!![31]).toInt() and 127)).toByte()
            // mask top bit per RFC 7748
            var v: BigInteger? = BigInteger.ZERO
            var i____loop3: Int = 31
            __loop3@ while ((i____loop3 >= 0)) {
                v = ((v)!!.shiftLeft(8))!!.or(java.math.BigInteger.valueOf(((((copy)!![i____loop3]).toInt() and 0xff)).toLong()))
                i____loop3--
            }
            return (v)!!.mod(P)
        }
        private @JvmStatic fun encodeU(v: BigInteger?): ByteArray? {
            var `out`: ByteArray? = ByteArray(32)
            var x: BigInteger? = (v)!!.mod(P)
            var i____loop4: Int = 0
            __loop4@ while ((i____loop4 < 32)) {
                (`out`)!![i____loop4] = (((x)!!.and(java.math.BigInteger.valueOf((0xff).toLong())))!!.toInt()).toByte()
                x = (x)!!.shiftRight(8)
                i____loop4++
            }
            return `out`
        }
    }
}
