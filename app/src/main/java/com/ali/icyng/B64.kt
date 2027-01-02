package com.ali.icyng

/** Base64 codec for API 24/25 (java.util.Base64 is API 26+). */
class B64 {
    private constructor() {
    }
    companion object {
        private val STD: CharArray? = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".toCharArray()
        private val URL: CharArray? = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_".toCharArray()
        @JvmStatic fun encode(`data`: ByteArray?): String? {
            return encode(`data`, STD, true)
        }
        @JvmStatic fun encodeUrlNoPad(`data`: ByteArray?): String? {
            return encode(`data`, URL, false)
        }
        private @JvmStatic fun encode(`data`: ByteArray?, alpha: CharArray?, pad: Boolean): String? {
            var sb: StringBuilder? = StringBuilder((((((data)!!.size + 2)) / 3) * 4))
            var i____loop1: Int = 0
            __loop1@ while ((i____loop1 < (data)!!.size)) {
                var b0: Int = (((`data`)!![i____loop1]).toInt() and 0xff)
                var b1: Int = (if (((i____loop1 + 1) < (data)!!.size)) (((`data`)!![(i____loop1 + 1)]).toInt() and 0xff) else 0)
                var b2: Int = (if (((i____loop1 + 2) < (data)!!.size)) (((`data`)!![(i____loop1 + 2)]).toInt() and 0xff) else 0)
                (sb)!!.append((alpha)!![(b0 shr 2)])
                (sb)!!.append((alpha)!![((((b0 and 3)) shl 4) or (b1 shr 4))])
                if (((i____loop1 + 1) < (data)!!.size)) {
                    (sb)!!.append((alpha)!![((((b1 and 15)) shl 2) or (b2 shr 6))])
                } else if (pad) {
                    (sb)!!.append('=')
                }
                if (((i____loop1 + 2) < (data)!!.size)) {
                    (sb)!!.append((alpha)!![(b2 and 63)])
                } else if (pad) {
                    (sb)!!.append('=')
                }
                i____loop1 = (i____loop1 + 3)
            }
            return (sb)!!.toString()
        }
        /** Tolerant decode: standard or URL alphabet, padding optional. */
        @JvmStatic fun decode(s: String?): ByteArray? {
            var t: String = ((s)!!.trim { it <= ' ' })!!.replace(Regex("\\s"), "")
            // Strict shape: length %4==1, misplaced padding and
            // mixed standard/URL alphabets are not valid base64.
            if ((t)!!.length % 4 == 1) throw IllegalArgumentException("bad base64 length")
            var firstPad: Int = (t)!!.indexOf('=')
            if (firstPad >= 0 && ((t)!!.length - firstPad > 2
                    || !(t)!!.substring(firstPad).matches(Regex("=+"))
                    || (t)!!.length % 4 != 0)) {
                throw IllegalArgumentException("bad base64 padding")
            }
            if (((t)!!.contains("+") || (t)!!.contains("/"))
                    && ((t)!!.contains("-") || (t)!!.contains("_"))) {
                throw IllegalArgumentException("mixed base64 alphabet")
            }
            __loop2@ while ((((t)!!.length % 4) != 0)) {
                t += "="
            }
            var pad: Int = (if ((t)!!.endsWith("==")) 2 else (if ((t)!!.endsWith("=")) 1 else 0))
            // Canonical trailing bits (audit v3.02): the unused
            // low bits of the last data character must be zero,
            // so "QR==" is not a second spelling of "QQ==".
            // Non-canonical spellings let the same credential/key
            // bytes hide behind different strings (dedupe/id and
            // signature checks compare strings in places).
            if (pad == 2 && (value((t)!![(t)!!.length - 3]) and 0x0f) != 0) {
                throw IllegalArgumentException("non-canonical base64 trailing bits")
            }
            if (pad == 1 && (value((t)!![(t)!!.length - 2]) and 0x03) != 0) {
                throw IllegalArgumentException("non-canonical base64 trailing bits")
            }
            var `out`: ByteArray? = ByteArray(((((t)!!.length / 4) * 3) - pad))
            var o: Int = 0
            var i____loop3: Int = 0
            __loop3@ while ((i____loop3 < (t)!!.length)) {
                var v: IntArray? = IntArray(4)
                var j____loop4: Int = 0
                __loop4@ while ((j____loop4 < 4)) {
                    var c: Char = (t)!![(i____loop3 + j____loop4)]
                    (v)!![j____loop4] = (if ((c == '=')) 0 else `value`(c))
                    j____loop4++
                }
                var triple: Int = (((((v)!![0] shl 18) or ((v)!![1] shl 12)) or ((v)!![2] shl 6)) or (v)!![3])
                if ((o < (out)!!.size)) {
                    (`out`)!![o++] = ((triple shr 16)).toByte()
                }
                if ((o < (out)!!.size)) {
                    (`out`)!![o++] = ((triple shr 8)).toByte()
                }
                if ((o < (out)!!.size)) {
                    (`out`)!![o++] = (triple).toByte()
                }
                i____loop3 = (i____loop3 + 4)
            }
            return `out`
        }
        /** Strict canonical decode for keys: single standard alphabet,
             *  correct padding placement/count, zero trailing bits, and
             *  re-encoding must reproduce the input exactly. Returns null
             *  instead of throwing so validators can report a field error. */
        @JvmStatic fun decodeCanonical(s: String?): ByteArray? {
            if ((s == null)) {
                return null
            }
            var t: String = (s)!!.trim { it <= ' ' }
            if (((t)!!.isEmpty() || (((t)!!.length % 4) != 0))) {
                return null
            }
            var pad: Int = (if ((t)!!.endsWith("==")) 2 else (if ((t)!!.endsWith("=")) 1 else 0))
            var i____loop5: Int = 0
            __loop5@ while ((i____loop5 < ((t)!!.length - pad))) {
                var c: Char = (t)!![i____loop5]
                var ok: Boolean = ((((((c >= 'A') && (c <= 'Z')) || ((c >= 'a') && (c <= 'z'))) || ((c >= '0') && (c <= '9'))) || (c == '+')) || (c == '/'))
                if (!(ok)) {
                    return null
                }
                i____loop5++
            }
            try {
                var `out`: ByteArray? = decode(t)
                return (if ((encode(`out`))!!.equals(t)) `out` else null)
            } catch (e: RuntimeException) {
                return null
            }
        }
        private @JvmStatic fun `value`(c: Char): Int {
            if (((c >= 'A') && (c <= 'Z'))) {
                return ((c).toInt() - ('A').toInt())
            }
            if (((c >= 'a') && (c <= 'z'))) {
                return (((c).toInt() - ('a').toInt()) + 26)
            }
            if (((c >= '0') && (c <= '9'))) {
                return (((c).toInt() - ('0').toInt()) + 52)
            }
            if (((c == '+') || (c == '-'))) {
                return 62
            }
            if (((c == '/') || (c == '_'))) {
                return 63
            }
            throw IllegalArgumentException("bad base64 character")
        }
    }
}
