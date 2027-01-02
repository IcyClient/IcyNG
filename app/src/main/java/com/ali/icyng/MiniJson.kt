package com.ali.icyng

import java.util.ArrayList
import java.util.LinkedHashMap

/**
 * Minimal original JSON parser/serializer (pure Java, JVM-testable).
 * Used for VMess legacy links, xhttp extra validation and the v2 store
 * schema so core logic does not depend on Android's org.json.
 * Values: Map(String,Object) / List(Object) / String / Long / Double /
 * Boolean / null. Duplicate keys are rejected (a duplicated
 * insecure/ech/outbounds key must never silently override).
 * The parser itself caps input size, node count and nesting.
 */
class MiniJson {
    private constructor() {
    }
    /** Hard in-parser caps: no caller can forget them. 32M chars
         *  still fits a large store blob / full custom config. */
    internal class Parser {
        internal @JvmField var s: String? = null
        internal @JvmField var i: Int = 0
        internal @JvmField var nodes: Int = 0
        internal constructor(s: String?) {
            this.s = s
        }
        internal open fun ws() {
            __loop1@ while (((i < (s)!!.length) && ((" \t\r\n".indexOf(((s)!![i])!!)).toInt() >= 0))) {
                i++
            }
        }
        internal open fun peek(): Char {
            if ((i >= (s)!!.length)) {
                throw IllegalArgumentException("unexpected end of json")
            }
            return (s)!![i]
        }
        internal open fun `value`(depth: Int): Any? {
            if ((++nodes > MAX_NODES)) {
                throw IllegalArgumentException("json too many nodes")
            }
            if ((depth > 64)) {
                throw IllegalArgumentException("json too deep")
            }
            ws()
            var c: Char = peek()
            if ((c == '{')) {
                return `object`(depth)
            }
            if ((c == '[')) {
                return array(depth)
            }
            if ((c == '"')) {
                return string()
            }
            if ((c == 't')) {
                `expect`("true")
                return java.lang.Boolean.TRUE
            }
            if ((c == 'f')) {
                `expect`("false")
                return java.lang.Boolean.FALSE
            }
            if ((c == 'n')) {
                `expect`("null")
                return null
            }
            return number()
        }
        internal open fun `expect`(lit: String?) {
            if (!((s)!!.startsWith((lit)!!, i))) {
                throw IllegalArgumentException(("bad literal at " + i))
            }
            i = (i + (lit)!!.length)
        }
        internal open fun `object`(depth: Int): MutableMap<String?, Any?>? {
            var m: LinkedHashMap<String?, Any?>? = LinkedHashMap<String?, Any?>()
            i++
            ws()
            if ((peek() == '}')) {
                i++
                return m
            }
            __loop2@ while (true) {
                ws()
                var k: String? = string()
                ws()
                if ((peek() != ':')) {
                    throw IllegalArgumentException(("expected ':' at " + i))
                }
                i++
                if ((m)!!.containsKey(k)) {
                    // Exact duplicates only here (qa vc30700):
                    // a blanket case-folded reject in the generic
                    // parser would make a stored/backup blob with
                    // legitimate case-variant keys (e.g. headers
                    // Host/host) unparseable and lose all data.
                    // Go-JSON case-insensitive bypass is rejected
                    // targetedly by XrayConfig.rejectCaseVariantKeys
                    // on custom configs, where it is a guard issue.
                    throw IllegalArgumentException(("duplicate key: " + k))
                }
                (m)!!.put(k, `value`((depth + 1)))
                ws()
                var c: Char = peek()
                i++
                if ((c == '}')) {
                    return m
                }
                if ((c != ',')) {
                    throw IllegalArgumentException(("expected ',' at " + ((i - 1))))
                }
            }
        }
        internal open fun array(depth: Int): MutableList<Any?>? {
            var l: ArrayList<Any?>? = ArrayList<Any?>()
            i++
            ws()
            if ((peek() == ']')) {
                i++
                return l
            }
            __loop3@ while (true) {
                (l)!!.add(`value`((depth + 1)))
                ws()
                var c: Char = peek()
                i++
                if ((c == ']')) {
                    return l
                }
                if ((c != ',')) {
                    throw IllegalArgumentException(("expected ',' at " + ((i - 1))))
                }
            }
        }
        internal open fun string(): String? {
            if ((peek() != '"')) {
                throw IllegalArgumentException(("expected string at " + i))
            }
            i++
            var sb: StringBuilder? = StringBuilder()
            __loop4@ while (true) {
                if ((i >= (s)!!.length)) {
                    throw IllegalArgumentException("unterminated string")
                }
                var c: Char = (s)!![i++]
                if ((c == '"')) {
                    return (sb)!!.toString()
                }
                if ((c == '\\')) {
                    if ((i >= (s)!!.length)) {
                        throw IllegalArgumentException("bad escape")
                    }
                    var e: Char = (s)!![i++]
                    when (e) {
                        '"' -> {
                            (sb)!!.append('"')
                        }
                        '\\' -> {
                            (sb)!!.append('\\')
                        }
                        '/' -> {
                            (sb)!!.append('/')
                        }
                        'b' -> {
                            (sb)!!.append('\b')
                        }
                        'f' -> {
                            (sb)!!.append('\u000c')
                        }
                        'n' -> {
                            (sb)!!.append('\n')
                        }
                        'r' -> {
                            (sb)!!.append('\r')
                        }
                        't' -> {
                            (sb)!!.append('\t')
                        }
                        'u' -> {
                            run __sw5@{
                                if (((i + 4) > (s)!!.length)) {
                                    throw IllegalArgumentException("bad \\u escape")
                                }
                                // batch8-priv14: \u escape is exactly 4 hex
                                // digits; parseInt would accept a sign.
                                var hex8: String? = (s)!!.substring(i, (i + 4))
                                if (!((hex8)!!.all { ch -> (ch in '0'..'9') || (ch in 'a'..'f') || (ch in 'A'..'F') })) throw IllegalArgumentException("bad \\u escape")
                                var code: Int = java.lang.Integer.parseInt(hex8, 16)
                                i = (i + 4)
                                // Surrogate pair
                                if ((((java.lang.Character.isHighSurrogate((code).toChar()) && ((i + 6) <= (s)!!.length)) && ((s)!![i] == '\\')) && ((s)!![(i + 1)] == 'u'))) {
                                    var hexLo8: String? = (s)!!.substring((i + 2), (i + 6))
                                    if (!((hexLo8)!!.all { ch -> (ch in '0'..'9') || (ch in 'a'..'f') || (ch in 'A'..'F') })) throw IllegalArgumentException("bad \\u escape")
                                    var lo: Int = java.lang.Integer.parseInt(hexLo8, 16)
                                    if (java.lang.Character.isLowSurrogate((lo).toChar())) {
                                        ((sb)!!.append((code).toChar()))!!.append((lo).toChar())
                                        i = (i + 6)
                                        return@__sw5
                                    }
                                }
                                if (Character.isSurrogate((code).toChar())) {
                                    // Salvage (vc30700): one truncated
                                    // emoji must not kill the whole
                                    // stored blob / all configs.
                                    (sb)!!.append('\uFFFD')
                                    return@__sw5
                                }
                                (sb)!!.append((code).toChar())
                            }
                        }
                        else -> {
                            throw IllegalArgumentException(("bad escape \\" + e))
                        }
                    }
                } else {
                    if ((c).toInt() < 0x20) {
                        throw IllegalArgumentException("bad string character")
                    }
                    if (Character.isHighSurrogate(c)) {
                        // Raw emoji/flag surrogate pair in a stored
                        // blob is valid UTF-16 text, not corruption
                        // (ali pc 42b869cb): rejecting it made the
                        // whole blob unreadable and wiped configs.
                        if (i < (s)!!.length && Character.isLowSurrogate((s)!![i])) {
                            (sb)!!.append(c); (sb)!!.append((s)!![i]); i++
                        } else {
                            (sb)!!.append('\uFFFD')
                        }
                    } else if (Character.isLowSurrogate(c)) {
                        (sb)!!.append('\uFFFD')
                    } else {
                        (sb)!!.append(c)
                    }
                }
            }
        }
        internal open fun number(): Any? {
            // Strict JSON number grammar: +1/01/1./-.5/-01 and
            // integer overflow are rejected, never rounded.
            var start: Int = i
            if (i < (s)!!.length && (s)!![i] == '-') i++
            if (i >= (s)!!.length) throw IllegalArgumentException("bad number")
            if ((s)!![i] == '0') {
                i++
            } else if ((s)!![i] in '1'..'9') {
                while (i < (s)!!.length && ((s)!![i] in '0'..'9')) i++
            } else {
                throw IllegalArgumentException("bad number at " + start)
            }
            var floating = false
            if (i < (s)!!.length && (s)!![i] == '.') {
                floating = true; i++
                if (i >= (s)!!.length || !((s)!![i] in '0'..'9')) {
                    throw IllegalArgumentException("bad number at " + start)
                }
                while (i < (s)!!.length && ((s)!![i] in '0'..'9')) i++
            }
            if (i < (s)!!.length && ((s)!![i] == 'e' || (s)!![i] == 'E')) {
                floating = true; i++
                if (i < (s)!!.length && ((s)!![i] == '+' || (s)!![i] == '-')) i++
                if (i >= (s)!!.length || !((s)!![i] in '0'..'9')) {
                    throw IllegalArgumentException("bad number at " + start)
                }
                while (i < (s)!!.length && ((s)!![i] in '0'..'9')) i++
            }
            var n: String? = (s)!!.substring(start, i)
            try {
                if (!floating) return java.lang.Long.valueOf(n)
                var d: Double = java.lang.Double.parseDouble(n)
                if (java.lang.Double.isInfinite(d) || java.lang.Double.isNaN(d)) {
                    throw IllegalArgumentException("bad number " + n)
                }
                return d
            } catch (e: NumberFormatException) {
                throw IllegalArgumentException("bad number " + n)
            }
        }
    }
    companion object {
        const val MAX_INPUT_CHARS: Int = 32000000
        const val MAX_NODES: Int = 2000000
        @JvmStatic fun parse(s: String?): Any? {
            if ((s == null)) {
                throw IllegalArgumentException("null json")
            }
            if (((s)!!.length > MAX_INPUT_CHARS)) {
                throw IllegalArgumentException("json too large")
            }
            var p: MiniJson.Parser? = MiniJson.Parser(s)
            (p)!!.ws()
            var v: Any? = (p)!!.`value`(0)
            (p)!!.ws()
            if (((p)!!.i != (s)!!.length)) {
                throw IllegalArgumentException(("trailing data at " + (p)!!.i))
            }
            return v
        }
        @JvmStatic fun parseObject(s: String?): MutableMap<String?, Any?>? {
            var v: Any? = parse(s)
            if (!((v is MutableMap<*, *>))) {
                throw IllegalArgumentException("not a json object")
            }
            return ((v) as MutableMap<String?, Any?>?)
        }
        @JvmStatic fun stringify(v: Any?): String? {
            var sb: StringBuilder? = StringBuilder()
            write((sb)!!, v)
            return (sb)!!.toString()
        }
        internal @JvmStatic fun write(sb: StringBuilder?, v: Any?) {
            write(sb, v, 0)
        }
        // Depth-capped writer (vc30700): a cyclic/deeply nested
        // constructed map must fail cleanly, not StackOverflow
        // the save path and lose the edit.
        internal @JvmStatic fun write(sb: StringBuilder?, v: Any?, depth: Int) {
            if (depth > 64) throw IllegalArgumentException("json too deep")
            if ((v == null)) {
                (sb)!!.append("null")
                return
            }
            if ((v is String)) {
                writeString(sb, ((v) as String?))
                return
            }
            if ((v is Boolean)) {
                (sb)!!.append((v)!!.toString()); return
            }
            if ((v is Number)) {
                var d: Double = ((v) as Number).toDouble()
                if (java.lang.Double.isNaN(d) || java.lang.Double.isInfinite(d)) {
                    throw IllegalArgumentException("non-finite number")
                }
                (sb)!!.append((v)!!.toString()); return
            }
            if ((v is MutableMap<*, *>)) {
                (sb)!!.append('{')
                var first: Boolean = true
                __loop7@ for (e in ((((v) as MutableMap<*, *>?))!!.entries)!!) {
                    if (!(first)) {
                        (sb)!!.append(',')
                    }
                    first = false
                    if ((e)!!.key == null) throw IllegalArgumentException("null json key")
                    writeString(sb, java.lang.String.valueOf((e)!!.key))
                    (sb)!!.append(':')
                    write((sb)!!, (e)!!.value, depth + 1)
                }
                (sb)!!.append('}')
                return
            }
            if ((v is MutableList<*>)) {
                (sb)!!.append('[')
                var first: Boolean = true
                __loop8@ for (o in (((v) as MutableList<*>?))!!) {
                    if (!(first)) {
                        (sb)!!.append(',')
                    }
                    first = false
                    write((sb)!!, o, depth + 1)
                }
                (sb)!!.append(']')
                return
            }
            throw IllegalArgumentException("unsupported json type")
        }
        internal @JvmStatic fun writeString(sb: StringBuilder?, s: String?) {
            (sb)!!.append('"')
            var i____loop9: Int = 0
            __loop9@ while ((i____loop9 < (s)!!.length)) {
                var c: Char = (s)!![i____loop9]
                when (c) {
                    '"' -> {
                        (sb)!!.append("\\\"")
                    }
                    '\\' -> {
                        (sb)!!.append("\\\\")
                    }
                    '\n' -> {
                        (sb)!!.append("\\n")
                    }
                    '\r' -> {
                        (sb)!!.append("\\r")
                    }
                    '\t' -> {
                        (sb)!!.append("\\t")
                    }
                    '\b' -> {
                        (sb)!!.append("\\b")
                    }
                    '\u000c' -> {
                        (sb)!!.append("\\f")
                    }
                    else -> {
                        if (Character.isHighSurrogate(c)
                            && (i____loop9 + 1 >= (s)!!.length
                                || !Character.isLowSurrogate((s)!![i____loop9 + 1]))) {
                            // qa v3.04: never emit JSON our own
                            // parser rejects (lone surrogate from
                            // truncation/paste/server text).
                            (sb)!!.append('\uFFFD')
                        } else if (Character.isLowSurrogate(c)
                            && (i____loop9 == 0
                                || !Character.isHighSurrogate((s)!![i____loop9 - 1]))) {
                            (sb)!!.append('\uFFFD')
                        } else if (((c).toInt() < 0x20)) {
                            (sb)!!.append(java.lang.String.format("\\u%04x", (c).toInt()))
                        } else if (Character.isHighSurrogate(c)
                                && (i____loop9 + 1 >= (s)!!.length
                                    || !Character.isLowSurrogate(
                                        (s)!![i____loop9 + 1]))) {
                            // Lone surrogate (batch11-1): never
                            // emit invalid UTF-8/JSON.
                            (sb)!!.append('\uFFFD')
                        } else if (Character.isLowSurrogate(c)
                                && (i____loop9 == 0
                                    || !Character.isHighSurrogate(
                                        (s)!![i____loop9 - 1]))) {
                            (sb)!!.append('\uFFFD')
                        } else {
                            (sb)!!.append(c)
                        }
                    }
                }
                i____loop9++
            }
            (sb)!!.append('"')
        }
        @JvmStatic fun str(m: MutableMap<String?, Any?>?, key: String?, def: String?): String? {
            var v: Any? = (if ((m == null)) null else (m)!!.`get`(key))
            if (v == null || v is Map<*, *> || v is List<*>) return def
            return java.lang.String.valueOf(v)
        }
        @JvmStatic fun lng(m: MutableMap<String?, Any?>?, key: String?, def: Long): Long {
            var v: Any? = (if ((m == null)) null else (m)!!.`get`(key))
            if ((v is Number)) {
                var d: Double = (((v) as Number?))!!.toDouble()
                // No silent truncation/saturation (batch11-4).
                if (d.isNaN() || d.isInfinite()
                        || d != Math.floor(d)
                        || d > Long.MAX_VALUE.toDouble()
                        || d < Long.MIN_VALUE.toDouble()) return def
                return (((v) as Number?))!!.toLong()
            }
            if ((v is String)) {
                try {
                    return java.lang.Long.parseLong((((v) as String?))!!.trim { it <= ' ' })
                } catch (e: Exception) {
                    return def
                }
            }
            return def
        }
        @JvmStatic fun bool(m: MutableMap<String?, Any?>?, key: String?, def: Boolean): Boolean {
            var v: Any? = (if ((m == null)) null else (m)!!.`get`(key))
            if ((v is Boolean)) {
                return (((v) as Boolean?))!!
            }
            if ((v is String)) {
                var t: String = ((((v) as String?))!!.trim { it <= ' ' })!!.lowercase(java.util.Locale.ROOT)
                if (((((t)!!.equals("true") || (t)!!.equals("1")) || (t)!!.equals("yes")) || (t)!!.equals("on"))) {
                    return true
                }
                if ((((((t)!!.equals("false") || (t)!!.equals("0")) || (t)!!.equals("no")) || (t)!!.equals("off")) || (t)!!.isEmpty())) {
                    return false
                }
                return def
            }
            if ((v is Number)) {
                var d: Double = (((v) as Number?))!!.toDouble()
                if (d == 1.0) return true
                if (d == 0.0) return false
                return def
            }
            return def
        }
    }
}
