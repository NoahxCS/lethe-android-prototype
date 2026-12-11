package com.lethe.prototype.crypto

import java.util.Locale

/**
 * Minimal JSON writer/parser — no external JSON dependency, and identical
 * behaviour on Android and on the JVM (unit tests).
 *
 * The writer can reproduce CPython `json.dumps` exactly for the shapes LETHE
 * signs:
 *  - TapMessage.canon() uses default separators (", ", ": ") and sort_keys.
 *  - SignedEnvelope.canon() uses separators (",", ":") and sort_keys.
 * Python's default `ensure_ascii=True` escaping is reproduced (\uXXXX for
 * non-ASCII), and floats such as 1.0 render as "1.0".
 */
object MiniJson {

    /** Python json.dumps string escaping with ensure_ascii=True. */
    fun pythonString(s: String): String {
        val sb = StringBuilder(s.length + 2)
        sb.append('"')
        for (c in s) {
            when {
                c == '"' -> sb.append("\\\"")
                c == '\\' -> sb.append("\\\\")
                c == '\n' -> sb.append("\\n")
                c == '\r' -> sb.append("\\r")
                c == '\t' -> sb.append("\\t")
                c == '\b' -> sb.append("\\b")
                c.code == 0x0c -> sb.append("\\f")
                c.code < 0x20 -> sb.append(String.format(Locale.US, "\\u%04x", c.code))
                // Python ensure_ascii: every non-ASCII char -> \uXXXX.
                // Iterating UTF-16 chars emits surrogate pairs for astral
                // characters, matching CPython.
                c.code > 0x7e -> sb.append(String.format(Locale.US, "\\u%04x", c.code))
                else -> sb.append(c)
            }
        }
        sb.append('"')
        return sb.toString()
    }

    private fun pythonNumber(v: Number): String = when (v) {
        is Double -> {
            if (!v.isFinite()) throw IllegalArgumentException("non-finite number in JSON")
            // Match Python repr for the values LETHE uses (trust scores).
            if (v == Math.floor(v) && Math.abs(v) < 1e16) {
                String.format(Locale.US, "%.1f", v)
            } else {
                v.toString()
            }
        }
        is Float -> pythonNumber(v.toDouble())
        else -> v.toString()
    }

    fun dumpsSorted(value: Any?, separators: Pair<String, String>): String {
        val sb = StringBuilder()
        writeValue(sb, value, separators)
        return sb.toString()
    }

    private fun writeValue(sb: StringBuilder, v: Any?, sep: Pair<String, String>) {
        when (v) {
            null -> sb.append("null")
            is Boolean -> sb.append(if (v) "true" else "false")
            is Number -> sb.append(pythonNumber(v))
            is String -> sb.append(pythonString(v))
            is Map<*, *> -> {
                val keys = v.keys.map { it.toString() }.sorted()
                sb.append('{')
                keys.forEachIndexed { i, k ->
                    if (i > 0) sb.append(sep.first)
                    sb.append(pythonString(k)).append(sep.second)
                    writeValue(sb, v[k], sep)
                }
                sb.append('}')
            }
            is Iterable<*> -> {
                sb.append('[')
                v.forEachIndexed { i, e ->
                    if (i > 0) sb.append(sep.first)
                    writeValue(sb, e, sep)
                }
                sb.append(']')
            }
            else -> throw IllegalArgumentException("unsupported JSON value: ${v.javaClass}")
        }
    }

    // ---------------------------------------------------------------- parser
    fun parse(text: String): Any? {
        val p = Parser(text)
        p.skipWs()
        val v = p.parseValue()
        p.skipWs()
        require(p.atEnd()) { "trailing characters in JSON" }
        return v
    }

    @Suppress("UNCHECKED_CAST")
    fun parseObject(text: String): Map<String, Any?> = parse(text) as Map<String, Any?>

    private class Parser(private val s: String) {
        private var i = 0
        fun atEnd() = i >= s.length
        fun skipWs() { while (i < s.length && s[i].isWhitespace()) i++ }

        fun parseValue(): Any? {
            skipWs()
            require(i < s.length) { "unexpected end of JSON" }
            return when (s[i]) {
                '{' -> parseObject()
                '[' -> parseArray()
                '"' -> parseString()
                't' -> { expect("true"); true }
                'f' -> { expect("false"); false }
                'n' -> { expect("null"); null }
                else -> parseNumber()
            }
        }

        private fun expect(lit: String) {
            require(s.regionMatches(i, lit, 0, lit.length)) { "bad JSON literal at $i" }
            i += lit.length
        }

        private fun parseObject(): Map<String, Any?> {
            val out = LinkedHashMap<String, Any?>()
            i++ // '{'
            skipWs()
            if (i < s.length && s[i] == '}') { i++; return out }
            while (true) {
                skipWs()
                val key = parseString()
                skipWs(); require(s[i] == ':') { "expected ':' in JSON object" }; i++
                out[key] = parseValue()
                skipWs()
                require(i < s.length) { "unterminated JSON object" }
                when (s[i]) {
                    ',' -> i++
                    '}' -> { i++; return out }
                    else -> throw IllegalArgumentException("bad JSON object separator")
                }
            }
        }

        private fun parseArray(): List<Any?> {
            val out = ArrayList<Any?>()
            i++ // '['
            skipWs()
            if (i < s.length && s[i] == ']') { i++; return out }
            while (true) {
                out.add(parseValue())
                skipWs()
                require(i < s.length) { "unterminated JSON array" }
                when (s[i]) {
                    ',' -> i++
                    ']' -> { i++; return out }
                    else -> throw IllegalArgumentException("bad JSON array separator")
                }
            }
        }

        private fun parseString(): String {
            require(s[i] == '"') { "expected JSON string at $i" }
            i++
            val sb = StringBuilder()
            while (i < s.length) {
                val c = s[i++]
                when (c) {
                    '"' -> return sb.toString()
                    '\\' -> {
                        require(i < s.length) { "unterminated JSON escape" }
                        when (val e = s[i++]) {
                            '"' -> sb.append('"')
                            '\\' -> sb.append('\\')
                            '/' -> sb.append('/')
                            'b' -> sb.append('\b')
                            'f' -> sb.append(0x0c.toChar())
                            'n' -> sb.append('\n')
                            'r' -> sb.append('\r')
                            't' -> sb.append('\t')
                            'u' -> {
                                require(i + 4 <= s.length) { "bad \\u escape" }
                                val hex = s.substring(i, i + 4); i += 4
                                sb.append(Character.digit(hex[0], 16).shl(12)
                                    .or(Character.digit(hex[1], 16).shl(8))
                                    .or(Character.digit(hex[2], 16).shl(4))
                                    .or(Character.digit(hex[3], 16)).toChar())
                            }
                            else -> throw IllegalArgumentException("bad JSON escape \\$e")
                        }
                    }
                    else -> sb.append(c)
                }
            }
            throw IllegalArgumentException("unterminated JSON string")
        }

        private fun parseNumber(): Any {
            val start = i
            if (i < s.length && s[i] == '-') i++
            var floating = false
            while (i < s.length && (s[i].isDigit() || s[i] == '.' || s[i] == 'e' ||
                    s[i] == 'E' || s[i] == '+' || s[i] == '-')) {
                if (s[i] == '.' || s[i] == 'e' || s[i] == 'E') floating = true
                i++
            }
            val txt = s.substring(start, i)
            require(txt.isNotEmpty() && txt != "-") { "bad JSON number at $start" }
            return if (floating) txt.toDouble() else txt.toLong()
        }
    }
}
