package com.offotp.core

/**
 * 零外部依赖的严格 RFC 8259 JSON 解析与序列化工具（供脱敏清单与加密账本跨端交换使用）。
 */
object SimpleJson {

    fun parseObject(json: String): Map<String, Any?> {
        val parsed = parse(json)
        if (parsed !is Map<*, *>) {
            throw IllegalArgumentException("JSON 根节点必须是对象")
        }
        @Suppress("UNCHECKED_CAST")
        return parsed as Map<String, Any?>
    }

    fun parse(json: String): Any? {
        val parser = Parser(json)
        val value = parser.parseValue()
        parser.skipWhitespace()
        if (!parser.isEnd()) {
            throw IllegalArgumentException("JSON 末尾存在多余字符（位置 ${parser.pos}）")
        }
        return value
    }

    fun stringify(value: Any?, indent: Int = 0): String {
        val sb = StringBuilder()
        writeValue(sb, value, indent, 0)
        return sb.toString()
    }

    private fun writeValue(sb: StringBuilder, value: Any?, indent: Int, depth: Int) {
        when (value) {
            null -> sb.append("null")
            is Boolean -> sb.append(if (value) "true" else "false")
            is Number -> {
                if (value is Double && (!value.isFinite())) throw IllegalArgumentException("不支持非有限浮点数")
                if (value is Float && (!value.isFinite())) throw IllegalArgumentException("不支持非有限浮点数")
                sb.append(value.toString())
            }
            is String -> writeEscapedString(sb, value)
            is Map<*, *> -> {
                if (value.isEmpty()) {
                    sb.append("{}")
                    return
                }
                sb.append('{')
                val nextDepth = depth + 1
                var first = true
                for ((k, v) in value) {
                    if (!first) sb.append(',')
                    first = false
                    if (indent > 0) {
                        sb.append('\n')
                        repeat(indent * nextDepth) { sb.append(' ') }
                    }
                    writeEscapedString(sb, k.toString())
                    sb.append(if (indent > 0) ": " else ":")
                    writeValue(sb, v, indent, nextDepth)
                }
                if (indent > 0) {
                    sb.append('\n')
                    repeat(indent * depth) { sb.append(' ') }
                }
                sb.append('}')
            }
            is Iterable<*> -> {
                val list = value.toList()
                if (list.isEmpty()) {
                    sb.append("[]")
                    return
                }
                sb.append('[')
                val nextDepth = depth + 1
                for ((idx, item) in list.withIndex()) {
                    if (idx > 0) sb.append(',')
                    if (indent > 0) {
                        sb.append('\n')
                        repeat(indent * nextDepth) { sb.append(' ') }
                    }
                    writeValue(sb, item, indent, nextDepth)
                }
                if (indent > 0) {
                    sb.append('\n')
                    repeat(indent * depth) { sb.append(' ') }
                }
                sb.append(']')
            }
            else -> throw IllegalArgumentException("不支持的 JSON 序列化类型: ${value.javaClass.name}")
        }
    }

    private fun writeEscapedString(sb: StringBuilder, str: String) {
        sb.append('"')
        for (ch in str) {
            when (ch) {
                '"' -> sb.append("\\\"")
                '\\' -> sb.append("\\\\")
                '\b' -> sb.append("\\b")
                '\u000C' -> sb.append("\\f")
                '\n' -> sb.append("\\n")
                '\r' -> sb.append("\\r")
                '\t' -> sb.append("\\t")
                else -> {
                    if (ch.code < 0x20) {
                        sb.append("\\u").append(ch.code.toString(16).padStart(4, '0'))
                    } else {
                        sb.append(ch)
                    }
                }
            }
        }
        sb.append('"')
    }

    private class Parser(private val src: String) {
        var pos: Int = 0

        fun isEnd(): Boolean = pos >= src.length

        fun skipWhitespace() {
            while (pos < src.length) {
                when (src[pos]) {
                    ' ', '\t', '\r', '\n' -> pos++
                    else -> return
                }
            }
        }

        fun parseValue(): Any? {
            skipWhitespace()
            if (isEnd()) throw IllegalArgumentException("JSON 意外结束")
            return when (src[pos]) {
                '{' -> parseObject()
                '[' -> parseArray()
                '"' -> parseString()
                't' -> parseLiteral("true", true)
                'f' -> parseLiteral("false", false)
                'n' -> parseLiteral("null", null)
                '-', in '0'..'9' -> parseNumber()
                else -> throw IllegalArgumentException("JSON 语法错误：非法字符 '${src[pos]}'（位置 $pos）")
            }
        }

        private fun parseObject(): Map<String, Any?> {
            expect('{')
            val map = linkedMapOf<String, Any?>()
            skipWhitespace()
            if (peek('}')) {
                pos++
                return map
            }
            while (true) {
                skipWhitespace()
                if (!peek('"')) throw IllegalArgumentException("JSON 对象键名必须是字符串（位置 $pos）")
                val key = parseString()
                skipWhitespace()
                expect(':')
                val value = parseValue()
                map[key] = value
                skipWhitespace()
                when {
                    peek(',') -> pos++
                    peek('}') -> {
                        pos++
                        return map
                    }
                    else -> throw IllegalArgumentException("JSON 对象缺少逗号或闭合花括号（位置 $pos）")
                }
            }
        }

        private fun parseArray(): List<Any?> {
            expect('[')
            val list = mutableListOf<Any?>()
            skipWhitespace()
            if (peek(']')) {
                pos++
                return list
            }
            while (true) {
                list.add(parseValue())
                skipWhitespace()
                when {
                    peek(',') -> pos++
                    peek(']') -> {
                        pos++
                        return list
                    }
                    else -> throw IllegalArgumentException("JSON 数组缺少逗号或闭合方括号（位置 $pos）")
                }
            }
        }

        private fun parseString(): String {
            expect('"')
            val sb = StringBuilder()
            while (pos < src.length) {
                val ch = src[pos++]
                when {
                    ch == '"' -> return sb.toString()
                    ch == '\\' -> {
                        if (isEnd()) throw IllegalArgumentException("JSON 字符串转义未闭合")
                        val esc = src[pos++]
                        when (esc) {
                            '"' -> sb.append('"')
                            '\\' -> sb.append('\\')
                            '/' -> sb.append('/')
                            'b' -> sb.append('\b')
                            'f' -> sb.append('\u000C')
                            'n' -> sb.append('\n')
                            'r' -> sb.append('\r')
                            't' -> sb.append('\t')
                            'u' -> {
                                if (pos + 4 > src.length) throw IllegalArgumentException("JSON \\u 转义长度不足")
                                val hex = src.substring(pos, pos + 4)
                                val code = hex.toIntOrNull(16)
                                    ?: throw IllegalArgumentException("JSON \\u 非法十六进制转义: $hex")
                                sb.append(code.toChar())
                                pos += 4
                            }
                            else -> throw IllegalArgumentException("JSON 非法转义字符: \\$esc")
                        }
                    }
                    ch.code < 0x20 -> throw IllegalArgumentException("JSON 字符串包含未转义控制字符")
                    else -> sb.append(ch)
                }
            }
            throw IllegalArgumentException("JSON 字符串未闭合")
        }

        private fun parseNumber(): Number {
            val start = pos
            if (peek('-')) pos++
            if (isEnd()) throw IllegalArgumentException("JSON 数字不完整")
            if (src[pos] == '0') {
                pos++
            } else if (src[pos] in '1'..'9') {
                while (pos < src.length && src[pos] in '0'..'9') pos++
            } else {
                throw IllegalArgumentException("JSON 数字格式非法（位置 $pos）")
            }
            var isFloat = false
            if (pos < src.length && src[pos] == '.') {
                isFloat = true
                pos++
                if (isEnd() || src[pos] !in '0'..'9') throw IllegalArgumentException("JSON 小数部分缺失")
                while (pos < src.length && src[pos] in '0'..'9') pos++
            }
            if (pos < src.length && (src[pos] == 'e' || src[pos] == 'E')) {
                isFloat = true
                pos++
                if (pos < src.length && (src[pos] == '+' || src[pos] == '-')) pos++
                if (isEnd() || src[pos] !in '0'..'9') throw IllegalArgumentException("JSON 指数部分缺失")
                while (pos < src.length && src[pos] in '0'..'9') pos++
            }
            val token = src.substring(start, pos)
            return if (isFloat) {
                token.toDoubleOrNull() ?: throw IllegalArgumentException("JSON 浮点数解析失败: $token")
            } else {
                token.toLongOrNull() ?: token.toDoubleOrNull()
                    ?: throw IllegalArgumentException("JSON 整数解析失败: $token")
            }
        }

        private fun <T> parseLiteral(expected: String, result: T): T {
            if (!src.startsWith(expected, pos)) {
                throw IllegalArgumentException("JSON 字面量非法（位置 $pos）")
            }
            pos += expected.length
            return result
        }

        private fun peek(expected: Char): Boolean = pos < src.length && src[pos] == expected

        private fun expect(expected: Char) {
            if (isEnd() || src[pos] != expected) {
                throw IllegalArgumentException("JSON 语法错误：期望 '$expected'（位置 $pos）")
            }
            pos++
        }
    }
}
