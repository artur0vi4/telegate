package io.github.artur0vi4.telegate.engine

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * Regex разбора DoH-ответа должен компилироваться и в JVM java.util.regex,
 * и в ICU-regex Android 16+: Pattern.compile("\{[^{}]*}") из 1.1.1 падал
 * PatternSyntaxException при инициализации DnsResolver — процесс умирал
 * сразу после нажатия «Запустить» (crash.log: startEngine →
 * ExceptionInInitializerError). Литеральные скобки берём через классы
 * [{]/[}] — это литералы в любом regex-движке.
 */
class DnsResolverRegexTest {

    @Test
    fun answerObjectReExtractsInnermostJsonObjects() {
        val body = "{\"Status\":0,\"Answer\":[" +
            "{\"name\":\"a.b.c\",\"type\":1,\"data\":\"149.154.167.51\"}," +
            "{\"name\":\"a.b.c\",\"type\":5,\"data\":\"edge.example.com\"}]}"
        val out = ArrayList<String>()
        val m = DnsResolver.ANSWER_OBJECT_RE.matcher(body)
        while (m.find()) out.add(m.group())
        assertEquals(2, out.size)
        assertTrue(out[0].contains("149.154.167.51"))
        assertTrue(out[1].contains("edge.example.com"))
    }

    @Test
    fun answerObjectReIgnoresNestingAndTail() {
        // вложенный объект: берётся только внутренний, хвост без скобок — нет
        val body = "{\"a\":{\"type\":1,\"data\":\"1.2.3.4\"},\"tail\":1}"
        val out = ArrayList<String>()
        val m = DnsResolver.ANSWER_OBJECT_RE.matcher(body)
        while (m.find()) out.add(m.group())
        assertEquals(1, out.size)
        assertEquals("{\"type\":1,\"data\":\"1.2.3.4\"}", out[0])
    }
}
