package dev.getsotto.authenticator

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException

class VerifiedDocumentSaveTest {
    private val bytes = ByteArray(16_385) { it.toByte() }

    @Test
    fun verifiesShortReadsAfterClosingTheWriter() {
        var closed = false
        val output = object : ByteArrayOutputStream() {
            override fun close() {
                closed = true
            }
        }
        writeAndVerifyDocument(bytes, { output }) {
            assertTrue(closed)
            object : ByteArrayInputStream(output.toByteArray()) {
                override fun read(buffer: ByteArray, offset: Int, length: Int): Int =
                    super.read(buffer, offset, minOf(length, 17))
            }
        }
        assertArrayEquals(bytes, output.toByteArray())
    }

    @Test
    fun rejectsTruncatedModifiedAndExtendedDocuments() {
        val modified = bytes.clone().apply { this[lastIndex] = 0x42 }
        for (saved in listOf(bytes.copyOf(bytes.size - 1), modified, bytes + 1)) {
            assertThrows(IOException::class.java) {
                writeAndVerifyDocument(bytes, { ByteArrayOutputStream() }) { saved.inputStream() }
            }
        }
    }

    @Test
    fun readsOnlyOneExcessByteFromAnOversizedDocument() {
        val input = ByteArrayInputStream(bytes + ByteArray(1024))
        assertThrows(IOException::class.java) {
            writeAndVerifyDocument(bytes, { ByteArrayOutputStream() }) { input }
        }
        assertEquals(1023, input.available())
    }

    @Test
    fun failsWhenEitherStreamIsUnavailable() {
        assertThrows(IOException::class.java) {
            writeAndVerifyDocument(bytes, { null }) { error("Unexpected read") }
        }
        assertThrows(IOException::class.java) {
            writeAndVerifyDocument(bytes, { ByteArrayOutputStream() }) { null }
        }
    }

    @Test
    fun propagatesProviderErrorsEvenAtClose() {
        val output = object : ByteArrayOutputStream() {
            override fun close(): Unit = throw IOException("Write failed at close")
        }
        assertThrows(IOException::class.java) {
            writeAndVerifyDocument(bytes, { output }) { error("Unexpected read") }
        }

        val input = object : ByteArrayInputStream(bytes) {
            override fun close(): Unit = throw IOException("Read failed at close")
        }
        assertThrows(IOException::class.java) {
            writeAndVerifyDocument(bytes, { ByteArrayOutputStream() }) { input }
        }
    }
}
