package dev.getsotto.authenticator

import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.security.MessageDigest

internal fun writeAndVerifyDocument(
    bytes: ByteArray,
    openOutput: () -> OutputStream?,
    reopenInput: () -> InputStream?,
) {
    val expectedDigest = MessageDigest.getInstance("SHA-256").digest(bytes)
    val output = openOutput() ?: throw IOException("Document output unavailable")
    output.use { it.write(bytes) }

    val input = reopenInput() ?: throw IOException("Document input unavailable")
    input.use {
        val digest = MessageDigest.getInstance("SHA-256")
        val buffer = ByteArray(DEFAULT_BUFFER_SIZE)
        var remaining = bytes.size
        while (remaining > 0) {
            val count = it.read(buffer, 0, minOf(remaining, buffer.size))
            if (count <= 0) throw IOException("Incomplete document")
            digest.update(buffer, 0, count)
            remaining -= count
        }
        // A provider can retain an old suffix even after accepting the write.
        if (it.read() != -1 || !digest.digest().contentEquals(expectedDigest)) {
            throw IOException("Document contents differ")
        }
    }
}
