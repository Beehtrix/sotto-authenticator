package dev.getsotto.authenticator

import android.annotation.TargetApi
import android.crypto.hpke.AeadParameterSpec
import android.crypto.hpke.Hpke
import android.crypto.hpke.KdfParameterSpec
import android.crypto.hpke.KemParameterSpec
import android.crypto.hpke.Recipient
import android.crypto.hpke.Sender
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.AtomicFile
import androidx.test.filters.SdkSuppress
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import java.io.File
import java.nio.ByteBuffer
import java.security.GeneralSecurityException
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.PublicKey
import java.security.spec.X509EncodedKeySpec
import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

class RecoveryRecipientKeystoreTest {
    @Test
    fun storeReadUsesThePublicKeyForTheCurrentGeneration() = withRecipientRecord { path, alias ->
        val original = ByteArray(32) { it.toByte() }
        val rotated = ByteArray(32) { (it + 32).toByte() }
        val record = RecipientRecord(path, alias)
        record.write(1, original)
        assertArrayEquals(original, RecipientRecord(path, alias).read(1))

        record.write(2, rotated)
        val reopened = RecipientRecord(path, alias)
        assertArrayEquals(rotated, reopened.read(2))
        assertThrows(UnexpectedGeneration::class.java) { reopened.read(1) }
    }

    @Test
    @SdkSuppress(minSdkVersion = 37)
    fun currentRecipientCanSealAnHpkeExport() = withRecipientRecord { path, alias ->
        Api37RecoveryRecipientProbe.checkRotation(path, alias)
    }
}

@TargetApi(37)
private object Api37RecoveryRecipientProbe {
    private val info = "sotto synthetic android recipient probe".encodeToByteArray()
    private val payload = "synthetic recovery payload".encodeToByteArray()

    fun checkRotation(path: File, alias: String) {
        val hpke = Hpke.getInstance(
            Hpke.getSuiteName(
                KemParameterSpec.DHKEM_X25519_HKDF_SHA256,
                KdfParameterSpec.HKDF_SHA256,
                AeadParameterSpec.CHACHA20POLY1305,
            ),
        )
        val generator = KeyPairGenerator.getInstance("XDH", hpke.provider)
        val original = generator.generateKeyPair()
        val rotated = generator.generateKeyPair()
        val xdh = KeyFactory.getInstance("XDH", hpke.provider)
        val record = RecipientRecord(path, alias)
        record.write(1, original.public.encoded)
        val firstRecipient = xdh.generatePublic(X509EncodedKeySpec(RecipientRecord(path, alias).read(1)))
        val first = seal(hpke, firstRecipient)
        assertArrayEquals(payload, open(hpke, first, original.private))

        record.write(2, rotated.public.encoded)
        val nextRecipient = xdh.generatePublic(X509EncodedKeySpec(RecipientRecord(path, alias).read(2)))
        val next = seal(hpke, nextRecipient)
        assertArrayEquals(payload, open(hpke, next, rotated.private))
        assertThrows(GeneralSecurityException::class.java) { open(hpke, next, original.private) }
        assertArrayEquals(payload, open(hpke, first, original.private))
    }

    private fun seal(hpke: Hpke, recipient: PublicKey): Export {
        val sender = Sender.Builder(hpke, recipient).setApplicationInfo(info).build()
        return Export(sender.encapsulated, sender.seal(payload, byteArrayOf()))
    }

    private fun open(hpke: Hpke, export: Export, key: PrivateKey): ByteArray =
        Recipient.Builder(hpke, export.encapsulated, key).setApplicationInfo(info).build()
            .open(export.ciphertext, byteArrayOf())

    private data class Export(val encapsulated: ByteArray, val ciphertext: ByteArray)
}

private const val KEYSTORE = "AndroidKeyStore"
private const val STORAGE_CIPHER = "AES/GCM/NoPadding"
private const val IV_BYTES = 12
private const val TAG_BITS = 128

private class RecipientRecord(path: File, private val alias: String) {
    private val file = AtomicFile(path)

    fun write(generation: Long, publicKey: ByteArray) {
        val plaintext = ByteBuffer.allocate(Long.SIZE_BYTES + publicKey.size)
            .putLong(generation).put(publicKey).array()
        val cipher = Cipher.getInstance(STORAGE_CIPHER)
        cipher.init(Cipher.ENCRYPT_MODE, storageKey())
        cipher.updateAAD(alias.encodeToByteArray())
        check(cipher.iv.size == IV_BYTES)
        val sealed = cipher.iv + cipher.doFinal(plaintext)

        val stream = file.startWrite()
        try {
            stream.write(sealed)
            file.finishWrite(stream)
        } catch (failure: Exception) {
            file.failWrite(stream)
            throw failure
        }
    }

    fun read(expectedGeneration: Long): ByteArray {
        val sealed = file.readFully()
        val cipher = Cipher.getInstance(STORAGE_CIPHER)
        cipher.init(Cipher.DECRYPT_MODE, storageKey(), GCMParameterSpec(TAG_BITS, sealed, 0, IV_BYTES))
        cipher.updateAAD(alias.encodeToByteArray())
        val plaintext = ByteBuffer.wrap(cipher.doFinal(sealed, IV_BYTES, sealed.size - IV_BYTES))
        if (plaintext.long != expectedGeneration) throw UnexpectedGeneration()
        val publicKey = ByteArray(plaintext.remaining())
        plaintext.get(publicKey)
        return publicKey
    }

    private fun storageKey(): SecretKey = checkNotNull(openKeyStore().getKey(alias, null) as? SecretKey)
}

private fun openKeyStore(): KeyStore = KeyStore.getInstance(KEYSTORE).apply { load(null) }

private fun withRecipientRecord(check: (File, String) -> Unit) {
    val context = InstrumentationRegistry.getInstrumentation().targetContext
    val alias = "synthetic-recovery-recipient-${UUID.randomUUID()}"
    val path = File(context.noBackupFilesDir, alias)
    val keyStore = openKeyStore()
    try {
        val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setKeySize(256)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .build()
        KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE).apply { init(spec) }.generateKey()
        check(path, alias)
    } finally {
        AtomicFile(path).delete()
        keyStore.deleteEntry(alias)
    }
}

private class UnexpectedGeneration : GeneralSecurityException("Stored recovery generation differs from the expected generation")
