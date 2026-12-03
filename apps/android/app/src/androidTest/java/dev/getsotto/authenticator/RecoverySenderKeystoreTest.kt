package dev.getsotto.authenticator

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PublicKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.security.spec.X509EncodedKeySpec
import java.util.UUID

class RecoverySenderKeystoreTest {
    @Test
    fun verifiesBothBackupFieldsAfterDeletingTheSigningKey() {
        val alias = "synthetic-recovery-sender-${UUID.randomUUID()}"
        val encapsulation = ByteArray(32) { it.toByte() }
        val ciphertext = "synthetic ciphertext".encodeToByteArray()
        val keyStore = openKeyStore()
        val (publicKeyBytes, signature) = try {
            val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256)
                .build()
            KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, KEYSTORE).apply {
                initialize(spec)
            }.generateKeyPair()

            val entry = openKeyStore().getEntry(alias, null) as KeyStore.PrivateKeyEntry
            assertNull("The provider must keep the private key in Keystore", entry.privateKey.encoded)
            val signer = Signature.getInstance(SIGNATURE_ALGORITHM).apply {
                initSign(entry.privateKey)
                updateBackup(encapsulation, ciphertext)
            }
            entry.certificate.publicKey.encoded to signer.sign()
        } finally {
            keyStore.deleteEntry(alias)
        }

        assertFalse(openKeyStore().containsAlias(alias))
        val publicKey = KeyFactory.getInstance(KeyProperties.KEY_ALGORITHM_EC)
            .generatePublic(X509EncodedKeySpec(publicKeyBytes))
        val changedEncapsulation = encapsulation.copyOf().apply { this[0] = 1 }
        val changedCiphertext = ciphertext.copyOf().apply { this[0] = 0 }

        assertTrue(verifies(publicKey, signature, encapsulation, ciphertext))
        assertFalse(
            "A substituted encapsulation must fail",
            verifies(publicKey, signature, changedEncapsulation, ciphertext),
        )
        assertFalse(
            "A substituted ciphertext must fail",
            verifies(publicKey, signature, encapsulation, changedCiphertext),
        )
    }

    private fun verifies(
        key: PublicKey,
        signature: ByteArray,
        encapsulation: ByteArray,
        ciphertext: ByteArray,
    ): Boolean = Signature.getInstance(SIGNATURE_ALGORITHM).run {
        initVerify(key)
        updateBackup(encapsulation, ciphertext)
        verify(signature)
    }

    private fun Signature.updateBackup(encapsulation: ByteArray, ciphertext: ByteArray) {
        update(SIGNATURE_CONTEXT)
        update(encapsulation)
        update(ciphertext)
    }

    private fun openKeyStore(): KeyStore = KeyStore.getInstance(KEYSTORE).apply { load(null) }

    private companion object {
        const val KEYSTORE = "AndroidKeyStore"
        const val SIGNATURE_ALGORITHM = "SHA256withECDSA"
        val SIGNATURE_CONTEXT = "sotto synthetic P-256 recovery sender v1".encodeToByteArray()
    }
}
