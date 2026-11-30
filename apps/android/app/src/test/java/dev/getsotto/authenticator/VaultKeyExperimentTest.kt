package dev.getsotto.authenticator

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.KeyStore
import javax.crypto.spec.SecretKeySpec

class VaultKeyExperimentTest {
    private val firstMode = VaultKeyMode.BIOMETRIC_PER_OPERATION
    private val secondMode = VaultKeyMode.BIOMETRIC_OR_CREDENTIAL
    private val firstKey = SecretKeySpec(ByteArray(32) { 0x11 }, "AES")
    private val secondKey = SecretKeySpec(ByteArray(32) { 0x22 }, "AES")
    private val store = KeyStore.getInstance("PKCS12").apply {
        load(null, null)
        setKeyEntry(firstMode.alias, firstKey, charArrayOf(), null)
        setKeyEntry(secondMode.alias, secondKey, charArrayOf(), null)
    }
    private val experiment = VaultKeyExperiment { store }

    @Test
    fun creatingAKeyPreservesAnExistingEntry() {
        experiment.createKey(firstMode)

        assertArrayEquals(firstKey.encoded, store.getKey(firstMode.alias, null).encoded)
    }

    @Test
    fun missingKeyKeepsFixtureUntilExplicitDiscard() {
        experiment.saveEncryptedFixture(firstMode, experiment.beginEncrypt(firstMode))
        store.deleteEntry(firstMode.alias)

        assertThrows(VaultKeyExperiment.MissingKey::class.java) { experiment.beginDecrypt(firstMode) }
        assertThrows(IllegalStateException::class.java) { experiment.createKey(firstMode) }
        assertFalse(store.containsAlias(firstMode.alias))
        assertTrue(experiment.hasFixture(firstMode))

        experiment.discardFixture()

        assertFalse(experiment.hasFixture)
        assertArrayEquals(secondKey.encoded, store.getKey(secondMode.alias, null).encoded)
    }

    @Test
    fun switchingPoliciesKeepsTheOriginalFixtureAvailable() {
        experiment.saveEncryptedFixture(firstMode, experiment.beginEncrypt(firstMode))

        assertFalse(experiment.hasFixture(secondMode))
        assertThrows(IllegalStateException::class.java) { experiment.beginDecrypt(secondMode) }
        val otherCipher = experiment.beginEncrypt(secondMode)
        assertThrows(IllegalStateException::class.java) {
            experiment.saveEncryptedFixture(secondMode, otherCipher)
        }

        assertTrue(experiment.hasFixture(firstMode))
        experiment.decryptFixture(firstMode, experiment.beginDecrypt(firstMode))
    }
}
