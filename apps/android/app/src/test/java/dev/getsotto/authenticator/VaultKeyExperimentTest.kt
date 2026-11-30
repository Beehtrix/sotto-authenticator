package dev.getsotto.authenticator

import org.junit.Assert.assertArrayEquals
import org.junit.Test
import java.security.KeyStore
import javax.crypto.spec.SecretKeySpec

class VaultKeyExperimentTest {
    private val firstMode = VaultKeyMode.BIOMETRIC_PER_OPERATION
    private val firstKey = SecretKeySpec(ByteArray(32) { 0x11 }, "AES")
    private val store = KeyStore.getInstance("PKCS12").apply {
        load(null, null)
        setKeyEntry(firstMode.alias, firstKey, charArrayOf(), null)
    }
    private val experiment = VaultKeyExperiment { store }

    @Test
    fun creatingAKeyPreservesAnExistingEntry() {
        experiment.createKey(firstMode)

        assertArrayEquals(firstKey.encoded, store.getKey(firstMode.alias, null).encoded)
    }
}
