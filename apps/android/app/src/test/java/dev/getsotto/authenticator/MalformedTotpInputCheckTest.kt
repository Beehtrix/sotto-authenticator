package dev.getsotto.authenticator

import org.junit.Assert.assertEquals
import org.junit.Test

class MalformedTotpInputCheckTest {
    @Test
    fun reportsSuccessOnlyForInvalidSecretEncoding() {
        assertEquals(
            "Invalid synthetic input was safely rejected.",
            reportMalformedTotpInputCheck { throw TotpException.InvalidSecretEncoding() },
        )
    }

    @Test
    fun reportsFailureForUnrelatedTotpErrors() {
        assertEquals(
            "Invalid synthetic input check failed with an unexpected error.",
            reportMalformedTotpInputCheck { throw TotpException.InvalidTimestamp() },
        )
    }

    @Test
    fun reportsUnexpectedAcceptanceWhenACodeIsReturned() {
        assertEquals(
            "Invalid synthetic input was unexpectedly accepted.",
            reportMalformedTotpInputCheck { "94287082" },
        )
    }
}
