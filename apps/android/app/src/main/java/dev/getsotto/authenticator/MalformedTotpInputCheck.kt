package dev.getsotto.authenticator

/**
 * Reports whether a synthetic malformed Base32 probe was rejected as
 * [TotpException.InvalidSecretEncoding]. Other typed TOTP errors must not look like success.
 */
internal fun reportMalformedTotpInputCheck(generate: () -> String): String {
    return try {
        generate()
        "Invalid synthetic input was unexpectedly accepted."
    } catch (_: TotpException.InvalidSecretEncoding) {
        "Invalid synthetic input was safely rejected."
    } catch (_: TotpException) {
        "Invalid synthetic input check failed with an unexpected error."
    }
}
