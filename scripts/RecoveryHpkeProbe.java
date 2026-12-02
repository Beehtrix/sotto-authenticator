import android.crypto.hpke.AeadParameterSpec;
import android.crypto.hpke.Hpke;
import android.crypto.hpke.KdfParameterSpec;
import android.crypto.hpke.KemParameterSpec;
import android.crypto.hpke.Recipient;
import android.crypto.hpke.XdhKeySpec;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.HexFormat;
import org.json.JSONException;
import org.json.JSONObject;

/** Standalone Android reader for the public HPKE and sender signature fixtures. */
public final class RecoveryHpkeProbe {
    private static final byte[] SIGNATURE_CONTEXT =
            "sotto synthetic HPKE Base signature v1".getBytes(StandardCharsets.UTF_8);

    public static void main(String[] args) {
        try {
            checkVectors(Path.of(args[0]), Path.of(args[1]));
        } catch (Exception | AssertionError failure) {
            failure.printStackTrace(System.err);
            System.exit(1);
        }
    }

    private static void checkVectors(Path fixture, Path signatureFixture) throws Exception {
        JSONObject vectors = new JSONObject(Files.readString(fixture));
        JSONObject signatureVector = new JSONObject(Files.readString(signatureFixture));
        String suite = Hpke.getSuiteName(
            KemParameterSpec.DHKEM_X25519_HKDF_SHA256,
            KdfParameterSpec.HKDF_SHA256,
            AeadParameterSpec.CHACHA20POLY1305
        );
        Hpke hpke = Hpke.getInstance(suite);
        KeyFactory xdh = KeyFactory.getInstance("XDH", hpke.getProvider());
        byte[] info = bytes(vectors, "info");
        byte[] aad = bytes(vectors, "aad");
        byte[] expected = bytes(vectors, "pt");

        JSONObject base = vectors.getJSONObject("base");
        JSONObject auth = vectors.getJSONObject("auth");
        checkSenderSignature(base, auth, signatureVector);
        byte[] ciphertext = bytes(base, "ct");
        Recipient baseRecipient = recipient(hpke, xdh, base, info).build();
        checkPlaintext(expected, baseRecipient.open(ciphertext, aad), "Base");

        Recipient changedInfo = recipient(hpke, xdh, base, new byte[0]).build();
        try {
            changedInfo.open(ciphertext, aad);
            throw new AssertionError("The published Base vector opened with changed context info.");
        } catch (GeneralSecurityException expectedFailure) {
            System.out.println("Rejected the published Base vector with changed info.");
        }

        Recipient.Builder authBuilder = recipient(hpke, xdh, auth, info);
        var sender = xdh.generatePublic(new XdhKeySpec(bytes(auth, "pkSm")));
        Recipient authRecipient;
        try {
            authRecipient = authBuilder.setSenderKey(sender).build();
        } catch (UnsupportedOperationException unsupportedMode) {
            System.out.println(hpke.getProvider().getName() + " does not support HPKE Auth mode.");
            return;
        }
        checkPlaintext(expected, authRecipient.open(bytes(auth, "ct"), aad), "Auth");
    }

    private static void checkSenderSignature(JSONObject base, JSONObject auth, JSONObject signatureVector)
            throws GeneralSecurityException, JSONException {
        byte[] rawKey = bytes(signatureVector, "publicKey");
        if (rawKey.length != 32) {
            throw new GeneralSecurityException("The Ed25519 fixture key must be 32 bytes.");
        }
        // RFC 8410 section 10.1 wraps the raw public key in SubjectPublicKeyInfo.
        byte[] prefix = HexFormat.of().parseHex("302a300506032b6570032100");
        byte[] encodedKey = Arrays.copyOf(prefix, prefix.length + rawKey.length);
        System.arraycopy(rawKey, 0, encodedKey, prefix.length, rawKey.length);
        PublicKey trustedSender = KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(encodedKey));
        Signature verifier = Signature.getInstance("Ed25519");
        byte[] signature = bytes(signatureVector, "signature");
        byte[] encapsulation = bytes(base, "enc");
        byte[] ciphertext = bytes(base, "ct");

        if (!verifies(verifier, trustedSender, signature, encapsulation, ciphertext)) {
            throw new AssertionError("The detached Base vector signature did not verify.");
        }
        if (verifies(verifier, trustedSender, signature, bytes(auth, "enc"), ciphertext)) {
            throw new AssertionError("The detached signature accepted a substituted encapsulation.");
        }
        if (verifies(verifier, trustedSender, signature, encapsulation, bytes(auth, "ct"))) {
            throw new AssertionError("The detached signature accepted a substituted ciphertext.");
        }
        System.out.println(verifier.getProvider().getName() + " verified the signature and rejected both field substitutions.");
    }

    private static boolean verifies(Signature verifier, PublicKey key, byte[] signature, byte[] enc, byte[] ciphertext)
            throws GeneralSecurityException {
        if (enc.length != 32) {
            throw new GeneralSecurityException("The X25519 fixture encapsulation must be 32 bytes.");
        }
        verifier.initVerify(key);
        verifier.update(SIGNATURE_CONTEXT);
        verifier.update(enc);
        verifier.update(ciphertext);
        return verifier.verify(signature);
    }

    private static Recipient.Builder recipient(Hpke hpke, KeyFactory xdh, JSONObject vector, byte[] info)
            throws GeneralSecurityException, JSONException {
        var key = xdh.generatePrivate(new XdhKeySpec(bytes(vector, "skRm")));
        return new Recipient.Builder(hpke, bytes(vector, "enc"), key).setApplicationInfo(info);
    }

    private static byte[] bytes(JSONObject fixture, String field) throws JSONException {
        return HexFormat.of().parseHex(fixture.getString(field));
    }

    private static void checkPlaintext(byte[] expected, byte[] actual, String mode) {
        if (!Arrays.equals(expected, actual)) {
            throw new AssertionError("The published " + mode + " vector returned different plaintext.");
        }
        System.out.println("Matched the published RFC 9180 " + mode + " vector.");
    }
}
