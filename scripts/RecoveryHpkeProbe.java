import android.crypto.hpke.AeadParameterSpec;
import android.crypto.hpke.Hpke;
import android.crypto.hpke.KdfParameterSpec;
import android.crypto.hpke.KemParameterSpec;
import android.crypto.hpke.Recipient;
import android.crypto.hpke.XdhKeySpec;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.util.Arrays;
import java.util.HexFormat;
import org.json.JSONException;
import org.json.JSONObject;

/** Standalone Android reader for the public RFC 9180 Appendix A.2 fixture. */
public final class RecoveryHpkeProbe {
    public static void main(String[] args) {
        try {
            checkVectors(Path.of(args[0]));
        } catch (Exception | AssertionError failure) {
            failure.printStackTrace(System.err);
            System.exit(1);
        }
    }

    private static void checkVectors(Path fixture) throws Exception {
        JSONObject vectors = new JSONObject(Files.readString(fixture));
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

        JSONObject auth = vectors.getJSONObject("auth");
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
