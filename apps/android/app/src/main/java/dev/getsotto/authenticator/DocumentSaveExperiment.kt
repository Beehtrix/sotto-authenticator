package dev.getsotto.authenticator

import android.content.ActivityNotFoundException
import android.content.ContentResolver
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.material3.Button
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalContext
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.IOException

@Composable
internal fun DocumentSaveExperiment() {
    val resolver = LocalContext.current.contentResolver
    val scope = rememberCoroutineScope()
    var busy by remember { mutableStateOf(false) }
    var status by remember { mutableStateOf("") }
    val picker = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/octet-stream"),
    ) { uri ->
        when {
            uri == null -> status = "Save cancelled."
            uri.scheme != ContentResolver.SCHEME_CONTENT -> status = "Unsupported document location."
            else -> scope.launch {
                busy = true
                status = "Writing and checking the document…"
                try {
                    withContext(Dispatchers.IO) {
                        writeAndVerifyDocument(
                            bytes = "Sotto Authenticator synthetic save fixture\n".encodeToByteArray(),
                            openOutput = { resolver.openOutputStream(uri, "wt") },
                            reopenInput = { resolver.openInputStream(uri) },
                        )
                    }
                    status = "Synthetic document saved and verified."
                } catch (_: IOException) {
                    status = "Save failed. The selected document could not be verified."
                } catch (_: SecurityException) {
                    status = "Save failed. Access to the selected document was denied."
                } catch (cancelled: CancellationException) {
                    throw cancelled
                } catch (_: RuntimeException) {
                    status = "Save failed. The selected provider could not complete the request."
                } finally {
                    busy = false
                }
            }
        }
    }
    Button(enabled = !busy, onClick = {
        status = ""
        try {
            picker.launch("sotto-test-document.bin")
        } catch (_: ActivityNotFoundException) {
            status = "Document picker unavailable."
        }
    }) {
        Text("Save synthetic test document")
    }
    if (status.isNotEmpty()) Text(status)
}
