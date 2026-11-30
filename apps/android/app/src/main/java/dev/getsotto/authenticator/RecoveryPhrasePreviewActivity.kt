package dev.getsotto.authenticator

import android.os.Build
import android.os.Bundle
import android.view.MotionEvent
import android.view.View
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.isSensitiveData
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp

class RecoveryPhrasePreviewActivity : ComponentActivity() {
    private var revealed by mutableStateOf(false)
    private var blockedGesture = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            window.setHideOverlayWindows(true)
        }
        window.decorView.importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            window.decorView.importantForContentCapture = View.IMPORTANT_FOR_CONTENT_CAPTURE_NO_EXCLUDE_DESCENDANTS
        }

        setContent {
            MaterialTheme {
                Surface(modifier = Modifier.fillMaxSize()) {
                    Column(
                        modifier = Modifier
                            .safeDrawingPadding()
                            .verticalScroll(rememberScrollState())
                            .padding(24.dp),
                        verticalArrangement = Arrangement.spacedBy(16.dp),
                    ) {
                        Text("Recovery phrase preview", style = MaterialTheme.typography.headlineSmall)
                        Text("This preview uses sample words. Keep real recovery words private and avoid photographing them.")
                        Button(onClick = { if (hasWindowFocus()) revealed = !revealed }) {
                            Text(if (revealed) "Hide sample words" else "Reveal sample words")
                        }
                        if (revealed) {
                            Text(
                                "sample · preview · placeholder",
                                modifier = Modifier.semantics { isSensitiveData = true },
                            )
                        }
                        TextButton(onClick = { finish() }) {
                            Text("Close preview")
                        }
                    }
                }
            }
        }
    }

    override fun onPause() {
        revealed = false
        super.onPause()
    }

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        if (!hasFocus) revealed = false
    }

    override fun dispatchTouchEvent(event: MotionEvent): Boolean {
        if (event.actionMasked == MotionEvent.ACTION_DOWN) blockedGesture = false
        if (blockedGesture) return true
        val obscuredFlags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            MotionEvent.FLAG_WINDOW_IS_OBSCURED or MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED
        } else {
            MotionEvent.FLAG_WINDOW_IS_OBSCURED
        }
        if (event.flags and obscuredFlags == 0) return super.dispatchTouchEvent(event)

        blockedGesture = true
        // Cancel a press that began before the overlay appeared.
        if (event.actionMasked != MotionEvent.ACTION_DOWN) {
            val cancel = MotionEvent.obtain(event)
            try {
                cancel.action = MotionEvent.ACTION_CANCEL
                super.dispatchTouchEvent(cancel)
            } finally {
                cancel.recycle()
            }
        }
        return true
    }
}
