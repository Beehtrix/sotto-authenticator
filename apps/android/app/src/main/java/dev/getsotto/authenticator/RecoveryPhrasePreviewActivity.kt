package dev.getsotto.authenticator

import android.os.Build
import android.os.Bundle
import android.view.MotionEvent
import android.view.View
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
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
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.isSensitiveData
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp

class RecoveryPhrasePreviewActivity : ComponentActivity() {
    private val sampleWords = listOf("placeholder", "sample", "preview")
    private val expectedIndices = listOf(1, 2, 0)
    private var revealed by mutableStateOf(false)
    private var entering by mutableStateOf(false)
    private var selectedIndices by mutableStateOf(emptyList<Int>())
    private var entryMatches by mutableStateOf<Boolean?>(null)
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
                        BackHandler(enabled = entering) { leaveEntry() }
                        if (entering) {
                            EntryContent()
                        } else {
                            PreviewContent()
                        }
                    }
                }
            }
        }
    }

    @Composable
    private fun PreviewContent() {
        Text("Recovery phrase preview", style = MaterialTheme.typography.headlineSmall)
        Text("This preview uses sample words. Keep real recovery words private and avoid photographing them.")
        Button(onClick = { if (hasWindowFocus()) revealed = !revealed }) {
            Text(if (revealed) "Hide sample words" else "Reveal sample words")
        }
        if (revealed) {
            Text(
                expectedIndices.joinToString(" · ") { sampleWords[it] },
                modifier = Modifier.semantics { isSensitiveData = true },
            )
        }
        Button(onClick = {
            if (hasWindowFocus()) {
                clearVisibleWords()
                entering = true
            }
        }) {
            Text("Practise entering the sample words")
        }
        TextButton(onClick = { finish() }) {
            Text("Close preview")
        }
    }

    @Composable
    private fun EntryContent() {
        Text("Practise recovery phrase entry", style = MaterialTheme.typography.headlineSmall)
        Text("Choose the sample words in the order shown in the preview. You can choose the same word more than once.")
        Text("${selectedIndices.size} of ${expectedIndices.size} words selected")
        if (selectedIndices.isNotEmpty()) {
            Text(
                selectedIndices.joinToString(" · ") { sampleWords[it] },
                modifier = Modifier.semantics { isSensitiveData = true },
            )
        }
        for ((index, word) in sampleWords.withIndex()) {
            Button(
                enabled = selectedIndices.size < expectedIndices.size,
                onClick = {
                    if (hasWindowFocus() && selectedIndices.size < expectedIndices.size) {
                        selectedIndices = selectedIndices + index
                        entryMatches = null
                    }
                },
            ) {
                Text(word)
            }
        }
        TextButton(
            enabled = selectedIndices.isNotEmpty(),
            onClick = { selectedIndices = selectedIndices.dropLast(1) },
        ) {
            Text("Undo last word")
        }
        Button(
            enabled = selectedIndices.size == expectedIndices.size,
            onClick = {
                if (hasWindowFocus() && selectedIndices.size == expectedIndices.size) {
                    entryMatches = selectedIndices == expectedIndices
                    selectedIndices = emptyList()
                }
            },
        ) {
            Text("Check sample word order")
        }
        entryMatches?.let { matches ->
            Text(if (matches) "The sample words match." else "The sample words differ. Try again.")
        }
        TextButton(onClick = { leaveEntry() }) {
            Text("Back to preview")
        }
    }

    private fun leaveEntry() {
        clearVisibleWords()
        entering = false
    }

    private fun clearVisibleWords() {
        revealed = false
        selectedIndices = emptyList()
        entryMatches = null
    }

    override fun onPause() {
        clearVisibleWords()
        super.onPause()
    }

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        if (!hasFocus) clearVisibleWords()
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
