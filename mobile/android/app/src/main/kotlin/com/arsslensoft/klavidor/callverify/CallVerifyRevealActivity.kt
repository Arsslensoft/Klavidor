package com.arsslensoft.klavidor.callverify

import android.app.KeyguardManager
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.view.View
import android.view.WindowManager
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.TextView
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import com.arsslensoft.klavidor.ObscuredTouches
import com.arsslensoft.klavidor.R
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import javax.crypto.Cipher

/**
 * Lightweight transparent native reveal sheet opened by the Call Verify
 * Home Screen widgets or Quick Settings tile.
 *
 * Enforces `FLAG_SECURE` and `HIDE_OVERLAY_WINDOWS` (via [ObscuredTouches]),
 * binds strong-biometric decryption per operation via `BiometricPrompt.CryptoObject`
 * (falling back to device PIN/passcode via `KEY_ALIAS_CRED` when needed, bound the
 * same way on Android 11+),
 * uses monotonic `SystemClock.elapsedRealtime()` for the 60-second auto-hide,
 * and wipes immediately on `onPause()` / `onStop()` once revealed.
 */
class CallVerifyRevealActivity : AppCompatActivity() {

    private val handler = Handler(Looper.getMainLooper())
    private val worker: ExecutorService = Executors.newSingleThreadExecutor()
    private var secrets: List<CallVerifyStore.SecretEntry> = emptyList()
    private var selectedId: String? = null
    private var wordlist: List<String> = emptyList()
    private var revealedAtElapsedMs: Long = 0L
    private var authenticating = false
    private var pendingAllowInstantFallback = false

    private lateinit var titleView: TextView
    private lateinit var wordsView: TextView
    private lateinit var digitsView: TextView
    private lateinit var countdownView: TextView
    private lateinit var previousView: TextView
    private lateinit var progressView: ProgressBar
    private lateinit var chipsContainer: LinearLayout
    private lateinit var emptyView: TextView
    private lateinit var contentContainer: View

    private val confirmCredentialLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult(),
    ) { result ->
        authenticating = false
        if (result.resultCode == RESULT_OK && !isFinishing && !isDestroyed) {
            unlockAndReveal(allowInstant = pendingAllowInstantFallback)
        } else {
            finishAndWipe()
        }
    }

    private val ticker = object : Runnable {
        override fun run() {
            if (isFinishing || isDestroyed) return
            if (SystemClock.elapsedRealtime() - revealedAtElapsedMs >= AUTO_HIDE_MS) {
                finishAndWipe()
                return
            }
            renderCurrent()
            handler.postDelayed(this, 1000L)
        }
    }

    override fun attachBaseContext(newBase: Context) {
        super.attachBaseContext(CallVerifyLanguage.localized(newBase))
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        ObscuredTouches.refuse(this)
        setContentView(R.layout.activity_call_verify_reveal)
        padForSystemBars(findViewById(R.id.call_verify_scrim))

        titleView = findViewById(R.id.call_verify_title)
        wordsView = findViewById(R.id.call_verify_words)
        digitsView = findViewById(R.id.call_verify_digits)
        countdownView = findViewById(R.id.call_verify_countdown)
        previousView = findViewById(R.id.call_verify_previous)
        progressView = findViewById(R.id.call_verify_progress)
        chipsContainer = findViewById(R.id.call_verify_chips)
        emptyView = findViewById(R.id.call_verify_empty)
        contentContainer = findViewById(R.id.call_verify_content)

        findViewById<Button>(R.id.call_verify_close).setOnClickListener { finishAndWipe() }
        findViewById<View>(R.id.call_verify_scrim).setOnClickListener { finishAndWipe() }

        selectedId = intent?.getStringExtra(EXTRA_CODE_ID)?.takeIf { it.isNotBlank() }

        val index = CallVerifyStore.readIndex(this)
        if (index == null || index.entries.isEmpty()) {
            showEmpty(getString(R.string.call_verify_not_configured))
            return
        }

        if (index.instantReveal && !CallVerifyStore.isDeviceLocked(this)) {
            unlockAndReveal(allowInstant = true)
        } else {
            authenticate(allowInstantFallback = index.instantReveal)
        }
    }

    private fun authenticate(allowInstantFallback: Boolean) {
        pendingAllowInstantFallback = allowInstantFallback
        val bm = BiometricManager.from(this)
        val km = getSystemService(Context.KEYGUARD_SERVICE) as? KeyguardManager
        val hasDeviceCred = km?.isDeviceSecure == true
        val hasStrongBio = bm.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) == BiometricManager.BIOMETRIC_SUCCESS

        // Prepare CryptoObject cipher off the main thread so strong biometrics are bound per operation.
        worker.execute {
            val bioCipher = if (hasStrongBio && !allowInstantFallback) CallVerifyStore.prepareBioDecrypter(applicationContext) else null
            val credCipher = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && hasDeviceCred && !allowInstantFallback) {
                CallVerifyStore.prepareCredDecrypter(applicationContext)
            } else {
                null
            }
            // The instant copy has no PIN-wrapped key, and before Android 11 the PIN prompt takes no cipher
            val hasCred = hasDeviceCred && when {
                allowInstantFallback -> true
                Build.VERSION.SDK_INT >= Build.VERSION_CODES.R -> credCipher != null
                else -> CallVerifyStore.hasCredFallback(applicationContext)
            }
            handler.post {
                if (isFinishing || isDestroyed) return@post
                if (bioCipher != null) {
                    promptStrongBiometric(bioCipher, canFallbackToPin = hasCred, km = km, credCipher = credCipher)
                } else if (hasCred) {
                    promptDeviceCredential(km, credCipher)
                } else if (allowInstantFallback) {
                    unlockAndReveal(allowInstant = true)
                } else {
                    showEmpty(getString(R.string.call_verify_no_lock))
                }
            }
        }
    }

    private fun promptStrongBiometric(cipher: Cipher, canFallbackToPin: Boolean, km: KeyguardManager?, credCipher: Cipher?) {
        val prompt = BiometricPrompt(
            this,
            ContextCompat.getMainExecutor(this),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    authenticating = false
                    val authorized = result.cryptoObject?.cipher
                    if (authorized != null && !isFinishing && !isDestroyed) {
                        unlockAndReveal(allowInstant = false, authorizedBioCipher = authorized)
                    } else {
                        finishAndWipe()
                    }
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    if (errorCode == BiometricPrompt.ERROR_NEGATIVE_BUTTON && canFallbackToPin) {
                        promptDeviceCredential(km, credCipher)
                    } else {
                        authenticating = false
                        finishAndWipe()
                    }
                }
            },
        )
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle(getString(R.string.call_verify_prompt_title))
            .setSubtitle(getString(R.string.call_verify_prompt_subtitle))
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .setNegativeButtonText(
                getString(if (canFallbackToPin) R.string.call_verify_use_pin else R.string.call_verify_close),
            )
            .build()
        authenticating = true
        try {
            prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher))
        } catch (_: Exception) {
            authenticating = false
            if (canFallbackToPin) promptDeviceCredential(km, credCipher) else finishAndWipe()
        }
    }

    /** [cipher] is null before Android 11 and for the instant copy, which no PIN key protects. */
    private fun promptDeviceCredential(km: KeyguardManager?, cipher: Cipher?) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            val prompt = BiometricPrompt(
                this,
                ContextCompat.getMainExecutor(this),
                object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                        authenticating = false
                        if (isFinishing || isDestroyed) return
                        val authorized = result.cryptoObject?.cipher
                        when {
                            authorized != null -> unlockAndReveal(allowInstant = false, authorizedCredCipher = authorized)
                            pendingAllowInstantFallback -> unlockAndReveal(allowInstant = true)
                            else -> finishAndWipe()
                        }
                    }

                    override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                        authenticating = false
                        finishAndWipe()
                    }
                },
            )
            val info = BiometricPrompt.PromptInfo.Builder()
                .setTitle(getString(R.string.call_verify_prompt_title))
                .setSubtitle(getString(R.string.call_verify_prompt_subtitle))
                .setAllowedAuthenticators(BiometricManager.Authenticators.DEVICE_CREDENTIAL)
                .build()
            authenticating = true
            try {
                if (cipher != null) {
                    prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher))
                } else {
                    prompt.authenticate(info)
                }
            } catch (_: Exception) {
                authenticating = false
                finishAndWipe()
            }
            return
        }

        @Suppress("DEPRECATION")
        val confirmIntent = km?.createConfirmDeviceCredentialIntent(
            getString(R.string.call_verify_prompt_title),
            getString(R.string.call_verify_prompt_subtitle),
        )
        if (confirmIntent == null) {
            authenticating = false
            finishAndWipe()
            return
        }
        authenticating = true
        try {
            confirmCredentialLauncher.launch(confirmIntent)
        } catch (_: Exception) {
            authenticating = false
            finishAndWipe()
        }
    }

    private fun unlockAndReveal(
        allowInstant: Boolean,
        authorizedBioCipher: Cipher? = null,
        authorizedCredCipher: Cipher? = null,
    ) {
        worker.execute {
            val loaded = CallVerifyStore.readSecrets(
                applicationContext,
                allowInstant = allowInstant,
                authorizedBioCipher = authorizedBioCipher,
                authorizedCredCipher = authorizedCredCipher,
            )
            val words = if (loaded.isNullOrEmpty()) emptyList() else SafeCodeOtp.loadWordlist(applicationContext)
            handler.post {
                if (isFinishing || isDestroyed) {
                    loaded?.forEach { it.wipe() }
                    return@post
                }
                if (loaded.isNullOrEmpty()) {
                    showEmpty(getString(R.string.call_verify_not_configured))
                    return@post
                }
                secrets = loaded
                wordlist = words
                if (selectedId == null || secrets.none { it.id == selectedId }) {
                    selectedId = secrets.first().id
                }
                revealedAtElapsedMs = SystemClock.elapsedRealtime()
                emptyView.visibility = View.GONE
                contentContainer.visibility = View.VISIBLE
                buildChips()
                renderCurrent()
                handler.removeCallbacks(ticker)
                handler.postDelayed(ticker, 1000L)
            }
        }
    }

    private fun buildChips() {
        chipsContainer.removeAllViews()
        if (secrets.size <= 1) {
            chipsContainer.visibility = View.GONE
            return
        }
        chipsContainer.visibility = View.VISIBLE
        val density = resources.displayMetrics.density
        val target = (48 * density).toInt()
        val side = (16 * density).toInt()
        for (entry in secrets) {
            val button = Button(this).apply {
                text = entry.name
                isAllCaps = false
                isSelected = entry.id == selectedId
                setBackgroundResource(R.drawable.call_verify_chip)
                setTextColor(ContextCompat.getColorStateList(context, R.color.call_verify_chip_text))
                stateListAnimator = null
                minHeight = target
                minimumHeight = target
                setPadding(side, 0, side, 0)
                setOnClickListener {
                    selectedId = entry.id
                    buildChips()
                    renderCurrent()
                }
            }
            val params = LinearLayout.LayoutParams(LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT)
            params.marginEnd = (8 * density).toInt()
            chipsContainer.addView(button, params)
        }
    }

    private fun renderCurrent() {
        val entry = secrets.firstOrNull { it.id == selectedId } ?: secrets.firstOrNull() ?: return
        val nowSec = System.currentTimeMillis() / 1000L
        val snap = SafeCodeOtp.snapshotAt(entry.key, entry.period, nowSec, wordlist)
        titleView.text = entry.name
        if (snap.formattedWords != null) {
            wordsView.visibility = View.VISIBLE
            wordsView.text = snap.formattedWords
        } else {
            wordsView.visibility = View.GONE
        }
        digitsView.text = snap.formattedDigits
        progressView.max = snap.period.coerceAtLeast(1)
        progressView.progress = snap.secondsRemaining.coerceIn(0, progressView.max)
        countdownView.text = getString(R.string.call_verify_renews_in, formatTime(snap.secondsRemaining, snap.period))
        if (snap.previousDigits != null) {
            previousView.visibility = View.VISIBLE
            previousView.text = if (snap.previousWords != null) {
                getString(R.string.call_verify_previous_both, snap.previousWords, snap.previousDigits)
            } else {
                getString(R.string.call_verify_previous_digits, snap.previousDigits)
            }
        } else {
            previousView.visibility = View.GONE
        }
    }

    private fun showEmpty(message: String) {
        contentContainer.visibility = View.GONE
        emptyView.visibility = View.VISIBLE
        emptyView.text = message
    }

    private fun formatTime(seconds: Int, period: Int): String {
        if (period < 60) return "${seconds}s"
        val m = seconds / 60
        val s = (seconds % 60).toString().padStart(2, '0')
        return "$m:$s"
    }

    private fun finishAndWipe() {
        handler.removeCallbacks(ticker)
        for (entry in secrets) entry.wipe()
        secrets = emptyList()
        if (!isFinishing) finish()
    }

    override fun onPause() {
        super.onPause()
        // Immediately hide & wipe if another window takes focus (split-screen / multi-window).
        if (!authenticating && secrets.isNotEmpty()) {
            finishAndWipe()
        }
    }

    override fun onStop() {
        super.onStop()
        // Keep the activity alive while system PIN/pattern prompt is in front;
        // never leave decrypted Safe Codes alive behind another app or lock screen.
        if (!authenticating || secrets.isNotEmpty()) {
            finishAndWipe()
        }
    }

    override fun onDestroy() {
        handler.removeCallbacks(ticker)
        worker.shutdownNow()
        for (entry in secrets) entry.wipe()
        secrets = emptyList()
        super.onDestroy()
    }

    companion object {
        const val EXTRA_CODE_ID = "com.arsslensoft.klavidor.callverify.CODE_ID"
        private const val AUTO_HIDE_MS = 60_000L

        fun launchIntent(context: Context, codeId: String? = null): Intent =
            Intent(context, CallVerifyRevealActivity::class.java).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_EXCLUDE_FROM_RECENTS)
                if (!codeId.isNullOrBlank()) putExtra(EXTRA_CODE_ID, codeId)
            }
    }
}
