package com.arsslensoft.klavidor.callverify

import android.app.KeyguardManager
import android.content.Context
import android.os.Handler
import android.os.Looper
import androidx.biometric.BiometricManager
import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.util.concurrent.Executors

/**
 * Flutter MethodChannel (`com.klavidor.app/call_verify`) connecting Dart's
 * `CallVerifyHost` & Settings sheet to Android's isolated hardware-sealed
 * `CallVerifyStore` and AppWidget / Quick Settings tile updates.
 *
 * Keystore and disk I/O run on a single background executor so UI frames
 * never stall and writes/removals execute strictly in arrival order.
 */
class CallVerifyChannel(
    context: Context,
    messenger: BinaryMessenger,
) : MethodChannel.MethodCallHandler {

    private val appContext = context.applicationContext
    private val main = Handler(Looper.getMainLooper())

    init {
        MethodChannel(messenger, CHANNEL_NAME).setMethodCallHandler(this)
    }

    override fun onMethodCall(call: MethodCall, result: MethodChannel.Result) {
        when (call.method) {
            "status" -> {
                ioExecutor.execute {
                    val bm = BiometricManager.from(appContext)
                    val strongBio = bm.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) ==
                        BiometricManager.BIOMETRIC_SUCCESS
                    val km = appContext.getSystemService(Context.KEYGUARD_SERVICE) as? KeyguardManager
                    val deviceCred = km?.isDeviceSecure == true
                    val index = CallVerifyStore.readIndex(appContext)
                    val payload = mapOf(
                        "supported" to true,
                        "biometrics" to strongBio,
                        "deviceCredential" to deviceCred,
                        "activeVaultId" to (index?.vaultId ?: ""),
                        "instantReveal" to (index?.instantReveal ?: false),
                    )
                    main.post { result.success(payload) }
                }
            }
            "setLanguage" -> {
                val language = call.argument<String>("language")
                ioExecutor.execute {
                    val changed = CallVerifyLanguage.write(CallVerifyLanguage.file(appContext), language)
                    if (changed) CallVerifyWidgets.refreshAll(appContext)
                    main.post { result.success(null) }
                }
            }
            "write" -> {
                val copy = call.argument<String>("copy")
                val index = call.argument<String>("index")
                val instantReveal = call.argument<Boolean>("instantReveal") ?: false
                if (copy == null || index == null) {
                    result.success(false)
                    return
                }
                ioExecutor.execute {
                    val ok = CallVerifyStore.write(appContext, copy, index, instantReveal)
                    if (ok) CallVerifyWidgets.refreshAll(appContext)
                    main.post { result.success(ok) }
                }
            }
            "removeVault" -> {
                val vaultId = call.argument<String>("vaultId") ?: ""
                ioExecutor.execute {
                    val removal = CallVerifyStore.removeVault(appContext, vaultId)
                    if (removal.removed) CallVerifyWidgets.refreshAll(appContext)
                    main.post {
                        if (removal.ok) {
                            result.success(null)
                        } else {
                            result.error("removeFailed", "Could not remove Call Verify copy.", null)
                        }
                    }
                }
            }
            "removeAll" -> {
                ioExecutor.execute {
                    val ok = CallVerifyStore.removeAll(appContext)
                    CallVerifyWidgets.refreshAll(appContext)
                    main.post {
                        if (ok) {
                            result.success(null)
                        } else {
                            result.error("removeFailed", "Could not remove Call Verify copies.", null)
                        }
                    }
                }
            }
            "initialLaunchCodeId" -> {
                // Android widgets and Quick Settings open CallVerifyRevealActivity directly.
                result.success(null)
            }
            else -> result.notImplemented()
        }
    }

    companion object {
        const val CHANNEL_NAME = "com.klavidor.app/call_verify"
        private val ioExecutor = Executors.newSingleThreadExecutor()
    }
}
