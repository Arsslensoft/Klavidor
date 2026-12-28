package com.arsslensoft.klavidor.callverify

import android.app.AlarmManager
import android.app.PendingIntent
import android.appwidget.AppWidgetManager
import android.appwidget.AppWidgetProvider
import android.content.BroadcastReceiver
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.Uri
import android.os.Build
import android.os.SystemClock
import android.view.View
import android.widget.RemoteViews
import com.arsslensoft.klavidor.R
import java.util.Collections

/**
 * Shared Tap-to-Verify widget controller for both Small (2×2) and Medium (4×2)
 * Android Home Screen widgets.
 *
 * At rest, no code is ever shown. On tap:
 * - Default (biometric/device-lock mode): launches [CallVerifyRevealActivity]
 *   directly via a `PendingIntent.getActivity` (compliant with Android 10+
 *   Background Activity Launch rules).
 * - Opt-in instant reveal mode while unlocked: dispatches to the non-exported
 *   [CallVerifyActionReceiver], decrypts `active.instant.copy` in place,
 *   renders live spoken words + 6-digit code + native `Chronometer` countdown,
 *   schedules a Doze-safe `AlarmManager.setAndAllowWhileIdle` auto-hide, and
 *   listens for `ACTION_SCREEN_OFF` to clear revealed widgets immediately on lock.
 */
object CallVerifyWidgets {
    const val ACTION_REVEAL = "com.arsslensoft.klavidor.callverify.ACTION_REVEAL"
    const val ACTION_HIDE = "com.arsslensoft.klavidor.callverify.ACTION_HIDE"
    const val EXTRA_WIDGET_ID = "widget_id"
    const val EXTRA_CODE_ID = "code_id"
    const val EXTRA_IS_MEDIUM = "is_medium"
    private const val AUTO_HIDE_MS = 60_000L

    private val revealedWidgets = Collections.synchronizedSet(HashSet<Int>())
    private var screenOffReceiver: BroadcastReceiver? = null
    private val receiverLock = Any()

    private fun registerScreenOffCleaner(context: Context) {
        val appContext = context.applicationContext
        synchronized(receiverLock) {
            if (screenOffReceiver != null) return
            val receiver = object : BroadcastReceiver() {
                override fun onReceive(ctx: Context, intent: Intent) {
                    if (intent.action == Intent.ACTION_SCREEN_OFF) {
                        refreshAll(ctx)
                    }
                }
            }
            val filter = IntentFilter(Intent.ACTION_SCREEN_OFF)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                appContext.registerReceiver(receiver, filter, Context.RECEIVER_NOT_EXPORTED)
            } else {
                appContext.registerReceiver(receiver, filter)
            }
            screenOffReceiver = receiver
        }
    }

    private fun unregisterScreenOffCleanerIfIdle(context: Context) {
        if (revealedWidgets.isNotEmpty()) return
        val appContext = context.applicationContext
        synchronized(receiverLock) {
            if (revealedWidgets.isNotEmpty()) return
            screenOffReceiver?.let {
                try {
                    appContext.unregisterReceiver(it)
                } catch (_: Exception) {
                    // Already unregistered
                }
                screenOffReceiver = null
            }
        }
    }

    fun refreshAll(context: Context) {
        revealedWidgets.clear()
        val manager = AppWidgetManager.getInstance(context)
        val smallIds = manager.getAppWidgetIds(ComponentName(context, CallVerifySmallWidgetProvider::class.java))
        for (id in smallIds) updateHidden(context, manager, id, isMedium = false)
        val mediumIds = manager.getAppWidgetIds(ComponentName(context, CallVerifyMediumWidgetProvider::class.java))
        for (id in mediumIds) updateHidden(context, manager, id, isMedium = true)
        unregisterScreenOffCleanerIfIdle(context)
    }

    fun updateHidden(
        context: Context,
        manager: AppWidgetManager,
        widgetId: Int,
        isMedium: Boolean,
        forceAuthTap: Boolean = false,
    ) {
        revealedWidgets.remove(widgetId)
        cancelAutoHide(context, widgetId, isMedium)
        unregisterScreenOffCleanerIfIdle(context)
        val index = CallVerifyStore.readIndex(context)
        val config = CallVerifyStore.readWidgetConfig(context, widgetId)
        val views = RemoteViews(context.packageName, if (isMedium) R.layout.widget_call_verify_medium else R.layout.widget_call_verify_small)

        if (index == null || index.entries.isEmpty()) {
            views.setTextViewText(R.id.widget_title, context.getString(R.string.call_verify_widget_title))
            views.setTextViewText(R.id.widget_status, context.getString(R.string.call_verify_widget_setup_hint))
            views.setViewVisibility(R.id.widget_code_container, View.GONE)
            views.setViewVisibility(R.id.widget_multi_container, View.GONE)
            views.setViewVisibility(R.id.widget_status, View.VISIBLE)
            val openApp = context.packageManager.getLaunchIntentForPackage(context.packageName)
            if (openApp != null) {
                val pi = PendingIntent.getActivity(
                    context,
                    widgetId * 4,
                    openApp,
                    PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
                )
                views.setOnClickPendingIntent(R.id.widget_root, pi)
            }
            manager.updateAppWidget(widgetId, views)
            return
        }

        val useInstant = index.instantReveal && !forceAuthTap
        val resolved = resolveEntries(index.entries, config, maxCount = if (isMedium && config?.largeSingle == false) 3 else 1)
        val showMulti = isMedium && config?.largeSingle == false && resolved.size > 1

        views.setViewVisibility(R.id.widget_code_container, View.GONE)
        if (showMulti) {
            views.setTextViewText(R.id.widget_title, context.getString(R.string.call_verify_widget_title))
            views.setViewVisibility(R.id.widget_status, View.GONE)
            views.setViewVisibility(R.id.widget_multi_container, View.VISIBLE)
            val rowIds = listOf(R.id.widget_row_1, R.id.widget_row_2, R.id.widget_row_3)
            for (i in rowIds.indices) {
                if (i < resolved.size) {
                    val entry = resolved[i]
                    views.setViewVisibility(rowIds[i], View.VISIBLE)
                    views.setTextViewText(rowIds[i], context.getString(R.string.call_verify_widget_verify_row, entry.name))
                    views.setOnClickPendingIntent(
                        rowIds[i],
                        tapPendingIntent(context, widgetId, slot = i, codeId = entry.id, isMedium = isMedium, instantReveal = useInstant),
                    )
                } else {
                    views.setViewVisibility(rowIds[i], View.GONE)
                }
            }
        } else {
            val primary = resolved.first()
            views.setTextViewText(R.id.widget_title, primary.name)
            views.setViewVisibility(R.id.widget_multi_container, View.GONE)
            views.setViewVisibility(R.id.widget_status, View.VISIBLE)
            views.setTextViewText(R.id.widget_status, context.getString(R.string.call_verify_widget_tap_to_verify))
            views.setOnClickPendingIntent(
                R.id.widget_root,
                tapPendingIntent(context, widgetId, slot = 0, codeId = primary.id, isMedium = isMedium, instantReveal = useInstant),
            )
        }
        manager.updateAppWidget(widgetId, views)
    }

    fun handleReveal(context: Context, widgetId: Int, codeId: String?, isMedium: Boolean) {
        val manager = AppWidgetManager.getInstance(context)
        val index = CallVerifyStore.readIndex(context)
        if (index == null || !index.instantReveal || CallVerifyStore.isDeviceLocked(context)) {
            // Never call startActivity from a BroadcastReceiver (Android 10+ BAL restriction):
            // switch the widget click action to launch CallVerifyRevealActivity directly instead.
            updateHidden(context, manager, widgetId, isMedium, forceAuthTap = true)
            return
        }
        val secrets = CallVerifyStore.readSecrets(context, allowInstant = true)
        if (secrets.isNullOrEmpty()) {
            updateHidden(context, manager, widgetId, isMedium, forceAuthTap = true)
            return
        }
        try {
            val entry = secrets.firstOrNull { it.id == codeId } ?: secrets.first()
            val wordlist = SafeCodeOtp.loadWordlist(context)
            val nowSec = System.currentTimeMillis() / 1000L
            val snap = SafeCodeOtp.snapshotAt(entry.key, entry.period, nowSec, wordlist)

            val views = RemoteViews(context.packageName, if (isMedium) R.layout.widget_call_verify_medium else R.layout.widget_call_verify_small)
            views.setTextViewText(R.id.widget_title, entry.name)
            views.setViewVisibility(R.id.widget_status, View.GONE)
            views.setViewVisibility(R.id.widget_multi_container, View.GONE)
            views.setViewVisibility(R.id.widget_code_container, View.VISIBLE)
            if (snap.formattedWords != null) {
                views.setViewVisibility(R.id.widget_words, View.VISIBLE)
                views.setTextViewText(R.id.widget_words, snap.formattedWords)
            } else {
                views.setViewVisibility(R.id.widget_words, View.GONE)
            }
            views.setTextViewText(R.id.widget_digits, snap.formattedDigits)
            val baseElapsed = SystemClock.elapsedRealtime() + snap.secondsRemaining * 1000L
            views.setChronometerCountDown(R.id.widget_timer, true)
            views.setChronometer(R.id.widget_timer, baseElapsed, null, true)
            if (snap.previousDigits != null) {
                views.setViewVisibility(R.id.widget_previous, View.VISIBLE)
                views.setTextViewText(
                    R.id.widget_previous,
                    if (snap.previousWords != null) {
                        context.getString(R.string.call_verify_previous_both, snap.previousWords, snap.previousDigits)
                    } else {
                        context.getString(R.string.call_verify_previous_digits, snap.previousDigits)
                    },
                )
            } else {
                views.setViewVisibility(R.id.widget_previous, View.GONE)
            }
            // Tapping again hides immediately.
            views.setOnClickPendingIntent(R.id.widget_root, hidePendingIntent(context, widgetId, isMedium))

            manager.updateAppWidget(widgetId, views)
            revealedWidgets.add(widgetId)
            registerScreenOffCleaner(context)
            scheduleAutoHide(context, widgetId, isMedium, minOf(AUTO_HIDE_MS, snap.secondsRemaining * 1000L))
        } finally {
            for (s in secrets) s.wipe()
        }
    }

    private fun resolveEntries(
        all: List<CallVerifyStore.IndexEntry>,
        config: CallVerifyStore.WidgetConfig?,
        maxCount: Int,
    ): List<CallVerifyStore.IndexEntry> {
        if (config != null && config.pinnedIds.isNotEmpty()) {
            val byId = all.associateBy { it.id }
            val picked = config.pinnedIds.mapNotNull { byId[it] }.take(maxCount)
            if (picked.isNotEmpty()) return picked
        }
        return all.take(maxCount)
    }

    private fun tapPendingIntent(
        context: Context,
        widgetId: Int,
        slot: Int,
        codeId: String,
        isMedium: Boolean,
        instantReveal: Boolean,
    ): PendingIntent {
        val requestCode = widgetId * 4 + slot
        if (!instantReveal) {
            val intent = CallVerifyRevealActivity.launchIntent(context, codeId).apply {
                data = Uri.parse("klavidor-widget://$widgetId/$slot/auth")
            }
            return PendingIntent.getActivity(
                context,
                requestCode,
                intent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )
        }
        val intent = Intent(context, CallVerifyActionReceiver::class.java).apply {
            action = ACTION_REVEAL
            data = Uri.parse("klavidor-widget://$widgetId/$slot/reveal")
            putExtra(EXTRA_WIDGET_ID, widgetId)
            putExtra(EXTRA_CODE_ID, codeId)
            putExtra(EXTRA_IS_MEDIUM, isMedium)
        }
        return PendingIntent.getBroadcast(
            context,
            requestCode,
            intent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
    }

    private fun hidePendingIntent(context: Context, widgetId: Int, isMedium: Boolean): PendingIntent {
        val intent = Intent(context, CallVerifyActionReceiver::class.java).apply {
            action = ACTION_HIDE
            data = Uri.parse("klavidor-widget://$widgetId/hide")
            putExtra(EXTRA_WIDGET_ID, widgetId)
            putExtra(EXTRA_IS_MEDIUM, isMedium)
        }
        return PendingIntent.getBroadcast(
            context,
            widgetId * 4 + 3,
            intent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
    }

    private fun scheduleAutoHide(context: Context, widgetId: Int, isMedium: Boolean, delayMs: Long) {
        val am = context.getSystemService(Context.ALARM_SERVICE) as? AlarmManager ?: return
        val triggerAt = SystemClock.elapsedRealtime() + delayMs.coerceAtLeast(1_000L)
        am.setAndAllowWhileIdle(
            AlarmManager.ELAPSED_REALTIME_WAKEUP,
            triggerAt,
            hidePendingIntent(context, widgetId, isMedium),
        )
    }

    fun cancelAutoHide(context: Context, widgetId: Int, isMedium: Boolean) {
        val am = context.getSystemService(Context.ALARM_SERVICE) as? AlarmManager ?: return
        am.cancel(hidePendingIntent(context, widgetId, isMedium))
    }
}

/**
 * Non-exported receiver (`android:exported="false"`) handling widget tap-to-reveal
 * and auto-hide actions so third-party apps cannot forge reveal/hide broadcasts.
 */
class CallVerifyActionReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val widgetId = intent.getIntExtra(CallVerifyWidgets.EXTRA_WIDGET_ID, AppWidgetManager.INVALID_APPWIDGET_ID)
        if (widgetId == AppWidgetManager.INVALID_APPWIDGET_ID) return
        val manager = AppWidgetManager.getInstance(context)
        val info = manager.getAppWidgetInfo(widgetId) ?: return
        if (info.provider?.packageName != context.packageName) return
        val isMedium = info.provider?.className == CallVerifyMediumWidgetProvider::class.java.name
        when (intent.action) {
            CallVerifyWidgets.ACTION_REVEAL -> {
                val codeId = intent.getStringExtra(CallVerifyWidgets.EXTRA_CODE_ID)
                CallVerifyWidgets.handleReveal(context, widgetId, codeId, isMedium)
            }
            CallVerifyWidgets.ACTION_HIDE -> {
                CallVerifyWidgets.updateHidden(context, manager, widgetId, isMedium)
            }
        }
    }
}

abstract class CallVerifyWidgetBase(private val isMedium: Boolean) : AppWidgetProvider() {
    override fun onUpdate(context: Context, appWidgetManager: AppWidgetManager, appWidgetIds: IntArray) {
        for (id in appWidgetIds) CallVerifyWidgets.updateHidden(context, appWidgetManager, id, isMedium)
    }

    override fun onDeleted(context: Context, appWidgetIds: IntArray) {
        // Ignore forged ACTION_APPWIDGET_DELETED broadcasts naming still-active widgets.
        val active = AppWidgetManager.getInstance(context).getAppWidgetIds(ComponentName(context, javaClass)).toHashSet()
        val genuinelyDeleted = appWidgetIds.filter { it !in active }.toIntArray()
        if (genuinelyDeleted.isEmpty()) return
        for (id in genuinelyDeleted) {
            CallVerifyWidgets.cancelAutoHide(context, id, isMedium)
        }
        CallVerifyStore.deleteWidgetConfigs(context, genuinelyDeleted)
    }
}

class CallVerifySmallWidgetProvider : CallVerifyWidgetBase(isMedium = false)

class CallVerifyMediumWidgetProvider : CallVerifyWidgetBase(isMedium = true)
