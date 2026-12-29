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
import android.content.res.Configuration
import android.net.Uri
import android.os.Build
import android.os.PowerManager
import android.os.SystemClock
import android.text.format.DateFormat
import android.util.TypedValue
import android.view.View
import android.widget.FrameLayout
import android.widget.RemoteViews
import com.arsslensoft.klavidor.R
import java.text.SimpleDateFormat
import java.util.Collections
import java.util.Date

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
 *   renders the spoken words and 6 digits with the times they are good for and a
 *   native `Chronometer` countdown, for a minute (see [CallVerifyTimes]), and
 *   listens for the screen turning off or on to clear revealed widgets. A tap
 *   hides them at once.
 */
object CallVerifyWidgets {
    const val ACTION_REVEAL = "com.arsslensoft.klavidor.callverify.ACTION_REVEAL"
    const val ACTION_HIDE = "com.arsslensoft.klavidor.callverify.ACTION_HIDE"
    const val ACTION_TICK = "com.arsslensoft.klavidor.callverify.ACTION_TICK"
    const val EXTRA_WIDGET_ID = "widget_id"
    const val EXTRA_CODE_ID = "code_id"
    const val EXTRA_IS_MEDIUM = "is_medium"
    const val EXTRA_UNTIL = "until_elapsed"

    // The text sizes of the two layouts, for a widget too small for the phone's larger text
    private val SMALL_TEXT = mapOf(
        R.id.widget_title to 14f,
        R.id.widget_words to 15f,
        R.id.widget_digits to 18f,
        R.id.widget_timer to 11f,
        R.id.widget_next to 12f,
        R.id.widget_previous to 10f,
    )
    private val MEDIUM_TEXT = mapOf(
        R.id.widget_title to 16f,
        R.id.widget_words to 22f,
        R.id.widget_digits to 22f,
        R.id.widget_timer to 13f,
        R.id.widget_next to 14f,
        R.id.widget_previous to 11f,
    )

    private val revealedWidgets = Collections.synchronizedSet(HashSet<Int>())
    private var screenOffReceiver: BroadcastReceiver? = null
    private val receiverLock = Any()

    private fun registerScreenOffCleaner(context: Context) {
        val appContext = context.applicationContext
        synchronized(receiverLock) {
            if (screenOffReceiver != null) return
            val receiver = object : BroadcastReceiver() {
                override fun onReceive(ctx: Context, intent: Intent) {
                    // On as well as off: a frozen process may get the screen's turning off only later
                    if (intent.action == Intent.ACTION_SCREEN_OFF || intent.action == Intent.ACTION_SCREEN_ON) {
                        refreshAll(ctx)
                    }
                }
            }
            val filter = IntentFilter(Intent.ACTION_SCREEN_OFF).apply { addAction(Intent.ACTION_SCREEN_ON) }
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
        // Every text of the widget is set from here: what the layout says by itself is in the phone's language
        val texts = CallVerifyLanguage.localized(context)
        val views = RemoteViews(context.packageName, if (isMedium) R.layout.widget_call_verify_medium else R.layout.widget_call_verify_small)

        if (index == null || index.entries.isEmpty()) {
            views.setTextViewText(R.id.widget_title, texts.getString(R.string.call_verify_widget_title))
            views.setTextViewText(R.id.widget_status, texts.getString(R.string.call_verify_widget_setup_hint))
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
            views.setTextViewText(R.id.widget_title, texts.getString(R.string.call_verify_widget_title))
            views.setViewVisibility(R.id.widget_status, View.GONE)
            views.setViewVisibility(R.id.widget_multi_container, View.VISIBLE)
            val rowIds = listOf(R.id.widget_row_1, R.id.widget_row_2, R.id.widget_row_3)
            for (i in rowIds.indices) {
                if (i < resolved.size) {
                    val entry = resolved[i]
                    views.setViewVisibility(rowIds[i], View.VISIBLE)
                    views.setTextViewText(rowIds[i], texts.getString(R.string.call_verify_widget_verify_row, entry.name))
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
            views.setTextViewText(R.id.widget_status, texts.getString(R.string.call_verify_widget_tap_to_verify))
            views.setOnClickPendingIntent(
                R.id.widget_root,
                tapPendingIntent(context, widgetId, slot = 0, codeId = primary.id, isMedium = isMedium, instantReveal = useInstant),
            )
        }
        manager.updateAppWidget(widgetId, views)
    }

    /** The alarm of a reveal that ends at [until]: draws the codes of now while there is time left, else hides. */
    fun handleTick(context: Context, widgetId: Int, codeId: String?, isMedium: Boolean, until: Long) {
        val power = context.getSystemService(Context.POWER_SERVICE) as? PowerManager
        // Not in the set: the process was restarted and may have missed the screen turning off
        val showing = widgetId in revealedWidgets &&
            CallVerifyTimes.redraws(until - SystemClock.elapsedRealtime()) &&
            power?.isInteractive == true &&
            !CallVerifyStore.isDeviceLocked(context)
        if (showing) {
            handleReveal(context, widgetId, codeId, isMedium, until)
        } else {
            updateHidden(context, AppWidgetManager.getInstance(context), widgetId, isMedium)
        }
    }

    fun handleReveal(
        context: Context,
        widgetId: Int,
        codeId: String?,
        isMedium: Boolean,
        until: Long = SystemClock.elapsedRealtime() + CallVerifyTimes.REVEAL_MS,
    ) {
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
            val texts = CallVerifyLanguage.localized(context)
            val wordlist = SafeCodeOtp.loadWordlist(context)
            val now = System.currentTimeMillis()
            val nowSec = now / 1000L
            val snap = SafeCodeOtp.snapshotAt(entry.key, entry.period, nowSec, wordlist)
            val leftMs = until - SystemClock.elapsedRealtime()
            val endsAt = CallVerifyTimes.startsAt(entry.period, nowSec, 1)
            fun clock(epochSec: Long): String {
                val pattern = CallVerifyTimes.clockPattern(epochSec, DateFormat.is24HourFormat(context))
                return SimpleDateFormat(pattern, texts.resources.configuration.locales[0]).format(Date(epochSec * 1000L))
            }
            val fontScale = context.resources.configuration.fontScale
            // Stacked on the small widget, on one line on the wide one
            fun code(words: String?, digits: String): String = when {
                words == null -> digits
                isMedium -> "$words ($digits)"
                else -> "$words\n$digits"
            }

            fun draw(step: CallVerifyFit.Step): RemoteViews {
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
                views.setChronometerCountDown(R.id.widget_timer, true)
                views.setChronometer(
                    R.id.widget_timer,
                    SystemClock.elapsedRealtime() + (endsAt * 1000L - now),
                    texts.getString(R.string.call_verify_until_countdown, clock(endsAt)),
                    true,
                )
                if (step.next && CallVerifyTimes.showNext(entry.period, nowSec, leftMs)) {
                    val words = SafeCodeOtp.wordsAt(entry.key, entry.period, nowSec, wordlist, offset = 1)
                    val digits = SafeCodeOtp.formatDigits(SafeCodeOtp.digitsAt(entry.key, entry.period, nowSec, offset = 1))
                    views.setViewVisibility(R.id.widget_next, View.VISIBLE)
                    views.setTextViewText(
                        R.id.widget_next,
                        texts.getString(R.string.call_verify_widget_from, clock(endsAt), code(words?.let(SafeCodeOtp::formatWords), digits)),
                    )
                } else {
                    views.setViewVisibility(R.id.widget_next, View.GONE)
                }
                val previousDigits = snap.previousDigits
                if (step.previous && previousDigits != null) {
                    val startedAt = CallVerifyTimes.startsAt(entry.period, nowSec)
                    views.setViewVisibility(R.id.widget_previous, View.VISIBLE)
                    views.setTextViewText(
                        R.id.widget_previous,
                        texts.getString(R.string.call_verify_widget_until, clock(startedAt), code(snap.previousWords, previousDigits)),
                    )
                } else {
                    views.setViewVisibility(R.id.widget_previous, View.GONE)
                }
                // Tapping again hides immediately.
                views.setOnClickPendingIntent(R.id.widget_root, hidePendingIntent(context, widgetId, isMedium))
                if (step.textScale < fontScale) {
                    for ((id, size) in if (isMedium) MEDIUM_TEXT else SMALL_TEXT) {
                        views.setTextViewTextSize(id, TypedValue.COMPLEX_UNIT_DIP, size * step.textScale)
                    }
                }
                return views
            }

            val (width, height) = sizeOf(context, manager, widgetId)
            val step = CallVerifyFit.choose(CallVerifyFit.steps(fontScale), height) { heightOf(context, draw(it), width) }
            manager.updateAppWidget(widgetId, draw(step))
            revealedWidgets.add(widgetId)
            registerScreenOffCleaner(context)
            scheduleTick(
                context,
                tickPendingIntent(context, widgetId, entry.id, isMedium, until),
                CallVerifyTimes.alarmDelayMs(entry.period, nowSec, leftMs),
            )
        } finally {
            for (s in secrets) s.wipe()
        }
    }

    /** The widget's width and height in pixels, zero where the launcher doesn't say. */
    private fun sizeOf(context: Context, manager: AppWidgetManager, widgetId: Int): Pair<Int, Int> {
        val options = manager.getAppWidgetOptions(widgetId)
        val metrics = context.resources.displayMetrics
        // The launcher gives both ways up in one: upright is the narrow and tall of them
        val upright = context.resources.configuration.orientation != Configuration.ORIENTATION_LANDSCAPE
        val width = if (upright) AppWidgetManager.OPTION_APPWIDGET_MIN_WIDTH else AppWidgetManager.OPTION_APPWIDGET_MAX_WIDTH
        val height = if (upright) AppWidgetManager.OPTION_APPWIDGET_MAX_HEIGHT else AppWidgetManager.OPTION_APPWIDGET_MIN_HEIGHT
        fun px(option: String) = (options.getInt(option) * metrics.density).toInt()
        val size = px(width) to px(height)
        return if (size.first > 0) size else 0 to 0
    }

    /** The height [views] take at [width], in pixels. */
    private fun heightOf(context: Context, views: RemoteViews, width: Int): Int {
        val view = views.apply(context, FrameLayout(context))
        view.measure(
            View.MeasureSpec.makeMeasureSpec(width, View.MeasureSpec.EXACTLY),
            View.MeasureSpec.makeMeasureSpec(0, View.MeasureSpec.UNSPECIFIED),
        )
        return view.measuredHeight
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

    private fun tickPendingIntent(context: Context, widgetId: Int, codeId: String?, isMedium: Boolean, until: Long): PendingIntent {
        val intent = Intent(context, CallVerifyActionReceiver::class.java).apply {
            action = ACTION_TICK
            data = Uri.parse("klavidor-widget://$widgetId/tick")
            putExtra(EXTRA_WIDGET_ID, widgetId)
            putExtra(EXTRA_CODE_ID, codeId)
            putExtra(EXTRA_IS_MEDIUM, isMedium)
            putExtra(EXTRA_UNTIL, until)
        }
        return PendingIntent.getBroadcast(
            context,
            widgetId * 4 + 3,
            intent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
    }

    private fun scheduleTick(context: Context, tick: PendingIntent, delayMs: Long) {
        val am = context.getSystemService(Context.ALARM_SERVICE) as? AlarmManager ?: return
        val triggerAt = SystemClock.elapsedRealtime() + delayMs.coerceAtLeast(1_000L)
        am.setAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP, triggerAt, tick)
    }

    fun cancelAutoHide(context: Context, widgetId: Int, isMedium: Boolean) {
        val am = context.getSystemService(Context.ALARM_SERVICE) as? AlarmManager ?: return
        am.cancel(tickPendingIntent(context, widgetId, null, isMedium, 0L))
    }
}

/**
 * Non-exported receiver (`android:exported="false"`) handling widget tap-to-reveal
 * and the reveal's alarm, so third-party apps cannot forge these broadcasts.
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
            CallVerifyWidgets.ACTION_TICK -> {
                CallVerifyWidgets.handleTick(
                    context,
                    widgetId,
                    intent.getStringExtra(CallVerifyWidgets.EXTRA_CODE_ID),
                    isMedium,
                    intent.getLongExtra(CallVerifyWidgets.EXTRA_UNTIL, 0L),
                )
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
