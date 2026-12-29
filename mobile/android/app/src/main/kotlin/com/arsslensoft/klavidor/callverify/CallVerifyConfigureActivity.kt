package com.arsslensoft.klavidor.callverify

import android.appwidget.AppWidgetManager
import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.view.View
import android.view.WindowManager
import android.widget.Button
import android.widget.CheckBox
import android.widget.LinearLayout
import android.widget.RadioButton
import android.widget.RadioGroup
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import com.arsslensoft.klavidor.ObscuredTouches
import com.arsslensoft.klavidor.R

/**
 * Configuration activity shown when adding a Small (2×2) or Medium (4×2)
 * Call Verify widget. Reads ONLY the non-secret index (`active.index.json`).
 */
class CallVerifyConfigureActivity : AppCompatActivity() {

    private var widgetId = AppWidgetManager.INVALID_APPWIDGET_ID
    private var isMedium = false
    private val selected = LinkedHashSet<String>()

    override fun attachBaseContext(newBase: Context) {
        super.attachBaseContext(CallVerifyLanguage.localized(newBase))
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        setResult(RESULT_CANCELED)
        setContentView(R.layout.activity_call_verify_configure)
        ObscuredTouches.refuse(this)
        padForSystemBars(findViewById(R.id.configure_root))

        widgetId = intent?.extras?.getInt(AppWidgetManager.EXTRA_APPWIDGET_ID, AppWidgetManager.INVALID_APPWIDGET_ID)
            ?: AppWidgetManager.INVALID_APPWIDGET_ID
        if (widgetId == AppWidgetManager.INVALID_APPWIDGET_ID) {
            finish()
            return
        }

        if (CallVerifyStore.isDeviceLocked(this)) {
            finish()
            return
        }

        val info = AppWidgetManager.getInstance(this).getAppWidgetInfo(widgetId)
        val provider = info?.provider
        if (provider == null || provider.packageName != packageName) {
            finish()
            return
        }
        val providerClass = provider.className
        if (providerClass != CallVerifySmallWidgetProvider::class.java.name &&
            providerClass != CallVerifyMediumWidgetProvider::class.java.name
        ) {
            finish()
            return
        }
        isMedium = providerClass == CallVerifyMediumWidgetProvider::class.java.name

        val index = CallVerifyStore.readIndex(this)
        val layoutGroup = findViewById<RadioGroup>(R.id.configure_layout_group)
        val largeRadio = findViewById<RadioButton>(R.id.configure_layout_large)
        val multiRadio = findViewById<RadioButton>(R.id.configure_layout_multi)
        val listContainer = findViewById<LinearLayout>(R.id.configure_list)
        val emptyView = findViewById<TextView>(R.id.configure_empty)
        val saveButton = findViewById<Button>(R.id.configure_save)

        layoutGroup.visibility = if (isMedium) View.VISIBLE else View.GONE
        largeRadio.isChecked = true

        if (index == null || index.entries.isEmpty()) {
            emptyView.visibility = View.VISIBLE
            listContainer.visibility = View.GONE
            saveButton.setOnClickListener {
                CallVerifyWidgets.updateHidden(this, AppWidgetManager.getInstance(this), widgetId, isMedium)
                setResult(RESULT_OK, Intent().putExtra(AppWidgetManager.EXTRA_APPWIDGET_ID, widgetId))
                finish()
            }
            return
        }

        emptyView.visibility = View.GONE
        val existing = CallVerifyStore.readWidgetConfig(this, widgetId)
        if (existing != null) {
            selected.addAll(existing.pinnedIds)
            if (isMedium && !existing.largeSingle) multiRadio.isChecked = true
        } else {
            selected.add(index.entries.first().id)
        }

        fun maxAllowed(): Int = if (isMedium && multiRadio.isChecked) 3 else 1

        fun rebuildCheckboxes() {
            listContainer.removeAllViews()
            while (selected.size > maxAllowed()) {
                selected.remove(selected.last())
            }
            for (entry in index.entries) {
                val box = CheckBox(this).apply {
                    text = entry.name
                    textSize = 16f
                    setTextColor(ContextCompat.getColor(context, R.color.call_verify_text))
                    minHeight = (48 * resources.displayMetrics.density).toInt()
                    setPadding((8 * resources.displayMetrics.density).toInt(), 0, 0, 0)
                    isChecked = selected.contains(entry.id)
                    setOnCheckedChangeListener { _, checked ->
                        if (checked) {
                            if (maxAllowed() == 1) {
                                selected.clear()
                                selected.add(entry.id)
                                rebuildCheckboxes()
                            } else if (selected.size < maxAllowed()) {
                                selected.add(entry.id)
                            } else {
                                isChecked = false
                            }
                        } else {
                            selected.remove(entry.id)
                        }
                    }
                }
                listContainer.addView(box, LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT)
            }
        }

        layoutGroup.setOnCheckedChangeListener { _, _ -> rebuildCheckboxes() }
        rebuildCheckboxes()

        saveButton.setOnClickListener {
            val ids = if (selected.isEmpty()) listOf(index.entries.first().id) else selected.toList()
            CallVerifyStore.saveWidgetConfig(
                this,
                widgetId,
                CallVerifyStore.WidgetConfig(pinnedIds = ids, largeSingle = !isMedium || largeRadio.isChecked),
            )
            CallVerifyWidgets.updateHidden(this, AppWidgetManager.getInstance(this), widgetId, isMedium)
            setResult(RESULT_OK, Intent().putExtra(AppWidgetManager.EXTRA_APPWIDGET_ID, widgetId))
            finish()
        }
    }
}
