package com.arsslensoft.klavidor.callverify

import android.annotation.SuppressLint
import android.app.PendingIntent
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import com.arsslensoft.klavidor.R

/**
 * Zero-permission Quick Settings Tile ("Verify call") reachable with one swipe
 * down over any active Phone, WhatsApp, Signal or Telegram call.
 */
class CallVerifyTileService : TileService() {
    override fun onStartListening() {
        super.onStartListening()
        val tile = qsTile ?: return
        tile.label = CallVerifyLanguage.localized(this).getString(R.string.call_verify_tile_label)
        if (isLocked) {
            // Do not disclose whether Call Verify is configured on the lock screen.
            tile.state = Tile.STATE_INACTIVE
            tile.updateTile()
            return
        }
        val index = CallVerifyStore.readIndex(this)
        tile.state = if (index != null && index.entries.isNotEmpty()) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        tile.updateTile()
    }

    // The deprecated Intent overload is only used below Android 14, where it is the only one there is
    @SuppressLint("StartActivityAndCollapseDeprecated")
    override fun onClick() {
        super.onClick()
        unlockAndRun {
            val intent = CallVerifyRevealActivity.launchIntent(this)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                val pi = PendingIntent.getActivity(
                    this,
                    200_001,
                    intent,
                    PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
                )
                startActivityAndCollapse(pi)
            } else {
                @Suppress("DEPRECATION")
                startActivityAndCollapse(intent)
            }
        }
    }
}
