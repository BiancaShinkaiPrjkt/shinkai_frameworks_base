/*
 * Copyright (C) 2026 Bianca Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.android.systemui.qs.tiles

import android.content.Intent
import android.content.pm.PackageManager
import android.database.ContentObserver
import android.net.Uri
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.service.quicksettings.Tile
import android.telephony.SubscriptionManager
import android.telephony.TelephonyCallback
import android.telephony.TelephonyManager
import android.util.Log
import com.android.internal.logging.MetricsLogger
import com.android.internal.logging.nano.MetricsProto.MetricsEvent
import com.android.systemui.animation.Expandable
import com.android.systemui.dagger.qualifiers.Background
import com.android.systemui.dagger.qualifiers.Main
import com.android.systemui.plugins.ActivityStarter
import com.android.systemui.plugins.FalsingManager
import com.android.systemui.plugins.qs.QSTile
import com.android.systemui.plugins.statusbar.StatusBarStateController
import com.android.systemui.qs.QSHost
import com.android.systemui.qs.QsEventLogger
import com.android.systemui.qs.logging.QSLogger
import com.android.systemui.qs.tileimpl.QSTileImpl
import com.android.systemui.res.R
import java.util.concurrent.Executor
import javax.inject.Inject

class PreferredNetworkTile
@Inject
constructor(
    host: QSHost,
    uiEventLogger: QsEventLogger,
    @Background backgroundLooper: Looper,
    @Main mainHandler: Handler,
    falsingManager: FalsingManager,
    metricsLogger: MetricsLogger,
    statusBarStateController: StatusBarStateController,
    activityStarter: ActivityStarter,
    qsLogger: QSLogger,
    @Main private val mainExecutor: Executor,
) :
    QSTileImpl<QSTile.State>(
        host,
        uiEventLogger,
        backgroundLooper,
        mainHandler,
        falsingManager,
        metricsLogger,
        statusBarStateController,
        activityStarter,
        qsLogger,
    ) {

    private val subscriptionManager: SubscriptionManager? =
        mContext.getSystemService(SubscriptionManager::class.java)
    private val telephonyManager: TelephonyManager? =
        mContext.getSystemService(TelephonyManager::class.java)

    private var listening = false
    private var activeSubId = SubscriptionManager.INVALID_SUBSCRIPTION_ID
    private var registeredSubId = SubscriptionManager.INVALID_SUBSCRIPTION_ID
    private var subTelephonyManager: TelephonyManager? = null
    private var isCallIdle = true
    private var currentMode = NetworkMode.MODE_4G
    private var supports5g = false
    private var allow2g = true

    private val subsListener =
        object : SubscriptionManager.OnSubscriptionsChangedListener() {
            override fun onSubscriptionsChanged() {
                updateSubscriptionAndState()
            }
        }

    private val defaultTelephonyCallback =
        object : TelephonyCallback(), TelephonyCallback.ActiveDataSubscriptionIdListener {
            override fun onActiveDataSubscriptionIdChanged(subId: Int) {
                if (subId != activeSubId) {
                    updateSubscriptionAndState()
                }
            }
        }

    private val subTelephonyCallback =
        object :
            TelephonyCallback(),
            TelephonyCallback.AllowedNetworkTypesListener,
            TelephonyCallback.CallStateListener {
            override fun onAllowedNetworkTypesChanged(reason: Int, newAllowedNetworkType: Long) {
                if (
                    reason == TelephonyManager.ALLOWED_NETWORK_TYPES_REASON_USER ||
                        reason == TelephonyManager.ALLOWED_NETWORK_TYPES_REASON_CARRIER ||
                        reason == TelephonyManager.ALLOWED_NETWORK_TYPES_REASON_ENABLE_2G
                ) {
                    mHandler.post {
                        readCurrentMode()
                        refreshState()
                    }
                }
            }

            override fun onCallStateChanged(state: Int) {
                val idle = state == TelephonyManager.CALL_STATE_IDLE
                if (idle != isCallIdle) {
                    isCallIdle = idle
                    refreshState()
                }
            }
        }

    private val airplaneModeObserver =
        object : ContentObserver(mainHandler) {
            override fun onChange(selfChange: Boolean, uri: Uri?) {
                refreshState()
            }
        }

    override fun isAvailable(): Boolean =
        mContext.packageManager.hasSystemFeature(PackageManager.FEATURE_TELEPHONY) &&
            telephonyManager != null &&
            subscriptionManager != null

    override fun newTileState(): QSTile.State =
        QSTile.State().apply {
            label = getTileLabel()
            state = Tile.STATE_INACTIVE
        }

    override fun getTileLabel(): CharSequence =
        mContext.getString(R.string.quick_settings_preferred_network_label)

    override fun getLongClickIntent(): Intent =
        Intent(Settings.ACTION_NETWORK_OPERATOR_SETTINGS)

    override fun getMetricsCategory(): Int = MetricsEvent.VIEW_UNKNOWN

    override fun handleSetListening(listening: Boolean) {
        super.handleSetListening(listening)
        if (this.listening == listening) return
        this.listening = listening

        if (listening) {
            subscriptionManager?.addOnSubscriptionsChangedListener(mainExecutor, subsListener)
            telephonyManager?.registerTelephonyCallback(mainExecutor, defaultTelephonyCallback)
            mContext.contentResolver.registerContentObserver(
                Settings.Global.getUriFor(Settings.Global.AIRPLANE_MODE_ON),
                false,
                airplaneModeObserver,
            )
            updateSubscriptionAndState()
        } else {
            subscriptionManager?.removeOnSubscriptionsChangedListener(subsListener)
            telephonyManager?.unregisterTelephonyCallback(defaultTelephonyCallback)
            mContext.contentResolver.unregisterContentObserver(airplaneModeObserver)
            unregisterSubCallback()
        }
    }

    override fun handleClick(expandable: Expandable?) {
        if (!isTileInteractive()) return
        val tm = subTelephonyManager ?: return

        val nextMode = getNextMode(currentMode)
        currentMode = nextMode
        refreshState()

        mHandler.post {
            try {
                val supportedRaf = tm.supportedRadioAccessFamily
                val desired = nextMode.bitmask
                val masked =
                    if (supportedRaf != 0L && (desired and supportedRaf) != 0L) {
                        desired and supportedRaf
                    } else {
                        desired
                    }
                tm.setAllowedNetworkTypesForReason(
                    TelephonyManager.ALLOWED_NETWORK_TYPES_REASON_USER,
                    masked,
                )
            } catch (e: Exception) {
                Log.w(LOG_TAG, "Failed to update preferred network mode to $nextMode", e)
            }
            readCurrentMode()
            refreshState()
        }
    }

    override fun handleUpdateState(state: QSTile.State, arg: Any?) {
        state.label = getTileLabel()
        state.contentDescription = state.label

        if (!isTileInteractive()) {
            state.state = Tile.STATE_UNAVAILABLE
            state.icon = ResourceIcon.get(R.drawable.ic_qs_preferred_network)
            state.secondaryLabel =
                if (activeSubId == SubscriptionManager.INVALID_SUBSCRIPTION_ID) {
                    mContext.getString(R.string.quick_settings_preferred_network_unavailable)
                } else {
                    mContext.getString(currentMode.labelRes)
                }
            return
        }

        val modeLabel = mContext.getString(currentMode.labelRes)
        state.state = Tile.STATE_ACTIVE
        state.icon = ResourceIcon.get(currentMode.iconRes)
        state.secondaryLabel = modeLabel
        state.contentDescription = "${state.label}, $modeLabel"
    }

    private fun isAirplaneModeOn(): Boolean =
        Settings.Global.getInt(mContext.contentResolver, Settings.Global.AIRPLANE_MODE_ON, 0) != 0

    private fun isTileInteractive(): Boolean =
        activeSubId != SubscriptionManager.INVALID_SUBSCRIPTION_ID &&
            subTelephonyManager != null &&
            isCallIdle &&
            !isAirplaneModeOn()

    private fun resolveActiveDataSubId(): Int {
        val sm = subscriptionManager ?: return SubscriptionManager.INVALID_SUBSCRIPTION_ID
        val activeIds = sm.activeSubscriptionIdList
        if (activeIds.isEmpty()) return SubscriptionManager.INVALID_SUBSCRIPTION_ID

        val dds = SubscriptionManager.getDefaultDataSubscriptionId()
        return if (SubscriptionManager.isValidSubscriptionId(dds) && activeIds.contains(dds)) {
            dds
        } else {
            activeIds[0]
        }
    }

    private fun updateSubscriptionAndState() {
        val newSubId = resolveActiveDataSubId()
        activeSubId = newSubId

        if (newSubId != registeredSubId) {
            unregisterSubCallback()
            if (newSubId != SubscriptionManager.INVALID_SUBSCRIPTION_ID && listening) {
                val tm = telephonyManager?.createForSubscriptionId(newSubId)
                subTelephonyManager = tm
                if (tm != null) {
                    tm.registerTelephonyCallback(mainExecutor, subTelephonyCallback)
                    registeredSubId = newSubId
                }
            }
        }

        mHandler.post {
            readCurrentMode()
            refreshState()
        }
    }

    private fun unregisterSubCallback() {
        if (registeredSubId != SubscriptionManager.INVALID_SUBSCRIPTION_ID) {
            subTelephonyManager?.unregisterTelephonyCallback(subTelephonyCallback)
            registeredSubId = SubscriptionManager.INVALID_SUBSCRIPTION_ID
        }
        subTelephonyManager = null
    }

    private fun readCurrentMode() {
        val tm = subTelephonyManager ?: return
        try {
            val supportedRaf = tm.supportedRadioAccessFamily
            supports5g =
                supportedRaf == 0L ||
                    (supportedRaf and TelephonyManager.NETWORK_TYPE_BITMASK_NR) != 0L
            val enable2gMask =
                tm.getAllowedNetworkTypesForReason(
                    TelephonyManager.ALLOWED_NETWORK_TYPES_REASON_ENABLE_2G
                )
            allow2g = (enable2gMask and TelephonyManager.NETWORK_CLASS_BITMASK_2G) != 0L

            val allowed =
                tm.getAllowedNetworkTypesForReason(
                    TelephonyManager.ALLOWED_NETWORK_TYPES_REASON_USER
                )
            currentMode =
                when {
                    (allowed and TelephonyManager.NETWORK_TYPE_BITMASK_NR) != 0L ->
                        NetworkMode.MODE_5G
                    (allowed and BITMASK_LTE_ONLY) != 0L -> NetworkMode.MODE_4G
                    (allowed and TelephonyManager.NETWORK_CLASS_BITMASK_3G) != 0L ->
                        NetworkMode.MODE_3G
                    else -> NetworkMode.MODE_2G
                }
        } catch (e: Exception) {
            Log.w(LOG_TAG, "Failed to read preferred network mode", e)
        }
    }

    private fun getNextMode(mode: NetworkMode): NetworkMode {
        val cycle = buildList {
            if (allow2g) add(NetworkMode.MODE_2G)
            add(NetworkMode.MODE_3G)
            add(NetworkMode.MODE_4G)
            if (supports5g) add(NetworkMode.MODE_5G)
        }
        val idx = cycle.indexOf(mode)
        return if (idx == -1) cycle.first() else cycle[(idx + 1) % cycle.size]
    }

    private enum class NetworkMode(val labelRes: Int, val iconRes: Int, val bitmask: Long) {
        MODE_2G(
            R.string.quick_settings_preferred_network_2g,
            R.drawable.ic_qs_network_2g,
            BITMASK_2G,
        ),
        MODE_3G(
            R.string.quick_settings_preferred_network_3g,
            R.drawable.ic_qs_network_3g,
            BITMASK_3G,
        ),
        MODE_4G(
            R.string.quick_settings_preferred_network_4g,
            R.drawable.ic_qs_network_4g,
            BITMASK_4G,
        ),
        MODE_5G(
            R.string.quick_settings_preferred_network_5g,
            R.drawable.ic_qs_network_5g,
            BITMASK_5G,
        ),
    }

    companion object {
        const val TILE_SPEC = "preferred_network"
        private const val LOG_TAG = "PreferredNetworkTile"

        private const val BITMASK_2G = TelephonyManager.NETWORK_CLASS_BITMASK_2G
        private const val BITMASK_3G =
            TelephonyManager.NETWORK_CLASS_BITMASK_3G or BITMASK_2G
        private const val BITMASK_LTE_ONLY =
            TelephonyManager.NETWORK_TYPE_BITMASK_LTE or
                TelephonyManager.NETWORK_TYPE_BITMASK_LTE_CA
        private const val BITMASK_4G = BITMASK_LTE_ONLY or BITMASK_3G
        private const val BITMASK_5G = TelephonyManager.NETWORK_TYPE_BITMASK_NR or BITMASK_4G
    }
}
