/*
 * Copyright (C) 2023 The LineageOS Project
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

package com.android.systemui.shade

import android.content.Context
import android.database.ContentObserver
import android.os.PowerManager
import android.provider.Settings;
import android.view.GestureDetector
import android.view.MotionEvent
import com.android.systemui.dagger.SysUISingleton
import com.android.systemui.plugins.FalsingManager
import com.android.systemui.plugins.statusbar.StatusBarStateController
import com.android.systemui.scene.domain.interactor.SceneInteractor
import com.android.systemui.scene.shared.flag.SceneContainerFlag
import com.android.systemui.scene.shared.model.Overlays
import com.android.systemui.statusbar.StatusBarState
import com.android.systemui.statusbar.phone.CentralSurfaces
import dagger.Lazy
import javax.inject.Inject

@SysUISingleton
class QQSGestureListener @Inject constructor(
        private val context: Context,
        private val falsingManager: FalsingManager,
        private val powerManager: PowerManager,
        private val statusBarStateController: StatusBarStateController,
        private val centralSurfaces: CentralSurfaces,
        private val sceneInteractor: Lazy<SceneInteractor>,
) : GestureDetector.SimpleOnGestureListener() {

    private var doubleTapToSleepEnabled = false
    private var doubleTapToSleepStatusBarEnabled = false
    private val quickQsOffsetHeight: Int

    init {
        val contentObserver = object : ContentObserver(null) {
            override fun onChange(selfChange: Boolean) {
                doubleTapToSleepEnabled = Settings.System.getInt(
                        context.contentResolver, Settings.System.DOUBLE_TAP_SLEEP_GESTURE,
                        if (context.resources.getBoolean(com.android.internal.
                                R.bool.config_dt2sGestureEnabledByDefault)) 1 else 0) != 0
                doubleTapToSleepStatusBarEnabled = Settings.System.getInt(
                        context.contentResolver, Settings.System.DOUBLE_TAP_SLEEP_STATUS_BAR,
                        0) != 0
            }
        }
        context.contentResolver.registerContentObserver(
                Settings.System.getUriFor(Settings.System.DOUBLE_TAP_SLEEP_GESTURE),
                false, contentObserver)
        context.contentResolver.registerContentObserver(
                Settings.System.getUriFor(Settings.System.DOUBLE_TAP_SLEEP_STATUS_BAR),
                false, contentObserver)
        contentObserver.onChange(true)

        quickQsOffsetHeight = context.resources.getDimensionPixelSize(
                com.android.internal.R.dimen.quick_qs_offset_height)
    }

    override fun onDoubleTapEvent(e: MotionEvent): Boolean {
        if (e.actionMasked != MotionEvent.ACTION_UP) return false
        if (e.getY() < quickQsOffsetHeight && doubleTapToSleepStatusBarEnabled) {
            return goToSleepIfAllowed(e.getEventTime())
        }
        return sleepOnDoubleTap(e.getEventTime())
    }

    /** Goes to sleep after a double tap on the lockscreen that ended at [eventTime]. */
    fun sleepOnDoubleTap(eventTime: Long): Boolean {
        return statusBarStateController.getState() == StatusBarState.KEYGUARD &&
            !isBouncerShowing() &&
            doubleTapToSleepEnabled &&
            goToSleepIfAllowed(eventTime)
    }

    /** Goes to sleep after a double tap on the status bar or empty shade space. */
    fun sleepOnDoubleTapFromShade(eventTime: Long): Boolean {
        return doubleTapToSleepStatusBarEnabled && goToSleepIfAllowed(eventTime)
    }

    private fun goToSleepIfAllowed(eventTime: Long): Boolean {
        if (!statusBarStateController.isDozing && !falsingManager.isFalseDoubleTap) {
            powerManager.goToSleep(
                eventTime,
                PowerManager.GO_TO_SLEEP_REASON_POWER_BUTTON,
                0,
            )
            return true
        }
        return false
    }

    private fun isBouncerShowing(): Boolean {
        return if (SceneContainerFlag.isEnabled) {
            Overlays.Bouncer in sceneInteractor.get().currentOverlaysAsState
        } else {
            centralSurfaces.isBouncerShowing()
        }
    }
}
