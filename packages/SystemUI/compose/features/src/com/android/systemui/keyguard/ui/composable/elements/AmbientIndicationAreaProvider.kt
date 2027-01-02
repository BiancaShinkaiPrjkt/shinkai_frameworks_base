/*
 * Copyright (C) 2025 The Android Open Source Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file
 * except in compliance with the License. You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software distributed under the
 * License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied. See the License for the specific language governing
 * permissions and limitations under the License.
 */

package com.android.systemui.keyguard.ui.composable.elements

import android.app.WallpaperManager
import android.content.Context
import android.view.ContextThemeWrapper
import androidx.compose.foundation.layout.wrapContentHeight
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.viewinterop.AndroidView
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.android.compose.animation.scene.ElementContentScope
import com.android.compose.animation.scene.ElementKey
import com.android.internal.colorextraction.ColorExtractor
import com.android.settingslib.Utils
import com.android.systemui.colorextraction.SysuiColorExtractor
import com.android.systemui.dagger.SysUISingleton
import com.android.systemui.keyguard.ui.viewmodel.KeyguardIndicationAreaViewModel
import com.android.systemui.plugins.keyguard.ui.composable.elements.BaseLockscreenElement.ElementSource
import com.android.systemui.plugins.keyguard.ui.composable.elements.LockscreenElement
import com.android.systemui.plugins.keyguard.ui.composable.elements.LockscreenElementKeys
import com.android.systemui.plugins.keyguard.ui.composable.elements.LockscreenElementProvider
import com.android.systemui.plugins.keyguard.ui.composable.elements.LockscreenScope
import com.android.systemui.plugins.statusbar.StatusBarStateController
import com.android.systemui.res.R
import com.android.systemui.shade.ShadeDisplayAware
import com.google.android.systemui.ambientmusic.AmbientIndicationContainer
import com.google.android.systemui.ambientmusic.AmbientIndicationRepository
import javax.inject.Inject

/**
 * Provides the Now Playing / Ambient Indication pill on the Scene Container (Flexiglass) lock
 * screen, mirroring the legacy [AmbientIndicationSection] blueprint section.
 */
@SysUISingleton
class AmbientIndicationAreaProvider
@Inject
constructor(
    @param:ShadeDisplayAware private val context: Context,
    private val repository: AmbientIndicationRepository,
    private val keyguardIndicationAreaViewModel: KeyguardIndicationAreaViewModel,
    private val sysuiColorExtractor: SysuiColorExtractor,
    private val statusBarStateController: StatusBarStateController,
) : LockscreenElementProvider {

    override val elements: List<LockscreenElement> by lazy {
        listOf(AmbientIndicationAreaElement())
    }

    private inner class AmbientIndicationAreaElement : LockscreenElement {

        override val key: ElementKey = LockscreenElementKeys.AmbientIndicationArea

        @Composable
        override fun LockscreenScope<ElementContentScope>.LockscreenElement() {
            val providerContext = this@AmbientIndicationAreaProvider.context
            val state by repository.state.collectAsStateWithLifecycle()
            val indicationAreaVisible by
                keyguardIndicationAreaViewModel.visible.collectAsStateWithLifecycle(
                    initialValue = false
                )
            val density = providerContext.resources.displayMetrics.density
            val offsetX by repository.offsetXDp.collectAsStateWithLifecycle()
            val offsetY by repository.offsetYDp.collectAsStateWithLifecycle()
            val view = remember(providerContext) { AmbientIndicationContainer(providerContext) }
            val keyguardVisible = indicationAreaVisible

            DisposableEffect(view) {
                fun applyColors(dozeAmount: Float) {
                    val themeResId =
                        if (sysuiColorExtractor.neutralColors.supportsDarkText()) {
                            R.style.Theme_SystemUI_LightWallpaper
                        } else {
                            R.style.Theme_SystemUI
                        }
                    val themedContext = ContextThemeWrapper(providerContext, themeResId)
                    val primary =
                        Utils.getColorAttrDefaultColor(
                            themedContext,
                            R.attr.wallpaperTextColor,
                        )
                    val secondary =
                        Utils.getColorAttrDefaultColor(
                            themedContext,
                            R.attr.wallpaperTextColorSecondary,
                        )
                    view.setWallpaperTextColor(primary, secondary, dozeAmount)
                }

                val colorListener =
                    ColorExtractor.OnColorsChangedListener { _, which ->
                        if ((which and WallpaperManager.FLAG_LOCK) != 0) {
                            applyColors(statusBarStateController.dozeAmount)
                        }
                    }
                val statusListener =
                    object : StatusBarStateController.StateListener {
                        override fun onDozeAmountChanged(linear: Float, eased: Float) {
                            applyColors(eased)
                        }
                    }

                applyColors(statusBarStateController.dozeAmount)
                sysuiColorExtractor.addOnColorsChangedListener(colorListener)
                statusBarStateController.addCallback(statusListener)
                onDispose {
                    sysuiColorExtractor.removeOnColorsChangedListener(colorListener)
                    statusBarStateController.removeCallback(statusListener)
                    view.updateState(null, false)
                }
            }

            AndroidView(
                factory = { view },
                modifier = Modifier.wrapContentHeight(),
                update = { container ->
                    container.translationX = offsetX * density
                    container.translationY = offsetY * density
                    container.updateState(state, keyguardVisible)
                },
            )
        }

        override val context = this@AmbientIndicationAreaProvider.context
        override val source = ElementSource.STANDARD
    }
}
