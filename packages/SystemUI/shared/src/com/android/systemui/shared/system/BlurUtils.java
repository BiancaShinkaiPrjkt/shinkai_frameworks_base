/*
 * Copyright (C) 2020 The Android Open Source Project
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
 * limitations under the License
 */

package com.android.systemui.shared.system;

import static android.view.CrossWindowBlurListeners.CROSS_WINDOW_BLUR_SUPPORTED;

import static com.android.systemui.Flags.blurOnMoreSurfaces;
import static com.android.systemui.Flags.dualShade;
import static com.android.systemui.Flags.enableLockscreenBlur;
import static com.android.systemui.Flags.lockscreenBlurForNotifications;

import android.app.ActivityManager;
import android.app.ActivityThread;
import android.app.Application;
import android.content.ContentResolver;
import android.content.res.Resources;
import android.database.ContentObserver;
import android.net.Uri;
import android.os.SystemProperties;
import android.os.UserHandle;
import android.provider.Settings;

public abstract class BlurUtils {

    public static final int MIN_BLUR_INTENSITY = 0;
    public static final int DEFAULT_BLUR_INTENSITY = 100;
    public static final int MAX_BLUR_INTENSITY = 200;

    private static final boolean sIsBlurExpansionEnabledOnDevice = Resources.getSystem().getBoolean(
            com.android.internal.R.bool.config_enableBlurExpansion);

    private static volatile boolean sSettingsInitialized = false;
    private static volatile int sBlurIntensityPercent = DEFAULT_BLUR_INTENSITY;
    private static ContentObserver sObserver;

    /**
     * If this device can render blurs.
     *
     * @return {@code true} when supported.
     */
    public static boolean supportsBlursOnWindows() {
        return CROSS_WINDOW_BLUR_SUPPORTED && ActivityManager.isHighEndGfx()
                && !SystemProperties.getBoolean("persist.sysui.disableBlur", false);
    }

    public static boolean isVolumeAndPowerBlurEnabled() {
        return blurOnMoreSurfaces() && sIsBlurExpansionEnabledOnDevice
                && isExpandedBlurSettingEnabled();
    }

    public static int getBlurIntensityPercent() {
        ensureSettingsObserved();
        return sBlurIntensityPercent;
    }

    public static float getBlurIntensityScale() {
        return getBlurIntensityPercent() / 100f;
    }

    public static int scaleBlurRadius(int baseRadiusPx) {
        if (baseRadiusPx <= 0) {
            return 0;
        }
        final int intensity = getBlurIntensityPercent();
        if (intensity <= 0) {
            return 0;
        }
        if (intensity == DEFAULT_BLUR_INTENSITY) {
            return baseRadiusPx;
        }
        return Math.max(0, Math.round(baseRadiusPx * (intensity / 100f)));
    }

    private static boolean isExpandedBlurSettingEnabled() {
        final Application app = ActivityThread.currentApplication();
        if (app == null) {
            return true;
        }
        return readSystemInt(app.getContentResolver(), Settings.System.BLUR_ON_MORE_SURFACES, 1)
                != 0;
    }

    private static void ensureSettingsObserved() {
        if (sSettingsInitialized) {
            return;
        }
        final Application app = ActivityThread.currentApplication();
        if (app == null) {
            return;
        }
        synchronized (BlurUtils.class) {
            if (sSettingsInitialized) {
                return;
            }
            final ContentResolver cr = app.getContentResolver();
            refreshBlurIntensity(cr);
            final ContentObserver observer = new ContentObserver(null) {
                @Override
                public void onChange(boolean selfChange) {
                    refreshBlurIntensity(cr);
                }

                @Override
                public void onChange(boolean selfChange, Uri uri) {
                    refreshBlurIntensity(cr);
                }

                @Override
                public void onChange(boolean selfChange, Uri uri, int flags) {
                    refreshBlurIntensity(cr);
                }
            };
            if (registerObserverSafe(cr,
                    Settings.System.getUriFor(Settings.System.BLUR_INTENSITY), observer)) {
                sObserver = observer;
                sSettingsInitialized = true;
            }
        }
    }

    private static boolean registerObserverSafe(
            ContentResolver cr, Uri uri, ContentObserver observer) {
        if (uri == null) {
            return false;
        }
        try {
            cr.registerContentObserver(uri, false, observer, UserHandle.USER_ALL);
            return true;
        } catch (SecurityException e) {
            try {
                cr.registerContentObserver(uri, false, observer);
                return true;
            } catch (Throwable ignored) {
                return false;
            }
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static void refreshBlurIntensity(ContentResolver cr) {
        final int raw = readSystemInt(cr, Settings.System.BLUR_INTENSITY, DEFAULT_BLUR_INTENSITY);
        sBlurIntensityPercent = Math.max(MIN_BLUR_INTENSITY, Math.min(MAX_BLUR_INTENSITY, raw));
    }

    private static int readSystemInt(ContentResolver cr, String key, int defaultValue) {
        try {
            return Settings.System.getIntForUser(cr, key, defaultValue, UserHandle.USER_CURRENT);
        } catch (SecurityException e) {
            try {
                return Settings.System.getInt(cr, key, defaultValue);
            } catch (Throwable ignored) {
                return defaultValue;
            }
        } catch (Throwable ignored) {
            return defaultValue;
        }
    }

    public static boolean isLockscreenBlurEnabled() {
        return enableLockscreenBlur() && sIsBlurExpansionEnabledOnDevice;
    }

    public static boolean isLockscreenBlurForNotificationsEnabled() {
        return lockscreenBlurForNotifications()
                && sIsBlurExpansionEnabledOnDevice
                // TODO(b/556213857): we're disabling notification blur for dual shade
                // until we fix the bugs with mKeyguard state when that
                // flag is enabled
                && !dualShade();
    }
}
