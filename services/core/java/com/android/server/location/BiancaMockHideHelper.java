/*
 * SPDX-FileCopyrightText: 2026 Bianca Project
 * SPDX-License-Identifier: Apache-2.0
 */

package com.android.server.location;

import android.annotation.Nullable;
import android.content.ContentResolver;
import android.content.Context;
import android.database.ContentObserver;
import android.location.Location;
import android.location.LocationResult;
import android.location.util.identity.CallerIdentity;
import android.net.Uri;
import android.os.Binder;
import android.os.Process;
import android.os.SystemClock;
import android.os.UserHandle;
import android.os.WorkSource;
import android.provider.Settings;

import com.android.internal.os.BackgroundThread;

import java.util.Collections;
import java.util.HashSet;
import java.util.Set;

/**
 * Strips mock location flags and OP_MOCK_LOCATION checks for configured target apps,
 * and bridges Settings.Secure mock location coordinates directly into system_server.
 */
public final class BiancaMockHideHelper {
    public static final String KEY_ENABLED = "bianca_mock_hide_enabled";
    public static final String KEY_MODE = "bianca_mock_hide_mode";
    public static final String KEY_PACKAGES = "bianca_mock_hide_packages";

    public static final String KEY_MOCK_ENABLED = "bianca_mock_location_enabled";
    public static final String KEY_MOCK_LAT = "bianca_mock_location_lat";
    public static final String KEY_MOCK_LON = "bianca_mock_location_lon";
    public static final String KEY_MOCK_ALT = "bianca_mock_location_alt";
    public static final String KEY_MOCK_ACC = "bianca_mock_location_acc";

    public interface NativeMockListener {
        void onNativeMockStateChanged(boolean active);
    }

    private static final class Config {
        final boolean enabled;
        final boolean hideAllApps;
        final Set<String> packages;

        Config(boolean enabled, boolean hideAllApps, Set<String> packages) {
            this.enabled = enabled;
            this.hideAllApps = hideAllApps;
            this.packages = packages;
        }
    }

    private static final class MockState {
        final boolean active;
        final double latitude;
        final double longitude;
        final double altitude;
        final float accuracy;

        MockState(boolean active, double latitude, double longitude, double altitude,
                float accuracy) {
            this.active = active;
            this.latitude = latitude;
            this.longitude = longitude;
            this.altitude = altitude;
            this.accuracy = accuracy;
        }
    }

    private static volatile BiancaMockHideHelper sInstance;

    private final Context mContext;
    private volatile Config mConfig = new Config(false, false, Collections.emptySet());
    private volatile MockState mMockState = new MockState(false, 0.0, 0.0, 0.0, 5.0f);
    private volatile NativeMockListener mNativeMockListener;

    private BiancaMockHideHelper(Context context) {
        mContext = context.getApplicationContext();
        reload();
        ContentResolver cr = mContext.getContentResolver();
        ContentObserver observer = new ContentObserver(BackgroundThread.getHandler()) {
            @Override
            public void onChange(boolean selfChange, @Nullable Uri uri) {
                reload();
            }
        };
        cr.registerContentObserver(Settings.Global.getUriFor(KEY_ENABLED), false, observer);
        cr.registerContentObserver(Settings.Global.getUriFor(KEY_MODE), false, observer);
        cr.registerContentObserver(Settings.Global.getUriFor(KEY_PACKAGES), false, observer);
        cr.registerContentObserver(Settings.Secure.getUriFor(KEY_MOCK_ENABLED), false, observer,
                UserHandle.USER_ALL);
        cr.registerContentObserver(Settings.Secure.getUriFor(KEY_MOCK_LAT), false, observer,
                UserHandle.USER_ALL);
        cr.registerContentObserver(Settings.Secure.getUriFor(KEY_MOCK_LON), false, observer,
                UserHandle.USER_ALL);
        cr.registerContentObserver(Settings.Secure.getUriFor(KEY_MOCK_ALT), false, observer,
                UserHandle.USER_ALL);
        cr.registerContentObserver(Settings.Secure.getUriFor(KEY_MOCK_ACC), false, observer,
                UserHandle.USER_ALL);
    }

    public static BiancaMockHideHelper getInstance(Context context) {
        BiancaMockHideHelper instance = sInstance;
        if (instance == null) {
            synchronized (BiancaMockHideHelper.class) {
                instance = sInstance;
                if (instance == null) {
                    instance = new BiancaMockHideHelper(context);
                    sInstance = instance;
                }
            }
        }
        return instance;
    }

    public void setNativeMockListener(@Nullable NativeMockListener listener) {
        mNativeMockListener = listener;
        if (listener != null) {
            final boolean active = mMockState.active;
            BackgroundThread.getHandler().post(() -> listener.onNativeMockStateChanged(active));
        }
    }

    public boolean isNativeMockActive() {
        return mMockState.active;
    }

    @Nullable
    public Location buildMockLocation(String provider) {
        final MockState state = mMockState;
        if (!state.active) {
            return null;
        }
        Location loc = new Location(provider);
        loc.setLatitude(state.latitude);
        loc.setLongitude(state.longitude);
        loc.setAltitude(state.altitude);
        loc.setAccuracy(state.accuracy);
        loc.setSpeed(0.0f);
        loc.setBearing(0.0f);
        loc.setTime(System.currentTimeMillis());
        loc.setElapsedRealtimeNanos(SystemClock.elapsedRealtimeNanos());
        loc.setMock(true);
        return loc;
    }

    private static double parseDoubleOrNaN(@Nullable String raw) {
        if (raw == null || raw.isEmpty()) {
            return Double.NaN;
        }
        try {
            return Double.parseDouble(raw.trim());
        } catch (NumberFormatException e) {
            return Double.NaN;
        }
    }

    private void reload() {
        final long token = Binder.clearCallingIdentity();
        try {
            ContentResolver cr = mContext.getContentResolver();
            boolean enabled = Settings.Global.getInt(cr, KEY_ENABLED, 0) == 1;
            boolean hideAll = Settings.Global.getInt(cr, KEY_MODE, 0) == 1;
            String raw = Settings.Global.getString(cr, KEY_PACKAGES);
            Set<String> pkgs;
            if (raw == null || raw.isEmpty()) {
                pkgs = Collections.emptySet();
            } else {
                Set<String> parsed = new HashSet<>();
                for (String part : raw.split(",")) {
                    String trimmed = part.trim();
                    if (!trimmed.isEmpty()) {
                        parsed.add(trimmed);
                    }
                }
                pkgs = Collections.unmodifiableSet(parsed);
            }
            mConfig = new Config(enabled, hideAll, pkgs);

            boolean mockEnabled = Settings.Secure.getIntForUser(
                    cr, KEY_MOCK_ENABLED, 0, UserHandle.USER_CURRENT) == 1;
            double lat = parseDoubleOrNaN(Settings.Secure.getStringForUser(
                    cr, KEY_MOCK_LAT, UserHandle.USER_CURRENT));
            double lon = parseDoubleOrNaN(Settings.Secure.getStringForUser(
                    cr, KEY_MOCK_LON, UserHandle.USER_CURRENT));
            double alt = parseDoubleOrNaN(Settings.Secure.getStringForUser(
                    cr, KEY_MOCK_ALT, UserHandle.USER_CURRENT));
            double acc = parseDoubleOrNaN(Settings.Secure.getStringForUser(
                    cr, KEY_MOCK_ACC, UserHandle.USER_CURRENT));

            boolean validCoords = !Double.isNaN(lat) && !Double.isNaN(lon)
                    && Double.isFinite(lat) && Double.isFinite(lon)
                    && lat >= -90.0 && lat <= 90.0 && lon >= -180.0 && lon <= 180.0;
            double safeAlt = Double.isFinite(alt) ? alt : 0.0;
            float safeAcc = (Double.isFinite(acc) && acc > 0.0) ? (float) acc : 5.0f;
            boolean active = mockEnabled && validCoords;

            mMockState = new MockState(active,
                    validCoords ? lat : 0.0,
                    validCoords ? lon : 0.0,
                    safeAlt,
                    safeAcc);

            NativeMockListener listener = mNativeMockListener;
            if (listener != null) {
                listener.onNativeMockStateChanged(active);
            }
        } finally {
            Binder.restoreCallingIdentity(token);
        }
    }

    public boolean shouldHideMock(
            @Nullable CallerIdentity identity,
            @Nullable WorkSource workSource) {
        Config cfg = mConfig;
        if (!cfg.enabled || identity == null) {
            return false;
        }
        if (UserHandle.getAppId(identity.getUid()) < Process.FIRST_APPLICATION_UID) {
            return false;
        }
        if (cfg.hideAllApps) {
            return true;
        }
        if (cfg.packages.isEmpty()) {
            return false;
        }
        if (cfg.packages.contains(identity.getPackageName())) {
            return true;
        }
        if (workSource != null) {
            int size = workSource.size();
            for (int i = 0; i < size; i++) {
                String wsPkg = workSource.getPackageName(i);
                if (wsPkg != null && cfg.packages.contains(wsPkg)) {
                    return true;
                }
            }
        }
        return false;
    }

    public static boolean shouldHideMockAppOp(int callingUid, @Nullable Context context) {
        BiancaMockHideHelper helper = sInstance;
        if (helper == null && context != null) {
            helper = getInstance(context);
        }
        if (helper == null) {
            return false;
        }
        Config cfg = helper.mConfig;
        if (!cfg.enabled || UserHandle.getAppId(callingUid) < Process.FIRST_APPLICATION_UID) {
            return false;
        }
        if (cfg.hideAllApps) {
            return true;
        }
        if (cfg.packages.isEmpty() || context == null) {
            return false;
        }
        String[] pkgs = context.getPackageManager().getPackagesForUid(callingUid);
        if (pkgs == null) {
            return false;
        }
        for (String pkg : pkgs) {
            if (cfg.packages.contains(pkg)) {
                return true;
            }
        }
        return false;
    }

    @Nullable
    public static Location sanitizeLocation(@Nullable Location location) {
        if (location == null || !location.isMock()) {
            return location;
        }
        Location copy = new Location(location);
        copy.setMock(false);
        return copy;
    }

    @Nullable
    public static LocationResult sanitizeLocationResult(@Nullable LocationResult result) {
        if (result == null) {
            return null;
        }
        boolean hasMock = false;
        for (Location loc : result.asList()) {
            if (loc != null && loc.isMock()) {
                hasMock = true;
                break;
            }
        }
        if (!hasMock) {
            return result;
        }
        LocationResult copy = result.deepCopy();
        for (Location loc : copy.asList()) {
            if (loc != null && loc.isMock()) {
                loc.setMock(false);
            }
        }
        return copy;
    }
}
