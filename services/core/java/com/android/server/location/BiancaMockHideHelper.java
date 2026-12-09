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
import android.os.Process;
import android.os.UserHandle;
import android.os.WorkSource;
import android.provider.Settings;

import com.android.internal.os.BackgroundThread;

import java.util.Collections;
import java.util.HashSet;
import java.util.Set;

/**
 * Strips mock location flags and OP_MOCK_LOCATION checks for configured target apps.
 *
 * @hide
 */
public final class BiancaMockHideHelper {
    public static final String KEY_ENABLED = "bianca_mock_hide_enabled";
    public static final String KEY_MODE = "bianca_mock_hide_mode";
    public static final String KEY_PACKAGES = "bianca_mock_hide_packages";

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

    private static volatile BiancaMockHideHelper sInstance;

    private final Context mContext;
    private volatile Config mConfig = new Config(false, false, Collections.emptySet());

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

    private void reload() {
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
