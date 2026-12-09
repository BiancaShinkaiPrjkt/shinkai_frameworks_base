/*
 * SPDX-FileCopyrightText: 2026 Bianca Project
 * SPDX-License-Identifier: Apache-2.0
 */

package com.android.server.am;

import android.annotation.Nullable;
import android.content.ContentResolver;
import android.content.Context;
import android.database.ContentObserver;
import android.net.Uri;
import android.os.UserHandle;
import android.provider.Settings;

import com.android.internal.os.BackgroundThread;

import java.util.Collections;
import java.util.HashSet;
import java.util.Set;

/**
 * Per-app deny list for {@code android:useAppZygote} service forks (Dirty Sepolicy bypass).
 *
 * @hide
 */
public final class IsolationPolicyHelper {
    private static final class Config {
        final boolean enabled;
        final Set<String> deniedPackages;

        Config(boolean enabled, Set<String> deniedPackages) {
            this.enabled = enabled;
            this.deniedPackages = deniedPackages;
        }
    }

    private static volatile IsolationPolicyHelper sInstance;

    private final Context mContext;
    private volatile Config mConfig = new Config(false, Collections.emptySet());

    private IsolationPolicyHelper(Context context) {
        mContext = context.getApplicationContext();
        reload();
        ContentResolver cr = mContext.getContentResolver();
        ContentObserver observer = new ContentObserver(BackgroundThread.getHandler()) {
            @Override
            public void onChange(boolean selfChange, @Nullable Uri uri) {
                reload();
            }
        };
        cr.registerContentObserver(
                Settings.Secure.getUriFor(Settings.Secure.SPOOF_ISOLATION_POLICY_ENABLED),
                false, observer, UserHandle.USER_ALL);
        cr.registerContentObserver(
                Settings.Secure.getUriFor(Settings.Secure.SPOOF_ISOLATION_POLICY_PACKAGES),
                false, observer, UserHandle.USER_ALL);
    }

    public static IsolationPolicyHelper getInstance(Context context) {
        IsolationPolicyHelper instance = sInstance;
        if (instance == null) {
            synchronized (IsolationPolicyHelper.class) {
                instance = sInstance;
                if (instance == null) {
                    instance = new IsolationPolicyHelper(context);
                    sInstance = instance;
                }
            }
        }
        return instance;
    }

    private void reload() {
        ContentResolver cr = mContext.getContentResolver();
        boolean enabled = Settings.Secure.getIntForUser(
                cr, Settings.Secure.SPOOF_ISOLATION_POLICY_ENABLED, 0,
                UserHandle.USER_SYSTEM) != 0;
        String raw = Settings.Secure.getStringForUser(
                cr, Settings.Secure.SPOOF_ISOLATION_POLICY_PACKAGES,
                UserHandle.USER_SYSTEM);
        Set<String> pkgs;
        if (raw == null || raw.isEmpty()) {
            pkgs = Collections.emptySet();
        } else {
            Set<String> parsed = new HashSet<>();
            for (String part : raw.split("[,\r\n]+")) {
                String trimmed = part.trim();
                if (!trimmed.isEmpty()) {
                    parsed.add(trimmed);
                }
            }
            pkgs = Collections.unmodifiableSet(parsed);
        }
        mConfig = new Config(enabled, pkgs);
    }

    public boolean shouldBlockAppZygote(@Nullable String packageName) {
        Config cfg = mConfig;
        if (!cfg.enabled || packageName == null || packageName.isEmpty()) {
            return false;
        }
        if ("android".equals(packageName) || "com.android.systemui".equals(packageName)) {
            return false;
        }
        return cfg.deniedPackages.contains(packageName);
    }
}
