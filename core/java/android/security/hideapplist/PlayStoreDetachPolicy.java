/*
 * SPDX-FileCopyrightText: 2026 Bianca Project
 * SPDX-License-Identifier: Apache-2.0
 */

package android.security.hideapplist;

import android.annotation.Nullable;

import java.util.Collections;
import java.util.HashSet;
import java.util.Set;

/**
 * In-memory policy holder for detaching installed packages from Play Store
 * update checks without requiring Zygisk or root hooks.
 */
@android.annotation.Hide
public final class PlayStoreDetachPolicy {
    @android.annotation.Hide
    public static final String PLAY_STORE_PACKAGE = "com.android.vending";

    private static final class Snapshot {
        static final Snapshot EMPTY = new Snapshot(false, Collections.emptySet());

        final boolean enabled;
        final Set<String> packages;

        Snapshot(boolean enabled, Set<String> packages) {
            this.enabled = enabled;
            this.packages = packages;
        }
    }

    private static volatile Snapshot sSnapshot = Snapshot.EMPTY;

    private PlayStoreDetachPolicy() {}

    @android.annotation.Hide
    public static void update(boolean enabled, @Nullable String rawPackages) {
        if (!enabled || rawPackages == null || rawPackages.trim().isEmpty()) {
            sSnapshot = new Snapshot(enabled, Collections.emptySet());
            return;
        }
        final Set<String> parsed = new HashSet<>();
        for (String part : rawPackages.split("[,\\n\\r]+")) {
            final String pkg = part.trim();
            if (!pkg.isEmpty() && !PLAY_STORE_PACKAGE.equals(pkg)) {
                parsed.add(pkg);
            }
        }
        sSnapshot = new Snapshot(true, Collections.unmodifiableSet(parsed));
    }

    @android.annotation.Hide
    public static boolean isEnabled() {
        return sSnapshot.enabled;
    }

    @android.annotation.Hide
    public static boolean isPackageDetached(@Nullable String packageName) {
        final Snapshot snap = sSnapshot;
        if (!snap.enabled || packageName == null || packageName.isEmpty()
                || PLAY_STORE_PACKAGE.equals(packageName)) {
            return false;
        }
        return snap.packages.contains(packageName);
    }
}
