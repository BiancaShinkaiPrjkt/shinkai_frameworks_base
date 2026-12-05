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

package android.security.hideapplist;

import android.annotation.Nullable;
import android.util.Log;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicLong;

/**
 * In-memory, lock-free policy store for per-app package visibility hiding,
 * HMA-OSS v95 schema compatibility, and environment isolation.
 *
 * @hide
 */
public final class HideAppListPolicy {
    private static final String TAG = "HideAppListPolicy";

    /** @hide */
    public static final int SCHEMA_VERSION = 95;

    /** @hide */
    public static final String PRESET_ID_ROOT = "root_apps";
    /** @hide */
    public static final String PRESET_ID_XPOSED = "xposed";
    /** @hide */
    public static final String PRESET_ID_DETECTORS = "detector_apps";
    /** @hide */
    public static final String PRESET_ID_SHIZUKU = "shizuku_dhizuku";
    /** @hide */
    public static final String PRESET_ID_SUSPICIOUS = "sus_apps";
    /** @hide */
    public static final String PRESET_ID_CUSTOM_ROM = "custom_rom";
    /** @hide */
    public static final String PRESET_ID_ACCESSIBILITY = "accessibility_apps";

    private static final Set<String> CORE_IMMUTABLE_SYSTEM_PACKAGES = Set.of(
            "android",
            "com.android.systemui"
    );

    private static final Set<String> DEV_SETTINGS_KEYS = Set.of(
            "development_settings_enabled",
            "adb_enabled",
            "adb_wifi_enabled"
    );

    private static final Set<String> DEV_SETTINGS_EXEMPT_PACKAGES = Set.of(
            "moe.shizuku.privileged.api",
            "rikka.sui",
            "com.termux",
            "com.termux.api",
            "com.android.shell"
    );

    /** @hide */
    public static final Set<String> PRESET_ROOT_APPS = Set.of(
            "com.topjohnwu.magisk",
            "io.github.vvb2060.magisk",
            "io.github.vvb2060.magisk.lite",
            "io.github.huskydg.magisk",
            "me.weishu.kernelsu",
            "com.rifsxd.ksunext",
            "com.resukisu.resukisu",
            "com.sukisu.ultra",
            "me.bmax.apatch",
            "io.github.a13e300.ksuwebui",
            "com.dergoogler.mmrl",
            "com.fox2code.mmm",
            "eu.chainfire.supersu",
            "com.koushikdutta.superuser",
            "me.phh.superuser"
    );

    /** @hide */
    public static final Set<String> PRESET_XPOSED_APPS = Set.of(
            "org.lsposed.manager",
            "io.github.lsposed.manager",
            "org.meowcat.edxposed.manager",
            "de.robv.android.xposed.installer",
            "io.github.muntashirakon.AppManager",
            "io.github.muntashirakon.AppManager.debug",
            "com.tsng.hidemyapplist",
            "org.frknkrc44.hma_oss",
            "com.google.android.hmal",
            "org.lsposed.corepatch",
            "io.github.lsposed.disableflagsecure",
            "io.github.chsbuffer.revancedxposed"
    );

    /** @hide */
    public static final Set<String> PRESET_DETECTOR_APPS = Set.of(
            "io.github.vvb2060.keyattestation",
            "io.github.vvb2060.mahoshojo",
            "io.github.momo.detector",
            "com.zhenxi.hunter",
            "com.byxiaorun.detector",
            "com.reveny.nativecheck",
            "icu.nullptr.nativetest",
            "icu.nullptr.applistdetector",
            "io.github.rabehx.securify",
            "io.github.huskydg.memorydetector",
            "org.akanework.checker",
            "gr.nikolasspyr.integritycheck",
            "com.kimchangyoun.rootbeerFresh.sample",
            "com.joeykrim.rootcheck",
            "luna.safe.luna",
            "rikka.appops"
    );

    /** @hide */
    public static final Set<String> PRESET_SHIZUKU_APPS = Set.of(
            "moe.shizuku.privileged.api",
            "rikka.sui",
            "com.rosan.dhizuku"
    );

    /** @hide */
    public static final Set<String> PRESET_SUSPICIOUS_APPS = Set.of(
            "com.speedsoftware.rootexplorer",
            "me.zhanghai.android.files",
            "bin.mt.plus",
            "bin.mt.termex",
            "com.termux",
            "com.termux.api",
            "ru.zdevs.zarchiver",
            "com.gmail.heagoo.apkeditor.pro",
            "ru.maximoff.apktool",
            "com.abdurazaaqmohammed.AntiSplit",
            "me.piebridge.brevent",
            "org.swiftapps.swiftbackup",
            "com.valhalla.thor",
            "com.dp.logcatapp",
            "com.reveny.vbmetafix.service"
    );

    /** @hide */
    public static final Set<String> PRESET_CUSTOM_ROM_APPS = Set.of(
            "io.chaldeaprjkt.gamespace",
            "powersaver.pro",
            "com.bianca.updater",
            "org.bianca.settings",
            "com.shinkai.updater",
            "org.lineageos.aperture",
            "org.lineageos.profiles",
            "org.lineageos.settings.device"
    );

    /** @hide */
    public static final Set<String> PRESET_ACCESSIBILITY_APPS = Set.of(
            "com.parallelc.micts",
            "io.github.auag0.imnotadeveloper"
    );

    /** @hide */
    public static final Set<String> MEOW_TARGET_APPS = Set.of(
            "com.bca",
            "com.bcadigital.blu",
            "id.co.bri.brimo",
            "id.bmri.livin",
            "src.com.bni",
            "id.bni.wondr",
            "com.bsm.activity2",
            "id.dana",
            "ovo.id",
            "com.gojek.gopay",
            "id.co.bankbkemobile.digitalbank",
            "com.jago.digitalBanking",
            "com.affin.mobilebanking",
            "com.cimb.cimbocto",
            "com.maybank2u.life",
            "com.bankislam.bimbmobile",
            "com.ambank.ambankonline",
            "com.bpi.ng.app",
            "com.binance.dev",
            "com.revolut.revolut",
            "com.paypal.android.p2pmobile",
            "icu.nullptr.applistdetector",
            "com.reveny.nativecheck",
            "icu.nullptr.nativetest",
            "io.github.vvb2060.keyattestation",
            "io.github.vvb2060.mahoshojo",
            "com.byxiaorun.detector",
            "com.zhenxi.hunter",
            "io.github.rabehx.securify",
            "gr.nikolasspyr.integritycheck"
    );

    private static final Set<String> MEOW_WHITELIST_BASE_APPS = Set.of(
            "android",
            "com.android.systemui",
            "com.android.settings",
            "com.android.vending",
            "com.google.android.gms",
            "com.google.android.gsf",
            "com.google.android.webview",
            "com.google.android.inputmethod.latin",
            "com.android.chrome"
    );

    /** @hide */
    public static Set<String> getPresetPackages(@Nullable String presetId) {
        if (presetId == null) {
            return Collections.emptySet();
        }
        switch (presetId) {
            case PRESET_ID_ROOT:
                return PRESET_ROOT_APPS;
            case PRESET_ID_XPOSED:
                return PRESET_XPOSED_APPS;
            case PRESET_ID_DETECTORS:
                return PRESET_DETECTOR_APPS;
            case PRESET_ID_SHIZUKU:
                return PRESET_SHIZUKU_APPS;
            case PRESET_ID_SUSPICIOUS:
                return PRESET_SUSPICIOUS_APPS;
            case PRESET_ID_CUSTOM_ROM:
                return PRESET_CUSTOM_ROM_APPS;
            case PRESET_ID_ACCESSIBILITY:
                return PRESET_ACCESSIBILITY_APPS;
            default:
                return Collections.emptySet();
        }
    }

    /** @hide */
    public static final class Template {
        /** @hide */
        public final String name;
        /** @hide */
        public final boolean whitelist;
        /** @hide */
        public final Set<String> apps;

        /** @hide */
        public Template(String name, boolean whitelist, Set<String> apps) {
            this.name = name;
            this.whitelist = whitelist;
            this.apps = apps == null
                    ? Collections.emptySet()
                    : Collections.unmodifiableSet(new HashSet<>(apps));
        }
    }

    /** @hide */
    public static final class AppRule {
        /** @hide */
        public final boolean enabled;
        /** @hide */
        public final boolean whitelist;
        /** @hide */
        public final boolean excludeSystemApps;
        /** @hide */
        public final boolean enforceDataIsolation;
        /** @hide */
        public final boolean excludeVoldIsolation;
        /** @hide */
        public final boolean invertActivityLaunchProtection;
        /** @hide */
        public final boolean hideInstallationSource;
        /** @hide */
        public final boolean hideSystemInstallationSource;
        /** @hide */
        public final boolean excludeTargetInstallationSource;
        /** @hide */
        public final boolean hideDevSettings;
        /** @hide */
        public final boolean hideAccessibility;
        /** @hide */
        public final boolean hideIme;
        /** @hide */
        public final Set<String> templates;
        /** @hide */
        public final Set<String> applyPresets;
        /** @hide */
        public final Set<String> extraApps;
        /** @hide */
        public final Set<String> extraOppositeApps;
        /** @hide */
        public final Set<String> resolvedApps;

        /** @hide */
        public AppRule(
                boolean enabled,
                boolean whitelist,
                boolean excludeSystemApps,
                boolean enforceDataIsolation,
                boolean hideDevSettings,
                boolean hideAccessibility,
                boolean hideIme,
                Set<String> templates,
                Set<String> extraApps,
                Set<String> resolvedApps) {
            this(enabled, whitelist, excludeSystemApps, enforceDataIsolation,
                    false, false, false, false, false,
                    hideDevSettings, hideAccessibility, hideIme,
                    templates, Collections.emptySet(), extraApps, Collections.emptySet(),
                    resolvedApps);
        }

        /** @hide */
        public AppRule(
                boolean enabled,
                boolean whitelist,
                boolean excludeSystemApps,
                boolean enforceDataIsolation,
                boolean excludeVoldIsolation,
                boolean invertActivityLaunchProtection,
                boolean hideInstallationSource,
                boolean hideSystemInstallationSource,
                boolean excludeTargetInstallationSource,
                boolean hideDevSettings,
                boolean hideAccessibility,
                boolean hideIme,
                Set<String> templates,
                Set<String> applyPresets,
                Set<String> extraApps,
                Set<String> extraOppositeApps,
                Set<String> resolvedApps) {
            this.enabled = enabled;
            this.whitelist = whitelist;
            this.excludeSystemApps = excludeSystemApps;
            this.enforceDataIsolation = enforceDataIsolation;
            this.excludeVoldIsolation = excludeVoldIsolation;
            this.invertActivityLaunchProtection = invertActivityLaunchProtection;
            this.hideInstallationSource = hideInstallationSource;
            this.hideSystemInstallationSource = hideSystemInstallationSource;
            this.excludeTargetInstallationSource = excludeTargetInstallationSource;
            this.hideDevSettings = hideDevSettings;
            this.hideAccessibility = hideAccessibility;
            this.hideIme = hideIme;
            this.templates = immutableSet(templates);
            this.applyPresets = immutableSet(applyPresets);
            this.extraApps = immutableSet(extraApps);
            this.extraOppositeApps = immutableSet(extraOppositeApps);
            this.resolvedApps = immutableSet(resolvedApps);
        }

        /** @hide */
        public AppRule withEnabled(boolean nextEnabled) {
            return new AppRule(
                    nextEnabled, whitelist, excludeSystemApps, enforceDataIsolation,
                    excludeVoldIsolation, invertActivityLaunchProtection,
                    hideInstallationSource, hideSystemInstallationSource,
                    excludeTargetInstallationSource, hideDevSettings, hideAccessibility,
                    hideIme, templates, applyPresets, extraApps, extraOppositeApps,
                    resolvedApps);
        }

        private static Set<String> immutableSet(@Nullable Set<String> src) {
            return src == null || src.isEmpty()
                    ? Collections.emptySet()
                    : Collections.unmodifiableSet(new HashSet<>(src));
        }
    }

    /** @hide */
    public static final class Snapshot {
        /** @hide */
        public static final Snapshot EMPTY = new Snapshot(
                false, SCHEMA_VERSION, true, false, false, false, true,
                null, Collections.emptyMap(), Collections.emptyMap());

        /** @hide */
        public final boolean enabled;
        /** @hide */
        public final int configVersion;
        /** @hide */
        public final boolean forceMountData;
        /** @hide */
        public final boolean disableActivityLaunchProtection;
        /** @hide */
        public final boolean altAppDataIsolation;
        /** @hide */
        public final boolean altVoldAppDataIsolation;
        /** @hide */
        public final boolean skipSystemAppDataIsolation;
        /** @hide */
        public final @Nullable AppRule defaultConfig;
        /** @hide */
        public final Map<String, Template> templates;
        /** @hide */
        public final Map<String, AppRule> apps;

        /** @hide */
        public Snapshot(
                boolean enabled,
                Map<String, Template> templates,
                Map<String, AppRule> apps) {
            this(enabled, SCHEMA_VERSION, true, false, false, false, true, null, templates, apps);
        }

        /** @hide */
        public Snapshot(
                boolean enabled,
                int configVersion,
                boolean forceMountData,
                boolean disableActivityLaunchProtection,
                boolean altAppDataIsolation,
                boolean altVoldAppDataIsolation,
                boolean skipSystemAppDataIsolation,
                @Nullable AppRule defaultConfig,
                Map<String, Template> templates,
                Map<String, AppRule> apps) {
            this.enabled = enabled;
            this.configVersion = configVersion > 0 ? configVersion : SCHEMA_VERSION;
            this.forceMountData = forceMountData;
            this.disableActivityLaunchProtection = disableActivityLaunchProtection;
            this.altAppDataIsolation = altAppDataIsolation;
            this.altVoldAppDataIsolation = altVoldAppDataIsolation;
            this.skipSystemAppDataIsolation = skipSystemAppDataIsolation;
            this.defaultConfig = defaultConfig;
            this.templates = templates == null
                    ? Collections.emptyMap()
                    : Collections.unmodifiableMap(new HashMap<>(templates));
            this.apps = apps == null
                    ? Collections.emptyMap()
                    : Collections.unmodifiableMap(new HashMap<>(apps));
        }
    }

    private static volatile Snapshot sSnapshot = Snapshot.EMPTY;
    private static final AtomicLong sBlockedCount = new AtomicLong(0L);
    private static volatile @Nullable Runnable sBlockedCountListener;

    private HideAppListPolicy() {}

    /** @hide */
    public static void update(boolean enabled, @Nullable String json) {
        sSnapshot = parse(enabled, json);
    }

    /** @hide */
    public static Snapshot getSnapshot() {
        return sSnapshot;
    }

    /** @hide */
    public static boolean isEnabled() {
        return sSnapshot.enabled;
    }

    /** @hide */
    public static long getBlockedCount() {
        return sBlockedCount.get();
    }

    /** @hide */
    public static void setBlockedCount(long count) {
        sBlockedCount.set(Math.max(0L, count));
    }

    /** @hide */
    public static void setBlockedCountListener(@Nullable Runnable listener) {
        sBlockedCountListener = listener;
    }

    private static void recordBlocked() {
        sBlockedCount.incrementAndGet();
        final Runnable listener = sBlockedCountListener;
        if (listener != null) {
            listener.run();
        }
    }

    /** @hide */
    public static boolean shouldHidePackage(
            @Nullable String callerPkg,
            @Nullable String targetPkg,
            boolean targetIsSystem) {
        final Snapshot snap = sSnapshot;
        if (!snap.enabled || callerPkg == null || targetPkg == null) {
            return false;
        }
        if (callerPkg.equals(targetPkg) || CORE_IMMUTABLE_SYSTEM_PACKAGES.contains(targetPkg)) {
            return false;
        }
        final AppRule rule = snap.apps.get(callerPkg);
        if (rule == null || !rule.enabled) {
            return false;
        }
        final boolean hidden = evaluateRuleHidesTarget(rule, targetPkg, targetIsSystem);
        if (hidden) {
            recordBlocked();
        }
        return hidden;
    }

    /** @hide */
    public static boolean shouldHideActivityLaunch(
            @Nullable String callerPkg,
            @Nullable String targetPkg,
            boolean targetIsSystem) {
        final Snapshot snap = sSnapshot;
        if (!snap.enabled || callerPkg == null || targetPkg == null) {
            return false;
        }
        if (callerPkg.equals(targetPkg) || CORE_IMMUTABLE_SYSTEM_PACKAGES.contains(targetPkg)) {
            return false;
        }
        final AppRule rule = snap.apps.get(callerPkg);
        if (rule == null || !rule.enabled) {
            return false;
        }
        final boolean launchProtectionActive = rule.invertActivityLaunchProtection
                ? snap.disableActivityLaunchProtection
                : !snap.disableActivityLaunchProtection;
        if (!launchProtectionActive) {
            return false;
        }
        final boolean hidden = evaluateRuleHidesTarget(rule, targetPkg, targetIsSystem);
        if (hidden) {
            recordBlocked();
        }
        return hidden;
    }

    private static boolean evaluateRuleHidesTarget(
            AppRule rule, String targetPkg, boolean targetIsSystem) {
        if (!rule.whitelist) {
            if (rule.extraOppositeApps.contains(targetPkg)) {
                return false;
            }
            return rule.resolvedApps.contains(targetPkg);
        }
        if (rule.extraOppositeApps.contains(targetPkg)) {
            return true;
        }
        if (rule.excludeSystemApps && targetIsSystem) {
            return false;
        }
        return !rule.resolvedApps.contains(targetPkg);
    }

    /** @hide */
    public static boolean shouldHideInstallSource(
            @Nullable String callerPkg,
            @Nullable String targetPkg,
            boolean targetIsSystem) {
        final Snapshot snap = sSnapshot;
        if (!snap.enabled || callerPkg == null || targetPkg == null) {
            return false;
        }
        final AppRule rule = snap.apps.get(callerPkg);
        if (rule == null || !rule.enabled) {
            return false;
        }
        if (rule.excludeTargetInstallationSource && callerPkg.equals(targetPkg)) {
            return false;
        }
        return targetIsSystem ? rule.hideSystemInstallationSource : rule.hideInstallationSource;
    }

    /** @hide */
    public static boolean isDataIsolationEnabled(@Nullable String pkg) {
        final AppRule rule = getActiveRule(pkg);
        return rule != null && rule.enforceDataIsolation;
    }

    /** @hide */
    public static boolean isForceMountDataEnabled() {
        final Snapshot snap = sSnapshot;
        return snap.enabled && snap.forceMountData;
    }

    /** @hide */
    public static boolean shouldForceMountDataForApp(
            @Nullable String pkg, int targetSdkVersion, boolean isSystemApp) {
        final Snapshot snap = sSnapshot;
        if (!snap.enabled || !snap.forceMountData || isSystemApp || targetSdkVersion >= 30) {
            return false;
        }
        return getActiveRule(pkg) != null;
    }

    /** @hide */
    public static boolean isAltAppDataIsolationEnabled() {
        final Snapshot snap = sSnapshot;
        return snap.enabled && snap.altAppDataIsolation;
    }

    /** @hide */
    public static boolean isAltVoldAppDataIsolationEnabled() {
        final Snapshot snap = sSnapshot;
        return snap.enabled && snap.altVoldAppDataIsolation;
    }

    /** @hide */
    public static boolean isSkipSystemAppDataIsolationEnabled() {
        return sSnapshot.skipSystemAppDataIsolation;
    }

    /** @hide */
    public static boolean isVoldIsolationExcluded(@Nullable String pkg) {
        final AppRule rule = getActiveRule(pkg);
        return rule != null && rule.excludeVoldIsolation;
    }

    /** @hide */
    public static boolean shouldApplyDefaultConfigForNewApp(@Nullable String pkg) {
        final Snapshot snap = sSnapshot;
        if (!snap.enabled || snap.defaultConfig == null || pkg == null) {
            return false;
        }
        if (CORE_IMMUTABLE_SYSTEM_PACKAGES.contains(pkg) || "com.android.settings".equals(pkg)) {
            return false;
        }
        return !snap.apps.containsKey(pkg);
    }

    /** @hide */
    public static Snapshot withAppRule(Snapshot snap, String pkg, AppRule rule) {
        final Map<String, AppRule> updatedApps = new HashMap<>(snap.apps);
        final AppRule resolved = resolveRule(rule, snap.templates);
        updatedApps.put(pkg, resolved);
        return new Snapshot(
                snap.enabled,
                snap.configVersion,
                snap.forceMountData,
                snap.disableActivityLaunchProtection,
                snap.altAppDataIsolation,
                snap.altVoldAppDataIsolation,
                snap.skipSystemAppDataIsolation,
                snap.defaultConfig,
                snap.templates,
                updatedApps);
    }

    /** @hide */
    public static boolean shouldHideDevSettings(@Nullable String pkg) {
        final AppRule rule = getActiveRule(pkg);
        return rule != null && rule.hideDevSettings;
    }

    /** @hide */
    public static boolean shouldHideAccessibility(@Nullable String pkg) {
        final AppRule rule = getActiveRule(pkg);
        return rule != null && rule.hideAccessibility;
    }

    /** @hide */
    public static boolean shouldHideIme(@Nullable String pkg) {
        final AppRule rule = getActiveRule(pkg);
        return rule != null && rule.hideIme;
    }

    /** @hide */
    @Nullable
    public static String getSpoofedSetting(@Nullable String callerPkg, @Nullable String name) {
        if (callerPkg == null || name == null) {
            return null;
        }
        final AppRule rule = getActiveRule(callerPkg);
        if (rule == null) {
            return null;
        }
        if (rule.hideDevSettings
                && DEV_SETTINGS_KEYS.contains(name)
                && !DEV_SETTINGS_EXEMPT_PACKAGES.contains(callerPkg)) {
            return "0";
        }
        if (rule.hideAccessibility) {
            if ("accessibility_enabled".equals(name)) {
                return "0";
            }
            if ("enabled_accessibility_services".equals(name)) {
                return "";
            }
        }
        return null;
    }

    /** @hide */
    public static boolean isDevSettingsKey(@Nullable String name) {
        return name != null && DEV_SETTINGS_KEYS.contains(name);
    }

    /** @hide */
    public static boolean isDevSettingsExemptPackage(@Nullable String pkg) {
        return pkg != null && DEV_SETTINGS_EXEMPT_PACKAGES.contains(pkg);
    }

    @Nullable
    private static AppRule getActiveRule(@Nullable String callerPkg) {
        final Snapshot snap = sSnapshot;
        if (!snap.enabled || callerPkg == null) {
            return null;
        }
        final AppRule rule = snap.apps.get(callerPkg);
        return rule != null && rule.enabled ? rule : null;
    }

    /** @hide */
    public static Snapshot createMeowV10Preset(
            boolean enabled, @Nullable Set<String> installedPackages) {
        final Set<String> meowBlacklist = new HashSet<>();
        meowBlacklist.addAll(PRESET_ROOT_APPS);
        meowBlacklist.addAll(PRESET_XPOSED_APPS);
        meowBlacklist.addAll(PRESET_DETECTOR_APPS);
        meowBlacklist.addAll(PRESET_SHIZUKU_APPS);
        meowBlacklist.addAll(PRESET_SUSPICIOUS_APPS);
        meowBlacklist.addAll(PRESET_CUSTOM_ROM_APPS);
        meowBlacklist.addAll(PRESET_ACCESSIBILITY_APPS);

        final Map<String, Template> templates = new LinkedHashMap<>();
        templates.put("Meow Blacklist v10", new Template("Meow Blacklist v10", false, meowBlacklist));
        templates.put("Meow Whitelist v10",
                new Template("Meow Whitelist v10", true, MEOW_WHITELIST_BASE_APPS));

        final Set<String> defaultTpls = Set.of("Meow Blacklist v10");
        final Set<String> defaultPresets = Set.of(
                PRESET_ID_ROOT,
                PRESET_ID_XPOSED,
                PRESET_ID_DETECTORS,
                PRESET_ID_SHIZUKU,
                PRESET_ID_SUSPICIOUS,
                PRESET_ID_CUSTOM_ROM,
                PRESET_ID_ACCESSIBILITY);

        final AppRule defaultRule = resolveRule(new AppRule(
                true, false, true, false, false, false,
                true, true, false,
                true, true, true,
                defaultTpls, defaultPresets,
                Collections.emptySet(), Collections.emptySet(), Collections.emptySet()),
                templates);

        final Map<String, AppRule> scoped = new LinkedHashMap<>();
        final Set<String> targets = new HashSet<>();
        if (installedPackages != null && !installedPackages.isEmpty()) {
            for (String pkg : MEOW_TARGET_APPS) {
                if (installedPackages.contains(pkg)) {
                    targets.add(pkg);
                }
            }
        }
        if (targets.isEmpty()) {
            targets.addAll(MEOW_TARGET_APPS);
        }
        for (String pkg : targets) {
            scoped.put(pkg, defaultRule);
        }

        return new Snapshot(
                enabled,
                SCHEMA_VERSION,
                true,
                false,
                false,
                false,
                true,
                defaultRule,
                templates,
                scoped);
    }

    /** @hide */
    public static AppRule resolveRule(AppRule rule, Map<String, Template> templates) {
        final Set<String> resolved = new HashSet<>(rule.extraApps);
        for (String tplName : rule.templates) {
            final Template tpl = templates.get(tplName);
            if (tpl != null) {
                resolved.addAll(tpl.apps);
            }
        }
        for (String presetId : rule.applyPresets) {
            resolved.addAll(getPresetPackages(presetId));
        }
        return new AppRule(
                rule.enabled,
                rule.whitelist,
                rule.excludeSystemApps,
                rule.enforceDataIsolation,
                rule.excludeVoldIsolation,
                rule.invertActivityLaunchProtection,
                rule.hideInstallationSource,
                rule.hideSystemInstallationSource,
                rule.excludeTargetInstallationSource,
                rule.hideDevSettings,
                rule.hideAccessibility,
                rule.hideIme,
                rule.templates,
                rule.applyPresets,
                rule.extraApps,
                rule.extraOppositeApps,
                resolved);
    }

    /** @hide */
    public static Snapshot parse(boolean enabled, @Nullable String json) {
        if (json == null || json.trim().isEmpty()) {
            return new Snapshot(
                    enabled, SCHEMA_VERSION, true, false, false, false, true,
                    null, Collections.emptyMap(), Collections.emptyMap());
        }
        try {
            final JSONObject root = new JSONObject(json);
            final int configVersion = root.optInt("configVersion", SCHEMA_VERSION);
            final boolean forceMountData = root.optBoolean("forceMountData", true);
            final boolean disableLaunchProt = root.optBoolean(
                    "disableActivityLaunchProtection", false);
            final boolean altAppDataIso = root.optBoolean("altAppDataIsolation", false);
            final boolean altVoldIso = root.optBoolean("altVoldAppDataIsolation", false);
            final boolean skipSysVoldIso = root.optBoolean("skipSystemAppDataIsolation", true);

            final Map<String, Template> templates = parseTemplates(root.optJSONObject("templates"));
            final JSONObject defaultObj = root.optJSONObject("defaultConfig");
            final AppRule defaultConfig = defaultObj != null
                    ? parseAppRule(defaultObj, templates) : null;

            JSONObject appsObj = root.optJSONObject("scope");
            if (appsObj == null) {
                appsObj = root.optJSONObject("apps");
            }
            final Map<String, AppRule> apps = parseApps(appsObj, templates);

            return new Snapshot(
                    enabled,
                    configVersion,
                    forceMountData,
                    disableLaunchProt,
                    altAppDataIso,
                    altVoldIso,
                    skipSysVoldIso,
                    defaultConfig,
                    templates,
                    apps);
        } catch (JSONException e) {
            Log.w(TAG, "Failed to parse Hide My Applist config JSON", e);
            return new Snapshot(
                    enabled, SCHEMA_VERSION, true, false, false, false, true,
                    null, Collections.emptyMap(), Collections.emptyMap());
        }
    }

    private static Map<String, Template> parseTemplates(@Nullable JSONObject templatesObj) {
        if (templatesObj == null) {
            return Collections.emptyMap();
        }
        final Map<String, Template> templates = new HashMap<>();
        final Iterator<String> keys = templatesObj.keys();
        while (keys.hasNext()) {
            final String name = keys.next();
            final JSONObject obj = templatesObj.optJSONObject(name);
            if (obj == null) {
                continue;
            }
            final boolean whitelist = obj.has("isWhitelist")
                    ? obj.optBoolean("isWhitelist", false)
                    : obj.optBoolean("whitelist", false);
            JSONArray appsArr = obj.optJSONArray("appList");
            if (appsArr == null) {
                appsArr = obj.optJSONArray("apps");
            }
            templates.put(name, new Template(name, whitelist, readStringSet(appsArr)));
        }
        return templates;
    }

    private static Map<String, AppRule> parseApps(
            @Nullable JSONObject appsObj, Map<String, Template> templates) {
        if (appsObj == null) {
            return Collections.emptyMap();
        }
        final Map<String, AppRule> apps = new HashMap<>();
        final Iterator<String> keys = appsObj.keys();
        while (keys.hasNext()) {
            final String pkg = keys.next();
            final JSONObject obj = appsObj.optJSONObject(pkg);
            if (obj == null) {
                continue;
            }
            apps.put(pkg, parseAppRule(obj, templates));
        }
        return apps;
    }

    private static AppRule parseAppRule(JSONObject obj, Map<String, Template> templates) {
        final boolean ruleEnabled = obj.optBoolean("enabled", true);
        final boolean whitelist = obj.has("useWhitelist")
                ? obj.optBoolean("useWhitelist", false)
                : obj.optBoolean("whitelist", false);
        final boolean excludeSystemApps = obj.optBoolean("excludeSystemApps", true);
        final boolean enforceDataIsolation = obj.optBoolean("enforceDataIsolation", false);
        final boolean excludeVoldIsolation = obj.optBoolean("excludeVoldIsolation", false);
        final boolean invertLaunchProt = obj.optBoolean("invertActivityLaunchProtection", false);
        final boolean hideInstallSrc = obj.optBoolean("hideInstallationSource", false);
        final boolean hideSysInstallSrc = obj.optBoolean("hideSystemInstallationSource", false);
        final boolean excludeTargetInstallSrc = obj.optBoolean(
                "excludeTargetInstallationSource", false);

        final Set<String> settingsPresets = readStringSet(obj.optJSONArray("applySettingsPresets"));
        final boolean hideDevSettings = obj.optBoolean(
                "hideDevSettings", settingsPresets.contains("dev_options"));
        final boolean hideAccessibility = obj.optBoolean(
                "hideAccessibility", settingsPresets.contains("accessibility"));
        final boolean hideIme = obj.optBoolean(
                "hideIme", settingsPresets.contains("input_method"));

        JSONArray tplArr = obj.optJSONArray("applyTemplates");
        if (tplArr == null) {
            tplArr = obj.optJSONArray("templates");
        }
        final Set<String> tplNames = readStringSet(tplArr);
        final Set<String> applyPresets = readStringSet(obj.optJSONArray("applyPresets"));

        JSONArray extraArr = obj.optJSONArray("extraAppList");
        if (extraArr == null) {
            extraArr = obj.optJSONArray("extraApps");
        }
        final Set<String> extraApps = readStringSet(extraArr);
        final Set<String> extraOppositeApps = readStringSet(
                obj.optJSONArray("extraOppositeAppList"));

        return resolveRule(new AppRule(
                ruleEnabled,
                whitelist,
                excludeSystemApps,
                enforceDataIsolation,
                excludeVoldIsolation,
                invertLaunchProt,
                hideInstallSrc,
                hideSysInstallSrc,
                excludeTargetInstallSrc,
                hideDevSettings,
                hideAccessibility,
                hideIme,
                tplNames,
                applyPresets,
                extraApps,
                extraOppositeApps,
                Collections.emptySet()), templates);
    }

    private static Set<String> readStringSet(@Nullable JSONArray arr) {
        if (arr == null || arr.length() == 0) {
            return Collections.emptySet();
        }
        final Set<String> out = new HashSet<>(arr.length());
        for (int i = 0; i < arr.length(); i++) {
            final String val = arr.optString(i, null);
            if (val != null && !val.trim().isEmpty()) {
                out.add(val.trim());
            }
        }
        return out;
    }

    /** @hide */
    public static String toJson(Snapshot snapshot) {
        final JSONObject root = new JSONObject();
        try {
            root.put("configVersion", snapshot.configVersion > 0
                    ? snapshot.configVersion : SCHEMA_VERSION);
            root.put("detailLog", false);
            root.put("errorOnlyLog", true);
            root.put("maxLogSize", 256);
            root.put("forceMountData", snapshot.forceMountData);
            root.put("disableActivityLaunchProtection",
                    snapshot.disableActivityLaunchProtection);
            root.put("altAppDataIsolation", snapshot.altAppDataIsolation);
            root.put("altVoldAppDataIsolation", snapshot.altVoldAppDataIsolation);
            root.put("skipSystemAppDataIsolation", snapshot.skipSystemAppDataIsolation);
            root.put("defaultConfig", snapshot.defaultConfig != null
                    ? appRuleToJson(snapshot.defaultConfig) : JSONObject.NULL);
            root.put("ignoredPackagesForPresets", new JSONArray());

            final JSONObject templatesObj = new JSONObject();
            for (Map.Entry<String, Template> entry : snapshot.templates.entrySet()) {
                final Template tpl = entry.getValue();
                final JSONObject obj = new JSONObject();
                obj.put("isWhitelist", tpl.whitelist);
                obj.put("appList", toSortedJsonArray(tpl.apps));
                templatesObj.put(entry.getKey(), obj);
            }
            root.put("templates", templatesObj);
            root.put("settingsTemplates", new JSONObject());
            root.put("disabledHooks", new JSONArray());

            final JSONObject scopeObj = new JSONObject();
            for (Map.Entry<String, AppRule> entry : snapshot.apps.entrySet()) {
                scopeObj.put(entry.getKey(), appRuleToJson(entry.getValue()));
            }
            root.put("scope", scopeObj);
        } catch (JSONException e) {
            Log.w(TAG, "Failed to serialize Hide My Applist config JSON", e);
        }
        return root.toString();
    }

    private static JSONObject appRuleToJson(AppRule rule) throws JSONException {
        final JSONObject obj = new JSONObject();
        obj.put("enabled", rule.enabled);
        obj.put("useWhitelist", rule.whitelist);
        obj.put("excludeSystemApps", rule.excludeSystemApps);
        obj.put("enforceDataIsolation", rule.enforceDataIsolation);
        obj.put("excludeVoldIsolation", rule.excludeVoldIsolation);
        obj.put("invertActivityLaunchProtection", rule.invertActivityLaunchProtection);
        obj.put("hideInstallationSource", rule.hideInstallationSource);
        obj.put("hideSystemInstallationSource", rule.hideSystemInstallationSource);
        obj.put("excludeTargetInstallationSource", rule.excludeTargetInstallationSource);
        obj.put("hideDevSettings", rule.hideDevSettings);
        obj.put("hideAccessibility", rule.hideAccessibility);
        obj.put("hideIme", rule.hideIme);
        obj.put("applyTemplates", toSortedJsonArray(rule.templates));
        obj.put("applyPresets", toSortedJsonArray(rule.applyPresets));

        final Set<String> settingsPresets = new HashSet<>();
        if (rule.hideDevSettings) settingsPresets.add("dev_options");
        if (rule.hideAccessibility) settingsPresets.add("accessibility");
        if (rule.hideIme) settingsPresets.add("input_method");
        obj.put("applySettingsPresets", toSortedJsonArray(settingsPresets));

        obj.put("extraAppList", toSortedJsonArray(rule.extraApps));
        obj.put("extraOppositeAppList", toSortedJsonArray(rule.extraOppositeApps));
        return obj;
    }

    private static JSONArray toSortedJsonArray(@Nullable Set<String> values) {
        final JSONArray arr = new JSONArray();
        if (values == null || values.isEmpty()) {
            return arr;
        }
        final List<String> sorted = new ArrayList<>(values);
        Collections.sort(sorted);
        for (String v : sorted) {
            arr.put(v);
        }
        return arr;
    }
}
