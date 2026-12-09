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
 */
@android.annotation.Hide
public final class HideAppListPolicy {
    private static final String TAG = "HideAppListPolicy";

    @android.annotation.Hide
    public static final int SCHEMA_VERSION = 95;
    @android.annotation.Hide
    public static final String UNSET_SENTINEL = "__HMA_UNSET__";

    @android.annotation.Hide
    public static final Map<String, Integer> ZYGOTE_GID_MAP;
    static {
        final Map<String, Integer> gids = new java.util.LinkedHashMap<>();
        gids.put("SDCARD_RW_GID", 1015);
        gids.put("MEDIA_RW_GID", 1023);
        gids.put("PACKAGE_INFO_GID", 1032);
        gids.put("EXTERNAL_STORAGE_GID", 1077);
        gids.put("EXT_DATA_RW_GID", 1078);
        gids.put("EXT_OBB_RW_GID", 1079);
        gids.put("INET_GID", 3003);
        gids.put("APP_ZYGOTE_GID", 3009);
        gids.put("SHARED_USER_GID", 9997);
        ZYGOTE_GID_MAP = Collections.unmodifiableMap(gids);
    }

    @android.annotation.Hide
    public static final class SettingOverride {
        @android.annotation.Hide
        public final String name;
        @android.annotation.Hide
        public final @Nullable String value;
        @android.annotation.Hide
        public final String database;

        @android.annotation.Hide
        public SettingOverride(String name, @Nullable String value, String database) {
            this.name = name;
            this.value = value;
            this.database = database == null || database.isEmpty() ? "global" : database;
        }
    }

    @android.annotation.Hide
    public static final String PRESET_ID_ROOT = "root_apps";
    @android.annotation.Hide
    public static final String PRESET_ID_XPOSED = "xposed";
    @android.annotation.Hide
    public static final String PRESET_ID_DETECTORS = "detector_apps";
    @android.annotation.Hide
    public static final String PRESET_ID_SHIZUKU = "shizuku_dhizuku";
    @android.annotation.Hide
    public static final String PRESET_ID_SUSPICIOUS = "sus_apps";
    @android.annotation.Hide
    public static final String PRESET_ID_CUSTOM_ROM = "custom_rom";
    @android.annotation.Hide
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

    @android.annotation.Hide
    public static final Set<String> PRESET_ROOT_APPS = Set.of(
            "com.topjohnwu.magisk",
            "io.github.vvb2060.magisk",
            "io.github.vvb2060.magisk.lite",
            "io.github.huskydg.magisk",
            "me.weishu.kernelsu",
            "com.rifsxd.ksunext",
            "com.resukisu.resukisu",
            "com.sukisu.ultra",
            "com.sukisu.nova",
            "com.sukisu.sukisu",
            "me.bmax.apatch",
            "io.github.a13e300.ksuwebui",
            "com.dergoogler.mmrl",
            "com.fox2code.mmm",
            "eu.chainfire.supersu",
            "com.koushikdutta.superuser",
            "me.phh.superuser"
    );

    @android.annotation.Hide
    public static final Set<String> PRESET_XPOSED_APPS = Set.of(
            "org.lsposed.manager",
            "io.github.lsposed.manager",
            "io.github.jingmatrix.lsposed",
            "org.lsposed.lspatch",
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

    @android.annotation.Hide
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

    @android.annotation.Hide
    public static final Set<String> PRESET_SHIZUKU_APPS = Set.of(
            "moe.shizuku.privileged.api",
            "rikka.sui",
            "com.rosan.dhizuku"
    );

    @android.annotation.Hide
    public static final Set<String> PRESET_SUSPICIOUS_APPS = Set.of(
            "com.speedsoftware.rootexplorer",
            "me.zhanghai.android.files",
            "bin.mt.plus",
            "bin.mt.termex",
            "com.termux",
            "com.termux.api",
            "ru.zdevs.zarchiver",
            "ru.zdevs.zarchiver.pro",
            "com.franco.kernel",
            "com.gmail.heagoo.apkeditor.pro",
            "ru.maximoff.apktool",
            "com.abdurazaaqmohammed.AntiSplit",
            "me.piebridge.brevent",
            "org.swiftapps.swiftbackup",
            "com.valhalla.thor",
            "com.dp.logcatapp",
            "com.reveny.vbmetafix.service"
    );

    @android.annotation.Hide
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

    @android.annotation.Hide
    public static final Set<String> PRESET_ACCESSIBILITY_APPS = Set.of(
            "com.parallelc.micts",
            "io.github.auag0.imnotadeveloper"
    );

    @android.annotation.Hide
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

    @android.annotation.Hide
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

    @android.annotation.Hide
    public static final class Template {
        @android.annotation.Hide
        public final String name;
        @android.annotation.Hide
        public final boolean whitelist;
        @android.annotation.Hide
        public final Set<String> apps;

        @android.annotation.Hide
        public Template(String name, boolean whitelist, Set<String> apps) {
            this.name = name;
            this.whitelist = whitelist;
            this.apps = apps == null
                    ? Collections.emptySet()
                    : Collections.unmodifiableSet(new HashSet<>(apps));
        }
    }

    @android.annotation.Hide
    public static final class AppRule {
        @android.annotation.Hide
        public final boolean enabled;
        @android.annotation.Hide
        public final boolean whitelist;
        @android.annotation.Hide
        public final boolean excludeSystemApps;
        @android.annotation.Hide
        public final boolean enforceDataIsolation;
        @android.annotation.Hide
        public final boolean excludeVoldIsolation;
        @android.annotation.Hide
        public final boolean invertActivityLaunchProtection;
        @android.annotation.Hide
        public final boolean hideInstallationSource;
        @android.annotation.Hide
        public final boolean hideSystemInstallationSource;
        @android.annotation.Hide
        public final boolean excludeTargetInstallationSource;
        @android.annotation.Hide
        public final boolean hideDevSettings;
        @android.annotation.Hide
        public final boolean hideAccessibility;
        @android.annotation.Hide
        public final boolean hideIme;
        @android.annotation.Hide
        public final Set<String> templates;
        @android.annotation.Hide
        public final Set<String> applyPresets;
        @android.annotation.Hide
        public final Set<String> extraApps;
        @android.annotation.Hide
        public final Set<String> extraOppositeApps;
        @android.annotation.Hide
        public final Set<String> resolvedApps;
        @android.annotation.Hide
        public final boolean unrestricted;
        @android.annotation.Hide
        public final List<Integer> restrictedZygotePermissions;
        @android.annotation.Hide
        public final Set<String> applySettingTemplates;
        @android.annotation.Hide
        public final List<SettingOverride> extraSettings;

        @android.annotation.Hide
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

        @android.annotation.Hide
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
            this(enabled, whitelist, excludeSystemApps, enforceDataIsolation,
                    excludeVoldIsolation, invertActivityLaunchProtection,
                    hideInstallationSource, hideSystemInstallationSource,
                    excludeTargetInstallationSource, hideDevSettings, hideAccessibility,
                    hideIme, templates, applyPresets, extraApps, extraOppositeApps,
                    resolvedApps, false, Collections.emptyList(), Collections.emptySet(),
                    Collections.emptyList());
        }

        @android.annotation.Hide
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
                Set<String> resolvedApps,
                boolean unrestricted,
                List<Integer> restrictedZygotePermissions,
                Set<String> applySettingTemplates,
                List<SettingOverride> extraSettings) {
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
            this.unrestricted = unrestricted;
            this.restrictedZygotePermissions = restrictedZygotePermissions == null
                    ? Collections.emptyList()
                    : Collections.unmodifiableList(new ArrayList<>(restrictedZygotePermissions));
            this.applySettingTemplates = immutableSet(applySettingTemplates);
            this.extraSettings = extraSettings == null
                    ? Collections.emptyList()
                    : Collections.unmodifiableList(new ArrayList<>(extraSettings));
        }

        @android.annotation.Hide
        public AppRule withEnabled(boolean nextEnabled) {
            return new AppRule(
                    nextEnabled, whitelist, excludeSystemApps, enforceDataIsolation,
                    excludeVoldIsolation, invertActivityLaunchProtection,
                    hideInstallationSource, hideSystemInstallationSource,
                    excludeTargetInstallationSource, hideDevSettings, hideAccessibility,
                    hideIme, templates, applyPresets, extraApps, extraOppositeApps,
                    resolvedApps, unrestricted, restrictedZygotePermissions,
                    applySettingTemplates, extraSettings);
        }

        private static Set<String> immutableSet(@Nullable Set<String> src) {
            return src == null || src.isEmpty()
                    ? Collections.emptySet()
                    : Collections.unmodifiableSet(new HashSet<>(src));
        }
    }

    @android.annotation.Hide
    public static final class Snapshot {
        @android.annotation.Hide
        public static final Snapshot EMPTY = new Snapshot(
                false, SCHEMA_VERSION, true, false, false, false, true,
                null, Collections.emptyMap(), Collections.emptyMap());

        @android.annotation.Hide
        public final boolean enabled;
        @android.annotation.Hide
        public final int configVersion;
        @android.annotation.Hide
        public final boolean forceMountData;
        @android.annotation.Hide
        public final boolean disableActivityLaunchProtection;
        @android.annotation.Hide
        public final boolean altAppDataIsolation;
        @android.annotation.Hide
        public final boolean altVoldAppDataIsolation;
        @android.annotation.Hide
        public final boolean skipSystemAppDataIsolation;
        @android.annotation.Hide
        public final @Nullable AppRule defaultConfig;
        @android.annotation.Hide
        public final Map<String, Template> templates;
        @android.annotation.Hide
        public final Map<String, AppRule> apps;
        @android.annotation.Hide
        public final Set<String> ignoredPackagesForPresets;
        @android.annotation.Hide
        public final Map<String, List<SettingOverride>> settingsTemplates;

        @android.annotation.Hide
        public Snapshot(
                boolean enabled,
                Map<String, Template> templates,
                Map<String, AppRule> apps) {
            this(enabled, SCHEMA_VERSION, true, false, false, false, true, null, templates, apps);
        }

        @android.annotation.Hide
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
            this(enabled, configVersion, forceMountData, disableActivityLaunchProtection,
                    altAppDataIsolation, altVoldAppDataIsolation, skipSystemAppDataIsolation,
                    defaultConfig, templates, apps, Collections.emptySet(), Collections.emptyMap());
        }

        @android.annotation.Hide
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
                Map<String, AppRule> apps,
                Set<String> ignoredPackagesForPresets,
                Map<String, List<SettingOverride>> settingsTemplates) {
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
            this.ignoredPackagesForPresets = ignoredPackagesForPresets == null
                    ? Collections.emptySet()
                    : Collections.unmodifiableSet(new HashSet<>(ignoredPackagesForPresets));
            this.settingsTemplates = settingsTemplates == null
                    ? Collections.emptyMap()
                    : Collections.unmodifiableMap(new HashMap<>(settingsTemplates));
        }
    }

    private static volatile Snapshot sSnapshot = Snapshot.EMPTY;
    private static final AtomicLong sBlockedCount = new AtomicLong(0L);
    private static volatile @Nullable Runnable sBlockedCountListener;

    private HideAppListPolicy() {}

    @android.annotation.Hide
    public static void update(boolean enabled, @Nullable String json) {
        sSnapshot = parse(enabled, json);
    }

    @android.annotation.Hide
    public static Snapshot getSnapshot() {
        return sSnapshot;
    }

    @android.annotation.Hide
    public static boolean isEnabled() {
        return sSnapshot.enabled;
    }

    @android.annotation.Hide
    public static long getBlockedCount() {
        return sBlockedCount.get();
    }

    @android.annotation.Hide
    public static void setBlockedCount(long count) {
        sBlockedCount.set(Math.max(0L, count));
    }

    @android.annotation.Hide
    public static void setBlockedCountListener(@Nullable Runnable listener) {
        sBlockedCountListener = listener;
    }

    private static final java.util.concurrent.ConcurrentHashMap<String, java.util.concurrent.atomic.AtomicLong>
            sCallerBlockedCounts = new java.util.concurrent.ConcurrentHashMap<>();

    private static void recordBlocked(@Nullable String callerPkg) {
        sBlockedCount.incrementAndGet();
        if (callerPkg != null && !callerPkg.isEmpty()) {
            sCallerBlockedCounts
                    .computeIfAbsent(callerPkg, k -> new java.util.concurrent.atomic.AtomicLong(0L))
                    .incrementAndGet();
        }
        final Runnable listener = sBlockedCountListener;
        if (listener != null) {
            listener.run();
        }
    }

    @android.annotation.Hide
    public static Map<String, Long> getCallerBlockedStatsSnapshot() {
        final Map<String, Long> out = new java.util.LinkedHashMap<>();
        for (Map.Entry<String, java.util.concurrent.atomic.AtomicLong> e : sCallerBlockedCounts.entrySet()) {
            out.put(e.getKey(), e.getValue().get());
        }
        return out;
    }

    @android.annotation.Hide
    public static void clearBlockedStats() {
        sBlockedCount.set(0L);
        sCallerBlockedCounts.clear();
    }

    @android.annotation.Hide
    public static String formatStatsJson() {
        final JSONObject obj = new JSONObject();
        try {
            for (Map.Entry<String, java.util.concurrent.atomic.AtomicLong> e : sCallerBlockedCounts.entrySet()) {
                obj.put(e.getKey(), e.getValue().get());
            }
        } catch (JSONException ignored) {
        }
        return obj.toString();
    }

    @android.annotation.Hide
    public static void loadStatsJson(@Nullable String raw) {
        sCallerBlockedCounts.clear();
        if (raw == null || raw.trim().isEmpty()) {
            return;
        }
        try {
            final JSONObject obj = new JSONObject(raw);
            final java.util.Iterator<String> keys = obj.keys();
            while (keys.hasNext()) {
                final String k = keys.next();
                final long v = obj.optLong(k, 0L);
                if (v > 0L) {
                    sCallerBlockedCounts.put(k, new java.util.concurrent.atomic.AtomicLong(v));
                }
            }
        } catch (JSONException ignored) {
        }
    }

    @android.annotation.Hide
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
        if (rule == null || !rule.enabled || rule.unrestricted) {
            return false;
        }
        final boolean hidden = evaluateRuleHidesTarget(rule, targetPkg, targetIsSystem);
        if (hidden) {
            recordBlocked(callerPkg);
        }
        return hidden;
    }

    @android.annotation.Hide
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
        if (rule == null || !rule.enabled || rule.unrestricted) {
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
            recordBlocked(callerPkg);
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

    @android.annotation.Hide
    public static boolean shouldHideInstallSource(
            @Nullable String callerPkg,
            @Nullable String targetPkg,
            boolean targetIsSystem) {
        final Snapshot snap = sSnapshot;
        if (!snap.enabled || callerPkg == null || targetPkg == null) {
            return false;
        }
        final AppRule rule = snap.apps.get(callerPkg);
        if (rule == null || !rule.enabled || rule.unrestricted) {
            return false;
        }
        if (rule.excludeTargetInstallationSource && callerPkg.equals(targetPkg)) {
            return false;
        }
        return targetIsSystem ? rule.hideSystemInstallationSource : rule.hideInstallationSource;
    }

    @android.annotation.Hide
    public static boolean isDataIsolationEnabled(@Nullable String pkg) {
        final AppRule rule = getActiveRule(pkg);
        return rule != null && rule.enforceDataIsolation;
    }

    @android.annotation.Hide
    public static boolean isForceMountDataEnabled() {
        final Snapshot snap = sSnapshot;
        return snap.enabled && snap.forceMountData;
    }

    @android.annotation.Hide
    public static boolean shouldForceMountDataForApp(
            @Nullable String pkg, int targetSdkVersion, boolean isSystemApp) {
        final Snapshot snap = sSnapshot;
        if (!snap.enabled || !snap.forceMountData || isSystemApp || targetSdkVersion >= 30) {
            return false;
        }
        return getActiveRule(pkg) != null;
    }

    @android.annotation.Hide
    public static boolean isAltAppDataIsolationEnabled() {
        final Snapshot snap = sSnapshot;
        return snap.enabled && snap.altAppDataIsolation;
    }

    @android.annotation.Hide
    public static boolean isAltVoldAppDataIsolationEnabled() {
        final Snapshot snap = sSnapshot;
        return snap.enabled && snap.altVoldAppDataIsolation;
    }

    @android.annotation.Hide
    public static boolean isSkipSystemAppDataIsolationEnabled() {
        return sSnapshot.skipSystemAppDataIsolation;
    }

    @android.annotation.Hide
    public static boolean isVoldIsolationExcluded(@Nullable String pkg) {
        final AppRule rule = getActiveRule(pkg);
        return rule != null && rule.excludeVoldIsolation;
    }

    @android.annotation.Hide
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

    @android.annotation.Hide
    public static Snapshot withAppRule(Snapshot snap, String pkg, AppRule rule) {
        final Map<String, AppRule> updatedApps = new HashMap<>(snap.apps);
        final AppRule resolved = resolveRule(rule, snap.templates, snap.ignoredPackagesForPresets);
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
                updatedApps,
                snap.ignoredPackagesForPresets,
                snap.settingsTemplates);
    }

    @android.annotation.Hide
    public static boolean shouldHideDevSettings(@Nullable String pkg) {
        final AppRule rule = getActiveRule(pkg);
        return rule != null && rule.hideDevSettings;
    }

    @android.annotation.Hide
    public static boolean shouldHideAccessibility(@Nullable String pkg) {
        final AppRule rule = getActiveRule(pkg);
        return rule != null && rule.hideAccessibility;
    }

    @android.annotation.Hide
    public static boolean shouldHideIme(@Nullable String pkg) {
        final AppRule rule = getActiveRule(pkg);
        return rule != null && rule.hideIme;
    }

    @android.annotation.Hide
    public static boolean isUnrestrictedCaller(@Nullable String callerPkg) {
        final Snapshot snap = sSnapshot;
        if (!snap.enabled || callerPkg == null) {
            return false;
        }
        final AppRule rule = snap.apps.get(callerPkg);
        return rule != null && rule.unrestricted;
    }

    @android.annotation.Hide
    public static List<Integer> getRestrictedZygoteGids(@Nullable String pkg) {
        final AppRule rule = getActiveRule(pkg);
        if (rule == null || rule.restrictedZygotePermissions.isEmpty()) {
            return Collections.emptyList();
        }
        return rule.restrictedZygotePermissions;
    }

    @android.annotation.Hide
    @Nullable
    public static String getSpoofedSetting(@Nullable String callerPkg, @Nullable String name) {
        return getSpoofedSetting(callerPkg, null, name);
    }

    @android.annotation.Hide
    @Nullable
    public static String getSpoofedSetting(
            @Nullable String callerPkg,
            @Nullable String database,
            @Nullable String name) {
        if (callerPkg == null || name == null) {
            return null;
        }
        final Snapshot snap = sSnapshot;
        if (!snap.enabled) {
            return null;
        }
        final AppRule rule = snap.apps.get(callerPkg);
        if (rule == null || !rule.enabled || rule.unrestricted) {
            return null;
        }
        for (SettingOverride item : rule.extraSettings) {
            if (name.equals(item.name) && (database == null || database.equals(item.database))) {
                return item.value == null ? UNSET_SENTINEL : item.value;
            }
        }
        for (String tplName : rule.applySettingTemplates) {
            final List<SettingOverride> items = snap.settingsTemplates.get(tplName);
            if (items == null) continue;
            for (SettingOverride item : items) {
                if (name.equals(item.name) && (database == null || database.equals(item.database))) {
                    return item.value == null ? UNSET_SENTINEL : item.value;
                }
            }
        }
        if (rule.hideDevSettings
                && !DEV_SETTINGS_EXEMPT_PACKAGES.contains(callerPkg)) {
            if ("hidden_api_policy".equals(name) && (database == null || "global".equals(database))) {
                return UNSET_SENTINEL;
            }
            if (DEV_SETTINGS_KEYS.contains(name)) {
                return "0";
            }
        }
        if (rule.hideAccessibility && (database == null || "secure".equals(database))) {
            if ("accessibility_enabled".equals(name)) {
                return "0";
            }
            if ("enabled_accessibility_services".equals(name)) {
                return "";
            }
        }
        if (rule.hideIme && (database == null || "secure".equals(database))) {
            if ("default_input_method".equals(name)) {
                return "com.google.android.inputmethod.latin/com.android.inputmethod.latin.LatinIME";
            }
            if ("tts_default_synth".equals(name)) {
                return "com.google.android.tts";
            }
        }
        return null;
    }

    @android.annotation.Hide
    public static boolean isDevSettingsKey(@Nullable String name) {
        return name != null && DEV_SETTINGS_KEYS.contains(name);
    }

    @android.annotation.Hide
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
        return rule != null && rule.enabled && !rule.unrestricted ? rule : null;
    }

    @android.annotation.Hide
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

    @android.annotation.Hide
    public static AppRule resolveRule(AppRule rule, Map<String, Template> templates) {
        return resolveRule(rule, templates, Collections.emptySet());
    }

    @android.annotation.Hide
    public static AppRule resolveRule(
            AppRule rule,
            Map<String, Template> templates,
            Set<String> ignoredForPresets) {
        final Set<String> resolved = new HashSet<>(rule.extraApps);
        for (String tplName : rule.templates) {
            final Template tpl = templates.get(tplName);
            if (tpl != null) {
                resolved.addAll(tpl.apps);
            }
        }
        for (String presetId : rule.applyPresets) {
            for (String p : getPresetPackages(presetId)) {
                if (!ignoredForPresets.contains(p)) {
                    resolved.add(p);
                }
            }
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
                resolved,
                rule.unrestricted,
                rule.restrictedZygotePermissions,
                rule.applySettingTemplates,
                rule.extraSettings);
    }

    @android.annotation.Hide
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

            final Set<String> ignoredForPresets = readStringSet(
                    root.optJSONArray("ignoredPackagesForPresets"));
            final Map<String, Template> templates = parseTemplates(root.optJSONObject("templates"));
            final Map<String, List<SettingOverride>> settingsTemplates =
                    parseSettingsTemplates(root.optJSONObject("settingsTemplates"));
            final JSONObject defaultObj = root.optJSONObject("defaultConfig");
            final AppRule defaultConfig = defaultObj != null
                    ? parseAppRule(defaultObj, templates, ignoredForPresets) : null;

            JSONObject appsObj = root.optJSONObject("scope");
            if (appsObj == null) {
                appsObj = root.optJSONObject("apps");
            }
            final Map<String, AppRule> apps = parseApps(appsObj, templates, ignoredForPresets);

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
                    apps,
                    ignoredForPresets,
                    settingsTemplates);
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
        return parseApps(appsObj, templates, Collections.emptySet());
    }

    private static Map<String, AppRule> parseApps(
            @Nullable JSONObject appsObj,
            Map<String, Template> templates,
            Set<String> ignoredForPresets) {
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
            apps.put(pkg, parseAppRule(obj, templates, ignoredForPresets));
        }
        return apps;
    }

    private static Map<String, List<SettingOverride>> parseSettingsTemplates(
            @Nullable JSONObject stObj) {
        if (stObj == null || stObj.length() == 0) {
            return Collections.emptyMap();
        }
        final Map<String, List<SettingOverride>> out = new java.util.LinkedHashMap<>();
        final java.util.Iterator<String> keys = stObj.keys();
        while (keys.hasNext()) {
            final String name = keys.next();
            final JSONObject obj = stObj.optJSONObject(name);
            if (obj != null) {
                out.put(name, parseSettingOverrides(obj.optJSONArray("settingsList")));
            }
        }
        return out;
    }

    private static List<SettingOverride> parseSettingOverrides(@Nullable JSONArray arr) {
        if (arr == null || arr.length() == 0) {
            return Collections.emptyList();
        }
        final List<SettingOverride> out = new ArrayList<>(arr.length());
        for (int i = 0; i < arr.length(); i++) {
            final JSONObject item = arr.optJSONObject(i);
            if (item == null) continue;
            final String name = item.optString("name", "").trim();
            if (name.isEmpty()) continue;
            final String value = item.isNull("value") ? null : item.optString("value", null);
            final String db = item.optString("database", "global").trim();
            out.add(new SettingOverride(name, value, db));
        }
        return out;
    }

    private static AppRule parseAppRule(
            JSONObject obj,
            Map<String, Template> templates,
            Set<String> ignoredForPresets) {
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
                Collections.emptySet(),
                obj.optBoolean("unrestricted", false),
                parseIntList(obj.optJSONArray("restrictedZygotePermissions")),
                readStringSet(obj.optJSONArray("applySettingTemplates")),
                obj.optJSONObject("extraSettings") != null
                        ? parseSettingOverrides(obj.optJSONObject("extraSettings").optJSONArray("settingsList"))
                        : Collections.emptyList()), templates, ignoredForPresets);
    }

    private static List<Integer> parseIntList(@Nullable JSONArray arr) {
        if (arr == null || arr.length() == 0) {
            return Collections.emptyList();
        }
        final List<Integer> out = new ArrayList<>(arr.length());
        for (int i = 0; i < arr.length(); i++) {
            out.add(arr.optInt(i));
        }
        return out;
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

    @android.annotation.Hide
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
            root.put("ignoredPackagesForPresets", toSortedJsonArray(snapshot.ignoredPackagesForPresets));

            final JSONObject templatesObj = new JSONObject();
            for (Map.Entry<String, Template> entry : snapshot.templates.entrySet()) {
                final Template tpl = entry.getValue();
                final JSONObject obj = new JSONObject();
                obj.put("isWhitelist", tpl.whitelist);
                obj.put("appList", toSortedJsonArray(tpl.apps));
                templatesObj.put(entry.getKey(), obj);
            }
            root.put("templates", templatesObj);
            final JSONObject stObj = new JSONObject();
            for (Map.Entry<String, List<SettingOverride>> entry : snapshot.settingsTemplates.entrySet()) {
                final JSONObject tplObj = new JSONObject();
                tplObj.put("settingsList", settingOverridesToJson(entry.getValue()));
                stObj.put(entry.getKey(), tplObj);
            }
            root.put("settingsTemplates", stObj);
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

        obj.put("unrestricted", rule.unrestricted);
        final JSONArray gidsJson = new JSONArray();
        for (Integer gid : rule.restrictedZygotePermissions) {
            if (gid != null) gidsJson.put(gid.intValue());
        }
        obj.put("restrictedZygotePermissions", gidsJson);
        obj.put("applySettingTemplates", toSortedJsonArray(rule.applySettingTemplates));
        final JSONObject extraSettingsJson = new JSONObject();
        extraSettingsJson.put("settingsList", settingOverridesToJson(rule.extraSettings));
        obj.put("extraSettings", extraSettingsJson);
        obj.put("extraAppList", toSortedJsonArray(rule.extraApps));
        obj.put("extraOppositeAppList", toSortedJsonArray(rule.extraOppositeApps));
        return obj;
    }

    private static JSONArray settingOverridesToJson(@Nullable List<SettingOverride> items)
            throws JSONException {
        final JSONArray arr = new JSONArray();
        if (items == null) return arr;
        for (SettingOverride item : items) {
            final JSONObject o = new JSONObject();
            o.put("name", item.name);
            o.put("value", item.value == null ? JSONObject.NULL : item.value);
            o.put("database", item.database);
            arr.put(o);
        }
        return arr;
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
