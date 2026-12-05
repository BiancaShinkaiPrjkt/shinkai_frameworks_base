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

import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.Map;
import java.util.Set;

/**
 * In-memory, lock-free policy store for per-app package visibility hiding and
 * environment hardening (Hide My Applist).
 *
 * @hide
 */
public final class HideAppListPolicy {
    private static final String TAG = "HideAppListPolicy";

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
            "me.bmax.apatch"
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
            "org.lsposed.corepatch"
    );

    /** @hide */
    public static final Set<String> PRESET_DETECTOR_APPS = Set.of(
            "io.github.vvb2060.keyattestation",
            "io.github.momo.detector",
            "com.zhenxi.hunter",
            "com.byxiaorun.detector",
            "rikka.appops"
    );

    /** @hide */
    public static final Set<String> PRESET_SHIZUKU_APPS = Set.of(
            "moe.shizuku.privileged.api",
            "rikka.sui"
    );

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
        public final boolean hideDevSettings;
        /** @hide */
        public final boolean hideAccessibility;
        /** @hide */
        public final boolean hideIme;
        /** @hide */
        public final Set<String> templates;
        /** @hide */
        public final Set<String> extraApps;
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
            this.enabled = enabled;
            this.whitelist = whitelist;
            this.excludeSystemApps = excludeSystemApps;
            this.enforceDataIsolation = enforceDataIsolation;
            this.hideDevSettings = hideDevSettings;
            this.hideAccessibility = hideAccessibility;
            this.hideIme = hideIme;
            this.templates = templates == null
                    ? Collections.emptySet()
                    : Collections.unmodifiableSet(new HashSet<>(templates));
            this.extraApps = extraApps == null
                    ? Collections.emptySet()
                    : Collections.unmodifiableSet(new HashSet<>(extraApps));
            this.resolvedApps = resolvedApps == null
                    ? Collections.emptySet()
                    : Collections.unmodifiableSet(new HashSet<>(resolvedApps));
        }
    }

    /** @hide */
    public static final class Snapshot {
        /** @hide */
        public static final Snapshot EMPTY = new Snapshot(
                false, Collections.emptyMap(), Collections.emptyMap());

        /** @hide */
        public final boolean enabled;
        /** @hide */
        public final Map<String, Template> templates;
        /** @hide */
        public final Map<String, AppRule> apps;

        /** @hide */
        public Snapshot(
                boolean enabled,
                Map<String, Template> templates,
                Map<String, AppRule> apps) {
            this.enabled = enabled;
            this.templates = templates == null
                    ? Collections.emptyMap()
                    : Collections.unmodifiableMap(new HashMap<>(templates));
            this.apps = apps == null
                    ? Collections.emptyMap()
                    : Collections.unmodifiableMap(new HashMap<>(apps));
        }
    }

    private static volatile Snapshot sSnapshot = Snapshot.EMPTY;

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
        if (!rule.whitelist) {
            return rule.resolvedApps.contains(targetPkg);
        }
        if (rule.excludeSystemApps && targetIsSystem) {
            return false;
        }
        return !rule.resolvedApps.contains(targetPkg);
    }

    /** @hide */
    public static boolean isDataIsolationEnabled(@Nullable String pkg) {
        final AppRule rule = getActiveRule(pkg);
        return rule != null && rule.enforceDataIsolation;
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
        if (rule.hideDevSettings && DEV_SETTINGS_KEYS.contains(name)) {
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
    private static AppRule getActiveRule(@Nullable String pkg) {
        final Snapshot snap = sSnapshot;
        if (!snap.enabled || pkg == null) {
            return null;
        }
        final AppRule rule = snap.apps.get(pkg);
        return (rule != null && rule.enabled) ? rule : null;
    }

    /** @hide */
    public static Snapshot parse(boolean enabled, @Nullable String json) {
        if (json == null || json.trim().isEmpty()) {
            return new Snapshot(enabled, Collections.emptyMap(), Collections.emptyMap());
        }
        try {
            final JSONObject root = new JSONObject(json);
            final Map<String, Template> templates = parseTemplates(root.optJSONObject("templates"));
            final Map<String, AppRule> apps = parseApps(root.optJSONObject("apps"), templates);
            return new Snapshot(enabled, templates, apps);
        } catch (JSONException e) {
            Log.w(TAG, "Failed to parse Hide My Applist config JSON", e);
            return new Snapshot(enabled, Collections.emptyMap(), Collections.emptyMap());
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
            if (name == null || name.trim().isEmpty()) {
                continue;
            }
            final JSONObject obj = templatesObj.optJSONObject(name);
            if (obj == null) {
                continue;
            }
            final boolean whitelist = obj.optBoolean("whitelist", false);
            final Set<String> apps = readStringSet(obj.optJSONArray("apps"));
            templates.put(name, new Template(name, whitelist, apps));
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
            if (pkg == null || pkg.trim().isEmpty()) {
                continue;
            }
            final JSONObject obj = appsObj.optJSONObject(pkg);
            if (obj == null) {
                continue;
            }
            final boolean ruleEnabled = obj.optBoolean("enabled", true);
            final boolean whitelist = obj.optBoolean("whitelist", false);
            final boolean excludeSystemApps = obj.optBoolean("excludeSystemApps", true);
            final boolean enforceDataIsolation = obj.optBoolean("enforceDataIsolation", false);
            final boolean hideDevSettings = obj.optBoolean("hideDevSettings", false);
            final boolean hideAccessibility = obj.optBoolean("hideAccessibility", false);
            final boolean hideIme = obj.optBoolean("hideIme", false);
            final Set<String> tplNames = readStringSet(obj.optJSONArray("templates"));
            final Set<String> extraApps = readStringSet(obj.optJSONArray("extraApps"));

            final Set<String> resolved = new HashSet<>(extraApps);
            for (String tplName : tplNames) {
                final Template tpl = templates.get(tplName);
                if (tpl != null) {
                    resolved.addAll(tpl.apps);
                }
            }
            apps.put(pkg, new AppRule(
                    ruleEnabled,
                    whitelist,
                    excludeSystemApps,
                    enforceDataIsolation,
                    hideDevSettings,
                    hideAccessibility,
                    hideIme,
                    tplNames,
                    extraApps,
                    resolved));
        }
        return apps;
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
            final JSONObject templatesObj = new JSONObject();
            for (Map.Entry<String, Template> entry : snapshot.templates.entrySet()) {
                final Template tpl = entry.getValue();
                final JSONObject obj = new JSONObject();
                obj.put("whitelist", tpl.whitelist);
                obj.put("apps", toSortedJsonArray(tpl.apps));
                templatesObj.put(entry.getKey(), obj);
            }
            root.put("templates", templatesObj);

            final JSONObject appsObj = new JSONObject();
            for (Map.Entry<String, AppRule> entry : snapshot.apps.entrySet()) {
                final AppRule rule = entry.getValue();
                final JSONObject obj = new JSONObject();
                obj.put("enabled", rule.enabled);
                obj.put("whitelist", rule.whitelist);
                obj.put("excludeSystemApps", rule.excludeSystemApps);
                obj.put("enforceDataIsolation", rule.enforceDataIsolation);
                obj.put("hideDevSettings", rule.hideDevSettings);
                obj.put("hideAccessibility", rule.hideAccessibility);
                obj.put("hideIme", rule.hideIme);
                obj.put("templates", toSortedJsonArray(rule.templates));
                obj.put("extraApps", toSortedJsonArray(rule.extraApps));
                appsObj.put(entry.getKey(), obj);
            }
            root.put("apps", appsObj);
        } catch (JSONException e) {
            Log.w(TAG, "Failed to serialize Hide My Applist config JSON", e);
        }
        return root.toString();
    }

    private static JSONArray toSortedJsonArray(Set<String> values) {
        final JSONArray arr = new JSONArray();
        if (values == null || values.isEmpty()) {
            return arr;
        }
        final java.util.List<String> sorted = new java.util.ArrayList<>(values);
        Collections.sort(sorted);
        for (String v : sorted) {
            arr.put(v);
        }
        return arr;
    }
}
