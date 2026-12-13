package org.i2d64;

import android.app.Activity;
import android.app.Dialog;
import android.content.Context;
import android.content.SharedPreferences;
import android.graphics.Typeface;
import android.view.Gravity;
import android.view.View;
import android.view.Window;
import android.view.WindowManager;
import android.widget.CheckBox;
import android.widget.CompoundButton;
import android.widget.LinearLayout;
import android.widget.RadioButton;
import android.widget.RadioGroup;
import android.widget.ScrollView;
import android.widget.TextView;

import java.util.HashMap;
import java.util.Map;

/**
 * Per-game configuration. Each game can override the global settings that
 * matter per title (device model, render scale, backend, composition,
 * network, vsync/uncapped). Values are stored under
 * "i2d64_game_config_<bundleId>"; a "Reset to global" button clears them
 * so the game follows the current global settings again.
 */
public final class GameConfig {
    private static final String PREFIX = "i2d64_game_config_";

    private GameConfig() {}

    static SharedPreferences prefs(Context c, String bundleId) {
        return c.getSharedPreferences(PREFIX + bundleId, Context.MODE_PRIVATE);
    }

    public static boolean hasOverrides(Context c, String bundleId) {
        return !prefs(c, bundleId).getAll().isEmpty();
    }

    /**
     * Apply this game's overrides on top of the globals. Call AFTER
     * {@code SettingsScreen.loadPersisted()}. Only keys the game actually
     * overrides are changed.
     */
    public static void applyOverrides(Context c, String bundleId) {
        if (bundleId == null || bundleId.isEmpty()) return;
        SharedPreferences p = prefs(c, bundleId);
        if (p.getAll().isEmpty()) return;
        SharedPreferences g = c.getSharedPreferences(SettingsScreen.PREFS, Context.MODE_PRIVATE);
        SharedPreferences.Editor ge = g.edit();
        Map<String, Object> all = new HashMap<>(p.getAll());
        for (Map.Entry<String, Object> e : all.entrySet()) {
            Object v = e.getValue();
            String k = e.getKey();
            if (v instanceof Boolean) ge.putBoolean(k, (Boolean) v);
            else if (v instanceof Integer) ge.putInt(k, (Integer) v);
            else if (v instanceof Float) ge.putFloat(k, (Float) v);
            else if (v instanceof String) ge.putString(k, (String) v);
        }
        ge.apply();
        // Re-push the merged settings to the native side.
        SettingsScreen.loadPersisted(c);
    }

    /** Clear every override so the game follows the global settings. */
    public static void resetToGlobal(Context c, String bundleId) {
        prefs(c, bundleId).edit().clear().apply();
    }

    /** The override dialog: same switches as global settings + Reset. */
    public static void show(final Activity a, final AppEntry e) {
        final SharedPreferences p = prefs(a, e.bundleId);
        final Dialog d = new Dialog(a, android.R.style.Theme_Black_NoTitleBar);
        d.requestWindowFeature(Window.FEATURE_NO_TITLE);
        if (d.getWindow() != null) {
            d.getWindow().setLayout(
                    WindowManager.LayoutParams.MATCH_PARENT,
                    WindowManager.LayoutParams.WRAP_CONTENT);
        }

        LinearLayout box = new LinearLayout(a);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setBackgroundColor(Ui.BG);
        box.setPadding(Ui.dp(a, 18), Ui.dp(a, 16), Ui.dp(a, 18), Ui.dp(a, 16));

        TextView head = Ui.title(a, "Config: " + e.title, 16f);
        box.addView(head);
        TextView sub = Ui.subtitle(a, e.bundleId.isEmpty() ? e.executable : e.bundleId);
        sub.setPadding(0, Ui.dp(a, 2), 0, Ui.dp(a, 8));
        box.addView(sub);

        ScrollView sv = new ScrollView(a);
        LinearLayout form = new LinearLayout(a);
        form.setOrientation(LinearLayout.VERTICAL);
        sv.addView(form);

        // Device model
        form.addView(Ui.sectionHeader(a, "DEVICE MODEL"));
        final String[] ids = SettingsScreen.deviceIds();
        final String[] names = SettingsScreen.deviceNames();
        RadioGroup devGroup = new RadioGroup(a);
        String curDev = p.getString("device_id", null);
        for (int i = 0; i < ids.length; i++) {
            RadioButton rb = new RadioButton(a);
            rb.setText(names[i]);
            rb.setTextColor(Ui.TEXT_PRIMARY);
            rb.setId(1000 + i);
            if (ids[i].equals(curDev)) rb.setChecked(true);
            devGroup.addView(rb);
        }
        devGroup.setOnCheckedChangeListener(new RadioGroup.OnCheckedChangeListener() {
            @Override
            public void onCheckedChanged(RadioGroup group, int checkedId) {
                p.edit().putString("device_id", ids[checkedId - 1000]).apply();
            }
        });
        form.addView(devGroup);

        // Render scale
        form.addView(Ui.sectionHeader(a, "RENDER SCALE"));
        RadioGroup scaleGroup = new RadioGroup(a);
        float curScale = p.getFloat("render_scale", 0f);
        String[] scaleLabels = {"Global (" + SettingsScreen.globalScaleLabel(a) + ")", "0.75x", "1.0x", "1.5x", "2.0x"};
        float[] scaleVals = {0f, 0.75f, 1.0f, 1.5f, 2.0f};
        for (int i = 0; i < scaleLabels.length; i++) {
            RadioButton rb = new RadioButton(a);
            rb.setText(scaleLabels[i]);
            rb.setTextColor(Ui.TEXT_PRIMARY);
            rb.setId(2000 + i);
            if (Math.abs(scaleVals[i] - curScale) < 0.01f) rb.setChecked(true);
            scaleGroup.addView(rb);
        }
        scaleGroup.setOnCheckedChangeListener(new RadioGroup.OnCheckedChangeListener() {
            @Override
            public void onCheckedChanged(RadioGroup group, int checkedId) {
                int idx = checkedId - 2000;
                float[] vals = {0f, 0.75f, 1.0f, 1.5f, 2.0f};
                if (idx == 0) p.edit().remove("render_scale").apply();
                else p.edit().putFloat("render_scale", vals[idx]).apply();
            }
        });
        form.addView(scaleGroup);

        // Toggles
        form.addView(Ui.sectionHeader(a, "OVERRIDES"));
        addToggle(a, form, p, "sw_render", "Software rendering (CPU)", false);
        addToggle(a, form, p, "force_composition", "Force Composition", false);
        addToggle(a, form, p, "network_access", "Network access", false);
        addToggle(a, form, p, "uncapped_fps", "Uncapped FPS", false);
        addToggle(a, form, p, "vsync", "VSync", true);

        // Graphics backend
        form.addView(Ui.sectionHeader(a, "GRAPHICS BACKEND"));
        RadioGroup gfxGroup = new RadioGroup(a);
        String[] gfxKeys = {"", "vulkan", "angle", "gles"};
        String[] gfxLabels = {"Global (" + SettingsScreen.graphicsBackend(a) + ")", "Vulkan (ANGLE)", "ANGLE", "OpenGL ES"};
        String curGfx = p.getString("graphics_backend", "");
        for (int i = 0; i < gfxKeys.length; i++) {
            RadioButton rb = new RadioButton(a);
            rb.setText(gfxLabels[i]);
            rb.setTextColor(Ui.TEXT_PRIMARY);
            rb.setId(3000 + i);
            if (gfxKeys[i].equals(curGfx)) rb.setChecked(true);
            gfxGroup.addView(rb);
        }
        gfxGroup.setOnCheckedChangeListener(new RadioGroup.OnCheckedChangeListener() {
            @Override
            public void onCheckedChanged(RadioGroup group, int checkedId) {
                String[] keys = {"", "vulkan", "angle", "gles"};
                String v = keys[checkedId - 3000];
                if (v.isEmpty()) p.edit().remove("graphics_backend").apply();
                else p.edit().putString("graphics_backend", v).apply();
            }
        });
        form.addView(gfxGroup);

        LinearLayout.LayoutParams slp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, Ui.dp(a, 320));
        slp.topMargin = Ui.dp(a, 8);
        box.addView(sv, slp);

        // Buttons: Reset to global (per the ask) + Close
        LinearLayout btns = new LinearLayout(a);
        btns.setOrientation(LinearLayout.HORIZONTAL);
        btns.setGravity(Gravity.END);
        btns.setPadding(0, Ui.dp(a, 12), 0, 0);

        TextView resetBtn = new TextView(a);
        resetBtn.setText("Reset to global");
        resetBtn.setTextColor(Ui.DANGER);
        resetBtn.setTextSize(13f);
        resetBtn.setTypeface(Typeface.DEFAULT_BOLD);
        resetBtn.setPadding(Ui.dp(a, 14), Ui.dp(a, 9), Ui.dp(a, 14), Ui.dp(a, 9));
        resetBtn.setBackground(Ui.roundRect(a, Ui.BG_ELEVATED, Ui.BORDER, 8, 1));
        resetBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                resetToGlobal(a, e.bundleId);
                d.dismiss();
            }
        });
        btns.addView(resetBtn);

        TextView closeBtn = new TextView(a);
        closeBtn.setText("Close");
        closeBtn.setTextColor(0xFFFFFFFF);
        closeBtn.setTextSize(13f);
        closeBtn.setTypeface(Typeface.DEFAULT_BOLD);
        closeBtn.setPadding(Ui.dp(a, 18), Ui.dp(a, 9), Ui.dp(a, 18), Ui.dp(a, 9));
        closeBtn.setBackground(Ui.roundRect(a, Ui.ACCENT, Ui.ACCENT, 8, 0));
        LinearLayout.LayoutParams clp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        clp.leftMargin = Ui.dp(a, 10);
        closeBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                d.dismiss();
            }
        });
        btns.addView(closeBtn, clp);
        box.addView(btns);

        d.setContentView(box);
        d.show();
    }

    private static void addToggle(Activity a, LinearLayout form, final SharedPreferences p,
                                  final String key, String label, boolean def) {
        final CheckBox cb = new CheckBox(a);
        cb.setText(label);
        cb.setTextColor(Ui.TEXT_PRIMARY);
        cb.setChecked(p.getBoolean(key, def));
        cb.setOnCheckedChangeListener(new CompoundButton.OnCheckedChangeListener() {
            @Override
            public void onCheckedChanged(CompoundButton buttonView, boolean isChecked) {
                p.edit().putBoolean(key, isChecked).apply();
            }
        });
        form.addView(cb);
    }
}
