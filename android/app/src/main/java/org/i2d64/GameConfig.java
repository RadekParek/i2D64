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

    /** Master switch: OFF (default) = the game follows the global settings. */
    public static boolean customEnabled(Context c, String bundleId) {
        return prefs(c, bundleId).getBoolean("use_custom", false);
    }

    public static boolean hasOverrides(Context c, String bundleId) {
        return customEnabled(c, bundleId) && prefs(c, bundleId).getAll().size() > 1;
    }

    /**
     * Apply this game's overrides on top of the globals. Call AFTER
     * {@code SettingsScreen.loadPersisted()}. Only keys the game actually
     * overrides are changed.
     */
    public static void applyOverrides(Context c, String bundleId) {
        if (bundleId == null || bundleId.isEmpty()) return;
        SharedPreferences p = prefs(c, bundleId);
        // Master switch off (the default): the game uses global settings only.
        if (!p.getBoolean("use_custom", false)) return;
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
            // Full-page dialog (per request).
            d.getWindow().setLayout(
                    WindowManager.LayoutParams.MATCH_PARENT,
                    WindowManager.LayoutParams.MATCH_PARENT);
        }

        LinearLayout box = new LinearLayout(a);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setBackgroundColor(Ui.BG);
        box.setPadding(Ui.dp(a, 18), Ui.dp(a, 16), Ui.dp(a, 18), Ui.dp(a, 16));
        Ui.padForCutout(box);

        TextView head = Ui.title(a, "Config: " + e.title, 16f);
        box.addView(head);
        TextView sub = Ui.subtitle(a, e.bundleId.isEmpty() ? e.executable : e.bundleId);
        sub.setPadding(0, Ui.dp(a, 2), 0, Ui.dp(a, 4));
        box.addView(sub);

        // Master switch (first, above everything): off = the game uses the
        // global settings; on = the per-game values below override them.
        final android.widget.Switch master = Ui.iosSwitch(a);
        master.setText("Use custom per game config");
        master.setTextColor(Ui.TEXT_PRIMARY);
        master.setTextSize(15f);
        master.setChecked(p.getBoolean("use_custom", false));
        box.addView(master);

        TextView masterHint = Ui.subtitle(a,
                master.isChecked()
                        ? "This game overrides the global settings below."
                        : "Off: this game follows the current global settings.");
        masterHint.setPadding(0, 0, 0, Ui.dp(a, 6));
        box.addView(masterHint);

        ScrollView sv = new ScrollView(a);
        LinearLayout form = new LinearLayout(a);
        form.setOrientation(LinearLayout.VERTICAL);
        sv.addView(form);
        final LinearLayout formWrap = form;
        form.setVisibility(master.isChecked() ? View.VISIBLE : View.GONE);
        master.setOnCheckedChangeListener(new CompoundButton.OnCheckedChangeListener() {
            @Override
            public void onCheckedChanged(CompoundButton buttonView, boolean isChecked) {
                p.edit().putBoolean("use_custom", isChecked).apply();
                formWrap.setVisibility(isChecked ? View.VISIBLE : View.GONE);
                masterHint.setText(isChecked
                        ? "This game overrides the global settings below."
                        : "Off: this game follows the current global settings.");
            }
        });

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

        // Screen scale (TouchHLE-style absolute scale, same values as the
        // global "Resolution scale" picker; stored as its int index under
        // the shared key).
        form.addView(Ui.sectionHeader(a, "SCREEN SCALE"));
        RadioGroup scaleGroup = new RadioGroup(a);
        int curScaleIdx = p.getInt("render_scale", -1);
        String[] scaleLabels = {"Global (" + SettingsScreen.globalScaleLabel(a) + ")",
                "0.5x", "1x", "2x", "3x"};
        for (int i = 0; i < scaleLabels.length; i++) {
            RadioButton rb = new RadioButton(a);
            rb.setText(scaleLabels[i]);
            rb.setTextColor(Ui.TEXT_PRIMARY);
            rb.setId(2000 + i);
            if (curScaleIdx == i - 1) rb.setChecked(true);
            scaleGroup.addView(rb);
        }
        scaleGroup.setOnCheckedChangeListener(new RadioGroup.OnCheckedChangeListener() {
            @Override
            public void onCheckedChanged(RadioGroup group, int checkedId) {
                int idx = checkedId - 2000;
                // Shared key with the global picker (an int index into the
                // 0.5x/1x/2x/3x values) - a float here used to make the
                // global reader throw ClassCastException.
                if (idx == 0) p.edit().remove("render_scale").apply();
                else p.edit().putInt("render_scale", idx - 1).apply();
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
                LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f);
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
        final android.widget.Switch cb = Ui.iosSwitch(a);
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
