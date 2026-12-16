package org.i2d64;

import android.app.Activity;
import android.app.ActivityManager;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.net.Uri;
import android.widget.Toast;
import android.view.View;
import android.widget.AdapterView;
import android.widget.ArrayAdapter;
import android.widget.CompoundButton;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.RadioGroup;
import android.widget.ScrollView;
import android.widget.Spinner;
import android.widget.Switch;
import android.widget.TextView;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Runtime settings: device profile, graphics, language, RAM, logging,
 * display and execution switches. Everything applies live.
 */
public final class SettingsScreen {
    static final String PREFS = "i2d64_settings_v2";
    public static final int REQ_PICK_DRIVER_ZIP = 4711;
    private static TextView drvStatusView;

    static void refreshDriverStatus(Activity a, TextView view) {
        drvStatusView = view;
        String raw = NativeBridge.driverStatus(a.getFilesDir().getAbsolutePath());
        String[] head = raw.split("\n")[0].split("\t");
        String label;
        if (head.length > 1 && !head[1].isEmpty()) {
            label = "Active: " + head[0] + " (" + head[1] + ")";
        } else {
            label = "Active: " + head[0];
        }
        view.setText(label);
    }

    /** Forwarded from Activity.onActivityResult for the driver zip picker. */
    public static void onActivityResult(Activity a, int requestCode, int resultCode, Intent data) {
        if (requestCode != REQ_PICK_DRIVER_ZIP || resultCode != Activity.RESULT_OK || data == null) {
            return;
        }
        Uri uri = data.getData();
        if (uri == null) return;
        try {
            java.io.File tmp = new java.io.File(a.getCacheDir(), "import-driver.zip");
            try (java.io.InputStream in = a.getContentResolver().openInputStream(uri);
                 java.io.OutputStream out = new java.io.FileOutputStream(tmp)) {
                byte[] buf = new byte[65536];
                int n;
                while (in != null && (n = in.read(buf)) > 0) out.write(buf, 0, n);
            }
            String result = NativeBridge.importDriverZip(
                    tmp.getAbsolutePath(), a.getFilesDir().getAbsolutePath());
            tmp.delete();
            if (result != null && result.startsWith("OK\t")) {
                String[] cols = result.split("\t");
                String id = cols.length > 1 ? cols[1] : "driver";
                String name = cols.length > 2 ? cols[2] : id;
                NativeBridge.selectDriver(a.getFilesDir().getAbsolutePath(), id);
                NativeBridge.applyDriver(a.getFilesDir().getAbsolutePath());
                Toast.makeText(a, "Driver imported: " + name, Toast.LENGTH_LONG).show();
            } else {
                String why = result != null ? result.replace("ERR\t", "") : "unknown error";
                Toast.makeText(a, "Import failed: " + why, Toast.LENGTH_LONG).show();
            }
        } catch (Throwable t) {
            Toast.makeText(a, "Import failed: " + t, Toast.LENGTH_LONG).show();
        }
        if (drvStatusView != null) refreshDriverStatus(a, drvStatusView);
    }

    // TouchHLE-style scale hack: the picked value is the screen scale the
    // game sees (absolute), and "Auto" follows the device's native scale.
    // The pref key changed (render_scale_v2) so old multiplier-era values
    // cannot be misread as absolute scales.
    private static final String[] SCALE_LABELS = {"Auto", "0.5x", "1x", "2x", "3x"};
    private static final double[] SCALES = {0.0, 0.5, 1.0, 2.0, 3.0};
    private static final String[] VRAM_LABELS = {
            "Aggressive (default)", "Conservative (safer, slower)"};
    private static final String[] VRAM_KEYS = {"aggressive", "conservative"};

    private static final String[] BACKEND_LABELS = {"Metal \u2192 Vulkan", "OpenGL ES 3.2", "ANGLE"};
    private static final String[] BACKEND_KEYS = {"vulkan", "gles", "angle"};

    private static final String[] LOG_LABELS = {"Off", "On", "Verbose"};
    private static final String[] LOG_KEYS = {"off", "on", "verbose"};

    private static final String[] LANG_NAMES = {
            "English", "Slovenčina", "Čeština", "Polski", "Magyar",
            "Deutsch", "Español", "Français", "Italiano", "Português", "Nederlands",
            "Русский", "日本語", "한국어", "中文"
    };
    private static final String[] LANG_KEYS = {
            "", "en", "sk", "cs", "pl", "hu",
            "de", "es", "fr", "it", "pt", "nl",
            "ru", "ja", "ko", "zh"
    };

    private static final String[] RAM_CHOICES = {
            "2 GB", "4 GB", "6 GB", "8 GB", "12 GB", "16 GB", "32 GB"
    };
    private static final int[] RAM_MB = {2048, 4096, 6144, 8192, 12288, 16384, 32768};

    private SettingsScreen() {}

    private static int scaleChoice(SharedPreferences prefs) {
        int i = prefs.getInt("render_scale_v2", 0);
        return i >= 0 && i < SCALES.length ? i : 0;
    }

    private static int vramChoice(SharedPreferences prefs) {
        return "conservative".equals(prefs.getString("vram_mode", "aggressive")) ? 1 : 0;
    }

    /** "Device default (X)" for the language spinner. */
    private static String langDefaultLabel(Context c) {
        String dev = Locale.getDefault().getLanguage();
        String name = Locale.getDefault().getDisplayName(Locale.ENGLISH);
        if (name == null || name.isEmpty()) name = dev;
        return "Device default (" + name + ")";
    }

    /** "Device default (X GB)" for the RAM spinner. */
    private static String ramDefaultLabel(Context c) {
        int mb = deviceRamMb(c);
        String gb = (mb % 1024 == 0) ? String.valueOf(mb / 1024) : String.format(Locale.US, "%.1f", mb / 1024.0);
        return "Device default (" + gb + " GB)";
    }

    /** Effective language code: the override, or the device language. */
    public static String effectiveLanguage(Context c) {
        String lang = c.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .getString("language", "");
        return lang == null || lang.isEmpty() ? Locale.getDefault().getLanguage() : lang;
    }

    /** Total device RAM in MiB (rounded to the nearest GiB). */
    public static int deviceRamMb(Context c) {
        ActivityManager am = (ActivityManager) c.getSystemService(Context.ACTIVITY_SERVICE);
        if (am != null) {
            ActivityManager.MemoryInfo mi = new ActivityManager.MemoryInfo();
            am.getMemoryInfo(mi);
            if (mi.totalMem > 0) {
                return (int) Math.max(2048, (mi.totalMem / (1024 * 1024) + 512) / 1024 * 1024);
            }
        }
        return 12288;
    }

    private static int ramLimitMb(Context c, SharedPreferences prefs) {
        int mb = prefs.getInt("ram_limit_mb", 0);
        return mb > 0 ? mb : deviceRamMb(c);
    }

    public static void loadPersisted(Context c) {
        SharedPreferences prefs = c.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
        String deviceId = prefs.getString("device_id", "iphone18promax");
        boolean autoStub = prefs.getBoolean("auto_stub", false);
        boolean vsync = prefs.getBoolean("vsync", true);
        int refreshHz = prefs.getInt("refresh_rate_hz", 120);
        String logging = prefs.getString("log_mode", "");
        if (logging == null || logging.isEmpty()) {
            // Migrate the old trace/verbose switches.
            boolean trace = prefs.getBoolean("trace_hle", false);
            boolean verbose = prefs.getBoolean("verbose_log", false);
            logging = verbose ? "verbose" : (trace ? "on" : "off");
        }
        String lang = effectiveLanguage(c);
        NativeBridge.applySettings(
                deviceId, autoStub, logging, SCALES[scaleChoice(prefs)],
                prefs.getBoolean("network_access", false),
                lang, ramLimitMb(c, prefs),
                prefs.getString("graphics_backend", "vulkan"),
                prefs.getBoolean("sw_render", false),
                prefs.getBoolean("force_composition", false),
                prefs.getInt("render_width", 0),
                prefs.getInt("render_height", 0),
                prefs.getBoolean("ignore_abort", false),
                VRAM_KEYS[vramChoice(prefs)]);
        NativeBridge.setDisplayRefreshRate(vsync, refreshHz);
        NativeBridge.setUncappedFps(prefs.getBoolean("uncapped_fps", false));
    }

    public static String[] deviceIds() {
        List<String> ids = new ArrayList<>();
        String raw = NativeBridge.deviceModels();
        if (raw != null) {
            for (String line : raw.split("\n")) {
                String[] cols = line.split("\t");
                if (cols.length >= 2) ids.add(cols[0]);
            }
        }
        return ids.toArray(new String[0]);
    }

    public static String[] deviceNames() {
        List<String> names = new ArrayList<>();
        String raw = NativeBridge.deviceModels();
        if (raw != null) {
            for (String line : raw.split("\n")) {
                String[] cols = line.split("\t");
                if (cols.length >= 2) names.add(cols[1]);
            }
        }
        return names.toArray(new String[0]);
    }

    public static String globalScaleLabel(Context c) {
        SharedPreferences prefs = c.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
        int choice = scaleChoice(prefs);
        if (choice == 0) return "Auto";
        double v = SCALES[choice];
        if (v == Math.floor(v)) return (int) v + "x";
        return v + "x";
    }

    public static String graphicsBackend(Context c) {
        return c.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .getString("graphics_backend", "vulkan");
    }

    public static boolean showHud(Context context) {
        return context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getBoolean("show_hud", true);
    }

    public static boolean isVsyncEnabled(Context c) {
        return c.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getBoolean("vsync", true);
    }

    public static View create(final Activity a) {
        final SharedPreferences prefs = a.getSharedPreferences(PREFS, Context.MODE_PRIVATE);

        ScrollView scroll = new ScrollView(a);
        scroll.setFillViewport(true);
        scroll.setBackgroundColor(Ui.BG_PRIMARY);

        LinearLayout root = new LinearLayout(a);
        root.setOrientation(LinearLayout.VERTICAL);
        int pad = Ui.dp(a, 16);
        root.setPadding(pad, Ui.dp(a, 12), pad, Ui.dp(a, 28));

        // --- GRAPHICS ---
        root.addView(Ui.sectionHeader(a, "GRAPHICS"));
        LinearLayout gfxCard = Ui.card(a);

        final RadioGroup backendGroup = choiceGroup(a, BACKEND_LABELS,
                indexOf(prefs.getString("graphics_backend", "vulkan"), BACKEND_KEYS), true);
        gfxCard.addView(Ui.title(a, "Graphics backend", 15f));
        gfxCard.addView(backendGroup);
        backendGroup.setOnCheckedChangeListener(new RadioGroup.OnCheckedChangeListener() {
            @Override
            public void onCheckedChanged(RadioGroup group, int checkedId) {
                prefs.edit().putString("graphics_backend",
                        BACKEND_KEYS[checkedId - 1]).apply();
                applyNow(a);
            }
        });

        final RadioGroup scaleGroup = choiceGroup(a, SCALE_LABELS, scaleChoice(prefs), false);
        gfxCard.addView(Ui.title(a, "Resolution scale", 15f));
        gfxCard.addView(scaleGroup);
        scaleGroup.setOnCheckedChangeListener(new RadioGroup.OnCheckedChangeListener() {
            @Override
            public void onCheckedChanged(RadioGroup group, int checkedId) {
                prefs.edit().putInt("render_scale_v2", checkedId - 1).apply();
                applyNow(a);
            }
        });

        // Custom resolution (typed width x height); empty = device default.
        gfxCard.addView(Ui.title(a, "Custom resolution (px)", 15f));
        LinearLayout resRow = new LinearLayout(a);
        resRow.setOrientation(LinearLayout.HORIZONTAL);
        resRow.setGravity(android.view.Gravity.CENTER_VERTICAL);
        final EditText widthInput = dimInput(a);
        final EditText heightInput = dimInput(a);
        widthInput.setText(prefs.getInt("render_width", 0) > 0
                ? String.valueOf(prefs.getInt("render_width", 0)) : "");
        heightInput.setText(prefs.getInt("render_height", 0) > 0
                ? String.valueOf(prefs.getInt("render_height", 0)) : "");
        LinearLayout.LayoutParams wl = new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        resRow.addView(widthInput, wl);
        TextView xLabel = Ui.mono(a, " x ");
        resRow.addView(xLabel);
        LinearLayout.LayoutParams hl = new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        resRow.addView(heightInput, hl);
        gfxCard.addView(resRow);
        TextView resHint = Ui.mono(a, "Width x height in pixels; leave both empty for the device default.");
        resHint.setTextSize(11f);
        gfxCard.addView(resHint);
        Runnable saveRes = new Runnable() {
            @Override
            public void run() {
                int w = parseDim(widthInput.getText().toString());
                int h = parseDim(heightInput.getText().toString());
                prefs.edit().putInt("render_width", w).putInt("render_height", h).apply();
                applyNow(a);
            }
        };
        android.text.TextWatcher resWatch = new android.text.TextWatcher() {
            @Override
            public void beforeTextChanged(CharSequence s, int st, int c, int af) {}
            @Override
            public void onTextChanged(CharSequence s, int st, int b, int c) {}
            @Override
            public void afterTextChanged(android.text.Editable s) { saveRes.run(); }
        };
        widthInput.addTextChangedListener(resWatch);
        heightInput.addTextChangedListener(resWatch);

        // VRAM usage mode: aggressive keeps caches big and precompile
        // parallel; conservative trims harder and precompiles serially.
        final RadioGroup vramGroup = choiceGroup(a, VRAM_LABELS, vramChoice(prefs), false);
        gfxCard.addView(Ui.title(a, "VRAM usage mode", 15f));
        gfxCard.addView(vramGroup);
        vramGroup.setOnCheckedChangeListener(new RadioGroup.OnCheckedChangeListener() {
            @Override
            public void onCheckedChanged(RadioGroup group, int checkedId) {
                prefs.edit().putString("vram_mode", VRAM_KEYS[checkedId - 1]).apply();
                applyNow(a);
            }
        });
        root.addView(gfxCard);

        // --- SYSTEM ---
        root.addView(Ui.sectionHeader(a, "SYSTEM"));
        LinearLayout sysCard = Ui.card(a);

        final List<String> modelIds = new ArrayList<>();
        final List<String> modelLabels = new ArrayList<>();
        String rawModels = NativeBridge.deviceModels();
        if (rawModels != null) {
            for (String line : rawModels.split("\n")) {
                if (line == null || line.trim().isEmpty()) continue;
                String[] cols = line.split("\t");
                if (cols.length >= 2) {
                    modelIds.add(cols[0]);
                    modelLabels.add(cols[1]);
                }
            }
        }
        sysCard.addView(Ui.title(a, "Device profile", 15f));
        final Spinner deviceSpinner = spinner(a, modelLabels);
        sysCard.addView(deviceSpinner);
        String devSel = prefs.getString("device_id", "iphone18promax");
        int devIdx = modelIds.indexOf(devSel);
        if (devIdx >= 0) deviceSpinner.setSelection(devIdx);
        deviceSpinner.setOnItemSelectedListener(new AdapterView.OnItemSelectedListener() {
            @Override
            public void onItemSelected(AdapterView<?> parent, View view, int position, long id) {
                if (position >= 0 && position < modelIds.size()) {
                    prefs.edit().putString("device_id", modelIds.get(position)).apply();
                    applyNow(a);
                }
            }

            @Override
            public void onNothingSelected(AdapterView<?> parent) {
            }
        });

        sysCard.addView(Ui.title(a, "Language", 15f));
        final List<String> langLabels = new ArrayList<>();
        langLabels.add(langDefaultLabel(a));
        langLabels.addAll(java.util.Arrays.asList(LANG_NAMES));
        final Spinner langSpinner = spinner(a, langLabels);
        sysCard.addView(langSpinner);
        int langIdx = indexOf(prefs.getString("language", ""), LANG_KEYS);
        langSpinner.setSelection(langIdx);
        langSpinner.setOnItemSelectedListener(new AdapterView.OnItemSelectedListener() {
            @Override
            public void onItemSelected(AdapterView<?> parent, View view, int position, long id) {
                if (position >= 0 && position < LANG_KEYS.length) {
                    prefs.edit().putString("language", LANG_KEYS[position]).apply();
                    applyNow(a);
                }
            }

            @Override
            public void onNothingSelected(AdapterView<?> parent) {
            }
        });

        sysCard.addView(Ui.title(a, "RAM limit", 15f));
        final List<String> ramLabels = new ArrayList<>();
        ramLabels.add(ramDefaultLabel(a));
        ramLabels.addAll(java.util.Arrays.asList(RAM_CHOICES));
        final Spinner ramSpinner = spinner(a, ramLabels);
        sysCard.addView(ramSpinner);
        int ramSel = prefs.getInt("ram_limit_mb", 0);
        int ramIdx = 0;
        for (int i = 0; i < RAM_MB.length; i++) {
            if (RAM_MB[i] == ramSel) ramIdx = i + 1;
        }
        ramSpinner.setSelection(ramIdx);
        ramSpinner.setOnItemSelectedListener(new AdapterView.OnItemSelectedListener() {
            @Override
            public void onItemSelected(AdapterView<?> parent, View view, int position, long id) {
                if (position == 0) {
                    prefs.edit().putInt("ram_limit_mb", 0).apply();
                } else if (position - 1 < RAM_MB.length) {
                    prefs.edit().putInt("ram_limit_mb", RAM_MB[position - 1]).apply();
                }
                applyNow(a);
            }

            @Override
            public void onNothingSelected(AdapterView<?> parent) {
            }
        });
        root.addView(sysCard);

        // --- LOGGING ---
        root.addView(Ui.sectionHeader(a, "LOGGING"));
        LinearLayout logCard = Ui.card(a);
        logCard.addView(Ui.title(a, "Logging", 15f));
        final RadioGroup logGroup = choiceGroup(a, LOG_LABELS, indexOf(prefs.getString("log_mode", "on"), LOG_KEYS), false);
        logCard.addView(logGroup);
        logGroup.setOnCheckedChangeListener(new RadioGroup.OnCheckedChangeListener() {
            @Override
            public void onCheckedChanged(RadioGroup group, int checkedId) {
                prefs.edit().putString("log_mode", LOG_KEYS[checkedId - 1]).apply();
                applyNow(a);
            }
        });
        root.addView(logCard);

        // --- DISPLAY ---
        root.addView(Ui.sectionHeader(a, "DISPLAY"));
        LinearLayout dispCard = Ui.card(a);

        final Switch swRenderSwitch = Ui.iosSwitch(a);
        swRenderSwitch.setChecked(prefs.getBoolean("sw_render", false));
        dispCard.addView(switchRow(a, "Software rendering (CPU)", swRenderSwitch));
        swRenderSwitch.setOnCheckedChangeListener(new CompoundButton.OnCheckedChangeListener() {
            @Override
            public void onCheckedChanged(CompoundButton buttonView, boolean isChecked) {
                prefs.edit().putBoolean("sw_render", isChecked).apply();
                applyNow(a);
            }
        });

        final Switch forceCompSwitch = Ui.iosSwitch(a);
        forceCompSwitch.setChecked(prefs.getBoolean("force_composition", false));
        dispCard.addView(switchRow(a, "Force Composition", forceCompSwitch));
        forceCompSwitch.setOnCheckedChangeListener(new CompoundButton.OnCheckedChangeListener() {
            @Override
            public void onCheckedChanged(CompoundButton buttonView, boolean isChecked) {
                prefs.edit().putBoolean("force_composition", isChecked).apply();
                applyNow(a);
            }
        });

        final Switch showHudSwitch = Ui.iosSwitch(a);
        showHudSwitch.setChecked(prefs.getBoolean("show_hud", true));
        dispCard.addView(switchRow(a, "Performance stats", showHudSwitch));
        showHudSwitch.setOnCheckedChangeListener(new CompoundButton.OnCheckedChangeListener() {
            @Override
            public void onCheckedChanged(CompoundButton buttonView, boolean isChecked) {
                prefs.edit().putBoolean("show_hud", isChecked).apply();
            }
        });

        final Switch uncappedSwitch = Ui.iosSwitch(a);
        uncappedSwitch.setChecked(prefs.getBoolean("uncapped_fps", false));
        dispCard.addView(switchRow(a, "Uncapped FPS", uncappedSwitch));
        uncappedSwitch.setOnCheckedChangeListener(new CompoundButton.OnCheckedChangeListener() {
            @Override
            public void onCheckedChanged(CompoundButton buttonView, boolean isChecked) {
                prefs.edit().putBoolean("uncapped_fps", isChecked).apply();
                NativeBridge.setUncappedFps(isChecked);
            }
        });

        final Switch vsyncSwitch = Ui.iosSwitch(a);
        vsyncSwitch.setChecked(prefs.getBoolean("vsync", true));
        dispCard.addView(switchRow(a, "ProMotion", vsyncSwitch));
        vsyncSwitch.setOnCheckedChangeListener(new CompoundButton.OnCheckedChangeListener() {
            @Override
            public void onCheckedChanged(CompoundButton buttonView, boolean isChecked) {
                prefs.edit().putBoolean("vsync", isChecked).apply();
                NativeBridge.setDisplayRefreshRate(isChecked, prefs.getInt("refresh_rate_hz", 120));
            }
        });
        root.addView(dispCard);

        // --- CUSTOM DRIVER ---
        root.addView(Ui.sectionHeader(a, "CUSTOM DRIVER"));
        LinearLayout drvCard = Ui.card(a);
        final TextView drvStatus = new TextView(a);
        drvStatus.setTextColor(Ui.TEXT_PRIMARY);
        drvStatus.setTextSize(13.5f);
        drvStatus.setPadding(0, Ui.dp(a, 2), 0, Ui.dp(a, 4));
        drvCard.addView(drvStatus);

        TextView drvHint = Ui.subtitle(a,
                "Import a custom Vulkan driver zip (e.g. Turnip v26.2.0 R5). "
                        + "The driver is validated (loads, Vulkan API version, GPU family) "
                        + "and gets its own shader cache. Diagnostics appear in the log.");
        drvHint.setPadding(0, 0, 0, Ui.dp(a, 6));
        drvCard.addView(drvHint);

        LinearLayout drvBtns = new LinearLayout(a);
        drvBtns.setOrientation(LinearLayout.HORIZONTAL);

        TextView importBtn = new TextView(a);
        importBtn.setText("Import driver ZIP");
        importBtn.setTextColor(0xFFFFFFFF);
        importBtn.setTextSize(13f);
        importBtn.setTypeface(android.graphics.Typeface.DEFAULT_BOLD);
        importBtn.setGravity(android.view.Gravity.CENTER);
        importBtn.setPadding(Ui.dp(a, 12), Ui.dp(a, 8), Ui.dp(a, 12), Ui.dp(a, 8));
        importBtn.setBackground(Ui.roundRect(a, Ui.ACCENT, Ui.ACCENT, 8, 0));
        importBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
                intent.addCategory(Intent.CATEGORY_OPENABLE);
                intent.setType("application/zip");
                try {
                    a.startActivityForResult(intent, REQ_PICK_DRIVER_ZIP);
                } catch (Throwable t) {
                    Toast.makeText(a, "No file picker available", Toast.LENGTH_SHORT).show();
                }
            }
        });
        drvBtns.addView(importBtn);

        TextView sysDrvBtn = new TextView(a);
        sysDrvBtn.setText("Use system default");
        sysDrvBtn.setTextColor(Ui.TEXT_PRIMARY);
        sysDrvBtn.setTextSize(13f);
        sysDrvBtn.setTypeface(android.graphics.Typeface.DEFAULT_BOLD);
        sysDrvBtn.setGravity(android.view.Gravity.CENTER);
        sysDrvBtn.setPadding(Ui.dp(a, 12), Ui.dp(a, 8), Ui.dp(a, 12), Ui.dp(a, 8));
        sysDrvBtn.setBackground(Ui.roundRect(a, Ui.BG_ELEVATED, Ui.BORDER, 8, 1));
        LinearLayout.LayoutParams sdlp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        sdlp.leftMargin = Ui.dp(a, 8);
        sysDrvBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                NativeBridge.selectDriver(a.getFilesDir().getAbsolutePath(), "system");
                NativeBridge.applyDriver(a.getFilesDir().getAbsolutePath());
                refreshDriverStatus(a, drvStatus);
            }
        });
        drvBtns.addView(sysDrvBtn, sdlp);
        drvCard.addView(drvBtns);
        refreshDriverStatus(a, drvStatus);
        root.addView(drvCard);

        // --- EXECUTION ---
        root.addView(Ui.sectionHeader(a, "EXECUTION"));
        LinearLayout execCard = Ui.card(a);

        final Switch autoStubSwitch = Ui.iosSwitch(a);
        autoStubSwitch.setChecked(prefs.getBoolean("auto_stub", false));
        execCard.addView(switchRow(a, "Auto-stub unimplemented APIs", autoStubSwitch));
        autoStubSwitch.setOnCheckedChangeListener(new CompoundButton.OnCheckedChangeListener() {
            @Override
            public void onCheckedChanged(CompoundButton buttonView, boolean isChecked) {
                prefs.edit().putBoolean("auto_stub", isChecked).apply();
                applyNow(a);
            }
        });

        // Keep running across guest abort() (bounded by ABORT_RETURN_LIMIT
        // per run) - some third-party SDKs abort during startup on checks
        // this emulator cannot satisfy yet. See LIMITATIONS.md.
        final Switch ignoreAbortSwitch = Ui.iosSwitch(a);
        ignoreAbortSwitch.setChecked(prefs.getBoolean("ignore_abort", false));
        execCard.addView(switchRow(a, "Ignore guest abort()", ignoreAbortSwitch));
        ignoreAbortSwitch.setOnCheckedChangeListener(new CompoundButton.OnCheckedChangeListener() {
            @Override
            public void onCheckedChanged(CompoundButton buttonView, boolean isChecked) {
                prefs.edit().putBoolean("ignore_abort", isChecked).apply();
                applyNow(a);
            }
        });

        final Switch netSwitch = Ui.iosSwitch(a);
        netSwitch.setChecked(prefs.getBoolean("network_access", false));
        execCard.addView(switchRow(a, "Network access", netSwitch));
        netSwitch.setOnCheckedChangeListener(new CompoundButton.OnCheckedChangeListener() {
            @Override
            public void onCheckedChanged(CompoundButton buttonView, boolean isChecked) {
                prefs.edit().putBoolean("network_access", isChecked).apply();
                applyNow(a);
            }
        });
        root.addView(execCard);

        scroll.addView(root);
        return scroll;
    }

    private static void applyNow(Context c) {
        loadPersisted(c);
    }

    /** Number field for a pixel dimension, styled like the rest of the app. */
    private static EditText dimInput(Context a) {
        EditText e = new EditText(a);
        e.setHint("Auto");
        e.setSingleLine(true);
        e.setTextSize(14f);
        e.setTextColor(Ui.TEXT_PRIMARY);
        e.setHintTextColor(Ui.TEXT_DIM);
        e.setBackgroundColor(Ui.BG_ELEVATED);
        e.setInputType(android.text.InputType.TYPE_CLASS_NUMBER);
        e.setPadding(Ui.dp(a, 10), Ui.dp(a, 8), Ui.dp(a, 10), Ui.dp(a, 8));
        return e;
    }

    /** Parse a typed pixel dimension; anything outside 160..4096 = 0 (auto). */
    private static int parseDim(String text) {
        if (text == null) return 0;
        String t = text.trim();
        if (t.isEmpty()) return 0;
        try {
            int v = Integer.parseInt(t);
            return (v >= 160 && v <= 4096) ? v : 0;
        } catch (NumberFormatException e) {
            return 0;
        }
    }

    private static int indexOf(String key, String[] keys) {
        for (int i = 0; i < keys.length; i++) {
            if (keys[i].equals(key)) return i;
        }
        return key.isEmpty() ? 0 : 1;
    }

    private static Spinner spinner(Context a, List<String> labels) {
        Spinner s = new Spinner(a, Spinner.MODE_DROPDOWN);
        ArrayAdapter<String> adapter = new ArrayAdapter<>(a,
                android.R.layout.simple_spinner_dropdown_item, labels);
        s.setAdapter(adapter);
        s.setBackground(Ui.roundRect(a, Ui.BG_ELEVATED, Ui.BORDER, 10, 1));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.topMargin = Ui.dp(a, 8);
        lp.bottomMargin = Ui.dp(a, 8);
        s.setLayoutParams(lp);
        return s;
    }

    private static RadioGroup choiceGroup(Context a, String[] labels, int checked, boolean vertical) {
        RadioGroup group = new RadioGroup(a);
        group.setOrientation(vertical ? RadioGroup.VERTICAL : RadioGroup.HORIZONTAL);
        group.setClipChildren(false);
        group.setClipToPadding(false);
        for (int i = 0; i < labels.length; i++) {
            android.widget.RadioButton rb = new android.widget.RadioButton(a);
            rb.setId(i + 1);
            rb.setText(labels[i]);
            rb.setTextSize(13f);
            rb.setSingleLine(true);
            rb.setTextColor(Ui.TEXT_SECONDARY);
            // Keep the radio bubble and label inside the row with room to
            // spare so nothing renders clipped at the top.
            rb.setGravity(android.view.Gravity.CENTER_VERTICAL);
            rb.setPadding(rb.getPaddingLeft(), Ui.dp(a, 8), rb.getPaddingRight(), Ui.dp(a, 8));
            LinearLayout.LayoutParams lp = vertical
                    ? new LinearLayout.LayoutParams(
                            LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT)
                    : new LinearLayout.LayoutParams(
                            0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
            group.addView(rb, lp);
        }
        group.check(checked + 1);
        LinearLayout.LayoutParams glp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        glp.topMargin = Ui.dp(a, 4);
        group.setLayoutParams(glp);
        return group;
    }

    private static LinearLayout switchRow(Context a, String title, Switch sw) {
        LinearLayout row = new LinearLayout(a);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(android.view.Gravity.CENTER_VERTICAL);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.topMargin = Ui.dp(a, 12);
        lp.bottomMargin = Ui.dp(a, 4);
        row.setLayoutParams(lp);
        row.setMinimumHeight(Ui.dp(a, 48));
        row.setClipChildren(false);
        row.setClipToPadding(false);

        TextView label = Ui.title(a, title, 15f);
        label.setPadding(0, Ui.dp(a, 2), 0, Ui.dp(a, 2));
        LinearLayout.LayoutParams tlp = new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        row.addView(label, tlp);
        LinearLayout.LayoutParams swlp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        swlp.gravity = android.view.Gravity.CENTER_VERTICAL;
        row.addView(sw, swlp);
        return row;
    }
}
