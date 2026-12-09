package org.i2d64;

import android.app.Activity;
import android.content.Context;
import android.content.SharedPreferences;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.AdapterView;
import android.widget.ArrayAdapter;
import android.widget.CompoundButton;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Spinner;
import android.widget.RadioButton;
import android.widget.RadioGroup;
import android.widget.Switch;
import android.widget.TextView;
import android.widget.Toast;

import java.util.ArrayList;
import java.util.List;

/**
 * Runtime settings screen: target iOS device model, HLE call tracing,
 * verbose debug logging, and auto-stub behavior.
 */
public final class SettingsScreen {
    private static final String PREFS = "i2d64_settings_v2";
    private static final String[] FALLBACK_MODELS = new String[]{
            "iPhone14,7\tiPhone 14\t1170x2532\t390x844\t3",
            "iPhone15,2\tiPhone 14 Pro\t1179x2556\t393x852\t3",
            "iPhone16,2\tiPhone 15 Pro Max\t1290x2796\t430x932\t3",
            "iPhone10,4\tiPhone 8\t750x1334\t375x667\t2",
            "iPad13,18\tiPad (10th gen)\t1640x2360\t820x1180\t2"
    };

    private SettingsScreen() {}

    private static final String[] SCALE_LABELS = {"Off", "0.5x", "2x", "3x"};
    private static final double[] SCALES = {1.0, 0.5, 2.0, 3.0};

    private static int scaleChoice(SharedPreferences prefs) {
        int i = prefs.getInt("scalehack", 0);
        return i >= 0 && i < SCALES.length ? i : 0;
    }

    public static void loadPersisted(Context c) {
        SharedPreferences prefs = c.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
        String deviceId = prefs.getString("device_id", "iPhone14,7");
        boolean autoStub = prefs.getBoolean("auto_stub", false);
        boolean traceHle = prefs.getBoolean("trace_hle", true);
        boolean verboseLog = prefs.getBoolean("verbose_log", false);
        boolean vsync = prefs.getBoolean("vsync", true);
        int refreshHz = prefs.getInt("refresh_rate_hz", 120);
        String logLevel = verboseLog ? "debug" : prefs.getString("log_level", "info");
        NativeBridge.applySettings(deviceId, autoStub, traceHle, logLevel, SCALES[scaleChoice(prefs)],
                prefs.getBoolean("network_access", false));
        NativeBridge.setDisplayRefreshRate(vsync, refreshHz);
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

        // 1. Target Device Model
        root.addView(Ui.sectionHeader(a, "TARGET IOS DEVICE"));
        LinearLayout devCard = Ui.card(a);
        devCard.addView(Ui.title(a, "Device Profile", 15f));
        devCard.addView(Ui.subtitle(a,
                "Configures UIScreen native bounds, scale factor, and sysctl hw.machine."));

        final List<String> modelIds = new ArrayList<>();
        final List<String> modelLabels = new ArrayList<>();
        String rawModels = NativeBridge.deviceModels();
        String[] lines = (rawModels != null && !rawModels.trim().isEmpty())
                ? rawModels.split("\n")
                : FALLBACK_MODELS;
        for (String line : lines) {
            if (line == null || line.trim().isEmpty()) continue;
            String[] cols = line.split("\t");
            if (cols.length >= 5) {
                modelIds.add(cols[0]);
                modelLabels.add(cols[1] + "  •  " + cols[0] + " (" + cols[2] + " @" + cols[4] + "x)");
            }
        }
        if (modelIds.isEmpty()) {
            for (String line : FALLBACK_MODELS) {
                String[] cols = line.split("\t");
                modelIds.add(cols[0]);
                modelLabels.add(cols[1] + "  •  " + cols[0] + " (" + cols[2] + " @" + cols[4] + "x)");
            }
        }

        final Spinner deviceSpinner = new Spinner(a, Spinner.MODE_DROPDOWN);
        ArrayAdapter<String> devAdapter = new ArrayAdapter<String>(
                a, android.R.layout.simple_spinner_item, modelLabels) {
            @Override
            public View getView(int position, View convertView, ViewGroup parent) {
                TextView tv = (TextView) super.getView(position, convertView, parent);
                tv.setTextColor(Ui.TEXT_PRIMARY);
                tv.setTextSize(14f);
                int p = Ui.dp(a, 12);
                tv.setPadding(p, p, p, p);
                return tv;
            }

            @Override
            public View getDropDownView(int position, View convertView, ViewGroup parent) {
                TextView tv = (TextView) super.getDropDownView(position, convertView, parent);
                tv.setBackgroundColor(Ui.BG_ELEVATED);
                tv.setTextColor(Ui.TEXT_PRIMARY);
                tv.setTextSize(14f);
                int p = Ui.dp(a, 14);
                tv.setPadding(p, p, p, p);
                return tv;
            }
        };
        deviceSpinner.setAdapter(devAdapter);
        deviceSpinner.setBackground(Ui.roundRect(a, Ui.BG_ELEVATED, Ui.BORDER, 10, 1));
        LinearLayout.LayoutParams dlp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        dlp.topMargin = Ui.dp(a, 10);

        String currentDev = prefs.getString("device_id", "iPhone14,7");
        int devIdx = modelIds.indexOf(currentDev);
        if (devIdx >= 0) deviceSpinner.setSelection(devIdx);
        devCard.addView(deviceSpinner, dlp);
        root.addView(devCard);

        // 2. Logging & Diagnostics
        root.addView(Ui.sectionHeader(a, "LOGGING & DIAGNOSTICS"));
        LinearLayout logCard = Ui.card(a);

        final Switch traceHleSwitch = new Switch(a);
        traceHleSwitch.setChecked(prefs.getBoolean("trace_hle", true));
        logCard.addView(switchRow(a,
                "Trace HLE Calls",
                "Record every host HLE call, Objective-C selector (objc_msgSend), and Darwin syscall into the Logs tab.",
                traceHleSwitch));

        View div1 = new View(a);
        div1.setBackgroundColor(Ui.BORDER);
        LinearLayout.LayoutParams divLp1 = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, Ui.dp(a, 1));
        divLp1.topMargin = Ui.dp(a, 12);
        divLp1.bottomMargin = Ui.dp(a, 12);
        logCard.addView(div1, divLp1);

        final Switch verboseSwitch = new Switch(a);
        verboseSwitch.setChecked(prefs.getBoolean("verbose_log", false));
        logCard.addView(switchRow(a,
                "Verbose Logging (Debug)",
                "Emit detailed loader, Mach-O fixup, selector resolution, and HLE debug messages to the runtime log.",
                verboseSwitch));
        root.addView(logCard);

        // 3. Display & Frame Pacing (VSync & 120Hz+)
        root.addView(Ui.sectionHeader(a, "DISPLAY & FRAME PACING"));
        LinearLayout dispCard = Ui.card(a);
        final Switch vsyncSwitch = new Switch(a);
        vsyncSwitch.setChecked(prefs.getBoolean("vsync", true));
        dispCard.addView(switchRow(a,
                "VSync & ProMotion (120Hz+)",
                "Synchronize CADisplayLink & swap interval to the host display's native refresh rate (up to 120Hz/144Hz). Disable for uncapped FPS.",
                vsyncSwitch));
        final Switch showHudSwitch = new Switch(a);
        showHudSwitch.setChecked(prefs.getBoolean("show_hud", true));
        dispCard.addView(switchRow(a, "Show HUD", "Show FPS and draw calls in games.", showHudSwitch));
        dispCard.addView(Ui.subtitle(a, "Scalehack"));
        dispCard.addView(Ui.subtitle(a, "OpenGL ES render resolution. Applies when you relaunch a game."));
        final RadioGroup scaleOptions = new RadioGroup(a);
        scaleOptions.setOrientation(RadioGroup.HORIZONTAL);
        final int[] scaleIds = new int[SCALES.length];
        for (int i = 0; i < scaleIds.length; i++) {
            RadioButton option = new RadioButton(a);
            scaleIds[i] = View.generateViewId();
            option.setId(scaleIds[i]);
            option.setText(SCALE_LABELS[i]);
            option.setTextColor(Ui.TEXT_PRIMARY);
            scaleOptions.addView(option);
        }
        scaleOptions.check(scaleIds[scaleChoice(prefs)]);
        dispCard.addView(scaleOptions);
        root.addView(dispCard);

        // 4. Execution Policy
        root.addView(Ui.sectionHeader(a, "EXECUTION POLICY"));
        LinearLayout execCard = Ui.card(a);

        final Switch autoStubSwitch = new Switch(a);
        autoStubSwitch.setChecked(prefs.getBoolean("auto_stub", false));
        execCard.addView(switchRow(a,
                "Auto-Stub Unimplemented Symbols",
                "When off (default), calling an unimplemented iOS symbol halts immediately and displays the exact missing symbol. Enable to return 0 and continue.",
                autoStubSwitch));
        final Switch networkSwitch = new Switch(a);
        networkSwitch.setChecked(prefs.getBoolean("network_access", false));
        execCard.addView(switchRow(a, "Network access",
                "Allow games to connect to the network. Applies when you relaunch a game.", networkSwitch));
        root.addView(execCard);

        final Runnable persistAndApply = new Runnable() {
            @Override
            public void run() {
                int idx = deviceSpinner.getSelectedItemPosition();
                String devId = (idx >= 0 && idx < modelIds.size()) ? modelIds.get(idx) : "iPhone14,7";
                boolean autoStub = autoStubSwitch.isChecked();
                boolean traceHle = traceHleSwitch.isChecked();
                boolean verbose = verboseSwitch.isChecked();
                boolean vsync = vsyncSwitch.isChecked();
                String level = verbose ? "debug" : "info";
                int selected = 0;
                for (int i = 0; i < scaleIds.length; i++) {
                    if (scaleIds[i] == scaleOptions.getCheckedRadioButtonId()) selected = i;
                }

                prefs.edit()
                        .putString("device_id", devId)
                        .putBoolean("auto_stub", autoStub)
                        .putBoolean("trace_hle", traceHle)
                        .putBoolean("verbose_log", verbose)
                        .putBoolean("vsync", vsync)
                        .putBoolean("network_access", networkSwitch.isChecked())
                        .putBoolean("show_hud", showHudSwitch.isChecked())
                        .putString("log_level", level)
                        .putInt("scalehack", selected)
                        .apply();

                NativeBridge.applySettings(devId, autoStub, traceHle, level, SCALES[selected],
                        networkSwitch.isChecked());
                NativeBridge.setDisplayRefreshRate(vsync, prefs.getInt("refresh_rate_hz", 120));
            }
        };

        deviceSpinner.setOnItemSelectedListener(new AdapterView.OnItemSelectedListener() {
            private boolean initialized = false;

            @Override
            public void onItemSelected(AdapterView<?> parent, View view, int position, long id) {
                if (!initialized) {
                    initialized = true;
                    return;
                }
                persistAndApply.run();
            }

            @Override
            public void onNothingSelected(AdapterView<?> parent) {}
        });

        CompoundButton.OnCheckedChangeListener toggleListener = new CompoundButton.OnCheckedChangeListener() {
            @Override
            public void onCheckedChanged(CompoundButton buttonView, boolean isChecked) {
                persistAndApply.run();
            }
        };
        traceHleSwitch.setOnCheckedChangeListener(toggleListener);
        verboseSwitch.setOnCheckedChangeListener(toggleListener);
        vsyncSwitch.setOnCheckedChangeListener(toggleListener);
        showHudSwitch.setOnCheckedChangeListener(toggleListener);
        networkSwitch.setOnCheckedChangeListener(toggleListener);
        autoStubSwitch.setOnCheckedChangeListener(toggleListener);
        scaleOptions.setOnCheckedChangeListener((group, id) -> persistAndApply.run());

        // Save button
        TextView saveBtn = Ui.button(a, "Save & Apply Settings", true, new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                persistAndApply.run();
                Toast.makeText(a, "Settings applied", Toast.LENGTH_SHORT).show();
            }
        });
        LinearLayout.LayoutParams sblp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        sblp.topMargin = Ui.dp(a, 14);
        root.addView(saveBtn, sblp);

        scroll.addView(root);
        return scroll;
    }

    private static View switchRow(Context c, String titleText, String subText, Switch sw) {
        LinearLayout row = new LinearLayout(c);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);

        LinearLayout textCol = new LinearLayout(c);
        textCol.setOrientation(LinearLayout.VERTICAL);
        LinearLayout.LayoutParams tlp = new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        tlp.rightMargin = Ui.dp(c, 12);
        textCol.setLayoutParams(tlp);

        textCol.addView(Ui.title(c, titleText, 15f));
        TextView sub = Ui.subtitle(c, subText);
        sub.setPadding(0, Ui.dp(c, 2), 0, 0);
        textCol.addView(sub);

        row.addView(textCol);
        row.addView(sw);
        return row;
    }
}
