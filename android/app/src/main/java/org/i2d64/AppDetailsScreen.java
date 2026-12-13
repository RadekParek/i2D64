package org.i2d64;

import android.app.Activity;
import android.app.Dialog;
import android.graphics.Typeface;
import android.view.Gravity;
import android.view.View;
import android.view.Window;
import android.view.WindowManager;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.io.File;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;

/**
 * Full-screen sheet displaying game icon, actions, and the unified
 * Compatibility card (Engine, Minimum iOS Version, 64-bit/32-bit,
 * Encrypted/Decrypted, Version, and Bundle ID).
 */
public final class AppDetailsScreen {
    private AppDetailsScreen() {}

    public static void show(final Activity a, final AppEntry entry) {
        final Dialog dialog = new Dialog(a, android.R.style.Theme_Black_NoTitleBar);
        dialog.requestWindowFeature(Window.FEATURE_NO_TITLE);
        if (dialog.getWindow() != null) {
            dialog.getWindow().setLayout(
                    WindowManager.LayoutParams.MATCH_PARENT,
                    WindowManager.LayoutParams.MATCH_PARENT);
        }

        LinearLayout outer = new LinearLayout(a);


        Ui.padForCutout(outer);
        outer.setOrientation(LinearLayout.VERTICAL);
        outer.setBackgroundColor(Ui.BG_PRIMARY);

        // Top bar
        LinearLayout topBar = new LinearLayout(a);
        topBar.setOrientation(LinearLayout.HORIZONTAL);
        topBar.setGravity(Gravity.CENTER_VERTICAL);
        int pad = Ui.dp(a, 16);
        topBar.setPadding(pad, Ui.dp(a, 12), pad, Ui.dp(a, 12));

        TextView closeBtn = Ui.button(a, "← Back", false, new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                dialog.dismiss();
            }
        });
        topBar.addView(closeBtn);

        TextView barTitle = Ui.title(a, "Game Compatibility", 16f);
        barTitle.setPadding(Ui.dp(a, 14), 0, 0, 0);
        topBar.addView(barTitle);
        outer.addView(topBar);

        ScrollView scroll = new ScrollView(a);
        scroll.setFillViewport(true);

        final LinearLayout root = new LinearLayout(a);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(pad, Ui.dp(a, 4), pad, Ui.dp(a, 28));

        // Hero card
        LinearLayout hero = Ui.card(a);
        LinearLayout heroTop = new LinearLayout(a);
        heroTop.setOrientation(LinearLayout.HORIZONTAL);
        heroTop.setGravity(Gravity.CENTER_VERTICAL);

        ImageView icon = new ImageView(a);
        int iconPx = Ui.dp(a, 68);
        LinearLayout.LayoutParams ilp = new LinearLayout.LayoutParams(iconPx, iconPx);
        ilp.rightMargin = Ui.dp(a, 14);
        icon.setLayoutParams(ilp);
        icon.setImageBitmap(LibraryScreen.buildAppIcon(a, entry, iconPx));
        heroTop.addView(icon);

        LinearLayout heroText = new LinearLayout(a);
        heroText.setOrientation(LinearLayout.VERTICAL);
        heroText.addView(Ui.title(a, entry.title, 18f));
        TextView bid = Ui.subtitle(a, entry.bundleId.isEmpty() ? entry.executable : entry.bundleId);
        bid.setPadding(0, Ui.dp(a, 2), 0, Ui.dp(a, 6));
        heroText.addView(bid);

        int archBg = entry.hasArm64 ? 0xFF143529 : 0xFF3B1D1D;
        int archFg = entry.hasArm64 ? Ui.SUCCESS : Ui.DANGER;
        heroText.addView(Ui.badge(a, entry.hasArm64 ? "64-bit" : "32-bit", archBg, archFg));
        heroTop.addView(heroText);
        hero.addView(heroTop);

        // Action row: Play + Log + Remove
        LinearLayout btnRow = new LinearLayout(a);
        btnRow.setOrientation(LinearLayout.HORIZONTAL);
        LinearLayout.LayoutParams brlp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        brlp.topMargin = Ui.dp(a, 14);

        boolean canRun = entry.hasArm64 && !entry.encrypted;
        String launchLabel = entry.encrypted
                ? "Encrypted IPA"
                : (!entry.hasArm64 ? "Play (32-bit)" : "Play");
        TextView launchBtn = Ui.button(a, launchLabel, canRun, new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                dialog.dismiss();
                EmulatorActivity.launch(a, entry);
            }
        });
        LinearLayout.LayoutParams lbp = new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        lbp.rightMargin = Ui.dp(a, 8);
        btnRow.addView(launchBtn, lbp);

        TextView logBtn = Ui.button(a, "Log", false, new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                LibraryScreen.showAppLogDialog(a, entry);
            }
        });
        LinearLayout.LayoutParams logLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        logLp.rightMargin = Ui.dp(a, 8);
        btnRow.addView(logBtn, logLp);

        TextView delBtn = Ui.button(a, "Remove", false, new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                deleteRecursive(new File(entry.sourcePath));
                dialog.dismiss();
                LibraryScreen.refresh(a);
                Toast.makeText(a, "Removed " + entry.title, Toast.LENGTH_SHORT).show();
            }
        });
        btnRow.addView(delBtn);
        hero.addView(btnRow, brlp);
        root.addView(hero);

        // Parse native inspection metadata
        Map<String, String> meta = parseReport(NativeBridge.inspectApp(entry.sourcePath));

        String engine = meta.get("engine");
        if (engine == null || engine.isEmpty()) {
            engine = detectFallbackEngine(entry);
        }

        String minIos = meta.get("min_ios");
        if (minIos == null || minIos.isEmpty() || "unspecified".equalsIgnoreCase(minIos)) {
            minIos = "iOS 8.0+";
        } else if (!minIos.toLowerCase(Locale.US).startsWith("ios")) {
            minIos = "iOS " + minIos;
        }

        String bitness = entry.hasArm64 ? "64-bit (ARM64)" : "32-bit (ARMv7)";
        String encryption = entry.encrypted ? "Encrypted (FairPlay DRM)" : "Decrypted";

        String version = !entry.version.isEmpty() ? entry.version : meta.get("version");
        if (version == null || version.isEmpty()) {
            version = "1.0";
        }

        String bundleId = !entry.bundleId.isEmpty() ? entry.bundleId : meta.get("bundle_id");
        if (bundleId == null || bundleId.isEmpty()) {
            bundleId = entry.executable.isEmpty() ? "unknown" : entry.executable;
        }

        // Single Compatibility card
        root.addView(Ui.sectionHeader(a, "COMPATIBILITY"));
        LinearLayout compatCard = Ui.card(a);
        addCompatRow(a, compatCard, "Engine", engine, Ui.TEXT_PRIMARY);
        addCompatRow(a, compatCard, "Minimal iOS Version", minIos, Ui.TEXT_PRIMARY);
        addCompatRow(a, compatCard, "Architecture", bitness, entry.hasArm64 ? Ui.SUCCESS : Ui.DANGER);
        addCompatRow(a, compatCard, "Encryption", encryption, !entry.encrypted ? Ui.SUCCESS : Ui.DANGER);
        addCompatRow(a, compatCard, "Game Version", version, Ui.TEXT_PRIMARY);
        addCompatRow(a, compatCard, "Bundle ID", bundleId, Ui.TEXT_SECONDARY);
        root.addView(compatCard);

        scroll.addView(root);
        outer.addView(scroll, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f));

        dialog.setContentView(outer);
        dialog.show();
    }

    private static void addCompatRow(Activity a, LinearLayout card, String label, String value, int valueColor) {
        LinearLayout row = new LinearLayout(a);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(0, Ui.dp(a, 7), 0, Ui.dp(a, 7));

        TextView k = Ui.body(a, label);
        k.setTextColor(Ui.TEXT_SECONDARY);
        LinearLayout.LayoutParams klp = new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 0.44f);
        row.addView(k, klp);

        TextView v = Ui.body(a, value);
        v.setTextColor(valueColor);
        v.setTypeface(Typeface.DEFAULT_BOLD);
        v.setGravity(Gravity.END);
        v.setTextIsSelectable(true);
        LinearLayout.LayoutParams vlp = new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 0.56f);
        row.addView(v, vlp);

        card.addView(row);
    }

    private static Map<String, String> parseReport(String report) {
        Map<String, String> map = new HashMap<>();
        if (report == null) return map;
        for (String line : report.split("\n")) {
            int eq = line.indexOf('=');
            if (eq > 0) {
                String k = line.substring(0, eq).trim();
                String v = line.substring(eq + 1).trim();
                if (!map.containsKey(k)) {
                    map.put(k, v);
                }
            }
        }
        return map;
    }

    /** Only used for stale entries whose metadata predates engine detection. */
    private static String detectFallbackEngine(AppEntry entry) {
        return entry.isSwift ? "Native iOS (Swift / Metal)" : "Native iOS (Objective-C / C++)";
    }

    private static void deleteRecursive(File f) {
        if (f == null || !f.exists()) return;
        if (f.isDirectory()) {
            File[] children = f.listFiles();
            if (children != null) {
                for (File c : children) {
                    deleteRecursive(c);
                }
            }
        }
        //noinspection ResultOfMethodCallIgnored
        f.delete();
    }
}
