package org.i2d64;

import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.ContentValues;
import android.content.Context;
import android.net.Uri;
import android.os.Build;
import android.os.Environment;
import android.provider.MediaStore;
import android.view.Gravity;
import android.view.View;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStream;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;

/**
 * Real-time ring-buffer log and HLE call trace viewer with filter pills,
 * Refresh, Copy, and Clear actions.
 */
public final class LogsScreen {
    private static String lastSessionLogs;

    static void setLastSessionLogs(String logs) {
        lastSessionLogs = logs;
    }

    private static int filterMode = 0; // 0 = All, 1 = Runtime Log, 2 = HLE Calls

    private LogsScreen() {}

    /**
     * Save the currently visible log text as a .txt file in the shared
     * Downloads folder (MediaStore on Android 10+, direct file below).
     */
    static void saveToDownloads(Activity a, String text) {
        String name = "i2d64-log-"
                + new SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US).format(new Date())
                + ".txt";
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                ContentValues values = new ContentValues();
                values.put(MediaStore.MediaColumns.DISPLAY_NAME, name);
                values.put(MediaStore.MediaColumns.MIME_TYPE, "text/plain");
                values.put(MediaStore.MediaColumns.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS);
                Uri uri = a.getContentResolver()
                        .insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values);
                if (uri == null) {
                    throw new IllegalStateException("Downloads insert failed");
                }
                OutputStream out = a.getContentResolver().openOutputStream(uri);
                if (out == null) {
                    throw new IllegalStateException("Downloads open failed");
                }
                try {
                    out.write(text.getBytes("UTF-8"));
                } finally {
                    out.close();
                }
            } else {
                File dir = Environment.getExternalStoragePublicDirectory(
                        Environment.DIRECTORY_DOWNLOADS);
                if (!dir.exists() && !dir.mkdirs()) {
                    throw new IllegalStateException("Downloads folder unavailable");
                }
                FileOutputStream out = new FileOutputStream(new File(dir, name));
                try {
                    out.write(text.getBytes("UTF-8"));
                } finally {
                    out.close();
                }
            }
            Toast.makeText(a, "Saved to Downloads/" + name, Toast.LENGTH_LONG).show();
        } catch (Throwable t) {
            Toast.makeText(a, "Save failed: " + t, Toast.LENGTH_LONG).show();
        }
    }

    public static View create(final Activity a) {
        LinearLayout root = new LinearLayout(a);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(Ui.BG_PRIMARY);
        int pad = Ui.dp(a, 16);
        root.setPadding(pad, Ui.dp(a, 12), pad, Ui.dp(a, 20));

        // Top action buttons: Refresh, Copy, Clear
        LinearLayout actions = new LinearLayout(a);
        actions.setOrientation(LinearLayout.HORIZONTAL);
        actions.setGravity(Gravity.CENTER_VERTICAL);

        final TextView logView = Ui.mono(a, "");
        logView.setTextIsSelectable(true);

        final Runnable reload = new Runnable() {
            @Override
            public void run() {
                String full = lastSessionLogs == null ? NativeBridge.getLogs() : lastSessionLogs;
                if (full == null) full = "";
                if (filterMode == 1) {
                    int split = full.indexOf("\n== TRACED HLE CALLS ==");
                    logView.setText(split >= 0 ? full.substring(0, split).trim() : full);
                } else if (filterMode == 2) {
                    int split = full.indexOf("== TRACED HLE CALLS ==");
                    logView.setText(split >= 0 ? full.substring(split).trim() : full);
                } else {
                    logView.setText(full);
                }
            }
        };

        TextView refreshBtn = Ui.button(a, "Refresh", true, new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                reload.run();
            }
        });
        LinearLayout.LayoutParams lp1 = new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        lp1.rightMargin = Ui.dp(a, 8);
        actions.addView(refreshBtn, lp1);

        TextView copyBtn = Ui.button(a, "Copy", false, new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                ClipboardManager cm = (ClipboardManager) a.getSystemService(Context.CLIPBOARD_SERVICE);
                if (cm != null) {
                    cm.setPrimaryClip(ClipData.newPlainText("i2d64-logs", logView.getText()));
                    Toast.makeText(a, "Logs copied to clipboard", Toast.LENGTH_SHORT).show();
                }
            }
        });
        LinearLayout.LayoutParams lp2 = new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        lp2.rightMargin = Ui.dp(a, 8);
        actions.addView(copyBtn, lp2);

        TextView saveBtn = Ui.button(a, "Save", false, new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                saveToDownloads(a, logView.getText().toString());
            }
        });
        LinearLayout.LayoutParams lpSave = new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        lpSave.rightMargin = Ui.dp(a, 8);
        actions.addView(saveBtn, lpSave);

        TextView clearBtn = Ui.button(a, "Clear", false, new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                lastSessionLogs = null;
                NativeBridge.clearLogs();
                reload.run();
            }
        });
        LinearLayout.LayoutParams lp3 = new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        actions.addView(clearBtn, lp3);
        root.addView(actions);

        // Filter row: All / Runtime Log / Traced HLE Calls
        LinearLayout filterRow = new LinearLayout(a);
        filterRow.setOrientation(LinearLayout.HORIZONTAL);
        LinearLayout.LayoutParams frlp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        frlp.topMargin = Ui.dp(a, 8);
        frlp.bottomMargin = Ui.dp(a, 10);

        final String[] filterNames = new String[]{"All", "Runtime Log", "HLE Calls"};
        final TextView[] filterBtns = new TextView[3];
        final Runnable updateFilterStyle = new Runnable() {
            @Override
            public void run() {
                for (int i = 0; i < filterBtns.length; i++) {
                    boolean active = (i == filterMode);
                    filterBtns[i].setBackground(Ui.roundRect(a,
                            active ? Ui.ACCENT : Ui.BG_ELEVATED,
                            active ? Ui.ACCENT : Ui.BORDER,
                            8, 1));
                    filterBtns[i].setTextColor(active ? 0xFFFFFFFF : Ui.TEXT_SECONDARY);
                }
            }
        };

        for (int i = 0; i < filterNames.length; i++) {
            final int idx = i;
            TextView b = Ui.button(a, filterNames[i], i == filterMode, new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    filterMode = idx;
                    updateFilterStyle.run();
                    reload.run();
                }
            });
            filterBtns[i] = b;
            LinearLayout.LayoutParams blp = new LinearLayout.LayoutParams(
                    0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
            if (i < filterNames.length - 1) blp.rightMargin = Ui.dp(a, 6);
            filterRow.addView(b, blp);
        }
        updateFilterStyle.run();
        root.addView(filterRow, frlp);

        ScrollView scroll = new ScrollView(a);
        scroll.setFillViewport(true);
        scroll.setBackground(Ui.roundRect(a, Ui.BG_SURFACE, Ui.BORDER, 12, 1));
        int sp = Ui.dp(a, 12);
        scroll.setPadding(sp, sp, sp, sp);
        scroll.addView(logView);

        LinearLayout.LayoutParams slp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f);
        root.addView(scroll, slp);

        reload.run();
        return root;
    }
}
