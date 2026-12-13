package org.i2d64;

import android.app.Activity;
import android.app.Dialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.graphics.Typeface;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.view.DisplayCutout;
import android.view.WindowInsets;
import android.view.Gravity;
import android.view.View;
import android.view.Window;
import android.view.WindowManager;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

/**
 * Main host activity for the i2D64 Android frontend.
 * Provides a dark, responsive shell with 4 tabs:
 * Library, Settings, and Logs.
 */
public final class MainActivity extends Activity {
    private static final int REQ_PICK_IPA = 1001;
    private static final int REQ_PICK_FOLDER = 1002;

    private FrameLayout contentFrame;
    private final TextView[] tabLabels = new TextView[3];
    private final View[] tabIndicators = new View[3];
    private int activeTab = 0;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        requestWindowFeature(Window.FEATURE_NO_TITLE);
        configureStatusBar();
        SettingsScreen.loadPersisted(this);
        // Help the native side find the game session log from the Logs tab
        // even when no game runs in this process (e.g. after an APK crash).
        java.io.File dataDir = getExternalFilesDir(null);
        NativeBridge.rememberSandboxRoot(new java.io.File(
                dataDir != null ? dataDir : getFilesDir(), "sandbox").getAbsolutePath());

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(Ui.BG_PRIMARY);

        // Keep content clear of the display cutout (notch): a small top
        // inset so the first row is not clipped or hidden behind it.
        if (Build.VERSION.SDK_INT >= 28) {
            root.setOnApplyWindowInsetsListener(
                    new View.OnApplyWindowInsetsListener() {
                        @Override
                        public WindowInsets onApplyWindowInsets(View v, WindowInsets insets) {
                            DisplayCutout cutout = insets.getDisplayCutout();
                            if (cutout != null && cutout.getSafeInsetTop() > 0) {
                                v.setPadding(v.getPaddingLeft(),
                                        cutout.getSafeInsetTop() + Ui.dp(MainActivity.this, 4),
                                        v.getPaddingRight(), v.getPaddingBottom());
                            }
                            return insets;
                        }
                    });
        }

        contentFrame = new FrameLayout(this);
        LinearLayout.LayoutParams clp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f);
        root.addView(contentFrame, clp);

        root.addView(buildBottomNav());

        setContentView(root);
        selectTab(0);
    }

    @Override
    protected void onResume() {
        super.onResume();
        Ui.applyImmersiveFullscreen(getWindow());
        if (activeTab == 0) {
            LibraryScreen.refresh(this);
        }
    }

    @Override
    public void onWindowFocusChanged(boolean hasFocus) {
        super.onWindowFocusChanged(hasFocus);
        if (hasFocus) {
            Ui.applyImmersiveFullscreen(getWindow());
        }
    }

    public static void showCrashHandlerDialog(final Activity a, String rawReport) {
        if (a == null || rawReport == null || rawReport.isEmpty()) return;

        String appTitle = "Game";
        String reason = rawReport;
        String details = rawReport;
        int firstTab = rawReport.indexOf('\t');
        if (firstTab >= 0) {
            appTitle = rawReport.substring(0, firstTab);
            int secondTab = rawReport.indexOf('\t', firstTab + 1);
            if (secondTab >= 0) {
                reason = rawReport.substring(firstTab + 1, secondTab);
                details = rawReport.substring(secondTab + 1);
            } else {
                reason = rawReport.substring(firstTab + 1);
            }
        }

        final Dialog d = new Dialog(a, android.R.style.Theme_Black_NoTitleBar);
        d.requestWindowFeature(Window.FEATURE_NO_TITLE);
        if (d.getWindow() != null) {
            d.getWindow().setLayout(
                    WindowManager.LayoutParams.MATCH_PARENT,
                    WindowManager.LayoutParams.MATCH_PARENT);
        }

        LinearLayout box = new LinearLayout(a);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setBackgroundColor(Ui.BG_PRIMARY);
        int p = Ui.dp(a, 16);
        box.setPadding(p, p, p, p);

        // Top Header Bar
        LinearLayout topBar = new LinearLayout(a);
        topBar.setOrientation(LinearLayout.HORIZONTAL);
        topBar.setGravity(Gravity.CENTER_VERTICAL);

        TextView badge = Ui.badge(a, "CRASH HANDLER", 0xFF3B1D1D, Ui.DANGER);
        topBar.addView(badge);

        TextView hdrTitle = Ui.title(a, appTitle, 16f);
        hdrTitle.setPadding(Ui.dp(a, 10), 0, Ui.dp(a, 10), 0);
        LinearLayout.LayoutParams hlp = new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        topBar.addView(hdrTitle, hlp);

        TextView closeBtn = Ui.button(a, "Close", false, new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                d.dismiss();
            }
        });
        topBar.addView(closeBtn);
        box.addView(topBar);

        // Prominent "Why It Crashed" Summary Card
        LinearLayout reasonCard = Ui.card(a);
        reasonCard.setBackground(Ui.roundRect(a, 0xFF221419, Ui.DANGER, 10, 1));
        TextView whyHdr = Ui.sectionHeader(a, "WHY THE GAME CRASHED");
        whyHdr.setPadding(0, 0, 0, Ui.dp(a, 6));
        whyHdr.setTextColor(0xFFFCA5A5);
        reasonCard.addView(whyHdr);

        TextView reasonTv = new TextView(a);
        reasonTv.setText(reason);
        reasonTv.setTextColor(0xFFFFFFFF);
        reasonTv.setTextSize(15f);
        reasonTv.setTypeface(Typeface.DEFAULT_BOLD);
        reasonTv.setTextIsSelectable(true);
        reasonCard.addView(reasonTv);
        box.addView(reasonCard);

        // Diagnostic Crash Report & End-of-Log View
        final String fullCopyText = "Game: " + appTitle + "\nWhy it crashed: " + reason + "\n\n" + details;
        final TextView detailsTv = Ui.mono(a, details);
        detailsTv.setTextIsSelectable(true);

        ScrollView sv = new ScrollView(a);
        sv.setFillViewport(true);
        sv.setBackground(Ui.roundRect(a, Ui.BG_SURFACE, Ui.BORDER, 10, 1));
        int sp = Ui.dp(a, 12);
        sv.setPadding(sp, sp, sp, sp);
        sv.addView(detailsTv);

        LinearLayout.LayoutParams slp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f);
        slp.topMargin = Ui.dp(a, 8);
        slp.bottomMargin = Ui.dp(a, 12);
        box.addView(sv, slp);

        // Bottom Action Buttons
        LinearLayout actions = new LinearLayout(a);
        actions.setOrientation(LinearLayout.HORIZONTAL);
        actions.setGravity(Gravity.CENTER_VERTICAL);

        TextView copyBtn = Ui.button(a, "Copy Crash Report", true, new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                ClipboardManager cm = (ClipboardManager) a.getSystemService(Context.CLIPBOARD_SERVICE);
                if (cm != null) {
                    cm.setPrimaryClip(ClipData.newPlainText("i2d64-crash-report", fullCopyText));
                    Toast.makeText(a, "Crash report copied", Toast.LENGTH_SHORT).show();
                }
            }
        });
        LinearLayout.LayoutParams cbp = new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        cbp.rightMargin = Ui.dp(a, 8);
        actions.addView(copyBtn, cbp);

        if (a instanceof MainActivity) {
            TextView logsBtn = Ui.button(a, "Open Logs Tab", false, new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    d.dismiss();
                    ((MainActivity) a).openLogsTab();
                }
            });
            actions.addView(logsBtn);
        }

        box.addView(actions);
        d.setContentView(box);
        Ui.applyImmersiveFullscreen(d.getWindow());
        d.show();
    }

    private void configureStatusBar() {
        Ui.applyImmersiveFullscreen(getWindow());
    }

    private View buildBottomNav() {
        LinearLayout navWrap = new LinearLayout(this);
        navWrap.setOrientation(LinearLayout.VERTICAL);
        navWrap.setBackgroundColor(Ui.BG_SURFACE);

        View topBorder = new View(this);
        topBorder.setBackgroundColor(Ui.BORDER);
        navWrap.addView(topBorder, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, Ui.dp(this, 1)));

        LinearLayout nav = new LinearLayout(this);
        nav.setOrientation(LinearLayout.HORIZONTAL);
        nav.setGravity(Gravity.CENTER);
        nav.setPadding(Ui.dp(this, 6), Ui.dp(this, 6), Ui.dp(this, 6), Ui.dp(this, 8));

        String[] names = new String[]{"Library", "Settings", "Logs"};
        for (int i = 0; i < names.length; i++) {
            final int idx = i;
            LinearLayout cell = new LinearLayout(this);
            cell.setOrientation(LinearLayout.VERTICAL);
            cell.setGravity(Gravity.CENTER);
            int padV = Ui.dp(this, 6);
            cell.setPadding(0, padV, 0, padV);

            View indicator = new View(this);
            LinearLayout.LayoutParams ilp = new LinearLayout.LayoutParams(
                    Ui.dp(this, 24), Ui.dp(this, 3));
            ilp.bottomMargin = Ui.dp(this, 5);
            indicator.setLayoutParams(ilp);
            indicator.setBackground(Ui.roundRect(this, Ui.ACCENT, 0, 2, 0));
            tabIndicators[i] = indicator;
            cell.addView(indicator);

            TextView label = new TextView(this);
            label.setText(names[i]);
            label.setTextSize(13f);
            label.setGravity(Gravity.CENTER);
            tabLabels[i] = label;
            cell.addView(label);

            cell.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    selectTab(idx);
                }
            });

            LinearLayout.LayoutParams clp = new LinearLayout.LayoutParams(
                    0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
            nav.addView(cell, clp);
        }

        navWrap.addView(nav);
        return navWrap;
    }

    public void openLogsTab() {
        selectTab(2);
    }

    public void selectTab(int index) {
        activeTab = index;
        for (int i = 0; i < tabLabels.length; i++) {
            boolean sel = (i == index);
            tabLabels[i].setTextColor(sel ? Ui.ACCENT : Ui.TEXT_SECONDARY);
            tabLabels[i].setTypeface(Typeface.create(Typeface.DEFAULT,
                    sel ? Typeface.BOLD : Typeface.NORMAL));
            tabIndicators[i].setVisibility(sel ? View.VISIBLE : View.INVISIBLE);
        }

        contentFrame.removeAllViews();
        View page;
        switch (index) {
            case 0:
                page = LibraryScreen.create(this);
                break;
            case 1:
                page = SettingsScreen.create(this);
                break;
            default:
                page = LogsScreen.create(this);
                break;
        }
        contentFrame.addView(page, new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT));
    }

    public void pickIpaFile() {
        try {
            Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
            intent.addCategory(Intent.CATEGORY_OPENABLE);
            intent.setType("*/*");
            startActivityForResult(intent, REQ_PICK_IPA);
        } catch (Throwable ignored) {
        }
    }

    public void pickIpaFolder() {
        if (Build.VERSION.SDK_INT >= 21) {
            try {
                Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT_TREE);
                startActivityForResult(intent, REQ_PICK_FOLDER);
            } catch (Throwable ignored) {
            }
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        SettingsScreen.onActivityResult(this, requestCode, resultCode, data);
        if (requestCode == EmulatorActivity.REQUEST_PLAY) {
            if (resultCode == Activity.RESULT_OK && data != null) {
                LogsScreen.setLastSessionLogs(data.getStringExtra(EmulatorActivity.EXTRA_LOGS));
                showCrashHandlerDialog(this, data.getStringExtra(EmulatorActivity.EXTRA_CRASH));
            } else {
                LogsScreen.setLastSessionLogs(null);
                showCrashHandlerDialog(this,
                        "Game\tThe Android game process ended unexpectedly"
                        + "\tLook for the i2D64, AndroidRuntime and libc entries in Android logcat.");
            }
            return;
        }
        if (resultCode != Activity.RESULT_OK || data == null) return;
        Uri uri = data.getData();
        if (uri == null) return;

        if (requestCode == REQ_PICK_IPA) {
            LibraryScreen.copyPickedFile(this, uri);
        } else if (requestCode == REQ_PICK_FOLDER) {
            LibraryScreen.copyPickedFolder(this, uri);
        }
    }
}
