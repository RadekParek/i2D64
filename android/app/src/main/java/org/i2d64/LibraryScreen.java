package org.i2d64;

import android.app.Activity;
import android.app.Dialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.ContentResolver;
import android.content.Context;
import android.database.Cursor;
import android.graphics.Bitmap;
import android.graphics.Canvas;
import android.graphics.LinearGradient;
import android.graphics.Paint;
import android.graphics.PorterDuff;
import android.graphics.PorterDuffXfermode;
import android.graphics.RectF;
import android.graphics.Shader;
import android.graphics.Typeface;
import android.net.Uri;
import android.provider.DocumentsContract;
import android.provider.OpenableColumns;
import android.text.Editable;
import android.text.TextUtils;
import android.text.TextWatcher;
import android.view.Gravity;
import android.view.View;
import android.view.Window;
import android.view.WindowManager;
import android.widget.EditText;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;

/**
 * Main library screen: search bar, action bar (Import Game / Import Folder / Rescan),
 * and app cards showing the app icon, small arm64/arm32 architecture text,
 * Play button, and Log button.
 */
public final class LibraryScreen {
    private static LinearLayout listContainer;
    private static TextView countBadge;
    private static String currentQuery = "";
    private static List<AppEntry> cachedEntries = new ArrayList<>();
    private static boolean importing = false;

    private LibraryScreen() {}

    public static File libraryDir(Context c) {
        File internal = new File(c.getFilesDir(), "apps");
        if (!internal.exists()) {
            //noinspection ResultOfMethodCallIgnored
            internal.mkdirs();
        }
        if (internal.exists() && internal.isDirectory()) {
            return internal;
        }
        File ext = c.getExternalFilesDir(null);
        File fallback = new File(ext != null ? ext : c.getFilesDir(), "apps");
        if (!fallback.exists()) {
            //noinspection ResultOfMethodCallIgnored
            fallback.mkdirs();
        }
        return fallback;
    }

    public static List<File> libraryDirs(Context c) {
        List<File> dirs = new ArrayList<>();
        File internal = new File(c.getFilesDir(), "apps");
        if (!internal.exists()) {
            //noinspection ResultOfMethodCallIgnored
            internal.mkdirs();
        }
        dirs.add(internal);

        try {
            File extBase = c.getExternalFilesDir(null);
            if (extBase != null) {
                File extApps = new File(extBase, "apps");
                if (!extApps.exists()) {
                    //noinspection ResultOfMethodCallIgnored
                    extApps.mkdirs();
                }
                if (!extApps.getAbsolutePath().equals(internal.getAbsolutePath())) {
                    dirs.add(extApps);
                }
            }
        } catch (Throwable ignored) {
        }
        return dirs;
    }

    public static View create(final MainActivity activity) {
        ScrollView scroll = new ScrollView(activity);
        scroll.setFillViewport(true);
        scroll.setBackgroundColor(Ui.BG_PRIMARY);

        LinearLayout root = new LinearLayout(activity);
        root.setOrientation(LinearLayout.VERTICAL);
        int pad = Ui.dp(activity, 16);
        root.setPadding(pad, Ui.dp(activity, 12), pad, Ui.dp(activity, 28));

        // Action row: Import Game + Import Folder + Rescan
        LinearLayout actions = new LinearLayout(activity);
        actions.setOrientation(LinearLayout.HORIZONTAL);
        actions.setGravity(Gravity.CENTER_VERTICAL);

        TextView addIpa = Ui.button(activity, "Import Game", true, new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                activity.pickIpaFile();
            }
        });
        LinearLayout.LayoutParams lp1 = new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 1.1f);
        lp1.rightMargin = Ui.dp(activity, 8);
        actions.addView(addIpa, lp1);

        TextView addFolder = Ui.button(activity, "Import Folder", false, new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                activity.pickIpaFolder();
            }
        });
        LinearLayout.LayoutParams lp2 = new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 1.1f);
        lp2.rightMargin = Ui.dp(activity, 8);
        actions.addView(addFolder, lp2);

        TextView refresh = Ui.button(activity, "Rescan", false, new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                refresh(activity);
            }
        });
        actions.addView(refresh);
        root.addView(actions);

        // Search box
        EditText search = new EditText(activity);
        search.setHint("Filter games by title or bundle ID...");
        search.setHintTextColor(Ui.TEXT_MUTED);
        search.setTextColor(Ui.TEXT_PRIMARY);
        search.setTextSize(14f);
        search.setSingleLine(true);
        search.setBackground(Ui.roundRect(activity, Ui.BG_SURFACE, Ui.BORDER, 10, 1));
        int sp = Ui.dp(activity, 12);
        search.setPadding(sp, Ui.dp(activity, 10), sp, Ui.dp(activity, 10));
        LinearLayout.LayoutParams slp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        slp.topMargin = Ui.dp(activity, 10);
        slp.bottomMargin = Ui.dp(activity, 12);
        search.addTextChangedListener(new TextWatcher() {
            @Override
            public void beforeTextChanged(CharSequence s, int start, int count, int after) {}

            @Override
            public void onTextChanged(CharSequence s, int start, int before, int count) {
                currentQuery = s != null ? s.toString().trim().toLowerCase(Locale.US) : "";
                renderList(activity);
            }

            @Override
            public void afterTextChanged(Editable s) {}
        });
        root.addView(search, slp);

        // Section header + count badge
        LinearLayout hdr = new LinearLayout(activity);
        hdr.setOrientation(LinearLayout.HORIZONTAL);
        hdr.setGravity(Gravity.CENTER_VERTICAL);
        TextView hdrTitle = Ui.sectionHeader(activity, "INSTALLED GAMES");
        LinearLayout.LayoutParams hlp = new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        hdr.addView(hdrTitle, hlp);

        countBadge = Ui.badge(activity, "0 GAMES", Ui.BG_ELEVATED, Ui.TEXT_SECONDARY);
        hdr.addView(countBadge);
        root.addView(hdr);

        listContainer = new LinearLayout(activity);
        listContainer.setOrientation(LinearLayout.VERTICAL);
        LinearLayout.LayoutParams llp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        llp.topMargin = Ui.dp(activity, 6);
        root.addView(listContainer, llp);

        scroll.addView(root);
        refresh(activity);
        return scroll;
    }

    public static void refresh(final Activity activity) {
        if (activity == null) return;
        List<AppEntry> merged = new ArrayList<>();
        List<File> dirs = libraryDirs(activity);
        for (File dir : dirs) {
            if (dir == null || !dir.exists()) continue;
            String raw = NativeBridge.scanLibrary(dir.getAbsolutePath());
            List<AppEntry> parsed = AppEntry.parseList(raw);
            for (AppEntry e : parsed) {
                if (!containsSourcePath(merged, e.sourcePath)) {
                    merged.add(e);
                }
            }
            // Java-side reconciliation: guarantee every imported file or folder in `dir`
            // is present in the library list even if native scan skipped or failed on it.
            File[] children = dir.listFiles();
            if (children != null) {
                for (File child : children) {
                    String cname = child.getName();
                    if (cname.startsWith(".") || cname.endsWith(".tmp") || "extracted".equals(cname)) {
                        continue;
                    }
                    if (!containsSourceOrChild(merged, child.getAbsolutePath())) {
                        merged.add(AppEntry.fromFileFallback(child));
                    }
                }
            }
        }
        Collections.sort(merged, new Comparator<AppEntry>() {
            @Override
            public int compare(AppEntry a, AppEntry b) {
                return a.title.toLowerCase(Locale.US).compareTo(b.title.toLowerCase(Locale.US));
            }
        });
        cachedEntries = merged;
        renderList(activity);
    }

    private static boolean containsSourcePath(List<AppEntry> list, String path) {
        if (path == null) return false;
        for (AppEntry e : list) {
            if (path.equals(e.sourcePath)) return true;
        }
        return false;
    }

    private static boolean containsSourceOrChild(List<AppEntry> list, String rootPath) {
        if (rootPath == null) return false;
        String prefix = rootPath.endsWith("/") ? rootPath : (rootPath + "/");
        for (AppEntry e : list) {
            if (rootPath.equals(e.sourcePath) || e.sourcePath.startsWith(prefix)) {
                return true;
            }
        }
        return false;
    }

    private static void renderList(final Activity activity) {
        if (listContainer == null) return;
        listContainer.removeAllViews();

        List<AppEntry> filtered = new ArrayList<>();
        for (AppEntry e : cachedEntries) {
            if (currentQuery.isEmpty()
                    || e.title.toLowerCase(Locale.US).contains(currentQuery)
                    || e.bundleId.toLowerCase(Locale.US).contains(currentQuery)
                    || e.executable.toLowerCase(Locale.US).contains(currentQuery)) {
                filtered.add(e);
            }
        }

        if (countBadge != null) {
            countBadge.setText(filtered.size() + (filtered.size() == 1 ? " GAME" : " GAMES"));
        }

        if (filtered.isEmpty()) {
            listContainer.addView(emptyState(activity));
            return;
        }

        for (final AppEntry entry : filtered) {
            listContainer.addView(appCard(activity, entry));
        }
    }

    private static View emptyState(Context c) {
        LinearLayout card = Ui.card(c);
        card.setGravity(Gravity.CENTER_HORIZONTAL);
        int p = Ui.dp(c, 24);
        card.setPadding(p, p, p, p);

        TextView title = Ui.title(c, importing ? "Importing Game..." : "No iOS Games in Library", 16f);
        title.setGravity(Gravity.CENTER);
        card.addView(title);

        TextView body = Ui.body(c,
                "Tap 'Import Game' to import a decrypted iOS .ipa archive, or 'Import Folder' "
                        + "to import a folder containing .ipa files or unpacked .app game bundles.\n\n"
                        + "Library path:\n" + libraryDir(c).getAbsolutePath());
        body.setGravity(Gravity.CENTER);
        body.setPadding(0, Ui.dp(c, 8), 0, 0);
        card.addView(body);
        return card;
    }

    private static View appCard(final Activity a, final AppEntry e) {
        LinearLayout card = Ui.card(a);
        card.setOrientation(LinearLayout.HORIZONTAL);
        card.setGravity(Gravity.CENTER_VERTICAL);

        // 1. App Icon
        ImageView icon = new ImageView(a);
        int iconPx = Ui.dp(a, 58);
        LinearLayout.LayoutParams ilp = new LinearLayout.LayoutParams(iconPx, iconPx);
        ilp.rightMargin = Ui.dp(a, 12);
        icon.setLayoutParams(ilp);
        icon.setImageBitmap(buildAppIcon(a, e, iconPx));
        icon.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                AppDetailsScreen.show(a, e);
            }
        });
        card.addView(icon);

        // 2. Title + small text showing arm64 or arm32
        LinearLayout meta = new LinearLayout(a);
        meta.setOrientation(LinearLayout.VERTICAL);
        LinearLayout.LayoutParams mlp = new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        meta.setLayoutParams(mlp);

        TextView title = Ui.title(a, e.title, 15.5f);
        title.setMaxLines(1);
        title.setEllipsize(TextUtils.TruncateAt.END);
        meta.addView(title);

        // Version always; the bundle ID only appears when the row is
        // tapped open (per request).
        String subText = e.version.isEmpty() ? "" : "v" + e.version;
        if (!subText.isEmpty()) {
            TextView sub = Ui.subtitle(a, subText);
            sub.setMaxLines(1);
            sub.setEllipsize(TextUtils.TruncateAt.END);
            sub.setPadding(0, Ui.dp(a, 1), 0, Ui.dp(a, 2));
            meta.addView(sub);
        }
        final TextView bundleIdLine = Ui.subtitle(a, e.bundleId.isEmpty() ? e.executable : e.bundleId);
        bundleIdLine.setMaxLines(1);
        bundleIdLine.setEllipsize(TextUtils.TruncateAt.END);
        bundleIdLine.setPadding(0, 0, 0, Ui.dp(a, 4));
        bundleIdLine.setVisibility(View.GONE);
        meta.addView(bundleIdLine);

        LinearLayout badges = new LinearLayout(a);
        badges.setOrientation(LinearLayout.HORIZONTAL);
        badges.setGravity(Gravity.CENTER_VERTICAL);

        final String archLabel = e.displayArch(); // "arm64" or "arm32"
        boolean is64 = "arm64".equals(archLabel);
        int archBg = is64 ? 0xFF143529 : 0xFF3B2814;
        int archFg = is64 ? Ui.SUCCESS : Ui.WARNING;

        TextView archText = new TextView(a);
        archText.setText(archLabel);
        archText.setSingleLine(true);
        archText.setIncludeFontPadding(false);
        archText.setTextColor(archFg);
        archText.setTextSize(11.5f);
        archText.setTypeface(Typeface.create(Typeface.MONOSPACE, Typeface.BOLD));
        archText.setBackground(Ui.roundRect(a, archBg, 0, 6, 0));
        archText.setPadding(Ui.dp(a, 8), Ui.dp(a, 2), Ui.dp(a, 8), Ui.dp(a, 2));
        LinearLayout.LayoutParams blp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        blp.rightMargin = Ui.dp(a, 6);
        badges.addView(archText, blp);

        if (e.encrypted) {
            TextView encBadge = Ui.badge(a, "encrypted", 0xFF3B1D1D, Ui.DANGER);
            encBadge.setSingleLine(true);
            badges.addView(encBadge, blp);
        } else if (e.isSwift) {
            TextView swBadge = Ui.badge(a, "swift", 0xFF2E1E0F, Ui.ACCENT);
            swBadge.setSingleLine(true);
            badges.addView(swBadge, blp);
        }
        meta.addView(badges);
        card.addView(meta);

        // 3. Action buttons on the right: Play button and Log button
        LinearLayout btnBox = new LinearLayout(a);
        btnBox.setOrientation(LinearLayout.HORIZONTAL);
        btnBox.setGravity(Gravity.CENTER_VERTICAL);

        TextView playBtn = new TextView(a);
        playBtn.setText("Play");
        playBtn.setTextColor(0xFFFFFFFF);
        playBtn.setTextSize(13f);
        playBtn.setTypeface(Typeface.DEFAULT_BOLD);
        playBtn.setGravity(Gravity.CENTER);
        int hp = Ui.dp(a, 13);
        int vp = Ui.dp(a, 8);
        playBtn.setPadding(hp, vp, hp, vp);
        playBtn.setBackground(Ui.roundRect(a, Ui.ACCENT, Ui.ACCENT, 8, 0));
        LinearLayout.LayoutParams plp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        plp.leftMargin = Ui.dp(a, 6);
        playBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                EmulatorActivity.launch(a, e);
            }
        });
        btnBox.addView(playBtn, plp);

        TextView cfgBtn = new TextView(a);
        cfgBtn.setText("Config");
        cfgBtn.setTextColor(Ui.TEXT_PRIMARY);
        cfgBtn.setTextSize(13f);
        cfgBtn.setTypeface(Typeface.DEFAULT_BOLD);
        cfgBtn.setGravity(Gravity.CENTER);
        cfgBtn.setPadding(Ui.dp(a, 11), vp, Ui.dp(a, 11), vp);
        cfgBtn.setBackground(Ui.roundRect(a, Ui.BG_ELEVATED, Ui.BORDER, 8, 1));
        LinearLayout.LayoutParams clp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        clp.leftMargin = Ui.dp(a, 6);
        cfgBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                GameConfig.show(a, e);
            }
        });
        btnBox.addView(cfgBtn, clp);

        TextView logBtn = new TextView(a);
        logBtn.setText("Log");
        logBtn.setTextColor(Ui.TEXT_PRIMARY);
        logBtn.setTextSize(13f);
        logBtn.setTypeface(Typeface.DEFAULT_BOLD);
        logBtn.setGravity(Gravity.CENTER);
        logBtn.setPadding(Ui.dp(a, 12), vp, Ui.dp(a, 12), vp);
        logBtn.setBackground(Ui.roundRect(a, Ui.BG_ELEVATED, Ui.BORDER, 8, 1));
        LinearLayout.LayoutParams llp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        llp.leftMargin = Ui.dp(a, 6);
        logBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                showAppLogDialog(a, e);
            }
        });
        btnBox.addView(logBtn, llp);

        card.addView(btnBox);

        card.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                // Tapping the game expands it to show the bundle ID (and
                // collapses it again); tap once more on the ID for details.
                if (bundleIdLine.getVisibility() == View.VISIBLE) {
                    bundleIdLine.setVisibility(View.GONE);
                } else {
                    bundleIdLine.setVisibility(View.VISIBLE);
                }
            }
        });
        bundleIdLine.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                AppDetailsScreen.show(a, e);
            }
        });
        return card;
    }

    public static void showAppLogDialog(final Activity a, final AppEntry e) {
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

        LinearLayout bar = new LinearLayout(a);
        bar.setOrientation(LinearLayout.HORIZONTAL);
        bar.setGravity(Gravity.CENTER_VERTICAL);

        TextView close = Ui.button(a, "← Back", false, new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                d.dismiss();
            }
        });
        bar.addView(close);

        TextView hdr = Ui.title(a, "Log: " + e.title + " (" + e.displayArch() + ")", 15f);
        hdr.setMaxLines(1);
        hdr.setEllipsize(TextUtils.TruncateAt.END);
        hdr.setPadding(Ui.dp(a, 10), 0, Ui.dp(a, 10), 0);
        LinearLayout.LayoutParams hlp = new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        bar.addView(hdr, hlp);

        final TextView logTv = Ui.mono(a, buildGameLogReport(e));
        logTv.setTextIsSelectable(true);

        TextView copy = Ui.button(a, "Copy", true, new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                ClipboardManager cm = (ClipboardManager) a.getSystemService(Context.CLIPBOARD_SERVICE);
                if (cm != null) {
                    cm.setPrimaryClip(ClipData.newPlainText("i2d64-game-log", logTv.getText()));
                    Toast.makeText(a, "Logs copied to clipboard", Toast.LENGTH_SHORT).show();
                }
            }
        });
        bar.addView(copy);

        if (a instanceof MainActivity) {
            TextView tabBtn = Ui.button(a, "Logs Tab", false, new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    d.dismiss();
                    ((MainActivity) a).openLogsTab();
                }
            });
            LinearLayout.LayoutParams tlp = new LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT);
            tlp.leftMargin = Ui.dp(a, 6);
            bar.addView(tabBtn, tlp);
        }

        box.addView(bar);

        ScrollView sv = new ScrollView(a);
        sv.setFillViewport(true);
        sv.setBackground(Ui.roundRect(a, Ui.BG_SURFACE, Ui.BORDER, 10, 1));
        int sp = Ui.dp(a, 12);
        sv.setPadding(sp, sp, sp, sp);
        sv.addView(logTv);

        LinearLayout.LayoutParams slp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f);
        slp.topMargin = Ui.dp(a, 12);
        box.addView(sv, slp);

        d.setContentView(box);
        d.show();
    }

    private static String buildGameLogReport(AppEntry e) {
        StringBuilder sb = new StringBuilder();
        sb.append("Game: ").append(e.title);
        if (!e.bundleId.isEmpty()) {
            sb.append(" (").append(e.bundleId).append(")");
        }
        sb.append("\nArchitecture: ").append(e.displayArch()).append("\n\n");

        String runtimeLogs = NativeBridge.getLogs();
        if (runtimeLogs != null && !runtimeLogs.trim().isEmpty()) {
            sb.append(runtimeLogs.trim()).append("\n");
        }
        if (!e.hasArm64) {
            sb.append("\n=== CRASH HANDLER ===\n");
            sb.append("WHY IT CRASHED: The game is 32bit not 64bit.\n");
        }
        return sb.toString();
    }

    public static Bitmap buildAppIcon(Context c, AppEntry e, int sizePx) {
        Bitmap raw = e.decodeIcon();
        Bitmap out = Bitmap.createBitmap(sizePx, sizePx, Bitmap.Config.ARGB_8888);
        Canvas canvas = new Canvas(out);
        Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);
        float radius = sizePx * 0.225f;
        RectF rect = new RectF(0, 0, sizePx, sizePx);

        if (raw != null) {
            canvas.drawRoundRect(rect, radius, radius, paint);
            paint.setXfermode(new PorterDuffXfermode(PorterDuff.Mode.SRC_IN));
            Bitmap scaled = Bitmap.createScaledBitmap(raw, sizePx, sizePx, true);
            canvas.drawBitmap(scaled, 0, 0, paint);
            paint.setXfermode(null);
        } else {
            int hash = Math.abs((e.title + e.bundleId).hashCode());
            int[][] palettes = new int[][]{
                    {0xFFFF6B2B, 0xFFB83214},
                    {0xFF3B82F6, 0xFF1D4ED8},
                    {0xFF10B981, 0xFF047857},
                    {0xFF8B5CF6, 0xFF5B21B6},
                    {0xFFEC4899, 0xFF9D174D},
                    {0xFFF59E0B, 0xFFB45309},
            };
            int[] pal = palettes[hash % palettes.length];
            paint.setShader(new LinearGradient(0, 0, sizePx, sizePx,
                    pal[0], pal[1], Shader.TileMode.CLAMP));
            canvas.drawRoundRect(rect, radius, radius, paint);
            paint.setShader(null);

            paint.setColor(0xFFFFFFFF);
            paint.setTypeface(Typeface.create(Typeface.DEFAULT, Typeface.BOLD));
            paint.setTextSize(sizePx * 0.42f);
            paint.setTextAlign(Paint.Align.CENTER);
            String initials = extractInitials(e.title);
            Paint.FontMetrics fm = paint.getFontMetrics();
            float textY = (sizePx - fm.ascent - fm.descent) / 2f;
            canvas.drawText(initials, sizePx / 2f, textY, paint);
        }

        Paint border = new Paint(Paint.ANTI_ALIAS_FLAG);
        border.setStyle(Paint.Style.STROKE);
        border.setStrokeWidth(Math.max(1f, sizePx * 0.02f));
        border.setColor(0x33FFFFFF);
        RectF inset = new RectF(1, 1, sizePx - 1, sizePx - 1);
        canvas.drawRoundRect(inset, radius, radius, border);
        return out;
    }

    private static String extractInitials(String title) {
        if (title == null || title.trim().isEmpty()) return "iOS";
        String t = title.trim();
        String[] parts = t.split("[\\s_\\-]+");
        if (parts.length >= 2 && !parts[0].isEmpty() && !parts[1].isEmpty()) {
            return ("" + parts[0].charAt(0) + parts[1].charAt(0)).toUpperCase(Locale.US);
        }
        return t.substring(0, Math.min(2, t.length())).toUpperCase(Locale.US);
    }

    private static String sanitizeFileName(String raw, String fallbackExt) {
        if (raw == null || raw.trim().isEmpty()) {
            return "imported_" + System.currentTimeMillis() + fallbackExt;
        }
        String name = raw.trim();
        while (name.endsWith("/") || name.endsWith("\\") || name.endsWith(":")) {
            name = name.substring(0, name.length() - 1).trim();
        }
        int slash = Math.max(name.lastIndexOf('/'), Math.max(name.lastIndexOf('\\'), name.lastIndexOf(':')));
        if (slash >= 0 && slash + 1 < name.length()) {
            name = name.substring(slash + 1);
        }
        name = name.replaceAll("[^a-zA-Z0-9._@~\\- ()\\[\\]]", "_");
        if (name.isEmpty() || name.equals(".") || name.equals("..")) {
            name = "imported_" + System.currentTimeMillis() + fallbackExt;
        }
        if (!fallbackExt.isEmpty()) {
            String lower = name.toLowerCase(Locale.US);
            if (!lower.endsWith(".ipa") && !lower.endsWith(".tipa") && !lower.endsWith(".zip")) {
                name = name + fallbackExt;
            }
        }
        return name;
    }

    public static void copyPickedFile(final Activity a, final Uri uri) {
        if (uri == null) return;
        importing = true;
        renderList(a);
        Toast.makeText(a, "Importing game...", Toast.LENGTH_SHORT).show();

        new Thread(new Runnable() {
            @Override
            public void run() {
                String rawName = queryDisplayName(a.getContentResolver(), uri);
                if (rawName == null || rawName.isEmpty()) {
                    rawName = uri.getLastPathSegment();
                }
                final String name = sanitizeFileName(rawName, ".ipa");
                final File dir = libraryDir(a);
                final File tmp = new File(dir, "." + name + ".tmp");
                final File dst = new File(dir, name);
                boolean copied = copyUriToFile(a.getContentResolver(), uri, tmp);
                if (copied && tmp.exists() && tmp.length() > 0) {
                    if (dst.exists()) {
                        //noinspection ResultOfMethodCallIgnored
                        dst.delete();
                    }
                    if (!tmp.renameTo(dst)) {
                        copyUriToFile(a.getContentResolver(), uri, dst);
                        //noinspection ResultOfMethodCallIgnored
                        tmp.delete();
                    }
                } else {
                    //noinspection ResultOfMethodCallIgnored
                    tmp.delete();
                    copied = copyUriToFile(a.getContentResolver(), uri, dst);
                }
                final boolean success = copied && dst.exists() && dst.length() > 0;
                final AppEntry fallbackEntry = success ? AppEntry.fromFileFallback(dst) : null;
                a.runOnUiThread(new Runnable() {
                    @Override
                    public void run() {
                        importing = false;
                        refresh(a);
                        if (success && fallbackEntry != null && !containsSourcePath(cachedEntries, dst.getAbsolutePath())) {
                            cachedEntries.add(fallbackEntry);
                            renderList(a);
                        }
                        if (success) {
                            Toast.makeText(a, "Imported " + name, Toast.LENGTH_SHORT).show();
                        } else {
                            Toast.makeText(a, "Failed to import " + name, Toast.LENGTH_LONG).show();
                        }
                    }
                });
            }
        }).start();
    }

    public static void copyPickedFolder(final Activity a, final Uri treeUri) {
        if (treeUri == null) return;
        importing = true;
        renderList(a);
        Toast.makeText(a, "Importing game folder...", Toast.LENGTH_SHORT).show();

        new Thread(new Runnable() {
            @Override
            public void run() {
                ContentResolver cr = a.getContentResolver();
                String rootDocId = DocumentsContract.getTreeDocumentId(treeUri);
                String rootName = queryDocDisplayName(cr, treeUri, rootDocId);
                File libDir = libraryDir(a);
                final List<File> importedFiles = new ArrayList<>();
                int count = importDocumentTree(cr, treeUri, rootDocId, rootName, libDir, 0, importedFiles);
                // If no nested .ipa/.app sub-bundles were matched, import the selected folder itself
                // as an app bundle directory so any game folder the user selects appears in the Library.
                if (count == 0) {
                    String folderName = sanitizeFileName(rootName, "");
                    if (!folderName.toLowerCase(Locale.US).endsWith(".app")) {
                        folderName = folderName + ".app";
                    }
                    File targetAppDir = new File(libDir, folderName);
                    if (copyDocDirectoryRecursive(cr, treeUri, rootDocId, targetAppDir, 0)) {
                        importedFiles.add(targetAppDir);
                        count = 1;
                    }
                }
                final int finalCount = count;
                a.runOnUiThread(new Runnable() {
                    @Override
                    public void run() {
                        importing = false;
                        refresh(a);
                        boolean addedAny = false;
                        for (File f : importedFiles) {
                            if (f != null && f.exists() && !containsSourceOrChild(cachedEntries, f.getAbsolutePath())) {
                                cachedEntries.add(AppEntry.fromFileFallback(f));
                                addedAny = true;
                            }
                        }
                        if (addedAny) {
                            renderList(a);
                        }
                        if (finalCount > 0) {
                            Toast.makeText(a,
                                    "Imported " + finalCount + (finalCount == 1 ? " iOS bundle" : " iOS bundles"),
                                    Toast.LENGTH_SHORT).show();
                        } else {
                            Toast.makeText(a,
                                    "Failed to read files from selected folder",
                                    Toast.LENGTH_LONG).show();
                        }
                    }
                });
            }
        }).start();
    }

    /**
     * Recursively inspects a SAF document directory for:
     * 1) `.ipa` / `.tipa` / `.zip` files
     * 2) `.app` directories (or directories directly containing `Info.plist`)
     * 3) `Payload/` directories or nested subdirectories (up to depth 4)
     */
    private static int importDocumentTree(
            ContentResolver cr,
            Uri treeUri,
            String dirDocId,
            String dirDisplayName,
            File libDir,
            int depth,
            List<File> importedFiles
    ) {
        if (depth > 4) return 0;
        List<DocNode> children = listChildren(cr, treeUri, dirDocId);
        if (children.isEmpty()) return 0;

        boolean hasInfoPlist = false;
        for (DocNode child : children) {
            if (!child.isDir && "info.plist".equalsIgnoreCase(child.name)) {
                hasInfoPlist = true;
                break;
            }
        }
        if (hasInfoPlist) {
            String folderName = sanitizeFileName(dirDisplayName, "");
            if (!folderName.toLowerCase(Locale.US).endsWith(".app")) {
                folderName = folderName + ".app";
            }
            File targetAppDir = new File(libDir, folderName);
            if (copyDocDirectoryRecursive(cr, treeUri, dirDocId, targetAppDir, 0)) {
                importedFiles.add(targetAppDir);
                return 1;
            }
            return 0;
        }

        int imported = 0;
        for (DocNode child : children) {
            String lower = child.name.toLowerCase(Locale.US);
            if (!child.isDir) {
                if (lower.endsWith(".ipa") || lower.endsWith(".tipa") || lower.endsWith(".zip")) {
                    String safe = sanitizeFileName(child.name, ".ipa");
                    File dst = new File(libDir, safe);
                    Uri fileUri = DocumentsContract.buildDocumentUriUsingTree(treeUri, child.docId);
                    if (copyUriToFile(cr, fileUri, dst)) {
                        importedFiles.add(dst);
                        imported++;
                    }
                }
            } else {
                if (lower.endsWith(".app")) {
                    String safe = sanitizeFileName(child.name, "");
                    if (!safe.toLowerCase(Locale.US).endsWith(".app")) {
                        safe = safe + ".app";
                    }
                    File targetAppDir = new File(libDir, safe);
                    if (copyDocDirectoryRecursive(cr, treeUri, child.docId, targetAppDir, 0)) {
                        importedFiles.add(targetAppDir);
                        imported++;
                    }
                } else {
                    imported += importDocumentTree(
                            cr, treeUri, child.docId, child.name, libDir, depth + 1, importedFiles);
                }
            }
        }
        return imported;
    }

    private static boolean copyDocDirectoryRecursive(
            ContentResolver cr,
            Uri treeUri,
            String dirDocId,
            File dstDir,
            int depth
    ) {
        if (depth > 12) return false;
        if (!dstDir.exists() && !dstDir.mkdirs()) {
            return false;
        }
        List<DocNode> children = listChildren(cr, treeUri, dirDocId);
        boolean any = false;
        for (DocNode child : children) {
            String safeName = sanitizeFileName(child.name, "");
            File target = new File(dstDir, safeName);
            if (child.isDir) {
                if (copyDocDirectoryRecursive(cr, treeUri, child.docId, target, depth + 1)) {
                    any = true;
                }
            } else {
                Uri fileUri = DocumentsContract.buildDocumentUriUsingTree(treeUri, child.docId);
                if (copyUriToFile(cr, fileUri, target)) {
                    any = true;
                }
            }
        }
        return any;
    }

    private static final class DocNode {
        final String docId;
        final String name;
        final boolean isDir;

        DocNode(String docId, String name, boolean isDir) {
            this.docId = docId;
            this.name = name;
            this.isDir = isDir;
        }
    }

    private static List<DocNode> listChildren(ContentResolver cr, Uri treeUri, String parentDocId) {
        List<DocNode> out = new ArrayList<>();
        Uri childrenUri = DocumentsContract.buildChildDocumentsUriUsingTree(treeUri, parentDocId);
        Cursor c = null;
        try {
            c = cr.query(childrenUri, new String[]{
                    DocumentsContract.Document.COLUMN_DOCUMENT_ID,
                    DocumentsContract.Document.COLUMN_DISPLAY_NAME,
                    DocumentsContract.Document.COLUMN_MIME_TYPE
            }, null, null, null);
            if (c != null) {
                while (c.moveToNext()) {
                    String id = c.getString(0);
                    String name = c.getString(1);
                    String mime = c.getString(2);
                    if (id == null || name == null) continue;
                    boolean isDir = DocumentsContract.Document.MIME_TYPE_DIR.equals(mime);
                    out.add(new DocNode(id, name, isDir));
                }
            }
        } catch (Throwable ignored) {
        } finally {
            if (c != null) c.close();
        }
        return out;
    }

    private static String queryDocDisplayName(ContentResolver cr, Uri treeUri, String docId) {
        Cursor c = null;
        try {
            Uri u = DocumentsContract.buildDocumentUriUsingTree(treeUri, docId);
            c = cr.query(u, new String[]{DocumentsContract.Document.COLUMN_DISPLAY_NAME}, null, null, null);
            if (c != null && c.moveToFirst()) {
                String n = c.getString(0);
                if (n != null && !n.isEmpty()) return n;
            }
        } catch (Throwable ignored) {
        } finally {
            if (c != null) c.close();
        }
        return docId;
    }

    private static boolean copyUriToFile(ContentResolver cr, Uri src, File dst) {
        InputStream in = null;
        OutputStream out = null;
        try {
            File parent = dst.getParentFile();
            if (parent != null && !parent.exists()) {
                //noinspection ResultOfMethodCallIgnored
                parent.mkdirs();
            }
            InputStream raw = cr.openInputStream(src);
            if (raw == null) return false;
            in = new java.io.BufferedInputStream(raw, 1 << 20);
            out = new java.io.BufferedOutputStream(new FileOutputStream(dst), 1 << 20);
            byte[] buf = new byte[1 << 20];
            int n;
            while ((n = in.read(buf)) >= 0) {
                if (n > 0) {
                    out.write(buf, 0, n);
                }
            }
            out.flush();
            return true;
        } catch (Throwable t) {
            return false;
        } finally {
            try {
                if (in != null) in.close();
            } catch (Throwable ignored) {}
            try {
                if (out != null) out.close();
            } catch (Throwable ignored) {}
        }
    }

    private static String queryDisplayName(ContentResolver cr, Uri uri) {
        Cursor c = null;
        try {
            c = cr.query(uri, new String[]{OpenableColumns.DISPLAY_NAME}, null, null, null);
            if (c != null && c.moveToFirst()) {
                return c.getString(0);
            }
        } catch (Throwable ignored) {
        } finally {
            if (c != null) c.close();
        }
        return null;
    }
}
