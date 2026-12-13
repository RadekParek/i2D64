package org.i2d64;

import android.content.Context;
import android.graphics.Bitmap;
import android.graphics.BitmapShader;
import android.graphics.Canvas;
import android.graphics.LinearGradient;
import android.graphics.Matrix;
import android.graphics.Paint;
import android.graphics.RectF;
import android.graphics.Shader;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.text.TextUtils;
import android.util.TypedValue;
import android.os.Build;
import android.view.Gravity;
import android.view.View;
import android.view.Window;
import android.view.WindowManager;
import android.widget.LinearLayout;
import android.widget.TextView;

/**
 * Design system and iOS squircle icon renderer for the i2D64 frontend.
 */
final class Ui {

    static final int BG = 0xFF0A0D12;
    static final int SURFACE = 0xFF111620;
    static final int CARD = 0xFF161C28;
    static final int CARD_ALT = 0xFF1C2434;
    static final int BORDER = 0xFF252F42;

    static final int ACCENT = 0xFFFF5500;
    static final int ACCENT_DARK = 0xFFCC4400;
    static final int TEXT = 0xFFF1F5F9;
    static final int TEXT_SUB = 0xFF94A3B8;
    static final int TEXT_DIM = 0xFF64748B;

    static final int OK = 0xFF10B981;
    static final int WARN = 0xFFF59E0B;
    static final int FAIL = 0xFFEF4444;

    static final int BG_PRIMARY = BG;
    static final int BG_SURFACE = SURFACE;
    static final int BG_ELEVATED = CARD_ALT;
    static final int TEXT_PRIMARY = TEXT;
    static final int TEXT_SECONDARY = TEXT_SUB;
    static final int TEXT_MUTED = TEXT_DIM;
    static final int SUCCESS = OK;
    static final int WARNING = WARN;
    static final int DANGER = FAIL;

    private Ui() {
    }

    static void applyImmersiveFullscreen(final Window w) {
        if (w == null) return;
        try {
            w.addFlags(WindowManager.LayoutParams.FLAG_FULLSCREEN);
            if (Build.VERSION.SDK_INT >= 21) {
                w.addFlags(WindowManager.LayoutParams.FLAG_DRAWS_SYSTEM_BAR_BACKGROUNDS);
                w.setStatusBarColor(BG_PRIMARY);
                w.setNavigationBarColor(BG_PRIMARY);
            }
            if (Build.VERSION.SDK_INT >= 28) {
                WindowManager.LayoutParams lp = w.getAttributes();
                lp.layoutInDisplayCutoutMode =
                        WindowManager.LayoutParams.LAYOUT_IN_DISPLAY_CUTOUT_MODE_SHORT_EDGES;
                w.setAttributes(lp);
            }
            final View decor = w.getDecorView();
            if (decor != null) {
                final int flags = View.SYSTEM_UI_FLAG_IMMERSIVE_STICKY
                        | View.SYSTEM_UI_FLAG_LAYOUT_STABLE
                        | View.SYSTEM_UI_FLAG_LAYOUT_HIDE_NAVIGATION
                        | View.SYSTEM_UI_FLAG_LAYOUT_FULLSCREEN
                        | View.SYSTEM_UI_FLAG_HIDE_NAVIGATION
                        | View.SYSTEM_UI_FLAG_FULLSCREEN;
                decor.setSystemUiVisibility(flags);
                decor.setOnSystemUiVisibilityChangeListener(
                        new View.OnSystemUiVisibilityChangeListener() {
                            @Override
                            public void onSystemUiVisibilityChange(int visibility) {
                                if ((visibility & View.SYSTEM_UI_FLAG_FULLSCREEN) == 0) {
                                    decor.setSystemUiVisibility(flags);
                                }
                            }
                        });
            }
        } catch (Throwable ignored) {
        }
    }

    /** iOS-style accent green for "on" toggles. */
    static final int IOS_GREEN = 0xFF34C759;
    static final int IOS_GRAY = 0xFF787880;

    /**
     * iOS-look switch: green track+thumb when on, gray when off, clean
     * typeface (the platform sans is the SF-style UI font on Android).
     */
    static android.widget.Switch iosSwitch(Context ctx) {
        android.widget.Switch sw = new android.widget.Switch(ctx);
        sw.setTypeface(Typeface.create("sans-serif", Typeface.NORMAL));
        android.content.res.ColorStateList track = new android.content.res.ColorStateList(
                new int[][]{{android.R.attr.state_checked}, {}},
                new int[]{0x5534C759, 0xFF3A3A3C});
        android.content.res.ColorStateList thumb = new android.content.res.ColorStateList(
                new int[][]{{android.R.attr.state_checked}, {}},
                new int[]{IOS_GREEN, 0xFFF2F2F7});
        sw.setTrackTintList(track);
        sw.setThumbTintList(thumb);
        return sw;
    }

    /** Status-bar height in px (0 when unavailable). */
    static int statusBarHeight(Context ctx) {
        int res = ctx.getResources().getIdentifier("status_bar_height", "dimen", "android");
        return res > 0 ? ctx.getResources().getDimensionPixelSize(res) : dp(ctx, 24);
    }

    /**
     * Keep a full-page dialog's content clear of the status bar and the
     * display cutout (the black notch/punch-hole). Modern Android draws
     * dialog windows edge-to-edge, which otherwise slides titles under
     * the cutout.
     */
    static void padForCutout(final View root) {
        final int base = statusBarHeight(root.getContext());
        View.OnApplyWindowInsetsListener listener = null;
        if (android.os.Build.VERSION.SDK_INT >= 28) {
            listener = new View.OnApplyWindowInsetsListener() {
                @Override
                public android.view.WindowInsets onApplyWindowInsets(View v, android.view.WindowInsets insets) {
                    android.view.DisplayCutout cut = insets.getDisplayCutout();
                    int top = cut != null ? Math.max(base, cut.getSafeInsetTop()) : base;
                    v.setPadding(v.getPaddingLeft(), top + dp(v.getContext(), 8),
                            v.getPaddingRight(), v.getPaddingBottom());
                    return insets;
                }
            };
        }
        root.setPadding(root.getPaddingLeft(), base + dp(root.getContext(), 8),
                root.getPaddingRight(), root.getPaddingBottom());
        if (listener != null) {
            root.setOnApplyWindowInsetsListener(listener);
        }
    }

    static int dp(Context ctx, float dp) {
        return Math.round(TypedValue.applyDimension(
                TypedValue.COMPLEX_UNIT_DIP, dp, ctx.getResources().getDisplayMetrics()));
    }

    static GradientDrawable roundedBox(Context ctx, int fillColor, int strokeColor, float radiusDp) {
        return roundRect(ctx, fillColor, strokeColor, radiusDp, strokeColor != 0 ? 1 : 0);
    }

    static GradientDrawable roundRect(Context ctx, int fillColor, int strokeColor, float radiusDp, int strokeDp) {
        GradientDrawable d = new GradientDrawable();
        d.setShape(GradientDrawable.RECTANGLE);
        d.setColor(fillColor);
        d.setCornerRadius(dp(ctx, radiusDp));
        if (strokeColor != 0 && strokeDp > 0) {
            d.setStroke(Math.max(1, dp(ctx, strokeDp)), strokeColor);
        }
        return d;
    }

    static LinearLayout card(Context ctx) {
        LinearLayout box = new LinearLayout(ctx);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setBackground(roundedBox(ctx, CARD, 0, 12));
        int p = dp(ctx, 14);
        box.setPadding(p, p, p, p);
        // Switch thumbs and radio bubbles draw slightly above their rows;
        // let them, instead of clipping the "toggle bubbles" at the top.
        box.setClipChildren(false);
        box.setClipToPadding(false);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.bottomMargin = dp(ctx, 10);
        box.setLayoutParams(lp);
        return box;
    }

    static TextView sectionHeader(Context ctx, String text) {
        TextView tv = new TextView(ctx);
        tv.setText(text);
        tv.setTextColor(TEXT_DIM);
        tv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        tv.setTypeface(Typeface.DEFAULT_BOLD);
        tv.setPadding(dp(ctx, 2), dp(ctx, 14), dp(ctx, 2), dp(ctx, 6));
        return tv;
    }

    static TextView title(Context ctx, String text, float sp) {
        TextView tv = new TextView(ctx);
        tv.setText(text);
        tv.setTextColor(TEXT);
        tv.setTextSize(TypedValue.COMPLEX_UNIT_SP, sp);
        tv.setTypeface(Typeface.DEFAULT_BOLD);
        return tv;
    }

    static TextView subtitle(Context ctx, String text) {
        TextView tv = new TextView(ctx);
        tv.setText(text);
        tv.setTextColor(TEXT_SUB);
        tv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f);
        return tv;
    }

    static TextView body(Context ctx, String text) {
        TextView tv = new TextView(ctx);
        tv.setText(text);
        tv.setTextColor(TEXT_SUB);
        tv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        return tv;
    }

    static TextView mono(Context ctx, String text) {
        return mono(ctx, text, 11.5f);
    }

    static TextView mono(Context ctx, String text, float sp) {
        TextView tv = new TextView(ctx);
        tv.setText(text);
        tv.setTextColor(TEXT);
        tv.setTextSize(TypedValue.COMPLEX_UNIT_SP, sp);
        tv.setTypeface(Typeface.MONOSPACE);
        return tv;
    }

    static TextView button(Context ctx, String label, boolean primary, View.OnClickListener onClick) {
        TextView b = primary ? primaryButton(ctx, label) : secondaryButton(ctx, label);
        if (onClick != null) {
            b.setOnClickListener(onClick);
        }
        return b;
    }

    static TextView badge(Context ctx, String label, int bgColor, int fgColor) {
        TextView tv = new TextView(ctx);
        tv.setText(label);
        tv.setTextColor(fgColor);
        tv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 10.5f);
        tv.setTypeface(Typeface.DEFAULT_BOLD);
        int stroke = (fgColor & 0x00FFFFFF) | 0x44000000;
        tv.setBackground(roundRect(ctx, bgColor, 0, 6, 0));
        tv.setPadding(dp(ctx, 8), dp(ctx, 3), dp(ctx, 8), dp(ctx, 3));
        return tv;
    }

    static TextView primaryButton(Context ctx, String label) {
        TextView b = new TextView(ctx);
        b.setText(label);
        b.setTextColor(0xFFFFFFFF);
        b.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        b.setTypeface(Typeface.DEFAULT_BOLD);
        b.setGravity(Gravity.CENTER);
        b.setBackground(roundedBox(ctx, ACCENT, 0, 10));
        b.setPadding(dp(ctx, 16), dp(ctx, 10), dp(ctx, 16), dp(ctx, 10));
        return b;
    }

    static TextView secondaryButton(Context ctx, String label) {
        TextView b = new TextView(ctx);
        b.setText(label);
        b.setTextColor(TEXT);
        b.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        b.setTypeface(Typeface.DEFAULT_BOLD);
        b.setGravity(Gravity.CENTER);
        b.setBackground(roundedBox(ctx, CARD_ALT, 0, 10));
        b.setPadding(dp(ctx, 14), dp(ctx, 10), dp(ctx, 14), dp(ctx, 10));
        return b;
    }

    static TextView chip(Context ctx, String label, int color) {
        TextView tv = new TextView(ctx);
        tv.setText(label);
        tv.setTextColor(color);
        tv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 10);
        tv.setTypeface(Typeface.DEFAULT_BOLD);
        int fill = (color & 0x00FFFFFF) | 0x22000000;
        int stroke = (color & 0x00FFFFFF) | 0x55000000;
        tv.setBackground(roundedBox(ctx, fill, 0, 6));
        tv.setPadding(dp(ctx, 7), dp(ctx, 3), dp(ctx, 7), dp(ctx, 3));
        return tv;
    }

    static View divider(Context ctx) {
        View v = new View(ctx);
        v.setBackgroundColor(BORDER);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, Math.max(1, dp(ctx, 1)));
        lp.topMargin = dp(ctx, 8);
        lp.bottomMargin = dp(ctx, 8);
        v.setLayoutParams(lp);
        return v;
    }

    static LinearLayout keyValueRow(Context ctx, String key, String value) {
        LinearLayout row = new LinearLayout(ctx);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(0, dp(ctx, 5), 0, dp(ctx, 5));

        TextView k = new TextView(ctx);
        k.setText(key);
        k.setTextColor(TEXT_SUB);
        k.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        k.setLayoutParams(new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 0.38f));

        TextView v = new TextView(ctx);
        v.setText(value);
        v.setTextColor(TEXT);
        v.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        v.setTypeface(Typeface.MONOSPACE);
        v.setEllipsize(TextUtils.TruncateAt.MIDDLE);
        v.setSingleLine(false);
        v.setLayoutParams(new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 0.62f));

        row.addView(k);
        row.addView(v);
        return row;
    }

    static Bitmap toSquircleBitmap(Bitmap src, int sizePx) {
        if (src == null || sizePx <= 0) {
            return null;
        }
        Bitmap out = Bitmap.createBitmap(sizePx, sizePx, Bitmap.Config.ARGB_8888);
        Canvas canvas = new Canvas(out);
        Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG | Paint.FILTER_BITMAP_FLAG);

        BitmapShader shader = new BitmapShader(src, Shader.TileMode.CLAMP, Shader.TileMode.CLAMP);
        Matrix m = new Matrix();
        float sx = (float) sizePx / Math.max(1, src.getWidth());
        float sy = (float) sizePx / Math.max(1, src.getHeight());
        m.setScale(sx, sy);
        shader.setLocalMatrix(m);
        paint.setShader(shader);

        float r = sizePx * 0.225f;
        RectF rect = new RectF(0, 0, sizePx, sizePx);
        canvas.drawRoundRect(rect, r, r, paint);

        Paint border = new Paint(Paint.ANTI_ALIAS_FLAG);
        border.setStyle(Paint.Style.STROKE);
        border.setStrokeWidth(Math.max(1f, sizePx * 0.02f));
        border.setColor(0x33FFFFFF);
        RectF inset = new RectF(1f, 1f, sizePx - 1f, sizePx - 1f);
        canvas.drawRoundRect(inset, r, r, border);
        return out;
    }

    static Bitmap generateMonogramSquircle(String title, int sizePx) {
        Bitmap out = Bitmap.createBitmap(sizePx, sizePx, Bitmap.Config.ARGB_8888);
        Canvas canvas = new Canvas(out);
        Paint bg = new Paint(Paint.ANTI_ALIAS_FLAG);

        int hash = (title != null ? title.hashCode() : 0) & 0x7FFFFFFF;
        int[][] palettes = new int[][]{
                {0xFF1E293B, 0xFF0F172A},
                {0xFF312E81, 0xFF1E1B4B},
                {0xFF065F46, 0xFF064E3B},
                {0xFF7C2D12, 0xFF431407},
                {0xFF1E3A8A, 0xFF172554},
        };
        int[] pal = palettes[hash % palettes.length];
        bg.setShader(new LinearGradient(0, 0, sizePx, sizePx, pal[0], pal[1], Shader.TileMode.CLAMP));

        float r = sizePx * 0.225f;
        RectF rect = new RectF(0, 0, sizePx, sizePx);
        canvas.drawRoundRect(rect, r, r, bg);

        Paint border = new Paint(Paint.ANTI_ALIAS_FLAG);
        border.setStyle(Paint.Style.STROKE);
        border.setStrokeWidth(Math.max(1.5f, sizePx * 0.025f));
        border.setColor(0x44FF5500);
        RectF inset = new RectF(1f, 1f, sizePx - 1f, sizePx - 1f);
        canvas.drawRoundRect(inset, r, r, border);

        String initials = "64";
        if (title != null && !title.trim().isEmpty()) {
            String clean = title.trim().toUpperCase();
            initials = clean.length() >= 2 ? clean.substring(0, 2) : clean;
        }
        Paint tp = new Paint(Paint.ANTI_ALIAS_FLAG);
        tp.setColor(0xFFF8FAFC);
        tp.setTypeface(Typeface.DEFAULT_BOLD);
        tp.setTextAlign(Paint.Align.CENTER);
        tp.setTextSize(sizePx * 0.36f);
        Paint.FontMetrics fm = tp.getFontMetrics();
        float cy = sizePx * 0.5f - (fm.ascent + fm.descent) * 0.5f;
        canvas.drawText(initials, sizePx * 0.5f, cy, tp);
        return out;
    }
}
