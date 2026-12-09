package org.i2d64;

import android.app.Activity;
import android.app.Dialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ActivityInfo;
import android.content.res.Configuration;
import android.graphics.Typeface;
import android.media.MediaPlayer;
import android.opengl.GLSurfaceView;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.Process;
import android.os.SystemClock;
import android.view.Display;
import android.view.Gravity;
import android.view.MotionEvent;
import android.view.View;
import android.view.Window;
import android.view.WindowManager;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.io.File;
import java.util.Locale;

import javax.microedition.khronos.egl.EGLConfig;
import javax.microedition.khronos.opengles.GL10;

/**
 * Full-screen interactive emulation session activity.
 * Hosts a hardware-accelerated OpenGL ES 2.0 surface blitting the guest
 * framebuffer, multi-touch UIKit UITouch dispatch, and a compact HUD bar
 * with Pause, Logs, and Exit controls.
 */
public final class EmulatorActivity extends Activity {
    static final int REQUEST_PLAY = 1003;
    static final String EXTRA_CRASH = "crash";
    static final String EXTRA_LOGS = "logs";
    private static final String EXTRA_SOURCE_PATH = "source_path";
    private static final String EXTRA_TITLE = "title";

    static void launch(Activity launcher, AppEntry entry) {
        Intent intent = new Intent(launcher, EmulatorActivity.class);
        intent.putExtra(EXTRA_SOURCE_PATH, entry.sourcePath);
        intent.putExtra(EXTRA_TITLE, entry.title);
        launcher.startActivityForResult(intent, REQUEST_PLAY);
    }

    private GLSurfaceView glView;
    private TextView hudStats;
    private TextView pauseBtn;
    private boolean paused = false;
    private boolean autoRotatedToLandscape = false;
    private int guestWidth = 390;
    private int guestHeight = 844;
    private MediaPlayer bgmPlayer;
    private String appTitle = "Game";
    private final Handler handler = new Handler(Looper.getMainLooper());
    private final SessionWatchdog watchdog = new SessionWatchdog();

    private final Runnable statsTicker = new Runnable() {
        @Override
        public void run() {
            if (isFinishing() || checkCrashAndReturnToMenu()) {
                return;
            }
            String timeout = watchdog.check(
                    NativeBridge.getSessionProgress(), paused, SystemClock.elapsedRealtime());
            if (timeout != null) {
                String report = NativeBridge.reportWatchdogTimeout(appTitle, timeout);
                finishGame(report.isEmpty() ? crashMessage(timeout) : report);
                return;
            }
            pollGuestAudio();
            updateHud();
            handler.postDelayed(this, 150);
        }
    };

    private void pollGuestAudio() {
        for (int i = 0; i < 4; i++) {
            String cmd = NativeBridge.pollAudioCommand();
            if (cmd == null || cmd.isEmpty()) {
                break;
            }
            if (cmd.startsWith("PLAY\t")) {
                String[] parts = cmd.split("\t");
                if (parts.length >= 2) {
                    String path = parts[1];
                    int loops = 0;
                    float vol = 1.0f;
                    if (parts.length >= 3) {
                        try {
                            loops = Integer.parseInt(parts[2]);
                        } catch (Throwable ignored) {}
                    }
                    if (parts.length >= 4) {
                        try {
                            vol = Float.parseFloat(parts[3]);
                        } catch (Throwable ignored) {}
                    }
                    playAudioFile(path, loops < 0 || loops > 0, vol);
                }
            } else if ("STOP".equals(cmd)) {
                stopAudioPlayer();
            }
        }
    }

    private void playAudioFile(String path, boolean loop, float vol) {
        try {
            File f = new File(path);
            if (!f.exists() || !f.isFile()) {
                return;
            }
            stopAudioPlayer();
            MediaPlayer mp = new MediaPlayer();
            mp.setDataSource(f.getAbsolutePath());
            mp.setLooping(loop);
            mp.setVolume(vol, vol);
            mp.setOnPreparedListener(player -> {
                if (bgmPlayer == player) player.start();
            });
            bgmPlayer = mp;
            mp.prepareAsync();
        } catch (Throwable ignored) {}
    }

    private void stopAudioPlayer() {
        if (bgmPlayer != null) {
            try {
                if (bgmPlayer.isPlaying()) {
                    bgmPlayer.stop();
                }
            } catch (Throwable ignored) {}
            try {
                bgmPlayer.release();
            } catch (Throwable ignored) {}
            bgmPlayer = null;
        }
    }

    private boolean checkCrashAndReturnToMenu() {
        String crash = NativeBridge.pollCrashReport();
        if (crash != null && !crash.isEmpty()) {
            finishGame(crash);
            return true;
        }
        return false;
    }

    private String crashMessage(String reason) {
        return appTitle + "\t" + reason + "\t" + reason;
    }

    private void finishGame(String crash) {
        if (isFinishing()) return;
        NativeBridge.stopGame();
        Intent result = new Intent();
        if (crash != null) {
            result.putExtra(EXTRA_CRASH, crash.substring(0, Math.min(crash.length(), 96_000)));
        }
        String logs = NativeBridge.getLogs();
        if (logs != null && !logs.isEmpty()) {
            result.putExtra(EXTRA_LOGS, logs.substring(Math.max(0, logs.length() - 64_000)));
        }
        setResult(RESULT_OK, result);
        super.finish();
    }

    @Override
    public void finish() {
        finishGame(null);
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        requestWindowFeature(Window.FEATURE_NO_TITLE);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        Ui.applyImmersiveFullscreen(getWindow());
        SettingsScreen.loadPersisted(this);
        configureHighRefreshRateAndVsync();

        final String sourcePath = getIntent().getStringExtra(EXTRA_SOURCE_PATH);
        final String title = getIntent().getStringExtra(EXTRA_TITLE);
        if (title != null && !title.isEmpty()) appTitle = title;
        if (savedInstanceState != null) paused = savedInstanceState.getBoolean("paused");

        FrameLayout root = new FrameLayout(this);
        root.setBackgroundColor(0xFF090B10);

        glView = new GLSurfaceView(this);
        glView.setEGLContextClientVersion(2);
        glView.setRenderer(new GLSurfaceView.Renderer() {
            @Override
            public void onSurfaceCreated(GL10 gl, EGLConfig config) {
                NativeBridge.glSurfaceCreated();
            }

            @Override
            public void onSurfaceChanged(GL10 gl, int width, int height) {
                NativeBridge.glSurfaceChanged(width, height);
            }

            @Override
            public void onDrawFrame(GL10 gl) {
                NativeBridge.glDrawFrame();
            }
        });
        glView.setRenderMode(GLSurfaceView.RENDERMODE_CONTINUOUSLY);
        glView.setOnTouchListener(new View.OnTouchListener() {
            @Override
            public boolean onTouch(View v, MotionEvent event) {
                dispatchTouchToGuest(v, event);
                return true;
            }
        });

        root.addView(glView, new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT));

        // Compact floating mini-HUD pill in top-right corner
        final LinearLayout hud = new LinearLayout(this);
        hud.setOrientation(LinearLayout.HORIZONTAL);
        hud.setGravity(Gravity.CENTER_VERTICAL);
        hud.setBackground(Ui.roundRect(this, 0xA8111622, Ui.BORDER, 8, 1));
        int hp = Ui.dp(this, 8);
        int vp = Ui.dp(this, 4);
        hud.setPadding(hp, vp, hp, vp);

        hudStats = new TextView(this);
        hudStats.setText("0.0 FPS  ·  0 draws/frame");
        hudStats.setTextColor(Ui.TEXT_SECONDARY);
        hudStats.setTextSize(11f);
        hudStats.setTypeface(Typeface.MONOSPACE);
        hudStats.setVisibility(SettingsScreen.showHud(this) ? View.VISIBLE : View.GONE);
        hud.addView(hudStats);

        pauseBtn = hudButton("Pause", new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                paused = !paused;
                NativeBridge.setPaused(paused);
                pauseBtn.setText(paused ? "Resume" : "Pause");
            }
        });
        pauseBtn.setText(paused ? "Resume" : "Pause");
        hud.addView(pauseBtn);

        TextView exitBtn = hudButton("Menu", new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                finish();
            }
        });
        hud.addView(exitBtn);

        FrameLayout.LayoutParams hlp = new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.WRAP_CONTENT,
                FrameLayout.LayoutParams.WRAP_CONTENT,
                Gravity.TOP | Gravity.END);
        int m = Ui.dp(this, 8);
        hlp.setMargins(m, m, m, m);
        root.addView(hud, hlp);

        // Bottom iOS Home Indicator pill (tap to toggle HUD visibility)
        View homeIndicator = new View(this);
        homeIndicator.setBackground(Ui.roundRect(this, 0x88E8ECF4, 0, 4, 0));
        FrameLayout.LayoutParams hilp = new FrameLayout.LayoutParams(
                Ui.dp(this, 134), Ui.dp(this, 5), Gravity.BOTTOM | Gravity.CENTER_HORIZONTAL);
        hilp.bottomMargin = Ui.dp(this, 8);
        homeIndicator.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                hud.setVisibility(hud.getVisibility() == View.VISIBLE ? View.GONE : View.VISIBLE);
            }
        });
        root.addView(homeIndicator, hilp);

        setContentView(root);

        if (savedInstanceState != null && !NativeBridge.getSessionProgress().isEmpty()) {
            return;
        }
        if (sourcePath != null && !sourcePath.isEmpty()) {
            File extractDir = new File(getFilesDir(), "extracted");
            if (!extractDir.exists()) {
                //noinspection ResultOfMethodCallIgnored
                extractDir.mkdirs();
            }
            File dataDir = getExternalFilesDir(null);
            File sandboxDir = new File(dataDir != null ? dataDir : getFilesDir(), "sandbox");
            String status = NativeBridge.startGame(
                    sourcePath, extractDir.getAbsolutePath(), sandboxDir.getAbsolutePath());
            if ("OK".equals(status)) {
                NativeBridge.setPaused(paused);
            } else {
                String reason = status.isEmpty() ? "Android could not start the native runtime" : status;
                finishGame(crashMessage(reason));
            }
        } else {
            finishGame(crashMessage("No game path was supplied"));
        }
    }

    private TextView hudButton(String label, View.OnClickListener onClick) {
        TextView tv = new TextView(this);
        tv.setText(label);
        tv.setTextColor(Ui.TEXT_PRIMARY);
        tv.setTextSize(12f);
        tv.setTypeface(Typeface.DEFAULT_BOLD);
        int hp = Ui.dp(this, 10);
        int vp = Ui.dp(this, 5);
        tv.setPadding(hp, vp, hp, vp);
        tv.setBackground(Ui.roundRect(this, Ui.BG_ELEVATED, Ui.BORDER, 7, 1));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.leftMargin = Ui.dp(this, 6);
        tv.setLayoutParams(lp);
        tv.setOnClickListener(onClick);
        return tv;
    }

    private void showLogsDialog() {
        final Dialog d = new Dialog(this, android.R.style.Theme_Black_NoTitleBar);
        d.requestWindowFeature(Window.FEATURE_NO_TITLE);
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setBackgroundColor(Ui.BG_PRIMARY);
        int p = Ui.dp(this, 16);
        box.setPadding(p, p, p, p);

        LinearLayout bar = new LinearLayout(this);
        bar.setOrientation(LinearLayout.HORIZONTAL);
        bar.setGravity(Gravity.CENTER_VERTICAL);

        TextView close = Ui.button(this, "← Back to Game", false, new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                d.dismiss();
            }
        });
        bar.addView(close);

        final TextView logTv = Ui.mono(this, NativeBridge.getLogs());
        logTv.setTextIsSelectable(true);

        TextView copy = Ui.button(this, "Copy Logs", true, new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
                if (cm != null) {
                    cm.setPrimaryClip(ClipData.newPlainText("i2d64-logs", logTv.getText()));
                    Toast.makeText(EmulatorActivity.this, "Logs copied", Toast.LENGTH_SHORT).show();
                }
            }
        });
        LinearLayout.LayoutParams clp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        clp.leftMargin = Ui.dp(this, 10);
        bar.addView(copy, clp);
        box.addView(bar);

        ScrollView sv = new ScrollView(this);
        sv.setFillViewport(true);
        sv.setBackground(Ui.roundRect(this, Ui.BG_SURFACE, Ui.BORDER, 10, 1));
        int sp = Ui.dp(this, 12);
        sv.setPadding(sp, sp, sp, sp);
        sv.addView(logTv);

        LinearLayout.LayoutParams slp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f);
        slp.topMargin = Ui.dp(this, 12);
        box.addView(sv, slp);

        d.setContentView(box);
        d.show();
    }

    private void dispatchTouchToGuest(View v, MotionEvent event) {
        int vw = Math.max(1, v.getWidth());
        int vh = Math.max(1, v.getHeight());
        int action = event.getActionMasked();
        int phase;
        switch (action) {
            case MotionEvent.ACTION_DOWN:
            case MotionEvent.ACTION_POINTER_DOWN:
                phase = 0;
                break;
            case MotionEvent.ACTION_MOVE:
                phase = 1;
                break;
            case MotionEvent.ACTION_UP:
            case MotionEvent.ACTION_POINTER_UP:
                phase = 3;
                break;
            default:
                phase = 4;
                break;
        }
        int idx = event.getActionIndex();
        if (action == MotionEvent.ACTION_MOVE) {
            for (int i = 0; i < event.getPointerCount(); i++) {
                float gx = (event.getX(i) / vw) * guestWidth;
                float gy = (event.getY(i) / vh) * guestHeight;
                NativeBridge.sendTouch(phase, gx, gy, event.getPointerId(i));
            }
        } else {
            float gx = (event.getX(idx) / vw) * guestWidth;
            float gy = (event.getY(idx) / vh) * guestHeight;
            NativeBridge.sendTouch(phase, gx, gy, event.getPointerId(idx));
        }
    }

    private void updateHud() {
        String raw = NativeBridge.getSessionStats();
        if (raw == null || raw.isEmpty()) return;
        String[] cols = raw.split("\t");
        if (cols.length >= 9) {
            try {
                guestWidth = Integer.parseInt(cols[2]);
                guestHeight = Integer.parseInt(cols[3]);
                if (guestWidth > guestHeight && !autoRotatedToLandscape) {
                    autoRotatedToLandscape = true;
                    setRequestedOrientation(ActivityInfo.SCREEN_ORIENTATION_SENSOR_LANDSCAPE);
                }
            } catch (Throwable ignored) {}
            hudStats.setText(String.format(Locale.US, "%s FPS  ·  %s draws/frame", cols[5], cols[6]));
        }
    }

    private void configureHighRefreshRateAndVsync() {
        int refreshHz = 60;
        try {
            Display display = getWindowManager().getDefaultDisplay();
            if (display != null) {
                refreshHz = Math.max(60, Math.round(display.getRefreshRate()));
                if (Build.VERSION.SDK_INT >= 23) {
                    Display.Mode[] modes = display.getSupportedModes();
                    Display.Mode current = display.getMode();
                    Display.Mode best = current;
                    if (modes != null && current != null) {
                        for (Display.Mode m : modes) {
                            if (m.getPhysicalWidth() == current.getPhysicalWidth()
                                    && m.getPhysicalHeight() == current.getPhysicalHeight()
                                    && m.getRefreshRate() > best.getRefreshRate()) {
                                best = m;
                            }
                        }
                        if (best != null) {
                            WindowManager.LayoutParams lp = getWindow().getAttributes();
                            lp.preferredDisplayModeId = best.getModeId();
                            getWindow().setAttributes(lp);
                            refreshHz = Math.max(refreshHz, Math.round(best.getRefreshRate()));
                        }
                    }
                }
            }
        } catch (Throwable ignored) {}
        boolean vsync = SettingsScreen.isVsyncEnabled(this);
        NativeBridge.setDisplayRefreshRate(vsync, refreshHz);
    }

    @Override
    public void onConfigurationChanged(Configuration newConfig) {
        super.onConfigurationChanged(newConfig);
        if (glView != null) {
            glView.post(new Runnable() {
                @Override
                public void run() {
                    int w = glView.getWidth();
                    int h = glView.getHeight();
                    if (w > 0 && h > 0) {
                        NativeBridge.glSurfaceChanged(w, h);
                    }
                }
            });
        }
    }

    @Override
    protected void onResume() {
        super.onResume();
        Ui.applyImmersiveFullscreen(getWindow());
        if (glView != null) glView.onResume();
        handler.post(statsTicker);
    }

    @Override
    public void onWindowFocusChanged(boolean hasFocus) {
        super.onWindowFocusChanged(hasFocus);
        if (hasFocus) {
            Ui.applyImmersiveFullscreen(getWindow());
        }
    }

    @Override
    protected void onPause() {
        handler.removeCallbacks(statsTicker);
        watchdog.reset();
        if (glView != null) glView.onPause();
        super.onPause();
    }

    @Override
    protected void onSaveInstanceState(Bundle state) {
        state.putBoolean("paused", paused);
        super.onSaveInstanceState(state);
    }

    @Override
    protected void onDestroy() {
        handler.removeCallbacks(statsTicker);
        stopAudioPlayer();
        super.onDestroy();
        if (isFinishing()) {
            // This activity runs in :game. Finish delivers the result to the library
            // before this process is stopped, even if native guest code is still looping.
            Process.killProcess(Process.myPid());
        }
    }
}
