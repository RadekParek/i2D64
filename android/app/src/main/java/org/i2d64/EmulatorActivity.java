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
import android.media.AudioAttributes;
import android.media.AudioFormat;
import android.media.AudioTrack;
import android.media.MediaPlayer;
import android.opengl.GLSurfaceView;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.Process;
import android.os.SystemClock;
import android.text.Editable;
import android.text.TextWatcher;
import android.view.Display;
import android.view.Gravity;
import android.view.MotionEvent;
import android.view.View;
import android.view.Window;
import android.view.WindowManager;
import android.view.inputmethod.EditorInfo;
import android.view.inputmethod.InputMethodManager;
import android.widget.EditText;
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
    private static final String EXTRA_BUNDLE_ID = "bundle_id";

    static void launch(Activity launcher, AppEntry entry) {
        Intent intent = new Intent(launcher, EmulatorActivity.class);
        intent.putExtra(EXTRA_SOURCE_PATH, entry.sourcePath);
        intent.putExtra(EXTRA_TITLE, entry.title);
        intent.putExtra(EXTRA_BUNDLE_ID, entry.bundleId);
        launcher.startActivityForResult(intent, REQUEST_PLAY);
    }

    private GLSurfaceView glView;
    private TextView hudStats;
    private TextView shaderOverlay;
    private boolean paused = false;
    private boolean autoRotatedToLandscape = false;
    private int guestWidth = 390;
    private int guestHeight = 844;
    private long shaderOverlayShownAt = 0;
    private MediaPlayer bgmPlayer;
    private final java.util.List<MediaPlayer> sfxPlayers = new java.util.ArrayList<>();
    private final Object sfxLock = new Object();
    private AudioTrack audioTrack;
    private Thread audioThread;
    private volatile boolean audioRunning = false;
    private EditText hiddenInput;
    private InputMethodManager imm;
    private String lastInputText = "";
    private String appTitle = "Game";
    private final Handler handler = new Handler(Looper.getMainLooper());
    private android.os.PowerManager.WakeLock wakeLock;
    private volatile Object perfHintSession;

    /** Keep the CPU at game clocks while a game is in front: screen-on is
     *  already set on the window; this adds the matching partial wake lock. */
    private void acquireLaunchBoosts() {
        try {
            android.os.PowerManager pm =
                    (android.os.PowerManager) getSystemService(POWER_SERVICE);
            if (pm != null && wakeLock == null) {
                wakeLock = pm.newWakeLock(android.os.PowerManager.PARTIAL_WAKE_LOCK, "i2d64:game");
                wakeLock.setReferenceCounted(false);
                wakeLock.acquire();
            }
        } catch (Throwable ignored) {}
    }

    private void releaseLaunchBoosts() {
        try {
            if (wakeLock != null && wakeLock.isHeld()) wakeLock.release();
        } catch (Throwable ignored) {}
    }

    private void closePerfHints() {
        PerfHints.close(perfHintSession);
        perfHintSession = null;
    }

    /** Android 13+ ADPF performance-hint session. Kept in its own class so
     *  older devices never verify the missing framework types. The actual
     *  frame work duration is reported once per rendered frame (from the
     *  GL thread) so the scheduler raises CPU/GPU clocks when the game
     *  falls behind the 16 ms target, and relaxes them again at speed. */
    private static final class PerfHints {
        static Object start(android.content.Context ctx, int... tids) {
            if (Build.VERSION.SDK_INT < 33) return null;
            try {
                android.os.PerformanceHintManager phm =
                        (android.os.PerformanceHintManager) ctx.getSystemService("performance_hint");
                if (phm == null) return null;
                return phm.createHintSession(tids, 16_000_000L);
            } catch (Throwable t) {
                return null;
            }
        }

        static void report(Object session, long workNanos) {
            if (session == null || Build.VERSION.SDK_INT < 33) return;
            try {
                ((android.os.PerformanceHintManager.Session) session)
                        .reportActualWorkDuration(Math.min(250_000_000L, Math.max(1_000_000L, workNanos)));
            } catch (Throwable ignored) {
                // Session closed or unavailable: reporting is best-effort.
            }
        }

        static void close(Object session) {
            if (session == null || Build.VERSION.SDK_INT < 33) return;
            try {
                ((android.os.PerformanceHintManager.Session) session).close();
            } catch (Throwable ignored) {}
        }
    }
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
        for (int i = 0; i < 32; i++) {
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
            } else if ("KBSHOW".equals(cmd)) {
                runOnUiThread(this::showSoftKeyboard);
            } else if ("KBHIDE".equals(cmd)) {
                runOnUiThread(this::hideSoftKeyboard);
            }
        }
    }

    /**
     * Looping audio = the music track (one player). One-shot clips get
     * their own players so a sound effect can never stop the music and
     * bursts of SFX overlap naturally.
     */
    private void playAudioFile(String path, boolean loop, float vol) {
        try {
            File f = new File(path);
            if (!f.exists() || !f.isFile()) {
                return;
            }
            MediaPlayer mp = new MediaPlayer();
            mp.setDataSource(f.getAbsolutePath());
            mp.setLooping(loop);
            mp.setVolume(vol, vol);
            if (loop) {
                MediaPlayer old = bgmPlayer;
                bgmPlayer = mp;
                if (old != null) {
                    try { old.stop(); } catch (Throwable ignored) {}
                    try { old.release(); } catch (Throwable ignored) {}
                }
            } else {
                synchronized (sfxLock) {
                    if (sfxPlayers.size() >= 8) {
                        MediaPlayer victim = sfxPlayers.remove(0);
                        try { victim.stop(); } catch (Throwable ignored) {}
                        try { victim.release(); } catch (Throwable ignored) {}
                    }
                    sfxPlayers.add(mp);
                }
            }
            mp.setOnCompletionListener(player -> {
                if (!loop) {
                    synchronized (sfxLock) {
                        sfxPlayers.remove(player);
                    }
                    try { player.release(); } catch (Throwable ignored) {}
                }
            });
            mp.setOnPreparedListener(player -> {
                try { player.start(); } catch (Throwable ignored) {}
            });
            mp.prepareAsync();
        } catch (Throwable ignored) {}
    }

    private void stopAudioPlayer() {
        MediaPlayer p = bgmPlayer;
        bgmPlayer = null;
        if (p != null) {
            try {
                if (p.isPlaying()) {
                    p.stop();
                }
            } catch (Throwable ignored) {}
            try { p.release(); } catch (Throwable ignored) {}
        }
        synchronized (sfxLock) {
            for (MediaPlayer s : sfxPlayers) {
                try { s.stop(); } catch (Throwable ignored) {}
                try { s.release(); } catch (Throwable ignored) {}
            }
            sfxPlayers.clear();
        }
    }

    /**
     * Continuous AudioTrack stream of the guest's rendered PCM (44.1 kHz
     * stereo s16). Failure here used to be swallowed by a bare
     * catch-and-ignore, which silenced every game on devices where the
     * low-latency builder throws; now every failure is logged and the
     * stream retries, with a classic AudioTrack as the fallback.
     */
    private void startAudioStream() {
        if (audioRunning) return;
        if (buildAudioTrack()) {
            audioRunning = true;
            audioThread = new Thread(() -> {
                short[] buf = new short[4096]; // 2048 frames ≈ 46 ms
                while (audioRunning) {
                    pollGuestAudio();
                    AudioTrack t = audioTrack;
                    if (t == null || t.getState() != AudioTrack.STATE_INITIALIZED) {
                        // Track construction failed or was released: retry
                        // once a second until it succeeds.
                        try { Thread.sleep(1000); } catch (InterruptedException e) { break; }
                        if (!audioRunning) break;
                        if (buildAudioTrack()) {
                            t = audioTrack;
                        } else {
                            continue;
                        }
                    }
                    int n = NativeBridge.pullAudio(buf);
                    if (n > 0) {
                        try {
                            t.write(buf, 0, n);
                        } catch (Throwable e) {
                            android.util.Log.e("i2D64", "AudioTrack.write failed", e);
                            try { t.release(); } catch (Throwable ignored) {}
                            audioTrack = null;
                        }
                    } else {
                        try {
                            Thread.sleep(10);
                        } catch (InterruptedException e) {
                            break;
                        }
                    }
                }
            }, "i2d64-audio");
            audioThread.start();
        }
    }

    /** Create the AudioTrack, preferring low latency with a plain fallback. */
    private boolean buildAudioTrack() {
        if (audioTrack != null && audioTrack.getState() == AudioTrack.STATE_INITIALIZED) {
            return true;
        }
        int rate = 44100;
        int minBuf = AudioTrack.getMinBufferSize(
                rate, AudioFormat.CHANNEL_OUT_STEREO, AudioFormat.ENCODING_PCM_16BIT);
        if (minBuf <= 0) {
            android.util.Log.e("i2D64", "AudioTrack.getMinBufferSize failed: " + minBuf);
            return false;
        }
        int bufferBytes = Math.max(minBuf, 8192) * 2;
        try {
            audioTrack = new AudioTrack.Builder()
                    .setAudioAttributes(new AudioAttributes.Builder()
                            // USAGE_MEDIA follows the media volume slider;
                            // USAGE_GAME stays silent on some devices when
                            // the ringer is muted.
                            .setUsage(AudioAttributes.USAGE_MEDIA)
                            .setContentType(AudioAttributes.CONTENT_TYPE_MUSIC)
                            .build())
                    .setAudioFormat(new AudioFormat.Builder()
                            .setSampleRate(rate)
                            .setEncoding(AudioFormat.ENCODING_PCM_16BIT)
                            .setChannelMask(AudioFormat.CHANNEL_OUT_STEREO)
                            .build())
                    .setBufferSizeInBytes(bufferBytes)
                    .setTransferMode(AudioTrack.MODE_STREAM)
                    .setPerformanceMode(AudioTrack.PERFORMANCE_MODE_LOW_LATENCY)
                    .build();
        } catch (Throwable e) {
            android.util.Log.w("i2D64", "low-latency AudioTrack failed, using plain: " + e);
            try {
                audioTrack = new AudioTrack(android.media.AudioManager.STREAM_MUSIC,
                        rate, AudioFormat.CHANNEL_OUT_STEREO,
                        AudioFormat.ENCODING_PCM_16BIT, bufferBytes,
                        AudioTrack.MODE_STREAM);
            } catch (Throwable e2) {
                android.util.Log.e("i2D64", "AudioTrack construction failed", e2);
                audioTrack = null;
                return false;
            }
        }
        if (audioTrack == null || audioTrack.getState() != AudioTrack.STATE_INITIALIZED) {
            android.util.Log.e("i2D64", "AudioTrack not initialized (state="
                    + (audioTrack == null ? -1 : audioTrack.getState()) + ")");
            if (audioTrack != null) {
                try { audioTrack.release(); } catch (Throwable ignored) {}
                audioTrack = null;
            }
            return false;
        }
        audioTrack.play();
        android.util.Log.i("i2D64", "AudioTrack started (" + bufferBytes + " byte buffer)");
        return true;
    }

    private void stopAudioStream() {
        audioRunning = false;
        if (audioThread != null) {
            try {
                audioThread.join(300);
            } catch (InterruptedException ignored) {}
            audioThread = null;
        }
        if (audioTrack != null) {
            try {
                audioTrack.stop();
            } catch (Throwable ignored) {}
            try {
                audioTrack.release();
            } catch (Throwable ignored) {}
            audioTrack = null;
        }
    }

    /** Invisible text field that hosts the soft keyboard for guest input. */
    private void setupHiddenInput(FrameLayout root) {
        hiddenInput = new EditText(this);
        hiddenInput.setBackgroundColor(0);
        hiddenInput.setTextColor(0);
        hiddenInput.setCursorVisible(false);
        hiddenInput.setSingleLine(true);
        hiddenInput.setAlpha(0f); // invisible but fully laid out (2x2px views get ignored by some IMEs)
        hiddenInput.setFocusable(true);
        hiddenInput.setFocusableInTouchMode(true);
        hiddenInput.setClickable(true);
        hiddenInput.setImportantForAccessibility(android.view.View.IMPORTANT_FOR_ACCESSIBILITY_NO);
        hiddenInput.setInputType(android.text.InputType.TYPE_CLASS_TEXT
                | android.text.InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        hiddenInput.setImeOptions(EditorInfo.IME_FLAG_NO_FULLSCREEN | EditorInfo.IME_FLAG_NO_EXTRACT_UI);
        FrameLayout.LayoutParams lp = new FrameLayout.LayoutParams(100, 100);
        lp.gravity = Gravity.TOP | Gravity.START;
        root.addView(hiddenInput, lp);
        hiddenInput.addTextChangedListener(new TextWatcher() {
            @Override
            public void beforeTextChanged(CharSequence s, int start, int count, int after) {}

            @Override
            public void onTextChanged(CharSequence s, int start, int before, int count) {}

            @Override
            public void afterTextChanged(Editable s) {
                String now = s.toString();
                if (now.equals(lastInputText)) return;
                if (now.length() > lastInputText.length() && now.startsWith(lastInputText)) {
                    NativeBridge.keyboardInput(now.substring(lastInputText.length()));
                } else if (now.length() < lastInputText.length() && lastInputText.startsWith(now)) {
                    NativeBridge.keyboardBackspace(lastInputText.length() - now.length());
                } else {
                    // IME composition committed (or wholesale replacement).
                    NativeBridge.keyboardInput(now);
                }
                lastInputText = now;
                if (now.length() > 256) {
                    lastInputText = "";
                    s.clear();
                }
            }
        });
        imm = (InputMethodManager) getSystemService(INPUT_METHOD_SERVICE);
    }

    private void showSoftKeyboard() {
        runOnUiThread(() -> {
            if (hiddenInput == null) return;
            hiddenInput.requestFocus();
            boolean shown = false;
            if (imm != null) {
                shown = imm.showSoftInput(hiddenInput, InputMethodManager.SHOW_IMPLICIT);
                if (!shown) {
                    // Some IMEs ignore SHOW_IMPLICIT; SHOW_FORCED always raises the keyboard.
                    imm.toggleSoftInput(InputMethodManager.SHOW_FORCED, InputMethodManager.HIDE_IMPLICIT_ONLY);
                    shown = true;
                }
            }
        });
    }

    private void hideSoftKeyboard() {
        runOnUiThread(() -> {
            if (hiddenInput == null) return;
            lastInputText = "";
            hiddenInput.setText("");
            hiddenInput.clearFocus();
            if (imm != null) imm.hideSoftInputFromWindow(hiddenInput.getWindowToken(), 0);
        });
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
            result.putExtra(EXTRA_CRASH, crash.substring(0, Math.min(crash.length(), 512_000)));
        }
        String logs = NativeBridge.getLogs();
        if (logs != null && !logs.isEmpty()) {
            result.putExtra(EXTRA_LOGS, logs.substring(Math.max(0, logs.length() - 512_000)));
        }
        setResult(RESULT_OK, result);
        super.finish();
    }

    @Override
    public void finish() {
        finishGame(null);
    }

    private static boolean angleLoaded;

    private static void tryLoadAngle() {
        if (angleLoaded) return;
        try {
            System.loadLibrary("EGL_angle");
            System.loadLibrary("GLESv2_angle");
            angleLoaded = true;
        } catch (Throwable t) {
            // No ANGLE on this device: the native GLES driver is used.
            angleLoaded = false;
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        SettingsScreen.onActivityResult(this, requestCode, resultCode, data);
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        requestWindowFeature(Window.FEATURE_NO_TITLE);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        Ui.applyImmersiveFullscreen(getWindow());
        // The keyboard must never resize/pan the GL surface.
        getWindow().setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_ADJUST_NOTHING);
        SettingsScreen.loadPersisted(this);
        // Per-game config overrides on top of the globals (no-op when the
        // game has none), then the custom driver selection.
        GameConfig.applyOverrides(this, getIntent().getStringExtra(EXTRA_BUNDLE_ID));
        NativeBridge.applyDriver(getFilesDir().getAbsolutePath());
        configureHighRefreshRateAndVsync();
        final int mainTid = Process.myTid();
        acquireLaunchBoosts();

        final String sourcePath = getIntent().getStringExtra(EXTRA_SOURCE_PATH);
        final String title = getIntent().getStringExtra(EXTRA_TITLE);
        if (title != null && !title.isEmpty()) appTitle = title;
        if (savedInstanceState != null) paused = savedInstanceState.getBoolean("paused");

        FrameLayout root = new FrameLayout(this);
        root.setBackgroundColor(0xFF090B10);

        // Graphics backend: OpenGL ES 3.2 requests a 3.x context; ANGLE
        // uses the ANGLE GLES driver when the device provides it and
        // falls back to the native driver otherwise; Vulkan uses the
        // native ES context with the Metal-to-Vulkan bridge.
        String gfxBackend = SettingsScreen.graphicsBackend(this);
        glView = new GLSurfaceView(this);
        if ("gles".equals(gfxBackend)) {
            glView.setEGLContextClientVersion(3);
        } else {
            if ("angle".equals(gfxBackend)) {
                tryLoadAngle();
            }
            glView.setEGLContextClientVersion(2);
        }
        glView.setRenderer(new GLSurfaceView.Renderer() {
            @Override
            public void onSurfaceCreated(GL10 gl, EGLConfig config) {
                // Launch boost: the frame loop wants display-class priority,
                // and the ADPF hint session (Android 13+) tells the scheduler
                // to keep it on the big cores.
                try {
                    Process.setThreadPriority(Process.myTid(), Process.THREAD_PRIORITY_DISPLAY);
                } catch (Throwable ignored) {}
                if (perfHintSession == null) {
                    perfHintSession = PerfHints.start(
                            EmulatorActivity.this, mainTid, Process.myTid());
                }
                NativeBridge.glSurfaceCreated();
            }

            @Override
            public void onSurfaceChanged(GL10 gl, int width, int height) {
                NativeBridge.glSurfaceChanged(width, height);
            }

            @Override
            public void onDrawFrame(GL10 gl) {
                long t0 = System.nanoTime();
                NativeBridge.glDrawFrame();
                // ADPF: report the real per-frame work so the scheduler
                // boosts CPU/GPU clocks when fps is low and backs off
                // when the frame fits its budget.
                PerfHints.report(perfHintSession, System.nanoTime() - t0);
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

        setupHiddenInput(root);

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

        TextView exitBtn = hudButton("Menu", new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                finish();
            }
        });
        hud.addView(exitBtn);

        // Launch-time shader precompile/prewarm progress panel.
        shaderOverlay = new TextView(this);
        shaderOverlay.setTextColor(Ui.TEXT_SECONDARY);
        shaderOverlay.setTextSize(14f);
        shaderOverlay.setTypeface(Typeface.MONOSPACE);
        shaderOverlay.setGravity(Gravity.CENTER);
        shaderOverlay.setBackground(Ui.roundRect(this, 0xE0111622, Ui.BORDER, 12, 1));
        int sp = Ui.dp(this, 16);
        shaderOverlay.setPadding(sp, sp, sp, sp);
        shaderOverlay.setVisibility(View.GONE);
        FrameLayout.LayoutParams slp = new FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.WRAP_CONTENT,
                FrameLayout.LayoutParams.WRAP_CONTENT,
                Gravity.CENTER);
        root.addView(shaderOverlay, slp);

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
            String shader = cols.length > 12 ? cols[12] : "";
            if (shaderOverlay != null) {
                if (!shader.isEmpty()) {
                    shaderOverlay.setText(shader);
                    if (shaderOverlay.getVisibility() != View.VISIBLE) {
                        shaderOverlayShownAt = System.currentTimeMillis();
                    }
                    shaderOverlay.setVisibility(View.VISIBLE);
                } else if (shaderOverlay.getVisibility() == View.VISIBLE
                        && System.currentTimeMillis() - shaderOverlayShownAt >= 900) {
                    // Precompile window: visible at least 0.9 s per game,
                    // then hides (it never shows when there is nothing to
                    // precompile).
                    shaderOverlay.setVisibility(View.GONE);
                }
            }
            if (hudStats.getVisibility() == View.VISIBLE) {
                String cpu = cols.length > 9 ? cols[9] : "0";
                String gpu = cols.length > 10 ? cols[10] : "-";
                String ram = cols.length > 11 ? cols[11] : "0";
                hudStats.setText(String.format(Locale.US,
                        "FPS %5s   DRAW %5s\nCPU %4s%%   GPU %4s%%   RAM %5sM",
                        cols[5], cols[6], cpu, gpu, ram));
            }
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
        acquireLaunchBoosts();
        Ui.applyImmersiveFullscreen(getWindow());
        if (glView != null) glView.onResume();
        startAudioStream();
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
        releaseLaunchBoosts();
        watchdog.reset();
        stopAudioStream();
        hideSoftKeyboard();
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
        closePerfHints();
        releaseLaunchBoosts();
        stopAudioPlayer();
        stopAudioStream();
        super.onDestroy();
        if (isFinishing()) {
            // This activity runs in :game. Finish delivers the result to the library
            // before this process is stopped, even if native guest code is still looping.
            Process.killProcess(Process.myPid());
        }
    }
}
