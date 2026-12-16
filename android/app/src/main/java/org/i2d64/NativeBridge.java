package org.i2d64;

/**
 * JNI boundary to the Rust core (libi2d64_android.so).
 */
public final class NativeBridge {

    private static final boolean LOADED;
    private static final String LOAD_ERROR;
    private static volatile int glWidth = 390;
    private static volatile int glHeight = 844;

    static {
        boolean ok = false;
        String err = null;
        try {
            System.loadLibrary("i2d64_android");
            ok = true;
        } catch (Throwable t) {
            err = t.toString();
        }
        LOADED = ok;
        LOAD_ERROR = err;
    }

    private NativeBridge() {
    }

    public static boolean isLoaded() {
        return LOADED;
    }

    public static String getLoadError() {
        return LOAD_ERROR;
    }

    public static String version() {
        if (!LOADED) return "0.1.0";
        try {
            String info = nativeCoreInfo();
            return (info != null && !info.isEmpty()) ? info : "0.1.0";
        } catch (Throwable t) {
            return "0.1.0";
        }
    }

    public static String deviceModels() {
        if (!LOADED) return "";
        try {
            return nativeDeviceModels();
        } catch (Throwable t) {
            return "";
        }
    }

    public static String scanLibrary(String root) {
        if (!LOADED) return "";
        try {
            return nativeScanLibrary(root);
        } catch (Throwable t) {
            return "";
        }
    }

    public static String loadIcon(String path) {
        if (!LOADED) return "";
        try {
            return nativeLoadIcon(path);
        } catch (Throwable t) {
            return "";
        }
    }

    public static String inspectApp(String path) {
        if (!LOADED) return "";
        try {
            return nativeInspectApp(path);
        } catch (Throwable t) {
            return "";
        }
    }

    public static String launchCheck(String path) {
        if (!LOADED) return "";
        try {
            return nativeLaunchCheck(path);
        } catch (Throwable t) {
            return "";
        }
    }

    public static String getLogs() {
        if (!LOADED) return LOAD_ERROR != null ? LOAD_ERROR : "(native library not loaded)";
        try {
            return nativeGetLogs();
        } catch (Throwable t) {
            return t.toString();
        }
    }

    /** Point the native side at the app sandbox so the Logs tab can find the
     *  game process's session log even when no game is running here. */
    public static void rememberSandboxRoot(String path) {
        if (!LOADED) return;
        try {
            nativeRememberSandboxRoot(path);
        } catch (Throwable ignored) {
        }
    }

    public static void clearLogs() {
        if (!LOADED) return;
        try {
            nativeClearLogs();
        } catch (Throwable ignored) {}
    }

    public static String currentSettings() {
        if (!LOADED) return "";
        try {
            return nativeCurrentSettings();
        } catch (Throwable t) {
            return "";
        }
    }

    /**
     * Applies the full settings surface: device profile, auto-stub,
     * logging (off / on / verbose), render scale, network access,
     * forced app language, RAM limit in MiB, graphics backend,
     * software-rendering, Force Composition, custom render size and the
     * ignore-guest-abort policy.
     */
    public static String applySettings(String deviceId, boolean autoStub, String logging,
                                      double renderScale, boolean networkAccess,
                                      String language, int ramLimitMb, String graphicsBackend,
                                      boolean softwareRendering,
                                      boolean forceComposition,
                                      int renderWidth, int renderHeight,
                                      boolean ignoreAbort,
                                      String vramMode) {
        if (!LOADED) return "";
        try {
            return nativeApplySettings(deviceId, autoStub, logging, renderScale, networkAccess,
                    language, ramLimitMb, graphicsBackend, softwareRendering,
                    forceComposition, renderWidth, renderHeight, ignoreAbort,
                    vramMode);
        } catch (Throwable t) {
            return "";
        }
    }

    /** Uncapped FPS: disables vsync pacing entirely (live). */
    public static void setUncappedFps(boolean uncapped) {
        try {
            nativeSetUncappedFps(uncapped);
        } catch (Throwable ignored) {}
    }

    public static void setDisplayRefreshRate(boolean vsync, int refreshRateHz) {
        if (!LOADED) return;
        try {
            nativeSetDisplayRefreshRate(vsync, refreshRateHz);
        } catch (Throwable ignored) {}
    }

    public static String startGame(String path, String extractRoot, String sandboxRoot) {
        if (!LOADED) return "";
        try {
            return nativeStartGame(path, extractRoot, sandboxRoot);
        } catch (Throwable t) {
            return "";
        }
    }

    public static void stopGame() {
        if (!LOADED) return;
        try {
            nativeStopGame();
        } catch (Throwable ignored) {}
    }

    public static void setPaused(boolean paused) {
        if (!LOADED) return;
        try {
            nativeSetPaused(paused);
        } catch (Throwable ignored) {}
    }

    public static void sendTouch(int phase, float x, float y, int pointerId) {
        if (!LOADED) return;
        try {
            nativeSendTouch(phase, x, y, pointerId);
        } catch (Throwable ignored) {}
    }

    public static String getSessionStats() {
        if (!LOADED) return "";
        try {
            return nativeGetSessionStats();
        } catch (Throwable t) {
            return "";
        }
    }

    static String getSessionProgress() {
        return LOADED ? nativeGetSessionProgress() : "";
    }

    static String reportWatchdogTimeout(String title, String reason) {
        String report = LOADED ? nativeReportWatchdogTimeout(title, reason) : null;
        return report == null ? "" : report;
    }

    public static String pollCrashReport() {
        if (!LOADED) return "";
        try {
            return nativePollCrashReport();
        } catch (Throwable t) {
            return "";
        }
    }

    public static String pollAudioCommand() {
        if (!LOADED) return "";
        try {
            return nativePollAudioCommand();
        } catch (Throwable t) {
            return "";
        }
    }

    /** Copy rendered guest PCM (stereo s16, 44.1 kHz) into {@code dst}. */
    public static int pullAudio(short[] dst) {
        if (!LOADED || dst == null) return 0;
        try {
            return nativePullAudio(dst, dst.length);
        } catch (Throwable t) {
            return 0;
        }
    }

    /** Characters typed on the soft keyboard (delivered to the guest). */
    public static void keyboardInput(String text) {
        if (!LOADED || text == null || text.isEmpty()) return;
        try {
            nativeKeyboardInput(text);
        } catch (Throwable ignored) {}
    }

    /** Request {@code count} backspaces on the guest first responder. */
    public static void keyboardBackspace(int count) {
        if (!LOADED || count <= 0) return;
        try {
            nativeKeyboardBackspace(count);
        } catch (Throwable ignored) {}
    }

    public static void glSurfaceCreated() {
        if (!LOADED) return;
        try {
            nativeGlSurfaceCreated();
        } catch (Throwable ignored) {}
    }

    public static void glSurfaceChanged(int width, int height) {
        if (width > 0) glWidth = width;
        if (height > 0) glHeight = height;
    }

    public static void glDrawFrame() {
        if (!LOADED) return;
        try {
            nativeGlRenderFrame(glWidth, glHeight);
        } catch (Throwable ignored) {}
    }

    public static native int nativePing();

    public static native String nativeCoreInfo();

    public static native String nativeDeviceModels();

    // ---- Custom Vulkan driver (import Turnip-style zips) ----
    public static String driverStatus(String filesDir) {
        try {
            return nativeDriverStatus(filesDir);
        } catch (Throwable t) {
            return "System default\t\t";
        }
    }

    public static String importDriverZip(String zipPath, String filesDir) {
        try {
            return nativeImportDriverZip(zipPath, filesDir);
        } catch (Throwable t) {
            return "ERR\t" + t;
        }
    }

    public static String selectDriver(String filesDir, String id) {
        try {
            return nativeSelectDriver(filesDir, id);
        } catch (Throwable t) {
            return "ERR\t" + t;
        }
    }

    public static String applyDriver(String filesDir) {
        try {
            return nativeApplyDriver(filesDir);
        } catch (Throwable t) {
            return "";
        }
    }

    public static native String nativeDriverStatus(String filesDir);
    public static native String nativeImportDriverZip(String zipPath, String filesDir);
    public static native String nativeSelectDriver(String filesDir, String id);
    public static native String nativeApplyDriver(String filesDir);

    public static native String nativeScanLibrary(String root);

    public static native String nativeLoadIcon(String path);

    public static native String nativeInspectApp(String path);

    public static native String nativeLaunchCheck(String path);

    public static native String nativeGetLogs();

    public static native void nativeRememberSandboxRoot(String path);

    public static native void nativeClearLogs();

    public static native String nativeCurrentSettings();

    public static native String nativeApplySettings(
            String deviceId, boolean autoStub, String logging, double renderScale, boolean networkAccess,
            String language, int ramLimitMb, String graphicsBackend, boolean softwareRendering,
            boolean forceComposition,
            int renderWidth, int renderHeight,
            boolean ignoreAbort,
            String vramMode);

    public static native void nativeSetDisplayRefreshRate(boolean vsync, int refreshRateHz);
    private static native void nativeSetUncappedFps(boolean uncapped);

    public static native String nativeStartGame(String path, String extractRoot, String sandboxRoot);

    public static native void nativeStopGame();

    public static native void nativeSetPaused(boolean paused);

    public static native void nativeSendTouch(int phase, float x, float y, int pointerId);

    public static native String nativeGetSessionStats();

    private static native String nativeGetSessionProgress();

    private static native String nativeReportWatchdogTimeout(String title, String reason);

    public static native String nativePollCrashReport();

    public static native String nativePollAudioCommand();

    private static native int nativePullAudio(short[] dst, int maxSamples);

    private static native void nativeKeyboardInput(String text);

    private static native void nativeKeyboardBackspace(int count);

    public static native void nativeGlSurfaceCreated();

    public static native void nativeGlRenderFrame(int viewWidth, int viewHeight);
}
