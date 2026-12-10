package org.i2d64;

import android.app.Activity;
import android.view.View;
import android.widget.LinearLayout;
import android.widget.ScrollView;

/**
 * About screen displaying runtime version, subsystem summary, and license info.
 */
public final class AboutScreen {
    private AboutScreen() {}

    public static View create(Activity a) {
        ScrollView scroll = new ScrollView(a);
        scroll.setFillViewport(true);
        scroll.setBackgroundColor(Ui.BG_PRIMARY);

        LinearLayout root = new LinearLayout(a);
        root.setOrientation(LinearLayout.VERTICAL);
        int pad = Ui.dp(a, 16);
        root.setPadding(pad, Ui.dp(a, 12), pad, Ui.dp(a, 28));

        root.addView(Ui.sectionHeader(a, "RUNTIME"));
        LinearLayout card = Ui.card(a);
        card.addView(Ui.title(a, "i2D64 — 64-bit iOS Emulator", 16f));
        card.addView(Ui.subtitle(a, "Version " + NativeBridge.version() + " (arm64-v8a)"));
        card.addView(Ui.body(a,
                "\nHigh-level emulator for decrypted 64-bit iOS (.ipa / .app) applications on Android ARM64.\n\n"
                        + "Native ARM64 execution, dyld Mach-O loader, chained fixups\n"
                        + "Objective-C 2.0 runtime with objc_msgSend dispatch\n"
                        + "Foundation, UIKit, QuartzCore, Audio, libSystem HLE\n"
                        + "Real-time HLE call tracer and diagnostic logger"));
        root.addView(card);

        root.addView(Ui.sectionHeader(a, "LICENSE"));
        LinearLayout lic = Ui.card(a);
        lic.addView(Ui.body(a, "Mozilla Public License 2.0 (MPL-2.0)"));
        root.addView(lic);

        scroll.addView(root);
        return scroll;
    }
}
