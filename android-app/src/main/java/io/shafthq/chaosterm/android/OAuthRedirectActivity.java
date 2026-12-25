package io.shafthq.chaosterm.android;

import android.app.Activity;
import android.content.Intent;
import android.content.res.ColorStateList;
import android.content.res.Configuration;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.os.Bundle;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.TextView;

/**
 * SingleTask RFC 8252 OAuth 2.0 PKCE redirect receiver ({@code <googleRedirectScheme>:/oauth2redirect}).
 * Reuses the process singleton {@link TerminalWatchController} ({@code RETRO-CARBON-13}) without
 * aborting an in-flight token exchange on Activity destruction.
 */
public final class OAuthRedirectActivity extends Activity {

    public static final String EXTRA_AUTH_COMPLETED = "io.shafthq.chaosterm.android.AUTH_COMPLETED";
    public static final String EXTRA_AUTH_SUCCESS = "io.shafthq.chaosterm.android.AUTH_SUCCESS";
    public static final String EXTRA_AUTH_ERROR = "io.shafthq.chaosterm.android.AUTH_ERROR";
    static final String EXPECTED_REDIRECT_PATH = "/oauth2redirect";

    private volatile boolean handlingCallback = false;
    private volatile boolean uiDetached = false;
    private LinearLayout rootView;
    private LinearLayout cardView;
    private GradientDrawable cardBg;
    private ProgressBar spinnerView;
    private TextView titleView;
    private TextView subtitleView;
    private float densityPx = 1f;

    static boolean isValidRedirectComponents(
            String expectedScheme, String scheme, String authority, String host, String path) {
        if (expectedScheme == null || expectedScheme.isEmpty()) {
            return false;
        }
        if (scheme == null || !expectedScheme.equals(scheme)) {
            return false;
        }
        if (authority != null && !authority.isEmpty()) {
            return false;
        }
        if (host != null && !host.isEmpty()) {
            return false;
        }
        return EXPECTED_REDIRECT_PATH.equals(path);
    }

    static boolean isValidRedirectUri(Uri uri, String expectedScheme) {
        if (uri == null) {
            return false;
        }
        return isValidRedirectComponents(
                expectedScheme,
                uri.getScheme(),
                uri.getAuthority(),
                uri.getHost(),
                uri.getPath());
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        ThemePalette palette = ThemePalette.resolve(this, ThemePalette.loadThemeMode(this));
        TerminalUiKit.applyWindowPrivacy(getWindow(), this);
        palette.applySystemBars(getWindow());
        setContentView(buildQuantumProgressView(palette));
        processRedirectIntent(getIntent(), false);
    }

    @Override
    public void onConfigurationChanged(Configuration newConfig) {
        super.onConfigurationChanged(newConfig);
        applyThemePalette(newConfig);
    }

    private void applyThemePalette(Configuration config) {
        if (uiDetached || isFinishing() || isDestroyed()) {
            return;
        }
        densityPx = getResources().getDisplayMetrics().density;
        Configuration effectiveCfg = (config != null) ? config : getResources().getConfiguration();
        ThemePalette palette = ThemePalette.resolve(effectiveCfg, ThemePalette.loadThemeMode(this));
        palette.applySystemBars(getWindow());
        if (rootView != null) {
            rootView.setBackgroundColor(palette.bgVoid);
        }
        if (cardBg != null) {
            cardBg.setColor(palette.bgElevated);
            cardBg.setStroke(Math.max(1, Math.round(1.5f * densityPx)), palette.accentBlue);
            if (cardView != null) {
                cardView.setBackground(cardBg);
            }
        }
        if (spinnerView != null) {
            spinnerView.setIndeterminateTintList(ColorStateList.valueOf(palette.accentCyan));
        }
        if (titleView != null) {
            titleView.setTextColor(palette.textPrimary);
        }
        if (subtitleView != null) {
            subtitleView.setTextColor(palette.textMuted);
        }
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        processRedirectIntent(intent, true);
    }

    @Override
    protected void onDestroy() {
        // RETRO-CARBON-13: Detach UI callback without calling shutdownNow() on in-flight token exchange.
        uiDetached = true;
        super.onDestroy();
    }

    private void processRedirectIntent(Intent intent, boolean updateStoredIntent) {
        if (handlingCallback) {
            return;
        }
        final Uri redirectUri = (intent != null) ? intent.getData() : null;
        if (redirectUri == null) {
            routeBackToMain(false, "OAuth redirect URI was empty.");
            return;
        }
        final String expectedScheme =
                AndroidLockConfig.load(getApplicationContext()).googleRedirectScheme();
        if (!isValidRedirectUri(redirectUri, expectedScheme)) {
            DiagnosticRetrospectiveStore.recordEvent(
                    getApplicationContext(),
                    "oauth_pkce",
                    "Rejected OAuth redirect with unexpected scheme/host/path");
            routeBackToMain(false, "OAuth redirect URI did not match expected scheme/path.");
            return;
        }
        if (updateStoredIntent) {
            setIntent(intent);
        }
        handlingCallback = true;

        final TerminalWatchController controller =
                TerminalWatchController.getInstance(getApplicationContext());
        controller
                .authManager()
                .executeRedirectExchangeAsync(
                        redirectUri,
                        (session, errorMessage) -> {
                            boolean ok = (session != null && errorMessage == null);
                            if (ok) {
                                controller.setIntegrityVerifiedAllowed(true);
                            }
                            DiagnosticRetrospectiveStore.recordEvent(
                                    getApplicationContext(),
                                    "oauth_pkce",
                                    ok
                                            ? "PKCE redirect exchange succeeded"
                                            : ("PKCE redirect exchange failed: " + errorMessage));
                            if (uiDetached || isFinishing() || isDestroyed()) {
                                return;
                            }
                            runOnUiThread(
                                    () -> {
                                        if (!uiDetached && !isFinishing() && !isDestroyed()) {
                                            routeBackToMain(ok, errorMessage);
                                        }
                                    });
                        });
    }

    private void routeBackToMain(boolean success, String errorMessage) {
        Intent mainIntent = new Intent(this, MainActivity.class);
        mainIntent.addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP | Intent.FLAG_ACTIVITY_SINGLE_TOP);
        mainIntent.putExtra(EXTRA_AUTH_COMPLETED, true);
        mainIntent.putExtra(EXTRA_AUTH_SUCCESS, success);
        if (errorMessage != null && !errorMessage.isEmpty()) {
            mainIntent.putExtra(EXTRA_AUTH_ERROR, errorMessage);
        }
        startActivity(mainIntent);
        finish();
    }

    private LinearLayout buildQuantumProgressView(ThemePalette palette) {
        ThemePalette pal = (palette != null) ? palette : ThemePalette.DARK;
        float density = getResources().getDisplayMetrics().density;
        densityPx = density;
        int pad24 = Math.round(24f * density);
        int pad16 = Math.round(16f * density);

        LinearLayout root = new LinearLayout(this);
        rootView = root;
        root.setOrientation(LinearLayout.VERTICAL);
        root.setGravity(Gravity.CENTER);
        root.setBackgroundColor(pal.bgVoid);
        root.setPadding(pad24, pad24, pad24, pad24);

        LinearLayout card = new LinearLayout(this);
        cardView = card;
        card.setOrientation(LinearLayout.VERTICAL);
        card.setGravity(Gravity.CENTER_HORIZONTAL);
        card.setPadding(pad24, pad24, pad24, pad24);
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(pal.bgElevated);
        bg.setCornerRadius(20f * density);
        bg.setStroke(Math.max(1, Math.round(1.5f * density)), pal.accentBlue);
        cardBg = bg;
        card.setBackground(bg);
        card.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);

        ProgressBar spinner = new ProgressBar(this);
        spinnerView = spinner;
        spinner.setIndeterminateTintList(ColorStateList.valueOf(pal.accentCyan));
        spinner.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_YES);
        spinner.setContentDescription("Verifying Google PKCE sign-in");
        card.addView(
                spinner,
                new LinearLayout.LayoutParams(
                        Math.round(48f * density), Math.round(48f * density)));

        TextView title = new TextView(this);
        titleView = title;
        title.setText("Verifying Google PKCE & Keystore Seal");
        title.setTextColor(pal.textPrimary);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 16f);
        title.setGravity(Gravity.CENTER);
        LinearLayout.LayoutParams titleLp =
                new LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.WRAP_CONTENT,
                        LinearLayout.LayoutParams.WRAP_CONTENT);
        titleLp.topMargin = pad16;
        card.addView(title, titleLp);

        TextView subtitle = new TextView(this);
        subtitleView = subtitle;
        subtitle.setText("Exchanging S256 challenge and binding OIDC identity...");
        subtitle.setTextColor(pal.textMuted);
        subtitle.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f);
        subtitle.setGravity(Gravity.CENTER);
        LinearLayout.LayoutParams subLp =
                new LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.WRAP_CONTENT,
                        LinearLayout.LayoutParams.WRAP_CONTENT);
        subLp.topMargin = Math.round(8f * density);
        card.addView(subtitle, subLp);

        root.addView(
                card,
                new LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.MATCH_PARENT,
                        LinearLayout.LayoutParams.WRAP_CONTENT));
        return root;
    }
}
