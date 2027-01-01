package io.shafthq.chaosterm.android;

import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.util.Base64;
import io.shafthq.chaosterm.core.LockHashEngine;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import javax.net.ssl.HttpsURLConnection;
import org.json.JSONException;
import org.json.JSONObject;

/**
 * RFC 8252 Native Android OAuth 2.0 Authorization Code Flow with PKCE (S256),
 * OIDC ID token claim & account-hash lock validation, Keystore persistence, and silent refresh.
 */
public final class OidcPkceAuthManager {

    private static final String OAUTH_SCOPE = "openid email profile";

    private static final String EXTRA_CUSTOM_TABS_SESSION =
            "android.support.customtabs.extra.SESSION";
    private static final String EXTRA_CUSTOM_TABS_TOOLBAR_COLOR =
            "android.support.customtabs.extra.TOOLBAR_COLOR";
    private static final String EXTRA_CUSTOM_TABS_COLOR_SCHEME =
            "androidx.browser.customtabs.extra.COLOR_SCHEME";
    private static final int CUSTOM_TABS_COLOR_SCHEME_LIGHT = 1;
    private static final int CUSTOM_TABS_COLOR_SCHEME_DARK = 2;

    private static final String KEY_PKCE_VERIFIER = "oauth_pkce_verifier";
    private static final String KEY_PKCE_STATE = "oauth_pkce_state";
    private static final String KEY_PKCE_CREATED_MS = "oauth_pkce_created_ms";
    private static final String KEY_AUTH_SESSION_JSON = "oauth_session_json";

    private static final long PKCE_FLOW_TTL_MS = 10L * 60L * 1000L;
    private static final long REFRESH_SKEW_SECONDS = 90L;
    private static final int HTTP_TIMEOUT_MS = 15_000;

    // RETRO-CARBON-13: Process-scoped single-flight executor so Activity recreation never aborts PKCE exchange.
    private static final ExecutorService PKCE_EXCHANGE_EXECUTOR =
            Executors.newSingleThreadExecutor(
                    r -> {
                        Thread t = new Thread(r, "chaosterm-pkce-exchange");
                        t.setDaemon(true);
                        return t;
                    });
    private static final Object EXCHANGE_LOCK = new Object();
    private static final Object REFRESH_LOCK = new Object();
    private static final Object SESSION_STORAGE_LOCK = new Object();
    private static volatile long authEpoch = 0L;

    public interface RedirectExchangeCallback {
        void onComplete(AuthSession session, String errorMessage);
    }

    public static final class OAuthPermanentException extends IOException {
        private final int httpStatus;
        private final String oauthErrorCode;

        public OAuthPermanentException(int httpStatus, String oauthErrorCode, String message) {
            super(message);
            this.httpStatus = httpStatus;
            this.oauthErrorCode = oauthErrorCode == null ? "" : oauthErrorCode;
        }

        public int httpStatus() {
            return httpStatus;
        }

        public String oauthErrorCode() {
            return oauthErrorCode;
        }
    }

    public static final class AuthSession {
        private final String idToken;
        private final String accessToken;
        private final String refreshToken;
        private final String subject;
        private final String email;
        private final String displayName;
        private final long expEpochSeconds;

        public AuthSession(
                String idToken,
                String accessToken,
                String refreshToken,
                String subject,
                String email,
                String displayName,
                long expEpochSeconds) {
            this.idToken = idToken;
            this.accessToken = accessToken == null ? "" : accessToken;
            this.refreshToken = refreshToken == null ? "" : refreshToken;
            this.subject = subject;
            this.email = email;
            this.displayName = displayName == null ? "" : displayName;
            this.expEpochSeconds = expEpochSeconds;
        }

        public String idToken() {
            return idToken;
        }

        public String accessToken() {
            return accessToken;
        }

        public String refreshToken() {
            return refreshToken;
        }

        public String subject() {
            return subject;
        }

        public String email() {
            return email;
        }

        public String displayName() {
            return displayName;
        }

        public long expEpochSeconds() {
            return expEpochSeconds;
        }

        public boolean isExpiringSoon() {
            long nowSec = System.currentTimeMillis() / 1000L;
            return nowSec + REFRESH_SKEW_SECONDS >= expEpochSeconds;
        }

        public boolean isStrictlyExpired() {
            long nowSec = System.currentTimeMillis() / 1000L;
            return nowSec >= expEpochSeconds;
        }
    }

    private static final class IdTokenClaims {
        final String sub;
        final String email;
        final boolean emailVerified;
        final String name;
        final long exp;
        final String iss;
        final String aud;

        IdTokenClaims(
                String sub,
                String email,
                boolean emailVerified,
                String name,
                long exp,
                String iss,
                String aud) {
            this.sub = sub;
            this.email = email;
            this.emailVerified = emailVerified;
            this.name = name;
            this.exp = exp;
            this.iss = iss;
            this.aud = aud;
        }
    }

    private final AndroidLockConfig config;
    private final PhoneDeviceGuard deviceGuard;
    private final SecureRandom secureRandom = new SecureRandom();
    private volatile String lastCompletedCallbackCode = null;

    public OidcPkceAuthManager(AndroidLockConfig config, PhoneDeviceGuard deviceGuard) {
        this.config = config;
        this.deviceGuard = deviceGuard;
    }

    static boolean isDefinitiveOAuthRejection(int httpStatus, String errorCode) {
        if (httpStatus == 408 || httpStatus == 429 || httpStatus >= 500 || httpStatus < 400) {
            return false;
        }
        if (errorCode == null || errorCode.isEmpty()) {
            return httpStatus == 400 || httpStatus == 401 || httpStatus == 403;
        }
        String norm = errorCode.trim().toLowerCase(Locale.ROOT);
        return "invalid_grant".equals(norm)
                || "invalid_client".equals(norm)
                || "unauthorized_client".equals(norm)
                || "invalid_request".equals(norm)
                || "unsupported_grant_type".equals(norm);
    }

    public void executeRedirectExchangeAsync(
            final Uri redirectUri, final RedirectExchangeCallback callback) {
        PKCE_EXCHANGE_EXECUTOR.execute(
                () -> {
                    try {
                        PhoneDeviceGuard.IntegrityStatus integrity =
                                deviceGuard.verifyDeviceIntegrity();
                        if (!integrity.allowed()) {
                            if (callback != null) {
                                callback.onComplete(null, integrity.failureReason());
                            }
                            return;
                        }
                        AuthSession session = completeAuthorizationFromRedirect(redirectUri);
                        if (callback != null) {
                            callback.onComplete(session, null);
                        }
                    } catch (IOException e) {
                        String msg =
                                e.getMessage() != null
                                        ? e.getMessage()
                                        : "OIDC PKCE token exchange failed";
                        if (callback != null) {
                            callback.onComplete(null, msg);
                        }
                    } catch (Throwable unexpected) {
                        if (callback != null) {
                            callback.onComplete(
                                    null,
                                    "OAuth verification interrupted: "
                                            + unexpected.getClass().getSimpleName());
                        }
                    }
                });
    }

    /**
     * Generates 32-byte PKCE code_verifier, SHA-256 code_challenge, and 16-byte CSRF state,
     * persists them in Keystore storage, and returns a Custom Tab / system browser Intent.
     */
    public Intent prepareAuthorizationIntent(Context activityContext) {
        byte[] verifierBytes = new byte[32];
        secureRandom.nextBytes(verifierBytes);
        String codeVerifier = base64UrlNoPad(verifierBytes);

        byte[] challengeDigest;
        try {
            challengeDigest =
                    MessageDigest.getInstance("SHA-256")
                            .digest(codeVerifier.getBytes(StandardCharsets.US_ASCII));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("SHA-256 unavailable for PKCE", e);
        }
        String codeChallenge = base64UrlNoPad(challengeDigest);

        byte[] stateBytes = new byte[16];
        secureRandom.nextBytes(stateBytes);
        String state = base64UrlNoPad(stateBytes);

        synchronized (EXCHANGE_LOCK) {
            lastCompletedCallbackCode = null;
            if (!deviceGuard.putEncryptedString(KEY_PKCE_VERIFIER, codeVerifier)
                    || !deviceGuard.putEncryptedString(KEY_PKCE_STATE, state)
                    || !deviceGuard.putEncryptedString(
                            KEY_PKCE_CREATED_MS, Long.toString(System.currentTimeMillis()))) {
                clearPendingPkceState();
                throw new IllegalStateException("Failed to persist PKCE state in Keystore");
            }
        }

        String authEndpoint = config.oidcAuthEndpoint();
        if (authEndpoint == null || !authEndpoint.startsWith("https://")) {
            throw new IllegalStateException(
                    "OIDC_AUTH_ENDPOINT is not configured in 0600 runtime config");
        }
        Uri authUri =
                Uri.parse(authEndpoint)
                        .buildUpon()
                        .appendQueryParameter("client_id", config.oidcClientId())
                        .appendQueryParameter("redirect_uri", config.redirectUri())
                        .appendQueryParameter("response_type", "code")
                        .appendQueryParameter("scope", OAUTH_SCOPE)
                        .appendQueryParameter("code_challenge", codeChallenge)
                        .appendQueryParameter("code_challenge_method", "S256")
                        .appendQueryParameter("state", state)
                        .build();

        Intent intent = new Intent(Intent.ACTION_VIEW, authUri);
        Bundle customTabExtras = new Bundle();
        ThemePalette tabPal =
                ThemePalette.resolve(activityContext, ThemePalette.loadThemeMode(activityContext));
        customTabExtras.putBinder(EXTRA_CUSTOM_TABS_SESSION, null);
        customTabExtras.putInt(EXTRA_CUSTOM_TABS_TOOLBAR_COLOR, tabPal.bgCarbon);
        customTabExtras.putInt(
                EXTRA_CUSTOM_TABS_COLOR_SCHEME,
                tabPal.isLight ? CUSTOM_TABS_COLOR_SCHEME_LIGHT : CUSTOM_TABS_COLOR_SCHEME_DARK);
        intent.putExtras(customTabExtras);
        ComponentName resolvedBrowser = resolveBrowserComponent(activityContext, authUri);
        if (resolvedBrowser != null) {
            intent.setPackage(resolvedBrowser.getPackageName());
            intent.setComponent(resolvedBrowser);
        }
        if (activityContext == null) {
            intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        }
        return intent;
    }

    static ComponentName resolveBrowserComponent(Context context, Uri authUri) {
        if (context == null || authUri == null) {
            return null;
        }
        PackageManager pm = context.getPackageManager();
        if (pm == null) {
            return null;
        }
        Intent probe = new Intent(Intent.ACTION_VIEW, authUri);
        probe.addCategory(Intent.CATEGORY_BROWSABLE);
        List<ResolveInfo> candidates = queryBrowserActivities(pm, probe);
        for (ResolveInfo info : candidates) {
            if (info == null || info.activityInfo == null || !info.activityInfo.exported) {
                continue;
            }
            String pkg = info.activityInfo.packageName;
            if (pkg == null || pkg.isEmpty() || pkg.equals(context.getPackageName())) {
                continue;
            }
            Intent customTabService =
                    new Intent("android.support.customtabs.action.CustomTabsService").setPackage(pkg);
            if (resolveServiceCompat(pm, customTabService) != null) {
                return new ComponentName(pkg, info.activityInfo.name);
            }
        }
        ResolveInfo def = resolveActivityCompat(pm, probe);
        if (def != null
                && def.activityInfo != null
                && def.activityInfo.exported
                && def.activityInfo.packageName != null
                && !def.activityInfo.packageName.equals(context.getPackageName())) {
            return new ComponentName(def.activityInfo.packageName, def.activityInfo.name);
        }
        for (ResolveInfo info : candidates) {
            if (info != null
                    && info.activityInfo != null
                    && info.activityInfo.exported
                    && info.activityInfo.packageName != null
                    && !info.activityInfo.packageName.equals(context.getPackageName())) {
                return new ComponentName(info.activityInfo.packageName, info.activityInfo.name);
            }
        }
        return null;
    }

    @SuppressWarnings("deprecation")
    private static List<ResolveInfo> queryBrowserActivities(PackageManager pm, Intent intent) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            return pm.queryIntentActivities(
                    intent,
                    PackageManager.ResolveInfoFlags.of(PackageManager.MATCH_DEFAULT_ONLY));
        }
        return pm.queryIntentActivities(intent, PackageManager.MATCH_DEFAULT_ONLY);
    }

    @SuppressWarnings("deprecation")
    private static ResolveInfo resolveActivityCompat(PackageManager pm, Intent intent) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            return pm.resolveActivity(
                    intent,
                    PackageManager.ResolveInfoFlags.of(PackageManager.MATCH_DEFAULT_ONLY));
        }
        return pm.resolveActivity(intent, PackageManager.MATCH_DEFAULT_ONLY);
    }

    @SuppressWarnings("deprecation")
    private static ResolveInfo resolveServiceCompat(PackageManager pm, Intent intent) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            return pm.resolveService(intent, PackageManager.ResolveInfoFlags.of(0L));
        }
        return pm.resolveService(intent, 0);
    }

    /**
     * Validates OAuth redirect CSRF state, exchanges authorization code + PKCE verifier over HTTPS,
     * verifies OIDC ID token claims and constant-time ALLOWED_OIDC_IDENTITY_HASH, and stores session.
     * Preserves PKCE state across transient IO failures while clearing it on HTTP completion or 4xx.
     */
    public AuthSession completeAuthorizationFromRedirect(Uri redirectUri) throws IOException {
        final String oauthClientId = config.oidcClientId();
        final String redirectUriValue = config.redirectUri();
        if (redirectUri == null) {
            throw new IOException("Missing OAuth redirect URI");
        }
        final long startEpoch;
        final String authCodeTrimmed;
        final String expectedState;
        final String codeVerifier;
        final String requestBody;
        synchronized (EXCHANGE_LOCK) {
            String oauthError = redirectUri.getQueryParameter("error");
            if (oauthError != null && !oauthError.isEmpty()) {
                clearPendingPkceState();
                throw new OAuthPermanentException(
                        400, oauthError, "OIDC provider rejected sign-in: " + oauthError);
            }

            String returnedState = redirectUri.getQueryParameter("state");
            String authCode = redirectUri.getQueryParameter("code");
            if (authCode != null
                    && !authCode.trim().isEmpty()
                    && authCode.trim().equals(lastCompletedCallbackCode)) {
                AuthSession existing = loadSavedSession();
                if (existing != null) {
                    return existing;
                }
            }

            expectedState = deviceGuard.getEncryptedString(KEY_PKCE_STATE);
            codeVerifier = deviceGuard.getEncryptedString(KEY_PKCE_VERIFIER);
            String createdMsRaw = deviceGuard.getEncryptedString(KEY_PKCE_CREATED_MS);

            if (returnedState == null
                    || expectedState == null
                    || codeVerifier == null
                    || authCode == null
                    || authCode.trim().isEmpty()) {
                throw new IOException("Invalid or replayed OAuth callback state");
            }

            boolean stateMatches =
                    MessageDigest.isEqual(
                            returnedState.getBytes(StandardCharsets.UTF_8),
                            expectedState.getBytes(StandardCharsets.UTF_8));
            if (!stateMatches) {
                clearPendingPkceState();
                throw new OAuthPermanentException(
                        400, "csrf_mismatch", "CSRF state verification failed on OAuth callback");
            }

            long createdMs = parseLongSafe(createdMsRaw, 0L);
            if (createdMs <= 0L || System.currentTimeMillis() - createdMs > PKCE_FLOW_TTL_MS) {
                clearPendingPkceState();
                throw new OAuthPermanentException(
                        400,
                        "pkce_expired",
                        "OAuth PKCE authorization session expired; please retry");
            }

            authCodeTrimmed = authCode.trim();
            startEpoch = authEpoch;
            requestBody =
                    "client_id="
                            + urlEncode(oauthClientId)
                            + "&code="
                            + urlEncode(authCode)
                            + "&code_verifier="
                            + urlEncode(codeVerifier)
                            + "&grant_type=authorization_code"
                            + "&redirect_uri="
                            + urlEncode(redirectUriValue);
        }

        // Release EXCHANGE_LOCK across network I/O so signOut() / loadSavedSession() never block.
        final JSONObject tokenJson;
        try {
            tokenJson = postTokenRequest(config.oidcTokenEndpoint(), requestBody);
        } catch (OAuthPermanentException permanentEx) {
            synchronized (EXCHANGE_LOCK) {
                if (authEpoch == startEpoch && pendingPkceMatches(expectedState, codeVerifier)) {
                    clearPendingPkceState();
                }
            }
            throw permanentEx;
        }
        final AuthSession session;
        try {
            session = parseAndVerifyTokenResponse(tokenJson, null);
        } catch (IOException verifyEx) {
            synchronized (EXCHANGE_LOCK) {
                if (authEpoch == startEpoch && pendingPkceMatches(expectedState, codeVerifier)) {
                    clearPendingPkceState();
                }
            }
            throw verifyEx;
        }
        synchronized (EXCHANGE_LOCK) {
            if (authEpoch != startEpoch) {
                if (authCodeTrimmed.equals(lastCompletedCallbackCode)) {
                    AuthSession existing = loadSavedSession();
                    if (existing != null) {
                        return existing;
                    }
                }
                throw new OAuthPermanentException(
                        401,
                        "signed_out",
                        "OAuth session changed during token exchange; please retry");
            }
            if (!pendingPkceMatches(expectedState, codeVerifier)) {
                throw new IOException("Invalid or superseded OAuth callback state");
            }
            // HTTP 2xx verified & state unchanged: consume single-use PKCE verifier/state and persist.
            clearPendingPkceState();
            authEpoch++;
            saveSession(session);
            lastCompletedCallbackCode = authCodeTrimmed;
            return session;
        }
    }

    private boolean pendingPkceMatches(String expectedState, String expectedVerifier) {
        String currentState = deviceGuard.getEncryptedString(KEY_PKCE_STATE);
        String currentVerifier = deviceGuard.getEncryptedString(KEY_PKCE_VERIFIER);
        if (currentState == null || currentVerifier == null) {
            return false;
        }
        return MessageDigest.isEqual(
                        currentState.getBytes(StandardCharsets.UTF_8),
                        expectedState.getBytes(StandardCharsets.UTF_8))
                && MessageDigest.isEqual(
                        currentVerifier.getBytes(StandardCharsets.UTF_8),
                        expectedVerifier.getBytes(StandardCharsets.UTF_8));
    }

    /**
     * Loads the persisted Keystore-encrypted session, automatically performing a silent refresh
     * via refresh_token when the OIDC ID token approaches expiration. Distinguishes transient
     * network drops from permanent {@code invalid_grant} revocations.
     */
    public AuthSession ensureFreshSession() throws IOException {
        synchronized (REFRESH_LOCK) {
            final AuthSession current;
            final long startEpoch;
            synchronized (EXCHANGE_LOCK) {
                current = loadSavedSession();
                startEpoch = authEpoch;
                if (current == null) {
                    throw new OAuthPermanentException(401, "not_signed_in", "Not signed in with OIDC");
                }
                if (!current.isExpiringSoon()) {
                    return current;
                }
                if (current.refreshToken().isEmpty()) {
                    if (!current.isStrictlyExpired()) {
                        return current;
                    }
                    signOut();
                    throw new OAuthPermanentException(
                            401,
                            "missing_refresh_token",
                            "OIDC token expired; interactive PKCE sign-in required");
                }
            }
            String refreshBody =
                    "client_id="
                            + urlEncode(config.oidcClientId())
                            + "&grant_type=refresh_token"
                            + "&refresh_token="
                            + urlEncode(current.refreshToken());
            try {
                JSONObject tokenJson = postTokenRequest(config.oidcTokenEndpoint(), refreshBody);
                AuthSession refreshed = parseAndVerifyTokenResponse(tokenJson, current.refreshToken());
                synchronized (EXCHANGE_LOCK) {
                    if (authEpoch != startEpoch) {
                        AuthSession newer = loadSavedSession();
                        if (newer != null && !newer.isStrictlyExpired()) {
                            return newer;
                        }
                        throw new OAuthPermanentException(
                                401,
                                "signed_out",
                                "Session changed during token refresh; interactive sign-in required");
                    }
                    saveSession(refreshed);
                }
                return refreshed;
            } catch (OAuthPermanentException permanentGrantFailure) {
                synchronized (EXCHANGE_LOCK) {
                    if (authEpoch == startEpoch) {
                        signOut();
                    }
                }
                throw permanentGrantFailure;
            } catch (IOException transientNetworkError) {
                // Preserve Keystore session across transient Wi-Fi <-> cellular drops; use token if not yet expired.
                if (!current.isStrictlyExpired()) {
                    return current;
                }
                throw transientNetworkError;
            }
        }
    }

    private volatile AuthSession cachedSessionSnapshot = null;
    private volatile long cachedSessionEpoch = -1L;

    public AuthSession loadSavedSession() {
        long e1 = authEpoch;
        AuthSession fastSnapshot = this.cachedSessionSnapshot;
        long snapEpoch = this.cachedSessionEpoch;
        if (fastSnapshot != null && snapEpoch == e1 && authEpoch == e1) {
            return fastSnapshot;
        }
        final long startEpoch;
        final String raw;
        final String profileRaw;
        synchronized (EXCHANGE_LOCK) {
            AuthSession underLock = this.cachedSessionSnapshot;
            if (underLock != null && this.cachedSessionEpoch == authEpoch) {
                return underLock;
            }
            startEpoch = authEpoch;
            synchronized (SESSION_STORAGE_LOCK) {
                try {
                    raw = deviceGuard.getEncryptedString(KEY_AUTH_SESSION_JSON);
                    profileRaw = deviceGuard.loadAuthDisplayProfileJson();
                } catch (RuntimeException transientKeystoreEx) {
                    return null;
                }
            }
        }
        if (raw == null || raw.isEmpty()) {
            return null;
        }
        try {
            JSONObject obj = new JSONObject(raw);
            String idToken = obj.getString("id_token");
            String accessToken = obj.optString("access_token", "");
            String refreshToken = obj.optString("refresh_token", "");
            IdTokenClaims claims = parseIdTokenClaims(idToken);
            String sub = claims.sub;
            String email = claims.email;
            String name = claims.name;
            long exp = claims.exp;
            if (profileRaw != null && !profileRaw.isEmpty()) {
                JSONObject p = new JSONObject(profileRaw);
                String profileEmail = p.optString("email", "");
                if (!email.isEmpty()
                        && !profileEmail.isEmpty()
                        && !email.equalsIgnoreCase(profileEmail)) {
                    signOutIfEpochMatches(startEpoch);
                    return null;
                }
                if (email.isEmpty()) {
                    email = profileEmail;
                }
                String profileName = p.optString("name", "");
                if (!profileName.isEmpty()) {
                    name = profileName;
                }
            }
            AuthSession session =
                    new AuthSession(idToken, accessToken, refreshToken, sub, email, name, exp);
            if (!verifyAllowedAccountLock(session.subject(), session.email())) {
                signOutIfEpochMatches(startEpoch);
                return null;
            }
            synchronized (EXCHANGE_LOCK) {
                if (authEpoch == startEpoch) {
                    this.cachedSessionSnapshot = session;
                    this.cachedSessionEpoch = startEpoch;
                }
            }
            return session;
        } catch (JSONException | IOException e) {
            signOutIfEpochMatches(startEpoch);
            return null;
        } catch (RuntimeException transientEx) {
            return null;
        }
    }

    private void signOutIfEpochMatches(long expectedEpoch) {
        synchronized (EXCHANGE_LOCK) {
            if (authEpoch == expectedEpoch) {
                signOut();
            }
        }
    }

    public void signOut() {
        synchronized (EXCHANGE_LOCK) {
            authEpoch++;
            cachedSessionEpoch = -1L;
            cachedSessionSnapshot = null;
            lastCompletedCallbackCode = null;
            clearPendingPkceState();
            synchronized (SESSION_STORAGE_LOCK) {
                deviceGuard.removeEncryptedKey(KEY_AUTH_SESSION_JSON);
                deviceGuard.clearAuthDisplayProfile();
            }
        }
    }

    private void saveSession(AuthSession session) throws IOException {
        try {
            JSONObject tokenObj = new JSONObject();
            tokenObj.put("id_token", session.idToken());
            tokenObj.put("access_token", session.accessToken());
            tokenObj.put("refresh_token", session.refreshToken());
            JSONObject profileObj = new JSONObject();
            profileObj.put("sub", session.subject());
            profileObj.put("email", session.email());
            profileObj.put("name", session.displayName());
            profileObj.put("exp", session.expEpochSeconds());
            synchronized (SESSION_STORAGE_LOCK) {
                deviceGuard.clearAuthDisplayProfile();
                if (!deviceGuard.putEncryptedString(KEY_AUTH_SESSION_JSON, tokenObj.toString())) {
                    throw new IOException("Failed to persist encrypted OIDC session in Keystore");
                }
                deviceGuard.saveAuthDisplayProfileJson(profileObj.toString());
            }
            this.cachedSessionSnapshot = session;
            this.cachedSessionEpoch = authEpoch;
        } catch (JSONException e) {
            throw new IOException("Failed to serialize authenticated OIDC session", e);
        }
    }

    private void clearPendingPkceState() {
        deviceGuard.removeEncryptedKey(KEY_PKCE_VERIFIER);
        deviceGuard.removeEncryptedKey(KEY_PKCE_STATE);
        deviceGuard.removeEncryptedKey(KEY_PKCE_CREATED_MS);
    }

    private AuthSession parseAndVerifyTokenResponse(
            JSONObject tokenJson, String fallbackRefreshToken) throws IOException {
        String idToken = tokenJson.optString("id_token", "");
        String accessToken = tokenJson.optString("access_token", "");
        String refreshToken = tokenJson.optString("refresh_token", "");
        if (refreshToken.isEmpty() && fallbackRefreshToken != null) {
            refreshToken = fallbackRefreshToken;
        }
        if (idToken.isEmpty()) {
            throw new IOException("Token endpoint did not return an OIDC id_token");
        }

        IdTokenClaims claims = parseIdTokenClaims(idToken);
        if (!matchesConfiguredIssuer(claims.iss, config.oidcIssuer())) {
            throw new OAuthPermanentException(
                    401, "invalid_issuer", "Rejected OIDC id_token with unexpected issuer");
        }
        if (!config.oidcClientId().equals(claims.aud)) {
            throw new OAuthPermanentException(
                    401, "invalid_audience", "Rejected OIDC id_token with mismatched audience");
        }
        if (!claims.emailVerified || claims.email.isEmpty() || claims.sub.isEmpty()) {
            throw new OAuthPermanentException(
                    403, "unverified_email", "OIDC account email must be verified");
        }
        long nowSec = System.currentTimeMillis() / 1000L;
        if (claims.exp + 30L <= nowSec) {
            throw new IOException("Received expired OIDC id_token");
        }

        if (!verifyAllowedAccountLock(claims.sub, claims.email)) {
            throw new OAuthPermanentException(
                    403,
                    "account_lock_mismatch",
                    "Account lock tripped: OIDC account is not authorized for this APK");
        }

        return new AuthSession(
                idToken,
                accessToken,
                refreshToken,
                claims.sub,
                claims.email,
                claims.name,
                claims.exp);
    }

    static boolean matchesConfiguredIssuer(String claimIss, String configuredIssuerList) {
        String normClaim = normalizeHttpsIssuer(claimIss);
        if (normClaim == null
                || configuredIssuerList == null
                || configuredIssuerList.trim().isEmpty()) {
            return false;
        }
        String[] allowed = configuredIssuerList.split(",");
        for (int i = 0; i < allowed.length; i++) {
            String cand = normalizeHttpsIssuer(allowed[i]);
            if (cand != null && cand.equals(normClaim)) {
                return true;
            }
        }
        return false;
    }

    private static String normalizeHttpsIssuer(String raw) {
        if (raw == null) {
            return null;
        }
        String trimmed = raw.trim();
        if (!trimmed.startsWith("https://")) {
            return null;
        }
        if (trimmed.endsWith("/") && trimmed.length() > "https://".length() + 1) {
            trimmed = trimmed.substring(0, trimmed.length() - 1);
        }
        return trimmed.length() > "https://".length() ? trimmed : null;
    }

    private boolean verifyAllowedAccountLock(String sub, String email) {
        String expectedHash = config.allowedOidcIdentityHash();
        if (config.lockedProductionBuild()
                && (expectedHash == null || expectedHash.trim().isEmpty())) {
            return false;
        }
        if (expectedHash == null || expectedHash.trim().isEmpty()) {
            return true;
        }
        String candidate = sub + "|" + email.trim().toLowerCase(Locale.ROOT);
        return LockHashEngine.matchesConstantTime(
                config.installationSaltHex(),
                candidate,
                expectedHash,
                config.pbkdf2Iterations());
    }

    private static IdTokenClaims parseIdTokenClaims(String jwt) throws IOException {
        String[] parts = jwt.split("\\.");
        if (parts.length != 3) {
            throw new IOException("Malformed OIDC JWT structure");
        }
        try {
            byte[] payloadBytes =
                    Base64.decode(
                            parts[1], Base64.URL_SAFE | Base64.NO_PADDING | Base64.NO_WRAP);
            JSONObject claims = new JSONObject(new String(payloadBytes, StandardCharsets.UTF_8));
            String sub = claims.optString("sub", "");
            String email = claims.optString("email", "");
            boolean emailVerified = claims.optBoolean("email_verified", false);
            String name = claims.optString("name", email);
            long exp = claims.optLong("exp", 0L);
            String iss = claims.optString("iss", "");
            String aud = claims.optString("aud", "");
            return new IdTokenClaims(sub, email, emailVerified, name, exp, iss, aud);
        } catch (IllegalArgumentException | JSONException e) {
            throw new IOException("Failed to decode OIDC id_token claims", e);
        }
    }

    private static JSONObject postTokenRequest(String tokenEndpoint, String formBody) throws IOException {
        if (tokenEndpoint == null || !tokenEndpoint.startsWith("https://")) {
            throw new IOException("OIDC_TOKEN_ENDPOINT is not configured in 0600 runtime config");
        }
        HttpsURLConnection conn = null;
        try {
            // OIDC provider token endpoints use short-lived rotating TLS certs;
            // leaf/intermediate pinning causes outages on rotation. Protected by system CAs, HTTPS
            // hostname verification, PKCE S256, and server-side OIDC RS256/ES256 JWKS verification.
            java.net.URL url = new java.net.URL(tokenEndpoint);
            conn = (HttpsURLConnection) url.openConnection();
            conn.setRequestMethod("POST");
            conn.setConnectTimeout(HTTP_TIMEOUT_MS);
            conn.setReadTimeout(HTTP_TIMEOUT_MS);
            conn.setDoInput(true);
            conn.setDoOutput(true);
            conn.setUseCaches(false);
            conn.setRequestProperty(
                    "Content-Type", "application/x-www-form-urlencoded; charset=UTF-8");
            conn.setRequestProperty("Accept", "application/json");

            byte[] payload = formBody.getBytes(StandardCharsets.UTF_8);
            conn.setFixedLengthStreamingMode(payload.length);
            try (OutputStream out = conn.getOutputStream()) {
                out.write(payload);
                out.flush();
            }

            int status = conn.getResponseCode();
            InputStream stream =
                    (status >= 200 && status < 300)
                            ? conn.getInputStream()
                            : conn.getErrorStream();
            String bodyText = readAllUtf8(stream);
            if (status < 200 || status >= 300) {
                String oauthCode = extractOAuthErrorCode(bodyText);
                String errDesc = extractOAuthError(bodyText, status);
                if (isDefinitiveOAuthRejection(status, oauthCode)) {
                    throw new OAuthPermanentException(status, oauthCode, errDesc);
                }
                throw new IOException(errDesc);
            }
            return new JSONObject(bodyText);
        } catch (JSONException e) {
            throw new IOException("Malformed JSON from OIDC token endpoint", e);
        } finally {
            if (conn != null) {
                conn.disconnect();
            }
        }
    }

    private static String extractOAuthErrorCode(String bodyText) {
        if (bodyText != null && !bodyText.isEmpty()) {
            try {
                JSONObject err = new JSONObject(bodyText);
                return err.optString("error", "");
            } catch (JSONException ignored) {
            }
        }
        return "";
    }

    private static String extractOAuthError(String bodyText, int status) {
        if (bodyText != null && !bodyText.isEmpty()) {
            try {
                JSONObject err = new JSONObject(bodyText);
                String code = err.optString("error", "oauth_error");
                String desc = err.optString("error_description", "");
                return "OAuth HTTP "
                        + status
                        + " ("
                        + code
                        + (desc.isEmpty() ? ")" : ": " + desc + ")");
            } catch (JSONException ignored) {
            }
        }
        return "OAuth token exchange failed with HTTP " + status;
    }

    private static String readAllUtf8(InputStream in) throws IOException {
        if (in == null) {
            return "";
        }
        StringBuilder sb = new StringBuilder();
        try (BufferedReader reader =
                new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8))) {
            char[] buf = new char[2048];
            int n;
            while ((n = reader.read(buf)) != -1) {
                sb.append(buf, 0, n);
            }
        }
        return sb.toString();
    }

    private static String base64UrlNoPad(byte[] bytes) {
        return Base64.encodeToString(
                bytes, Base64.URL_SAFE | Base64.NO_PADDING | Base64.NO_WRAP);
    }

    private static String urlEncode(String value) {
        try {
            return URLEncoder.encode(value == null ? "" : value, "UTF-8");
        } catch (IOException e) {
            throw new IllegalStateException("UTF-8 encoding missing", e);
        }
    }

    private static long parseLongSafe(String raw, long fallback) {
        if (raw == null || raw.isEmpty()) {
            return fallback;
        }
        try {
            return Long.parseLong(raw.trim());
        } catch (NumberFormatException e) {
            return fallback;
        }
    }
}
