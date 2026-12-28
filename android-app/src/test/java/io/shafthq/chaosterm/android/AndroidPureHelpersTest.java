package io.shafthq.chaosterm.android;

import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

/**
 * Pure-JVM TestNG suite covering stateless package-private helpers inside Android-coupled classes.
 */
public final class AndroidPureHelpersTest {

    @Test
    public void testIsDefinitiveOAuthRejection() {
        // Non-4xx, timeouts, rate-limits, and 5xx are always transient.
        Assertions.assertThat(OidcPkceAuthManager.isDefinitiveOAuthRejection(200, "invalid_grant")).isFalse();
        Assertions.assertThat(OidcPkceAuthManager.isDefinitiveOAuthRejection(302, "invalid_client")).isFalse();
        Assertions.assertThat(OidcPkceAuthManager.isDefinitiveOAuthRejection(408, "invalid_grant")).isFalse();
        Assertions.assertThat(OidcPkceAuthManager.isDefinitiveOAuthRejection(429, "invalid_grant")).isFalse();
        Assertions.assertThat(OidcPkceAuthManager.isDefinitiveOAuthRejection(500, "invalid_grant")).isFalse();
        Assertions.assertThat(OidcPkceAuthManager.isDefinitiveOAuthRejection(503, "")).isFalse();

        // Empty/null error codes treat 400/401/403 as definitive, other 4xx as non-definitive.
        Assertions.assertThat(OidcPkceAuthManager.isDefinitiveOAuthRejection(400, null)).isTrue();
        Assertions.assertThat(OidcPkceAuthManager.isDefinitiveOAuthRejection(401, "")).isTrue();
        Assertions.assertThat(OidcPkceAuthManager.isDefinitiveOAuthRejection(403, "")).isTrue();
        Assertions.assertThat(OidcPkceAuthManager.isDefinitiveOAuthRejection(404, null)).isFalse();

        // Explicit OAuth error codes normalize whitespace and case.
        Assertions.assertThat(OidcPkceAuthManager.isDefinitiveOAuthRejection(400, "invalid_grant")).isTrue();
        Assertions.assertThat(OidcPkceAuthManager.isDefinitiveOAuthRejection(401, "  INVALID_CLIENT  ")).isTrue();
        Assertions.assertThat(OidcPkceAuthManager.isDefinitiveOAuthRejection(403, "unauthorized_client")).isTrue();
        Assertions.assertThat(OidcPkceAuthManager.isDefinitiveOAuthRejection(400, "invalid_request")).isTrue();
        Assertions.assertThat(OidcPkceAuthManager.isDefinitiveOAuthRejection(400, "unsupported_grant_type")).isTrue();

        Assertions.assertThat(OidcPkceAuthManager.isDefinitiveOAuthRejection(400, "temporarily_unavailable")).isFalse();
        Assertions.assertThat(OidcPkceAuthManager.isDefinitiveOAuthRejection(401, "server_error")).isFalse();
    }
}
