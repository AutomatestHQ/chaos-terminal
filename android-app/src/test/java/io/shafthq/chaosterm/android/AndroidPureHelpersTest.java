package io.shafthq.chaosterm.android;

import org.testng.Assert;
import org.testng.annotations.Test;

/**
 * Pure-JVM TestNG suite covering stateless package-private helpers inside Android-coupled classes.
 */
public final class AndroidPureHelpersTest {

    @Test
    public void testIsDefinitiveOAuthRejection() {
        // Non-4xx, timeouts, rate-limits, and 5xx are always transient.
        Assert.assertFalse(OidcPkceAuthManager.isDefinitiveOAuthRejection(200, "invalid_grant"));
        Assert.assertFalse(OidcPkceAuthManager.isDefinitiveOAuthRejection(302, "invalid_client"));
        Assert.assertFalse(OidcPkceAuthManager.isDefinitiveOAuthRejection(408, "invalid_grant"));
        Assert.assertFalse(OidcPkceAuthManager.isDefinitiveOAuthRejection(429, "invalid_grant"));
        Assert.assertFalse(OidcPkceAuthManager.isDefinitiveOAuthRejection(500, "invalid_grant"));
        Assert.assertFalse(OidcPkceAuthManager.isDefinitiveOAuthRejection(503, ""));

        // Empty/null error codes treat 400/401/403 as definitive, other 4xx as non-definitive.
        Assert.assertTrue(OidcPkceAuthManager.isDefinitiveOAuthRejection(400, null));
        Assert.assertTrue(OidcPkceAuthManager.isDefinitiveOAuthRejection(401, ""));
        Assert.assertTrue(OidcPkceAuthManager.isDefinitiveOAuthRejection(403, ""));
        Assert.assertFalse(OidcPkceAuthManager.isDefinitiveOAuthRejection(404, null));

        // Explicit OAuth error codes normalize whitespace and case.
        Assert.assertTrue(OidcPkceAuthManager.isDefinitiveOAuthRejection(400, "invalid_grant"));
        Assert.assertTrue(
                OidcPkceAuthManager.isDefinitiveOAuthRejection(401, "  INVALID_CLIENT  "));
        Assert.assertTrue(
                OidcPkceAuthManager.isDefinitiveOAuthRejection(403, "unauthorized_client"));
        Assert.assertTrue(OidcPkceAuthManager.isDefinitiveOAuthRejection(400, "invalid_request"));
        Assert.assertTrue(
                OidcPkceAuthManager.isDefinitiveOAuthRejection(400, "unsupported_grant_type"));

        Assert.assertFalse(
                OidcPkceAuthManager.isDefinitiveOAuthRejection(400, "temporarily_unavailable"));
        Assert.assertFalse(OidcPkceAuthManager.isDefinitiveOAuthRejection(401, "server_error"));
    }
}
