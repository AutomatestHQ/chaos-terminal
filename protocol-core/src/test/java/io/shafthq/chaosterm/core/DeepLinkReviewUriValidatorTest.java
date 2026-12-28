package io.shafthq.chaosterm.core;

import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

public final class DeepLinkReviewUriValidatorTest {

    @Test
    public void acceptsCanonicalReviewUri() {
        DeepLinkReviewUriValidator.ReviewLink link =
                DeepLinkReviewUriValidator.parse("chaosterm://review/review_id-01");
        Assertions.assertThat(link.reviewId()).isEqualTo("review_id-01");
    }

    @Test
    public void rejectsFuzzedMaliciousReviewUris() {
        String[] bad = new String[] {
            "https://review/review_id-01",
            "chaosterm://session/review_id-01",
            "chaosterm://review/../etc/passwd",
            "chaosterm://review/%2e%2e/secret",
            "chaosterm://review/review_id-01#frag",
            "chaosterm://review/review_id-01?nonce=abcd1234&nonce=zzzzzzzz",
            "chaosterm://review/",
            "chaosterm://review/short",
            "chaosterm://review/review_id-01\r\nInjected: 1",
            "chaosterm://review/review_\u202Eid-01",
            "chaosterm://review/revıewid01",
            "chaosterm://user@review/review_id-01",
            "chaosterm://review/review_id-01?expires_at=1",
            "chaosterm://review/" + "a".repeat(80)
        };
        for (int i = 0; i < bad.length; i++) {
            Assertions.assertThat(DeepLinkReviewUriValidator.isSafe(bad[i])).as("%s", bad[i]).isFalse();
        }
        Assertions.assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> DeepLinkReviewUriValidator.parse("chaosterm://review/review_id-01?expires_at=1", 2L));
    }
}
