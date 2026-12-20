package io.shafthq.chaosterm.android;

import io.shafthq.chaosterm.core.SingleQrPairingCodec;
import java.util.Objects;

/**
 * Android pairing intake for the unified Single-QR mTLS 1.3 + SPKI ceremony. Parses scanned or
 * pasted {@code chaosterm://pair/v1} payloads without mutating the immutable tracked manifest, and
 * preserves zero-relogin upgrade continuity when the currently pinned server SPKI matches either
 * the current or next dual-pin slot.
 */
public final class SingleQrPairingIntake {

    private SingleQrPairingIntake() {}

    public static SingleQrPairingCodec.Payload parse(String rawUri) {
        return SingleQrPairingCodec.decode(rawUri);
    }

    public static boolean preservesExistingPin(String rawUri, String currentlyPinnedServerSpkiHex) {
        SingleQrPairingCodec.Payload payload = parse(rawUri);
        return SingleQrPairingCodec.acceptsPinnedServerSpki(payload, currentlyPinnedServerSpkiHex);
    }

    public static boolean preservesExistingPin(
            String rawUri, AndroidLockConfig currentProfile) {
        Objects.requireNonNull(currentProfile, "currentProfile");
        return preservesExistingPin(rawUri, currentProfile.pinnedServerSpkiSha256Hex());
    }
}
