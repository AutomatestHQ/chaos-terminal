package io.shafthq.chaosterm.android;

import io.shafthq.chaosterm.core.SingleQrPairingCodec;
import java.util.Objects;

/**
 * Android pairing intake for the unified Single-QR mTLS 1.3 + SPKI ceremony. Parses scanned,
 * pasted, or {@code chaosterm://pair/v1} VIEW payloads and preserves zero-relogin upgrade
 * continuity when the currently pinned server SPKI matches either the current or next dual-pin
 * slot.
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

    /**
     * Live pairing UI / VIEW intake. Sealed profiles accept the URI only when the existing pin
     * matches the current or next slot. The unsealed placeholder pin may take a first-time payload.
     */
    public static SingleQrPairingCodec.Payload acceptLivePayload(
            String rawUri, String currentlyPinnedServerSpkiHex) {
        SingleQrPairingCodec.Payload payload = parse(rawUri);
        String pinned =
                currentlyPinnedServerSpkiHex == null ? "" : currentlyPinnedServerSpkiHex.trim();
        boolean unsealedPlaceholder =
                pinned.isEmpty()
                        || AndroidLockConfig.PINNED_CHAOS_SPKI_SHA256_HEX.equalsIgnoreCase(pinned);
        if (!unsealedPlaceholder
                && !SingleQrPairingCodec.acceptsPinnedServerSpki(payload, pinned)) {
            throw new IllegalArgumentException(
                    "pairing URI pin does not preserve the sealed server pin");
        }
        return payload;
    }

    public static SingleQrPairingCodec.Payload acceptLivePayload(
            String rawUri, AndroidLockConfig currentProfile) {
        Objects.requireNonNull(currentProfile, "currentProfile");
        return acceptLivePayload(rawUri, currentProfile.pinnedServerSpkiSha256Hex());
    }

    /**
     * Multi-host M:N pairing intake (#276): accepts a {@code chaosterm://pair/v1} URI for a brand
     * new workstation without wiping prior profiles in {@link ServerProfileStore}. When the target
     * host already exists in {@code store}, enforces dual-pin rotation continuity against that
     * host's currently pinned SPKI before updating it.
     */
    public static ServerProfileStore.HostProfile acceptMultiHostPayload(
            String rawUri, ServerProfileStore store, String displayName, String osFamily) {
        Objects.requireNonNull(store, "store");
        SingleQrPairingCodec.Payload payload = parse(rawUri);
        ServerProfileStore.HostProfile existing =
                store.findMatchingHostOrPin(payload.host(), payload.serverSpkiSha256Hex());
        if (existing != null
                && !existing.serverSpkiSha256Hex().isEmpty()
                && !AndroidLockConfig.PINNED_CHAOS_SPKI_SHA256_HEX.equalsIgnoreCase(
                        existing.serverSpkiSha256Hex())) {
            boolean matchesExisting =
                    SingleQrPairingCodec.acceptsPinnedServerSpki(
                                    payload, existing.serverSpkiSha256Hex())
                            || (!existing.nextServerSpkiSha256Hex().isEmpty()
                                    && SingleQrPairingCodec.acceptsPinnedServerSpki(
                                            payload, existing.nextServerSpkiSha256Hex()));
            if (!matchesExisting) {
                throw new IllegalArgumentException(
                        "pairing URI pin does not preserve the sealed server pin for existing host");
            }
        }
        return store.upsertFromPairingPayload(payload, displayName, osFamily);
    }
}
