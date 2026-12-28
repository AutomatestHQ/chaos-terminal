package io.shafthq.chaosterm.android;

import io.shafthq.chaosterm.core.DeepLinkReviewUriValidator;
import io.shafthq.chaosterm.core.SingleQrPairingCodec;
import java.util.Locale;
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
        return acceptLivePayload(
                rawUri, currentlyPinnedServerSpkiHex, AndroidLockConfig.LOCKED_PRODUCTION_BUILD);
    }

    static SingleQrPairingCodec.Payload acceptLivePayload(
            String rawUri, String currentlyPinnedServerSpkiHex, boolean lockedProductionBuild) {
        SingleQrPairingCodec.Payload payload = parse(rawUri);
        String pinned =
                currentlyPinnedServerSpkiHex == null ? "" : currentlyPinnedServerSpkiHex.trim();
        boolean unsealedPlaceholder =
                ServerProfileStore.isUnsealedPlaceholderPin(pinned, lockedProductionBuild);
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
        return acceptLivePayload(
                rawUri,
                currentProfile.pinnedServerSpkiSha256Hex(),
                currentProfile.lockedProductionBuild());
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
        boolean locked = store.isLockedProductionBuild();
        String defaultPin = store.configuredDefaultSpkiHex();
        ServerProfileStore.HostProfile existingByHost = store.findByHostIgnoreCase(payload.host());
        if (existingByHost != null
                && !ServerProfileStore.preservesExistingHostPin(
                        existingByHost, payload.serverSpkiSha256Hex(), defaultPin, locked)) {
            throw new IllegalArgumentException(
                    "pairing URI pin does not preserve the sealed server pin for existing host");
        }
        ServerProfileStore.HostProfile existing =
                store.findMatchingHostOrPin(payload.host(), payload.serverSpkiSha256Hex());
        if (existing != null
                && !ServerProfileStore.preservesExistingHostPin(
                        existing, payload.serverSpkiSha256Hex(), defaultPin, locked)) {
            throw new IllegalArgumentException(
                    "pairing URI pin does not preserve the sealed server pin for existing host");
        }
        return store.upsertFromPairingPayload(payload, displayName, osFamily);
    }

    /**
     * Parses either a {@code chaosterm://connect?...} or {@code chaosterm://pair/v1} URI without
     * mutating storage and returns a human-readable confirmation summary (host, port, OS, WSS
     * endpoint, abbreviated SPKI &amp; next SPKI pins) for explicit user approval dialogs.
     */
    public static String describePendingUriForConfirmation(String rawUri) {
        return describePendingUriForConfirmation(rawUri, null);
    }

    static boolean isBlockedByExistingHostPin(String rawUri, ServerProfileStore store) {
        if (store == null || rawUri == null || rawUri.trim().isEmpty()) {
            return false;
        }
        String targetHost;
        String targetSpki;
        if (isConnectSchemeUri(rawUri) || DeepLinkReviewUriValidator.isConnectUri(rawUri)) {
            DeepLinkReviewUriValidator.ConnectLink link =
                    DeepLinkReviewUriValidator.parseConnect(rawUri);
            targetHost = link.host();
            targetSpki = link.serverSpkiSha256Hex();
        } else {
            SingleQrPairingCodec.Payload payload = parse(rawUri);
            targetHost = payload.host() == null ? "" : payload.host().trim();
            targetSpki = payload.serverSpkiSha256Hex();
        }
        boolean locked = store.isLockedProductionBuild();
        String defaultPin = store.configuredDefaultSpkiHex();
        ServerProfileStore.HostProfile existingByHost = store.findByHostIgnoreCase(targetHost);
        if (existingByHost != null
                && !ServerProfileStore.preservesExistingHostPin(
                        existingByHost, targetSpki, defaultPin, locked)) {
            return true;
        }
        ServerProfileStore.HostProfile existingByMatch =
                store.findMatchingHostOrPin(targetHost, targetSpki);
        return existingByMatch != null
                && !ServerProfileStore.preservesExistingHostPin(
                        existingByMatch, targetSpki, defaultPin, locked);
    }

    private static boolean isConnectSchemeUri(String rawUri) {
        String trimmed = rawUri == null ? "" : rawUri.trim();
        String lower = trimmed.toLowerCase(Locale.ROOT);
        return lower.equals("chaosterm://connect")
                || lower.startsWith("chaosterm://connect?")
                || lower.startsWith("chaosterm://connect/");
    }

    /**
     * Parses either a {@code chaosterm://connect?...} or {@code chaosterm://pair/v1} URI without
     * mutating storage and returns a human-readable confirmation summary, including {@code wss},
     * {@code next_spki}, and an explicit warning when the URI overwrites or rotates an existing
     * paired host in {@code store}.
     */
    public static String describePendingUriForConfirmation(
            String rawUri, ServerProfileStore store) {
        if (isConnectSchemeUri(rawUri) || DeepLinkReviewUriValidator.isConnectUri(rawUri)) {
            DeepLinkReviewUriValidator.ConnectLink link =
                    DeepLinkReviewUriValidator.parseConnect(rawUri);
            String label = link.displayName().isEmpty() ? link.host() : link.displayName();
            StringBuilder sb = new StringBuilder(256);
            sb.append(label)
                    .append("\nHost: ")
                    .append(link.host())
                    .append(':')
                    .append(link.port())
                    .append(" (")
                    .append(ServerProfileStore.osGroupLabel(link.osFamily()))
                    .append(')');
            if (!link.internetEndpoint().isEmpty()) {
                sb.append("\nWSS: ").append(link.internetEndpoint());
            }
            sb.append("\nSPKI: ").append(abbreviateSpki(link.serverSpkiSha256Hex()));
            if (!link.nextServerSpkiSha256Hex().isEmpty()) {
                sb.append("\nNext SPKI: ").append(abbreviateSpki(link.nextServerSpkiSha256Hex()));
            }
            appendExistingHostWarning(
                    sb,
                    store,
                    link.host(),
                    link.serverSpkiSha256Hex(),
                    link.nextServerSpkiSha256Hex(),
                    link.internetEndpoint());
            return sb.toString();
        }
        SingleQrPairingCodec.Payload payload = parse(rawUri);
        String host = payload.host() == null ? "" : payload.host().trim();
        String hostText =
                host.isEmpty()
                        ? "(existing host)"
                        : host
                                + ":"
                                + (payload.port() > 0
                                        ? payload.port()
                                        : AndroidLockConfig.DEFAULT_CHAOS_PORT);
        StringBuilder sb = new StringBuilder(256);
        sb.append("Host: ").append(hostText);
        sb.append("\nSPKI: ").append(abbreviateSpki(payload.serverSpkiSha256Hex()));
        if (!payload.nextServerSpkiSha256Hex().isEmpty()) {
            sb.append("\nNext SPKI: ").append(abbreviateSpki(payload.nextServerSpkiSha256Hex()));
        }
        appendExistingHostWarning(
                sb,
                store,
                host,
                payload.serverSpkiSha256Hex(),
                payload.nextServerSpkiSha256Hex(),
                "");
        return sb.toString();
    }

    private static String abbreviateSpki(String spki) {
        if (spki == null) {
            return "";
        }
        return spki.length() >= 16
                ? spki.substring(0, 8) + "…" + spki.substring(spki.length() - 8)
                : spki;
    }

    private static void appendExistingHostWarning(
            StringBuilder sb,
            ServerProfileStore store,
            String targetHost,
            String targetSpki,
            String targetNextSpki,
            String targetWss) {
        if (store == null) {
            if (targetHost == null || targetHost.trim().isEmpty()) {
                sb.append("\nWarning: Overwrites or rotates an existing paired host profile.");
            }
            return;
        }
        ServerProfileStore.HostProfile existingByHost = store.findByHostIgnoreCase(targetHost);
        ServerProfileStore.HostProfile existingByMatch =
                store.findMatchingHostOrPin(targetHost, targetSpki);
        ServerProfileStore.HostProfile existing =
                existingByHost != null ? existingByHost : existingByMatch;
        if (existing == null) {
            return;
        }
        boolean locked = store.isLockedProductionBuild();
        String defaultPin = store.configuredDefaultSpkiHex();
        boolean preservesPin =
                (existingByHost == null
                                || ServerProfileStore.preservesExistingHostPin(
                                        existingByHost, targetSpki, defaultPin, locked))
                        && (existingByMatch == null
                                || ServerProfileStore.preservesExistingHostPin(
                                        existingByMatch, targetSpki, defaultPin, locked));
        if (!preservesPin) {
            sb.append("\nWarning: Existing host \"")
                    .append(existing.displayName())
                    .append("\" has a different sealed SPKI pin; overwrite will be rejected.");
            return;
        }
        boolean rotatesPrimaryPin =
                !existing.serverSpkiSha256Hex().isEmpty()
                        && !existing.serverSpkiSha256Hex().equalsIgnoreCase(targetSpki);
        boolean incomingHasNext = targetNextSpki != null && !targetNextSpki.isEmpty();
        boolean changesNextPin =
                incomingHasNext
                        && !targetNextSpki.equalsIgnoreCase(existing.nextServerSpkiSha256Hex());
        boolean clearsNextPin = !incomingHasNext && !existing.nextServerSpkiSha256Hex().isEmpty();
        boolean changesWss =
                targetWss != null
                        && !targetWss.isEmpty()
                        && !targetWss.equals(existing.internetEndpoint());
        boolean changesHost =
                targetHost != null
                        && !targetHost.trim().isEmpty()
                        && !ServerProfileStore.canonicalizeHost(targetHost)
                                .equals(ServerProfileStore.canonicalizeHost(existing.lanHost()));
        if (clearsNextPin) {
            sb.append("\nNext SPKI: (clears existing ")
                    .append(abbreviateSpki(existing.nextServerSpkiSha256Hex()))
                    .append(')');
        }
        sb.append("\nWarning: Overwrites existing host \"")
                .append(existing.displayName())
                .append('"');
        boolean addedClause = false;
        if (rotatesPrimaryPin) {
            sb.append(" and rotates primary SPKI pin");
            addedClause = true;
        }
        if (changesNextPin) {
            sb.append(addedClause ? ", updates next_spki" : " and updates next_spki");
            addedClause = true;
        } else if (clearsNextPin) {
            sb.append(addedClause ? ", clears next_spki" : " and clears next_spki");
            addedClause = true;
        }
        if (changesWss) {
            sb.append(addedClause ? ", updates wss endpoint" : " and updates wss endpoint");
            addedClause = true;
        }
        if (changesHost) {
            sb.append(addedClause ? ", changes host address" : " and changes host address");
        }
        sb.append('.');
    }
}
