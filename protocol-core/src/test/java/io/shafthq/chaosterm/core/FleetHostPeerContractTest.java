package io.shafthq.chaosterm.core;

import java.util.ArrayList;
import java.util.List;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

public class FleetHostPeerContractTest {

    @Test
    public void testSnapshotEncodeDecodeRoundTripAndDeterministicOrder() {
        FleetHostPeerContract.PeerHost meshPeer = new FleetHostPeerContract.PeerHost(
                "dev-mobile1-0123456789ab",
                "Mobile Node",
                "ANDROID",
                FleetHostPeerContract.HostKind.ANDROID_FLEET_PEER,
                FleetHostPeerContract.TransportState.LAN_MTLS_DIRECT,
                true,
                true,
                144,
                7L);
        FleetHostPeerContract.PeerHost adbPeer = new FleetHostPeerContract.PeerHost(
                FleetHostPeerContract.deriveZeroPiiAdbPeerId("SYNTH-USB-SERIAL-001"),
                "USB Handset / Lab\u2014Desk\u0007",
                "android",
                FleetHostPeerContract.HostKind.ANDROID_ADB,
                FleetHostPeerContract.TransportState.ADB_USB,
                true,
                false,
                -5,
                -2L);

        String json = FleetHostPeerContract.encodeSnapshot(List.of(meshPeer, adbPeer));
        Assertions.assertThat(json.length()).isLessThanOrEqualTo(FleetHostPeerContract.MAX_SNAPSHOT_JSON_CHARS);
        Assertions.assertThat(json).doesNotContain("SYNTH-USB-SERIAL-001");
        Assertions.assertThat(json).doesNotContain("\u2014");
        // assert-justified: schema literal fleet-hosts-snapshot/v1 contains '/'; verify no '/' appears in peers payload
        String peersPayload = json.substring(json.indexOf("\"peers\""));
        Assertions.assertThat(peersPayload).doesNotContain("/");

        List<FleetHostPeerContract.PeerHost> decoded = FleetHostPeerContract.decodeSnapshot(json);
        Assertions.assertThat(decoded).hasSize(2);
        // Sorted deterministically by peerId: adb-... precedes dev-...
        Assertions.assertThat(decoded.get(0).peerId()).startsWith("adb-");
        Assertions.assertThat(decoded.get(0).hostKind()).isEqualTo(FleetHostPeerContract.HostKind.ANDROID_ADB);
        Assertions.assertThat(decoded.get(0).transport()).isEqualTo(FleetHostPeerContract.TransportState.ADB_USB);
        Assertions.assertThat(decoded.get(0).transport().badgeLabel()).isEqualTo("USB ADB");
        Assertions.assertThat(decoded.get(0).displayName()).isEqualTo("USB Handset Lab Desk").doesNotContain("/");
        Assertions.assertThat(decoded.get(0).streamFps()).isEqualTo(0);
        Assertions.assertThat(decoded.get(0).generationEpoch()).isEqualTo(0L);

        Assertions.assertThat(decoded.get(1).peerId()).isEqualTo("dev-mobile1-0123456789ab");
        Assertions.assertThat(decoded.get(1).osFamily()).isEqualTo("android");
        Assertions.assertThat(decoded.get(1).streamFps()).isEqualTo(120);
        Assertions.assertThat(decoded.get(1).shizukuReady()).isTrue();
        Assertions.assertThat(decoded.get(1).transport().badgeLabel()).isEqualTo("LAN");
    }

    @Test
    public void testWsEnvelopeCodecRoundTrip() {
        WsEnvelope req = WsEnvelope.fleetHostsRequest("fh-req-1");
        WsEnvelope reqDecoded = WsEnvelopeCodec.decode(WsEnvelopeCodec.encode(req));
        Assertions.assertThat(reqDecoded.type()).isEqualTo(WsEnvelope.TYPE_FLEET_HOSTS_REQUEST);
        Assertions.assertThat(reqDecoded.requestId()).isEqualTo("fh-req-1");

        String snapshotJson = FleetHostPeerContract.encodeSnapshot(List.of(
                new FleetHostPeerContract.PeerHost(
                        "dev-peer1-aabbccddeeff",
                        "Handset One",
                        "android",
                        FleetHostPeerContract.HostKind.ANDROID_FLEET_PEER,
                        FleetHostPeerContract.TransportState.E2EE_BLIND_RELAY,
                        true,
                        false,
                        30,
                        42L)));
        WsEnvelope snap = WsEnvelope.fleetHostsSnapshot("fh-req-1", snapshotJson);
        WsEnvelope snapDecoded = WsEnvelopeCodec.decode(WsEnvelopeCodec.encode(snap));
        Assertions.assertThat(snapDecoded.type()).isEqualTo(WsEnvelope.TYPE_FLEET_HOSTS_SNAPSHOT);
        Assertions.assertThat(snapDecoded.requestId()).isEqualTo("fh-req-1");
        Assertions.assertThat(FleetHostPeerContract.decodeSnapshot(snapDecoded.data())).hasSize(1);
    }

    @Test
    public void testDeriveZeroPiiAdbPeerIdAndValidation() {
        String id1 = FleetHostPeerContract.deriveZeroPiiAdbPeerId("TEST-SERIAL-ALPHA");
        String id2 = FleetHostPeerContract.deriveZeroPiiAdbPeerId("TEST-SERIAL-ALPHA");
        String id3 = FleetHostPeerContract.deriveZeroPiiAdbPeerId("TEST-SERIAL-BETA");
        Assertions.assertThat(id1).matches("^adb-[0-9a-f]{12}$");
        Assertions.assertThat(id1).isEqualTo(id2);
        Assertions.assertThat(id1).isNotEqualTo(id3);
        Assertions.assertThat(id1).doesNotContain("TEST-SERIAL");

        Assertions.assertThatThrownBy(() -> FleetHostPeerContract.deriveZeroPiiAdbPeerId("   "))
                .isInstanceOf(IllegalArgumentException.class);
        Assertions.assertThatThrownBy(() -> FleetHostPeerContract.validatePeerId("../bad"))
                .isInstanceOf(IllegalArgumentException.class);
        Assertions.assertThatThrownBy(() -> FleetHostPeerContract.validatePeerId("a"))
                .isInstanceOf(IllegalArgumentException.class);
        Assertions.assertThatThrownBy(() -> FleetHostPeerContract.validatePeerId("bad serial"))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    public void testTargetHostSpecRoundTripAndFailClosed() {
        Assertions.assertThat(FleetHostPeerContract.decodeTargetHostJson(null)).isNull();
        Assertions.assertThat(FleetHostPeerContract.decodeTargetHostJson("   ")).isNull();

        FleetHostPeerContract.TargetHostSpec spec = new FleetHostPeerContract.TargetHostSpec(
                FleetHostPeerContract.deriveZeroPiiAdbPeerId("LOCAL-EMU-5554"),
                FleetHostPeerContract.HostKind.ANDROID_ADB);
        String encoded = FleetHostPeerContract.encodeTargetHostJson(spec);
        FleetHostPeerContract.TargetHostSpec decoded = FleetHostPeerContract.decodeTargetHostJson(encoded);
        Assertions.assertThat(decoded).isEqualTo(spec);

        Assertions.assertThatThrownBy(() -> FleetHostPeerContract.decodeTargetHostJson("{bad json"))
                .isInstanceOf(IllegalArgumentException.class);
        Assertions.assertThatThrownBy(() -> FleetHostPeerContract.decodeTargetHostJson(
                "{\"targetHostId\":\"adb-0123456789ab\",\"hostKind\":\"UNKNOWN_KIND\"}"))
                .isInstanceOf(IllegalArgumentException.class);
        Assertions.assertThatThrownBy(() -> FleetHostPeerContract.decodeTargetHostJson(
                "{\"targetHostId\":\"../../etc/passwd\",\"hostKind\":\"ANDROID_ADB\"}"))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    public void testSnapshotCapAndMaxPeersAndInvalidEnumFallback() {
        List<FleetHostPeerContract.PeerHost> many = new ArrayList<>();
        for (int i = 0; i < 40; i++) {
            String suffix = String.format(java.util.Locale.ROOT, "%02d", i);
            many.add(new FleetHostPeerContract.PeerHost(
                    "adb-peer-" + suffix + "-0123456789",
                    "Android Device " + suffix + " Very Long Label Text Here",
                    "android",
                    FleetHostPeerContract.HostKind.ANDROID_ADB,
                    FleetHostPeerContract.TransportState.ADB_USB,
                    true,
                    false,
                    60,
                    i));
        }
        String capped = FleetHostPeerContract.encodeSnapshot(many);
        Assertions.assertThat(capped.length()).isLessThanOrEqualTo(FleetHostPeerContract.MAX_SNAPSHOT_JSON_CHARS);
        List<FleetHostPeerContract.PeerHost> parsed = FleetHostPeerContract.decodeSnapshot(capped);
        Assertions.assertThat(parsed.size()).isLessThanOrEqualTo(FleetHostPeerContract.MAX_PEERS);
        Assertions.assertThat(parsed).isNotEmpty();

        Assertions.assertThat(FleetHostPeerContract.HostKind.fromWire("SOMETHING_NEW"))
                .isEqualTo(FleetHostPeerContract.HostKind.WORKSTATION);
        Assertions.assertThat(FleetHostPeerContract.TransportState.fromWire("SOMETHING_NEW"))
                .isEqualTo(FleetHostPeerContract.TransportState.OFFLINE);
        Assertions.assertThat(FleetHostPeerContract.TransportState.OFFLINE.badgeLabel())
                .isEqualTo("Offline");

        String oversized = "{\"schema\":\"" + FleetHostPeerContract.SCHEMA + "\",\"peers\":[],\"pad\":\""
                + "x".repeat(FleetHostPeerContract.MAX_SNAPSHOT_JSON_CHARS) + "\"}";
        Assertions.assertThatThrownBy(() -> FleetHostPeerContract.decodeSnapshot(oversized))
                .isInstanceOf(IllegalArgumentException.class);
        Assertions.assertThatThrownBy(() -> WsEnvelope.fleetHostsSnapshot("r1", oversized))
                .isInstanceOf(IllegalArgumentException.class);
        Assertions.assertThatThrownBy(() -> FleetHostPeerContract.decodeSnapshot(
                "{\"schema\":\"other/v0\",\"peers\":[]}"))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    public void testDecodeSnapshotDeduplicatesPeerIdKeepingFirstSeen() {
        String dupJson = "{\"schema\":\"" + FleetHostPeerContract.SCHEMA + "\",\"peers\":["
                + "{\"peerId\":\"dev-dup-0123456789ab\",\"displayName\":\"First Entry\",\"osFamily\":\"android\","
                + "\"hostKind\":\"ANDROID_FLEET_PEER\",\"transport\":\"LAN_MTLS_DIRECT\","
                + "\"online\":true,\"shizukuReady\":true,\"streamFps\":60,\"generationEpoch\":1},"
                + "{\"peerId\":\"dev-dup-0123456789ab\",\"displayName\":\"Second Entry\",\"osFamily\":\"android\","
                + "\"hostKind\":\"ANDROID_ADB\",\"transport\":\"ADB_USB\","
                + "\"online\":false,\"shizukuReady\":false,\"streamFps\":15,\"generationEpoch\":9},"
                + "{\"peerId\":\"adb-112233445566\",\"displayName\":\"USB Node\",\"osFamily\":\"android\","
                + "\"hostKind\":\"ANDROID_ADB\",\"transport\":\"ADB_USB\","
                + "\"online\":true,\"shizukuReady\":false,\"streamFps\":0,\"generationEpoch\":0}"
                + "]}";
        List<FleetHostPeerContract.PeerHost> decoded = FleetHostPeerContract.decodeSnapshot(dupJson);
        Assertions.assertThat(decoded).hasSize(2);
        Assertions.assertThat(decoded.get(0).peerId()).isEqualTo("adb-112233445566");
        Assertions.assertThat(decoded.get(1).peerId()).isEqualTo("dev-dup-0123456789ab");
        Assertions.assertThat(decoded.get(1).displayName()).isEqualTo("First Entry");
        Assertions.assertThat(decoded.get(1).hostKind()).isEqualTo(FleetHostPeerContract.HostKind.ANDROID_FLEET_PEER);
        Assertions.assertThat(decoded.get(1).streamFps()).isEqualTo(60);
        Assertions.assertThat(decoded.get(1).lastSeenEpochMs()).isEqualTo(0L);
    }

    @Test
    public void testLastSeenEpochMsRoundTripsAndStaysBackwardCompatible() {
        long seenTs = 1_767_100_000_000L;
        FleetHostPeerContract.PeerHost withSeen = new FleetHostPeerContract.PeerHost(
                "peer-stale-01",
                "Offline Tablet",
                FleetHostPeerContract.OS_ANDROID,
                FleetHostPeerContract.HostKind.ANDROID_FLEET_PEER,
                FleetHostPeerContract.TransportState.OFFLINE,
                false,
                false,
                0,
                3L,
                seenTs);
        FleetHostPeerContract.PeerHost legacyWithoutSeen = new FleetHostPeerContract.PeerHost(
                "peer-legacy-02",
                "Legacy Node",
                FleetHostPeerContract.OS_ANDROID,
                FleetHostPeerContract.HostKind.ANDROID_ADB,
                FleetHostPeerContract.TransportState.ADB_USB,
                true,
                true,
                0,
                1L);
        String encoded = FleetHostPeerContract.encodeSnapshot(List.of(withSeen, legacyWithoutSeen));
        Assertions.assertThat(encoded).contains("\"lastSeenEpochMs\":" + seenTs);
        List<FleetHostPeerContract.PeerHost> decoded = FleetHostPeerContract.decodeSnapshot(encoded);
        Assertions.assertThat(decoded).hasSize(2);
        Assertions.assertThat(decoded.get(0).peerId()).isEqualTo("peer-legacy-02");
        Assertions.assertThat(decoded.get(0).lastSeenEpochMs()).isEqualTo(0L);
        Assertions.assertThat(decoded.get(1).peerId()).isEqualTo("peer-stale-01");
        Assertions.assertThat(decoded.get(1).lastSeenEpochMs()).isEqualTo(seenTs);
    }
}
