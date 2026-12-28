package io.shafthq.chaosterm.core;

import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

public final class MobileOverlayInspectorsTest {

    @Test
    public void omittedOverlayFieldsStayHiddenAndNeverResizeThePty() {
        MobileOverlayInspectors.Snapshot omitted =
                MobileOverlayInspectors.parseStatusJson("{\"status\":\"HEALTHY\",\"kernel_sandbox\":{\"violations\":1}}");
        Assertions.assertThat(omitted.visible()).isFalse();
        Assertions.assertThat(MobileOverlayInspectors.formatPillBar(omitted).isEmpty()).isTrue();
        Assertions.assertThat(MobileOverlayInspectors.emitsSigwinch()).isFalse();
        Assertions.assertThat(MobileOverlayInspectors.uploadsCloudKeys()).isFalse();
        Assertions.assertThat(MobileOverlayInspectors.opensRemoteTunnel()).isFalse();
        Assertions.assertThat(MobileOverlayInspectors.childCancelRequest(omitted)).isEqualTo("");
        Assertions.assertThat(MobileOverlayInspectors.shadowRestoreRequest(omitted)).isEqualTo("");
        Assertions.assertThat(MobileOverlayInspectors.memfsRecompileRequest(omitted)).isEqualTo("");
        Assertions.assertThat(MobileOverlayInspectors.loopHaltRequest(omitted)).isEqualTo("");
    }

    @Test
    public void diffPreviewCapsAtTwoThousandCharsAndKeepsRecoveryNotes() {
        StringBuilder preview = new StringBuilder();
        for (int i = 0; i < 2_050; i++) {
            preview.append('x');
        }
        String json =
                "{\"diff_state\":{\"added\":2,\"changed\":1,\"removed\":3,\"preview\":\""
                        + preview
                        + "\",\"recovery_note\":\"retry child task\"}}";
        MobileOverlayInspectors.Snapshot snap = MobileOverlayInspectors.parseStatusJson(json);
        Assertions.assertThat(snap.diffState().visible()).isTrue();
        Assertions.assertThat(snap.diffState().preview().length()).isEqualTo(MobileOverlayInspectors.MAX_PREVIEW_CHARS);
        Assertions.assertThat(snap.diffState().recoveryNote()).isEqualTo("retry child task");
        String bar = MobileOverlayInspectors.formatPillBar(snap);
        Assertions.assertThat(bar.contains("DIFF:+2/~1/-3")).as("%s", bar).isTrue();
        Assertions.assertThat(bar.contains("retry child task") || bar.contains("xxx")).as("%s", bar).isTrue();
        Assertions.assertThat(MobileOverlayInspectors.inspectPreview(snap).length()).isEqualTo(MobileOverlayInspectors.MAX_PREVIEW_CHARS);
        StringBuilder recovery = new StringBuilder();
        for (int i = 0; i < 2_050; i++) {
            recovery.append('r');
        }
        MobileOverlayInspectors.Snapshot recoverySnap =
                MobileOverlayInspectors.parseStatusJson(
                        "{\"diff_state\":{\"added\":1,\"changed\":0,\"removed\":0,\"preview\":\"ok\","
                                + "\"recovery_note\":\""
                                + recovery
                                + "\"}}");
        Assertions.assertThat(recoverySnap.diffState().recoveryNote().length()).isEqualTo(MobileOverlayInspectors.MAX_PREVIEW_CHARS);
        String recoverySheet = MobileOverlayInspectors.formatInspectorSheet(recoverySnap);
        Assertions.assertThat(recoverySheet.contains(recoverySnap.diffState().recoveryNote())).as("%s", recoverySheet).isTrue();
        Assertions.assertThat(recoverySheet.contains(recovery.substring(0, 2_001))).as("%s", recoverySheet).isFalse();
        Assertions.assertThat(MobileOverlayInspectors.emitsSigwinch()).isFalse();
    }

    @Test
    public void inspectorSheetShowsCappedPreviewAndHidesWhenOmitted() {
        MobileOverlayInspectors.Snapshot omitted =
                MobileOverlayInspectors.parseStatusJson("{\"status\":\"HEALTHY\",\"kernel_sandbox\":{\"violations\":1}}");
        Assertions.assertThat(MobileOverlayInspectors.formatInspectorSheet(omitted)).isEqualTo("");
        Assertions.assertThat(MobileOverlayInspectors.formatInspectorSheet(null)).isEqualTo("");

        StringBuilder preview = new StringBuilder();
        for (int i = 0; i < 2_050; i++) {
            preview.append('x');
        }
        String json =
                "{\"diff_state\":{\"added\":2,\"changed\":1,\"removed\":3,\"preview\":\""
                        + preview
                        + "\",\"recovery_note\":\"retry child task\"}}";
        MobileOverlayInspectors.Snapshot snap = MobileOverlayInspectors.parseStatusJson(json);
        String sheet = MobileOverlayInspectors.formatInspectorSheet(snap);
        Assertions.assertThat(sheet.startsWith("DIFF:+2/~1/-3\n")).as("%s", sheet).isTrue();
        Assertions.assertThat(sheet.contains("retry child task")).as("%s", sheet).isTrue();
        int previewStart = sheet.indexOf('\n') + 1;
        int previewEnd = sheet.indexOf('\n', previewStart);
        Assertions.assertThat(previewEnd - previewStart).isEqualTo(MobileOverlayInspectors.MAX_PREVIEW_CHARS);
        String bar = MobileOverlayInspectors.formatPillBar(snap);
        Assertions.assertThat(bar.contains("DIFF:+2/~1/-3")).as("%s", bar).isTrue();
        Assertions.assertThat(bar.contains(preview.substring(0, 81))).as("%s", bar).isFalse();
        Assertions.assertThat(MobileOverlayInspectors.emitsSigwinch()).isFalse();

        MobileOverlayInspectors.Snapshot memfsOnly =
                MobileOverlayInspectors.parseStatusJson(
                        "{\"memfs\":{\"used_chars\":1800,\"max_chars\":2000,\"stale\":true,\"recompile_needed\":true},"
                                + "\"otel\":{\"llm_calls\":4,\"tool_calls\":9,\"cost_usd\":0.125,\"loop_warning\":true}}");
        String memfsSheet = MobileOverlayInspectors.formatInspectorSheet(memfsOnly);
        Assertions.assertThat(memfsSheet.contains("MEMFS:1800/2000 90%")).as("%s", memfsSheet).isTrue();
        Assertions.assertThat(memfsSheet.contains("RECOMPILE")).as("%s", memfsSheet).isTrue();
        Assertions.assertThat(memfsSheet.contains("OTEL:4/9")).as("%s", memfsSheet).isTrue();
        Assertions.assertThat(memfsSheet.contains("COST:$0.125")).as("%s", memfsSheet).isTrue();
        Assertions.assertThat(memfsSheet.contains("LOOP")).as("%s", memfsSheet).isTrue();
        Assertions.assertThat(MobileOverlayInspectors.overlayActionsDispatch()).isTrue();
        Assertions.assertThat(MobileOverlayInspectors.failClosedActionNote(MobileOverlayInspectors.OP_MEMFS_RECOMPILE)).isEqualTo("Live handler refused. memfs.recompile stays local.");
        Assertions.assertThat(MobileOverlayInspectors.overlayOpSentNote(MobileOverlayInspectors.OP_MEMFS_RECOMPILE)).isEqualTo("Sent memfs.recompile over pinned mTLS.");
        String liveHud =
                MobileOverlayInspectors.includePublishedDiffState(
                        "{\"status\":\"HEALTHY\"}",
                        "{\"diff_state\":{\"added\":0,\"changed\":0,\"removed\":0,\"preview\":\"\",\"recovery_note\":\"\"}}");
        Assertions.assertThat(liveHud.contains("\"diff_state\"")).as("%s", liveHud).isTrue();
        Assertions.assertThat(MobileOverlayInspectors.parseStatusJson(liveHud).diffState().visible()).isFalse();
        String secretHud =
                MobileOverlayInspectors.includePublishedDiffState(
                        "{\"status\":\"HEALTHY\"}",
                        "{\"diff_state\":{\"added\":1,\"changed\":0,\"removed\":0,"
                                + "\"preview\":\"see /home/alice/secret /media/alice/Data/token password=hunter2\","
                                + "\"recovery_note\":\"\"}}");
        Assertions.assertThat(secretHud.contains("hunter2")).as("%s", secretHud).isFalse();
        Assertions.assertThat(secretHud.contains("/media/alice/")).as("%s", secretHud).isFalse();
        Assertions.assertThat(secretHud.contains("/home/alice/")).as("%s", secretHud).isFalse();
        Assertions.assertThat(secretHud.contains("<redacted-secret>")).as("%s", secretHud).isTrue();
        Assertions.assertThat(SensitiveTokenRedactor.redact("password=hunter2")).isEqualTo("password=<redacted-secret>");
        Assertions.assertThat(SensitiveTokenRedactor.redact("password: hunter2")).isEqualTo("password: <redacted-secret>");
        Assertions.assertThat(MobileOverlayInspectors.overlayOpResultNote("{\"ok\":false,\"error_code\":\"HANDLER_TIMEOUT\"}")).isEqualTo("Live handler refused. HANDLER_TIMEOUT");
        Assertions.assertThat(MobileOverlayInspectors.overlayOpResultNote("{\"ok\":true}")).isEqualTo("Live handler accepted the overlay op.");
        Assertions.assertThat(MobileOverlayInspectors.overlayOpResultNote("{\"ok\":false,\"error_code\":\"password=hunter2\"}")
                        .contains("hunter2")).isFalse();

        MobileOverlayInspectors.Snapshot childOnly =
                MobileOverlayInspectors.parseStatusJson(
                        "{\"subordinate\":{\"child_id\":\"child-7\",\"parent_session_id\":\"parent-1\","
                                + "\"snapshot_id\":\"snap-9\",\"action_capability\":true}}");
        String childSheet = MobileOverlayInspectors.formatInspectorSheet(childOnly);
        Assertions.assertThat(childSheet.contains("CHILD:child-7")).as("%s", childSheet).isTrue();
        Assertions.assertThat(childSheet.contains("SHADOW:snap-9")).as("%s", childSheet).isTrue();
    }

    @Test
    public void childCancelKeepsParentSessionAndRequiresPinnedCapability() {
        MobileOverlayInspectors.Snapshot blocked =
                MobileOverlayInspectors.parseStatusJson(
                        "{\"subordinate\":{\"child_id\":\"child-7\",\"parent_session_id\":\"parent-1\","
                                + "\"snapshot_id\":\"snap-9\",\"action_capability\":false}}");
        Assertions.assertThat(blocked.subordinate().visible()).isFalse();
        Assertions.assertThat(MobileOverlayInspectors.childCancelRequest(blocked)).isEqualTo("");

        MobileOverlayInspectors.Snapshot ready =
                MobileOverlayInspectors.parseStatusJson(
                        "{\"subordinate\":{\"child_id\":\"child-7\",\"parent_session_id\":\"parent-1\","
                                + "\"snapshot_id\":\"snap-9\",\"action_capability\":true}}");
        String cancel = MobileOverlayInspectors.childCancelRequest(ready);
        Assertions.assertThat(cancel.contains("\"op\":\"subordinate.cancel\"")).as("%s", cancel).isTrue();
        Assertions.assertThat(cancel.contains("\"child_id\":\"child-7\"")).as("%s", cancel).isTrue();
        Assertions.assertThat(cancel.contains("\"parent_session_id\":\"parent-1\"")).as("%s", cancel).isTrue();
        Assertions.assertThat(cancel.contains("\"parent_stop\":false")).as("%s", cancel).isTrue();
        Assertions.assertThat(cancel.contains("\"transport\":\"mtls-1.3-spki\"")).as("%s", cancel).isTrue();
        Assertions.assertThat(cancel.contains("SESSION_STOP")).as("%s", cancel).isFalse();
        String restore = MobileOverlayInspectors.shadowRestoreRequest(ready);
        Assertions.assertThat(restore.contains("\"op\":\"workspace.shadow_restore\"")).as("%s", restore).isTrue();
        Assertions.assertThat(restore.contains("\"snapshot_id\":\"snap-9\"")).as("%s", restore).isTrue();
        Assertions.assertThat(restore.contains("\"transport\":\"mtls-1.3-spki\"")).as("%s", restore).isTrue();
        String bar = MobileOverlayInspectors.formatPillBar(ready);
        Assertions.assertThat(bar.contains("CHILD-STOP")).as("%s", bar).isTrue();
        Assertions.assertThat(bar.contains("SHADOW-RESTORE")).as("%s", bar).isTrue();
    }

    @Test
    public void memfsQuotaAndOtelLoopWarningRenderWithoutCloudOrTunnel() {
        MobileOverlayInspectors.Snapshot snap =
                MobileOverlayInspectors.parseStatusJson(
                        "{\"memfs\":{\"used_chars\":1800,\"max_chars\":2000,\"stale\":true,\"recompile_needed\":true},"
                                + "\"otel\":{\"llm_calls\":4,\"tool_calls\":9,\"cost_usd\":0.125,\"loop_warning\":true}}");
        Assertions.assertThat(snap.memfs().pct()).isEqualTo(90);
        Assertions.assertThat(snap.otel().costMilliUsd()).isEqualTo(125);
        String bar = MobileOverlayInspectors.formatPillBar(snap);
        Assertions.assertThat(bar.contains("MEMFS:1800/2000")).as("%s", bar).isTrue();
        Assertions.assertThat(bar.contains("RECOMPILE")).as("%s", bar).isTrue();
        Assertions.assertThat(bar.contains("OTEL:4/9")).as("%s", bar).isTrue();
        Assertions.assertThat(bar.contains("COST:$0.125")).as("%s", bar).isTrue();
        Assertions.assertThat(bar.contains("LOOP")).as("%s", bar).isTrue();
        String recompile = MobileOverlayInspectors.memfsRecompileRequest(snap);
        Assertions.assertThat(recompile.contains("\"cloud_key_upload\":false")).as("%s", recompile).isTrue();
        String halt = MobileOverlayInspectors.loopHaltRequest(snap);
        Assertions.assertThat(halt.contains("\"remote_tunnel\":false")).as("%s", halt).isTrue();
        Assertions.assertThat(MobileOverlayInspectors.uploadsCloudKeys()).isFalse();
        Assertions.assertThat(MobileOverlayInspectors.opensRemoteTunnel()).isFalse();
        Assertions.assertThat(MobileOverlayInspectors.emitsSigwinch()).isFalse();
    }

    @Test
    public void mergeHudJsonKeepsExistingPillsAndDropsOversizedOverlay() {
        String hud = "{\"mcp_policy_alert\":null,\"lsp_heap_alert\":false}";
        MobileOverlayInspectors.Snapshot snap =
                MobileOverlayInspectors.parseStatusJson(
                        "{\"diff_state\":{\"added\":1,\"changed\":0,\"removed\":0,\"preview\":\"ok\"}}");
        String merged = MobileOverlayInspectors.mergeHudJson(hud, snap);
        Assertions.assertThat(merged.contains("\"mcp_policy_alert\"")).as("%s", merged).isTrue();
        Assertions.assertThat(merged.contains("\"diff_state\"")).as("%s", merged).isTrue();
        Assertions.assertThat(merged.length() <= MobileOverlayInspectors.MAX_JSON_CHARS).isTrue();

        StringBuilder huge = new StringBuilder("{\"diff_state\":{\"preview\":\"");
        for (int i = 0; i < 2_000; i++) {
            huge.append('x');
        }
        huge.append("\"}}");
        MobileOverlayInspectors.Snapshot bulky = MobileOverlayInspectors.parseStatusJson(huge.toString());
        StringBuilder fatHud = new StringBuilder("{\"pad\":\"");
        for (int i = 0; i < 3_000; i++) {
            fatHud.append('y');
        }
        fatHud.append("\"}");
        String kept = MobileOverlayInspectors.mergeHudJson(fatHud.toString(), bulky);
        Assertions.assertThat(kept.contains("\"diff_state\"")).as("%s", kept).isTrue();
        Assertions.assertThat(MobileOverlayInspectors.parseStatusJson(kept).diffState().preview().length()).isEqualTo(80);
        Assertions.assertThat(kept.length() <= MobileOverlayInspectors.MAX_JSON_CHARS).isTrue();

        StringBuilder packed = new StringBuilder("{\"pad\":\"");
        for (int i = 0; i < 4_040; i++) {
            packed.append('y');
        }
        packed.append("\"}");
        String dropped = MobileOverlayInspectors.mergeHudJson(packed.toString(), bulky);
        Assertions.assertThat(dropped).isEqualTo(packed.toString());
    }

    @Test
    public void wave6CacheEpochTelemetryEnforcesAllowlistsAlertsAndCaps() {
        // Nested valid healthy snapshot
        String healthyJson =
                "{\"cache_epoch\":{\"cache_hit_pct\":84,\"token_budget_mode\":\"balanced\","
                        + "\"compaction_epoch\":\"CE-EPOCH-a1B2c3D4\",\"pending_sweep_bytes\":2048,"
                        + "\"compaction_reset_unverified\":false}}";
        MobileOverlayInspectors.Snapshot healthy = MobileOverlayInspectors.parseStatusJson(healthyJson);
        Assertions.assertThat(healthy.visible()).isTrue();
        Assertions.assertThat(healthy.cacheEpoch().visible()).isTrue();
        Assertions.assertThat(healthy.cacheEpoch().isAlert()).isFalse();
        Assertions.assertThat(healthy.cacheEpoch().cacheHitPct()).isEqualTo(84);
        Assertions.assertThat(healthy.cacheEpoch().tokenBudgetMode()).isEqualTo("balanced");
        Assertions.assertThat(healthy.cacheEpoch().compactionEpoch()).isEqualTo("CE-EPOCH-a1B2c3D4");
        Assertions.assertThat(healthy.cacheEpoch().pendingSweepBytes()).isEqualTo(2048L);
        String pill = MobileOverlayInspectors.formatPillBar(healthy);
        Assertions.assertThat(pill.contains("KV:84%")).as("%s", pill).isTrue();
        Assertions.assertThat(pill.contains("BUDGET:balanced")).as("%s", pill).isTrue();
        Assertions.assertThat(pill.contains("CE-EPOCH-a1B2c3D4")).as("%s", pill).isTrue();
        Assertions.assertThat(pill.contains("SWEEP:2048B")).as("%s", pill).isTrue();
        Assertions.assertThat(pill.contains("KV-LOW")).as("%s", pill).isFalse();
        Assertions.assertThat(pill.contains("EPOCH-UNVERIFIED")).as("%s", pill).isFalse();
        String roundTrip = MobileOverlayInspectors.toJson(healthy);
        Assertions.assertThat(roundTrip.length() <= MobileOverlayInspectors.MAX_JSON_CHARS).isTrue();
        Assertions.assertThat(MobileOverlayInspectors.parseStatusJson(roundTrip).cacheEpoch().compactionEpoch()).isEqualTo("CE-EPOCH-a1B2c3D4");

        // Boundary: 70 is NOT alert, 69 IS alert
        Assertions.assertThat(MobileOverlayInspectors.parseStatusJson("{\"cache_hit_pct\":70}").cacheEpoch().isAlert()).isFalse();
        MobileOverlayInspectors.Snapshot lowKv =
                MobileOverlayInspectors.parseStatusJson(
                        "{\"cache_hit_pct\":69,\"token_budget_mode\":\"ultra-lean\",\"compaction_epoch\":\"CE-EPOCH-deadbeef\"}");
        Assertions.assertThat(lowKv.cacheEpoch().isAlert()).isTrue();
        Assertions.assertThat(MobileOverlayInspectors.formatPillBar(lowKv).contains("KV-LOW")).isTrue();
        Assertions.assertThat(MobileOverlayInspectors.formatInspectorSheet(lowKv).contains("KV-LOW")).isTrue();

        // Unverified post-compaction state reset triggers alert even without cache_hit_pct
        MobileOverlayInspectors.Snapshot unverified =
                MobileOverlayInspectors.parseStatusJson(
                        "{\"compaction_reset_unverified\":true,\"token_budget_mode\":\"deep\"}");
        Assertions.assertThat(unverified.cacheEpoch().isAlert()).isTrue();
        Assertions.assertThat(MobileOverlayInspectors.formatPillBar(unverified).contains("EPOCH-UNVERIFIED")).isTrue();
        Assertions.assertThat(unverified.cacheEpoch().tokenBudgetMode()).isEqualTo("deep");

        // Fail-closed allowlist / range / duplicate-key / 4096 cap rejection
        MobileOverlayInspectors.Snapshot invalid =
                MobileOverlayInspectors.parseStatusJson(
                        "{\"cache_hit_pct\":105,\"token_budget_mode\":\"unlimited\","
                                + "\"compaction_epoch\":\"CE-EPOCH-zzzzzzzz\",\"pending_sweep_bytes\":-5,"
                                + "\"compaction_reset_unverified\":false}");
        Assertions.assertThat(invalid.cacheEpoch().visible()).isFalse();
        Assertions.assertThat(invalid.cacheEpoch().isAlert()).isFalse();
        Assertions.assertThat(MobileOverlayInspectors.parseStatusJson("{\"cache_hit_pct\":-1}").cacheEpoch().visible()).isFalse();
        Assertions.assertThat(MobileOverlayInspectors.parseStatusJson("{\"compaction_epoch\":\"CE-EPOCH-1234\"}")
                        .cacheEpoch()
                        .visible()).isFalse();
        Assertions.assertThat(MobileOverlayInspectors.parseStatusJson(
                                "{\"cache_hit_pct\":50,\"cache_hit_pct\":90}")
                        .visible()).isFalse();
        String oversized = "{\"pad\":\"" + "x".repeat(MobileOverlayInspectors.MAX_JSON_CHARS) + "\"}";
        Assertions.assertThat(MobileOverlayInspectors.parseStatusJson(oversized).visible()).isFalse();
        // Fractional 69.6 floors to 69 and stays alert; non-integer sweep bytes fail closed;
        // standalone 0-byte sweep stays hidden; non-Boolean unverified flags fail closed.
        MobileOverlayInspectors.Snapshot frac =
                MobileOverlayInspectors.parseStatusJson("{\"cache_hit_pct\":69.6}");
        Assertions.assertThat(frac.cacheEpoch().cacheHitPct()).isEqualTo(69);
        Assertions.assertThat(frac.cacheEpoch().isAlert()).isTrue();
        Assertions.assertThat(MobileOverlayInspectors.parseStatusJson("{\"pending_sweep_bytes\":0}")
                        .cacheEpoch()
                        .visible()).isFalse();
        Assertions.assertThat(MobileOverlayInspectors.parseStatusJson("{\"pending_sweep_bytes\":0.9}")
                        .cacheEpoch()
                        .visible()).isFalse();
        Assertions.assertThat(MobileOverlayInspectors.parseStatusJson(
                                "{\"pending_sweep_bytes\":" + (Long.MAX_VALUE / 2L) + "}")
                        .cacheEpoch()
                        .pendingSweepBytes()).isEqualTo(Long.MAX_VALUE / 2L);
        Assertions.assertThat(MobileOverlayInspectors.parseStatusJson("{\"compaction_reset_unverified\":\"TRUE \"}")
                        .cacheEpoch()
                        .visible()).isFalse();
        Assertions.assertThat(MobileOverlayInspectors.parseStatusJson("{\"compaction_reset_unverified\":1}")
                        .cacheEpoch()
                        .visible()).isFalse();
        // Control chars rejected in mode/epoch.
        Assertions.assertThat(MobileOverlayInspectors.parseStatusJson("{\"compaction_epoch\":\"CE-EPOCH-0123abcd\\n\"}")
                        .cacheEpoch()
                        .visible()).isFalse();
        Assertions.assertThat(MobileOverlayInspectors.parseStatusJson("{\"token_budget_mode\":\"\\tultra-lean\\u0000\"}")
                        .cacheEpoch()
                        .visible()).isFalse();
        // CamelCase aliases supported across top-level presence and numeric fields.
        MobileOverlayInspectors.Snapshot camel =
                MobileOverlayInspectors.parseStatusJson("{\"cacheHitPct\":65,\"pendingSweepBytes\":128}");
        Assertions.assertThat(camel.cacheEpoch().isAlert()).isTrue();
        Assertions.assertThat(camel.cacheEpoch().pendingSweepBytes()).isEqualTo(128L);
        // Oversize Snapshot (> 4096 serialized) falls back to compact JSON instead of ",}".
        MobileOverlayInspectors.Snapshot bigSnap =
                new MobileOverlayInspectors.Snapshot(
                        new MobileOverlayInspectors.DiffState(
                                1, 1, 1, "p".repeat(2_000), "r".repeat(2_000)),
                        MobileOverlayInspectors.SubordinateControl.empty(),
                        new MobileOverlayInspectors.MemFsStatus(100, 200, false, false),
                        new MobileOverlayInspectors.OtelWaterfall(1, 1, 10, false),
                        new MobileOverlayInspectors.CacheEpoch(
                                65, true, "ultra-lean", "CE-EPOCH-aabbccdd", 256L, true, false));
        String mergedBig = MobileOverlayInspectors.mergeHudJson("{\"status\":\"OK\"}", bigSnap);
        Assertions.assertThat(mergedBig.contains(",}")).as("%s", mergedBig).isFalse();
        Assertions.assertThat(mergedBig.length() <= MobileOverlayInspectors.MAX_JSON_CHARS).isTrue();
        MobileOverlayInspectors.Snapshot reparsedBig = MobileOverlayInspectors.parseStatusJson(mergedBig);
        Assertions.assertThat(reparsedBig.cacheEpoch().isAlert()).isTrue();
        Assertions.assertThat(reparsedBig.cacheEpoch().compactionEpoch()).isEqualTo("CE-EPOCH-aabbccdd");
        Assertions.assertThat(MobileOverlayInspectors.parseStatusJson("{\"cache_epoch\":{},\"cache_hit_pct\":50}")
                        .cacheEpoch()
                        .visible()).isFalse();
        Assertions.assertThat(MobileOverlayInspectors.parseStatusJson("{\"cache_epoch\":\"bad\",\"cache_hit_pct\":50}")
                        .cacheEpoch()
                        .visible()).isFalse();
        Assertions.assertThat(MobileOverlayInspectors.parseStatusJson("{\"cache_epoch\":null,\"cache_hit_pct\":50}")
                        .cacheEpoch()
                        .isAlert()).isTrue();
        Assertions.assertThat(MobileOverlayInspectors.emitsSigwinch()).isFalse();
        Assertions.assertThat(MobileOverlayInspectors.uploadsCloudKeys()).isFalse();
        Assertions.assertThat(MobileOverlayInspectors.opensRemoteTunnel()).isFalse();
    }
}
