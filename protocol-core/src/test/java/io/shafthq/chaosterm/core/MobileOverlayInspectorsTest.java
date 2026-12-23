package io.shafthq.chaosterm.core;

import org.testng.Assert;
import org.testng.annotations.Test;

public final class MobileOverlayInspectorsTest {

    @Test
    public void omittedOverlayFieldsStayHiddenAndNeverResizeThePty() {
        MobileOverlayInspectors.Snapshot omitted =
                MobileOverlayInspectors.parseStatusJson("{\"status\":\"HEALTHY\",\"kernel_sandbox\":{\"violations\":1}}");
        Assert.assertFalse(omitted.visible());
        Assert.assertTrue(MobileOverlayInspectors.formatPillBar(omitted).isEmpty());
        Assert.assertFalse(MobileOverlayInspectors.emitsSigwinch());
        Assert.assertFalse(MobileOverlayInspectors.uploadsCloudKeys());
        Assert.assertFalse(MobileOverlayInspectors.opensRemoteTunnel());
        Assert.assertEquals(MobileOverlayInspectors.childCancelRequest(omitted), "");
        Assert.assertEquals(MobileOverlayInspectors.shadowRestoreRequest(omitted), "");
        Assert.assertEquals(MobileOverlayInspectors.memfsRecompileRequest(omitted), "");
        Assert.assertEquals(MobileOverlayInspectors.loopHaltRequest(omitted), "");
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
        Assert.assertTrue(snap.diffState().visible());
        Assert.assertEquals(snap.diffState().preview().length(), MobileOverlayInspectors.MAX_PREVIEW_CHARS);
        Assert.assertEquals(snap.diffState().recoveryNote(), "retry child task");
        String bar = MobileOverlayInspectors.formatPillBar(snap);
        Assert.assertTrue(bar.contains("DIFF:+2/~1/-3"), bar);
        Assert.assertTrue(bar.contains("retry child task") || bar.contains("xxx"), bar);
        Assert.assertEquals(
                MobileOverlayInspectors.inspectPreview(snap).length(), MobileOverlayInspectors.MAX_PREVIEW_CHARS);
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
        Assert.assertEquals(
                recoverySnap.diffState().recoveryNote().length(), MobileOverlayInspectors.MAX_PREVIEW_CHARS);
        String recoverySheet = MobileOverlayInspectors.formatInspectorSheet(recoverySnap);
        Assert.assertTrue(recoverySheet.contains(recoverySnap.diffState().recoveryNote()), recoverySheet);
        Assert.assertFalse(recoverySheet.contains(recovery.substring(0, 2_001)), recoverySheet);
        Assert.assertFalse(MobileOverlayInspectors.emitsSigwinch());
    }

    @Test
    public void inspectorSheetShowsCappedPreviewAndHidesWhenOmitted() {
        MobileOverlayInspectors.Snapshot omitted =
                MobileOverlayInspectors.parseStatusJson("{\"status\":\"HEALTHY\",\"kernel_sandbox\":{\"violations\":1}}");
        Assert.assertEquals(MobileOverlayInspectors.formatInspectorSheet(omitted), "");
        Assert.assertEquals(MobileOverlayInspectors.formatInspectorSheet(null), "");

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
        Assert.assertTrue(sheet.startsWith("DIFF:+2/~1/-3\n"), sheet);
        Assert.assertTrue(sheet.contains("retry child task"), sheet);
        int previewStart = sheet.indexOf('\n') + 1;
        int previewEnd = sheet.indexOf('\n', previewStart);
        Assert.assertEquals(previewEnd - previewStart, MobileOverlayInspectors.MAX_PREVIEW_CHARS);
        String bar = MobileOverlayInspectors.formatPillBar(snap);
        Assert.assertTrue(bar.contains("DIFF:+2/~1/-3"), bar);
        Assert.assertFalse(bar.contains(preview.substring(0, 81)), bar);
        Assert.assertFalse(MobileOverlayInspectors.emitsSigwinch());

        MobileOverlayInspectors.Snapshot memfsOnly =
                MobileOverlayInspectors.parseStatusJson(
                        "{\"memfs\":{\"used_chars\":1800,\"max_chars\":2000,\"stale\":true,\"recompile_needed\":true},"
                                + "\"otel\":{\"llm_calls\":4,\"tool_calls\":9,\"cost_usd\":0.125,\"loop_warning\":true}}");
        String memfsSheet = MobileOverlayInspectors.formatInspectorSheet(memfsOnly);
        Assert.assertTrue(memfsSheet.contains("MEMFS:1800/2000 90%"), memfsSheet);
        Assert.assertTrue(memfsSheet.contains("RECOMPILE"), memfsSheet);
        Assert.assertTrue(memfsSheet.contains("OTEL:4/9"), memfsSheet);
        Assert.assertTrue(memfsSheet.contains("COST:$0.125"), memfsSheet);
        Assert.assertTrue(memfsSheet.contains("LOOP"), memfsSheet);
        Assert.assertTrue(MobileOverlayInspectors.overlayActionsDispatch());
        Assert.assertEquals(
                MobileOverlayInspectors.failClosedActionNote(MobileOverlayInspectors.OP_MEMFS_RECOMPILE),
                "Live handler refused. memfs.recompile stays local.");
        Assert.assertEquals(
                MobileOverlayInspectors.overlayOpSentNote(MobileOverlayInspectors.OP_MEMFS_RECOMPILE),
                "Sent memfs.recompile over pinned mTLS.");
        String liveHud =
                MobileOverlayInspectors.includePublishedDiffState(
                        "{\"status\":\"HEALTHY\"}",
                        "{\"diff_state\":{\"added\":0,\"changed\":0,\"removed\":0,\"preview\":\"\",\"recovery_note\":\"\"}}");
        Assert.assertTrue(liveHud.contains("\"diff_state\""), liveHud);
        Assert.assertFalse(
                MobileOverlayInspectors.parseStatusJson(liveHud).diffState().visible());
        String secretHud =
                MobileOverlayInspectors.includePublishedDiffState(
                        "{\"status\":\"HEALTHY\"}",
                        "{\"diff_state\":{\"added\":1,\"changed\":0,\"removed\":0,"
                                + "\"preview\":\"see /home/alice/secret /media/alice/Data/token password=hunter2\","
                                + "\"recovery_note\":\"\"}}");
        Assert.assertFalse(secretHud.contains("hunter2"), secretHud);
        Assert.assertFalse(secretHud.contains("/media/alice/"), secretHud);
        Assert.assertFalse(secretHud.contains("/home/alice/"), secretHud);
        Assert.assertTrue(secretHud.contains("<redacted-secret>"), secretHud);
        Assert.assertEquals(SensitiveTokenRedactor.redact("password=hunter2"), "password=<redacted-secret>");
        Assert.assertEquals(SensitiveTokenRedactor.redact("password: hunter2"), "password: <redacted-secret>");
        Assert.assertEquals(
                MobileOverlayInspectors.overlayOpResultNote("{\"ok\":false,\"error_code\":\"HANDLER_TIMEOUT\"}"),
                "Live handler refused. HANDLER_TIMEOUT");
        Assert.assertEquals(
                MobileOverlayInspectors.overlayOpResultNote("{\"ok\":true}"),
                "Live handler accepted the overlay op.");
        Assert.assertFalse(
                MobileOverlayInspectors.overlayOpResultNote("{\"ok\":false,\"error_code\":\"password=hunter2\"}")
                        .contains("hunter2"));

        MobileOverlayInspectors.Snapshot childOnly =
                MobileOverlayInspectors.parseStatusJson(
                        "{\"subordinate\":{\"child_id\":\"child-7\",\"parent_session_id\":\"parent-1\","
                                + "\"snapshot_id\":\"snap-9\",\"action_capability\":true}}");
        String childSheet = MobileOverlayInspectors.formatInspectorSheet(childOnly);
        Assert.assertTrue(childSheet.contains("CHILD:child-7"), childSheet);
        Assert.assertTrue(childSheet.contains("SHADOW:snap-9"), childSheet);
    }

    @Test
    public void childCancelKeepsParentSessionAndRequiresPinnedCapability() {
        MobileOverlayInspectors.Snapshot blocked =
                MobileOverlayInspectors.parseStatusJson(
                        "{\"subordinate\":{\"child_id\":\"child-7\",\"parent_session_id\":\"parent-1\","
                                + "\"snapshot_id\":\"snap-9\",\"action_capability\":false}}");
        Assert.assertFalse(blocked.subordinate().visible());
        Assert.assertEquals(MobileOverlayInspectors.childCancelRequest(blocked), "");

        MobileOverlayInspectors.Snapshot ready =
                MobileOverlayInspectors.parseStatusJson(
                        "{\"subordinate\":{\"child_id\":\"child-7\",\"parent_session_id\":\"parent-1\","
                                + "\"snapshot_id\":\"snap-9\",\"action_capability\":true}}");
        String cancel = MobileOverlayInspectors.childCancelRequest(ready);
        Assert.assertTrue(cancel.contains("\"op\":\"subordinate.cancel\""), cancel);
        Assert.assertTrue(cancel.contains("\"child_id\":\"child-7\""), cancel);
        Assert.assertTrue(cancel.contains("\"parent_session_id\":\"parent-1\""), cancel);
        Assert.assertTrue(cancel.contains("\"parent_stop\":false"), cancel);
        Assert.assertTrue(cancel.contains("\"transport\":\"mtls-1.3-spki\""), cancel);
        Assert.assertFalse(cancel.contains("SESSION_STOP"), cancel);
        String restore = MobileOverlayInspectors.shadowRestoreRequest(ready);
        Assert.assertTrue(restore.contains("\"op\":\"workspace.shadow_restore\""), restore);
        Assert.assertTrue(restore.contains("\"snapshot_id\":\"snap-9\""), restore);
        Assert.assertTrue(restore.contains("\"transport\":\"mtls-1.3-spki\""), restore);
        String bar = MobileOverlayInspectors.formatPillBar(ready);
        Assert.assertTrue(bar.contains("CHILD-STOP"), bar);
        Assert.assertTrue(bar.contains("SHADOW-RESTORE"), bar);
    }

    @Test
    public void memfsQuotaAndOtelLoopWarningRenderWithoutCloudOrTunnel() {
        MobileOverlayInspectors.Snapshot snap =
                MobileOverlayInspectors.parseStatusJson(
                        "{\"memfs\":{\"used_chars\":1800,\"max_chars\":2000,\"stale\":true,\"recompile_needed\":true},"
                                + "\"otel\":{\"llm_calls\":4,\"tool_calls\":9,\"cost_usd\":0.125,\"loop_warning\":true}}");
        Assert.assertEquals(snap.memfs().pct(), 90);
        Assert.assertEquals(snap.otel().costMilliUsd(), 125);
        String bar = MobileOverlayInspectors.formatPillBar(snap);
        Assert.assertTrue(bar.contains("MEMFS:1800/2000"), bar);
        Assert.assertTrue(bar.contains("RECOMPILE"), bar);
        Assert.assertTrue(bar.contains("OTEL:4/9"), bar);
        Assert.assertTrue(bar.contains("COST:$0.125"), bar);
        Assert.assertTrue(bar.contains("LOOP"), bar);
        String recompile = MobileOverlayInspectors.memfsRecompileRequest(snap);
        Assert.assertTrue(recompile.contains("\"cloud_key_upload\":false"), recompile);
        String halt = MobileOverlayInspectors.loopHaltRequest(snap);
        Assert.assertTrue(halt.contains("\"remote_tunnel\":false"), halt);
        Assert.assertFalse(MobileOverlayInspectors.uploadsCloudKeys());
        Assert.assertFalse(MobileOverlayInspectors.opensRemoteTunnel());
        Assert.assertFalse(MobileOverlayInspectors.emitsSigwinch());
    }

    @Test
    public void mergeHudJsonKeepsExistingPillsAndDropsOversizedOverlay() {
        String hud = "{\"mcp_policy_alert\":null,\"lsp_heap_alert\":false}";
        MobileOverlayInspectors.Snapshot snap =
                MobileOverlayInspectors.parseStatusJson(
                        "{\"diff_state\":{\"added\":1,\"changed\":0,\"removed\":0,\"preview\":\"ok\"}}");
        String merged = MobileOverlayInspectors.mergeHudJson(hud, snap);
        Assert.assertTrue(merged.contains("\"mcp_policy_alert\""), merged);
        Assert.assertTrue(merged.contains("\"diff_state\""), merged);
        Assert.assertTrue(merged.length() <= MobileOverlayInspectors.MAX_JSON_CHARS);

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
        Assert.assertTrue(kept.contains("\"diff_state\""), kept);
        Assert.assertEquals(MobileOverlayInspectors.parseStatusJson(kept).diffState().preview().length(), 80);
        Assert.assertTrue(kept.length() <= MobileOverlayInspectors.MAX_JSON_CHARS);

        StringBuilder packed = new StringBuilder("{\"pad\":\"");
        for (int i = 0; i < 4_040; i++) {
            packed.append('y');
        }
        packed.append("\"}");
        String dropped = MobileOverlayInspectors.mergeHudJson(packed.toString(), bulky);
        Assert.assertEquals(dropped, packed.toString());
    }

    @Test
    public void wave6CacheEpochTelemetryEnforcesAllowlistsAlertsAndCaps() {
        // Nested valid healthy snapshot
        String healthyJson =
                "{\"cache_epoch\":{\"cache_hit_pct\":84,\"token_budget_mode\":\"balanced\","
                        + "\"compaction_epoch\":\"CE-EPOCH-a1B2c3D4\",\"pending_sweep_bytes\":2048,"
                        + "\"compaction_reset_unverified\":false}}";
        MobileOverlayInspectors.Snapshot healthy = MobileOverlayInspectors.parseStatusJson(healthyJson);
        Assert.assertTrue(healthy.visible());
        Assert.assertTrue(healthy.cacheEpoch().visible());
        Assert.assertFalse(healthy.cacheEpoch().isAlert());
        Assert.assertEquals(healthy.cacheEpoch().cacheHitPct(), 84);
        Assert.assertEquals(healthy.cacheEpoch().tokenBudgetMode(), "balanced");
        Assert.assertEquals(healthy.cacheEpoch().compactionEpoch(), "CE-EPOCH-a1B2c3D4");
        Assert.assertEquals(healthy.cacheEpoch().pendingSweepBytes(), 2048L);
        String pill = MobileOverlayInspectors.formatPillBar(healthy);
        Assert.assertTrue(pill.contains("KV:84%"), pill);
        Assert.assertTrue(pill.contains("BUDGET:balanced"), pill);
        Assert.assertTrue(pill.contains("CE-EPOCH-a1B2c3D4"), pill);
        Assert.assertTrue(pill.contains("SWEEP:2048B"), pill);
        Assert.assertFalse(pill.contains("KV-LOW"), pill);
        Assert.assertFalse(pill.contains("EPOCH-UNVERIFIED"), pill);
        String roundTrip = MobileOverlayInspectors.toJson(healthy);
        Assert.assertTrue(roundTrip.length() <= MobileOverlayInspectors.MAX_JSON_CHARS);
        Assert.assertEquals(
                MobileOverlayInspectors.parseStatusJson(roundTrip).cacheEpoch().compactionEpoch(),
                "CE-EPOCH-a1B2c3D4");

        // Boundary: 70 is NOT alert, 69 IS alert
        Assert.assertFalse(
                MobileOverlayInspectors.parseStatusJson("{\"cache_hit_pct\":70}").cacheEpoch().isAlert());
        MobileOverlayInspectors.Snapshot lowKv =
                MobileOverlayInspectors.parseStatusJson(
                        "{\"cache_hit_pct\":69,\"token_budget_mode\":\"ultra-lean\",\"compaction_epoch\":\"CE-EPOCH-deadbeef\"}");
        Assert.assertTrue(lowKv.cacheEpoch().isAlert());
        Assert.assertTrue(MobileOverlayInspectors.formatPillBar(lowKv).contains("KV-LOW"));
        Assert.assertTrue(MobileOverlayInspectors.formatInspectorSheet(lowKv).contains("KV-LOW"));

        // Unverified post-compaction state reset triggers alert even without cache_hit_pct
        MobileOverlayInspectors.Snapshot unverified =
                MobileOverlayInspectors.parseStatusJson(
                        "{\"compaction_reset_unverified\":true,\"token_budget_mode\":\"deep\"}");
        Assert.assertTrue(unverified.cacheEpoch().isAlert());
        Assert.assertTrue(MobileOverlayInspectors.formatPillBar(unverified).contains("EPOCH-UNVERIFIED"));
        Assert.assertEquals(unverified.cacheEpoch().tokenBudgetMode(), "deep");

        // Fail-closed allowlist / range / duplicate-key / 4096 cap rejection
        MobileOverlayInspectors.Snapshot invalid =
                MobileOverlayInspectors.parseStatusJson(
                        "{\"cache_hit_pct\":105,\"token_budget_mode\":\"unlimited\","
                                + "\"compaction_epoch\":\"CE-EPOCH-zzzzzzzz\",\"pending_sweep_bytes\":-5,"
                                + "\"compaction_reset_unverified\":false}");
        Assert.assertFalse(invalid.cacheEpoch().visible());
        Assert.assertFalse(invalid.cacheEpoch().isAlert());
        Assert.assertFalse(
                MobileOverlayInspectors.parseStatusJson("{\"cache_hit_pct\":-1}").cacheEpoch().visible());
        Assert.assertFalse(
                MobileOverlayInspectors.parseStatusJson("{\"compaction_epoch\":\"CE-EPOCH-1234\"}")
                        .cacheEpoch()
                        .visible());
        Assert.assertFalse(
                MobileOverlayInspectors.parseStatusJson(
                                "{\"cache_hit_pct\":50,\"cache_hit_pct\":90}")
                        .visible());
        String oversized = "{\"pad\":\"" + "x".repeat(MobileOverlayInspectors.MAX_JSON_CHARS) + "\"}";
        Assert.assertFalse(MobileOverlayInspectors.parseStatusJson(oversized).visible());
        // Fractional 69.6 floors to 69 and stays alert; non-integer sweep bytes fail closed;
        // standalone 0-byte sweep stays hidden; non-Boolean unverified flags fail closed.
        MobileOverlayInspectors.Snapshot frac =
                MobileOverlayInspectors.parseStatusJson("{\"cache_hit_pct\":69.6}");
        Assert.assertEquals(frac.cacheEpoch().cacheHitPct(), 69);
        Assert.assertTrue(frac.cacheEpoch().isAlert());
        Assert.assertFalse(
                MobileOverlayInspectors.parseStatusJson("{\"pending_sweep_bytes\":0}")
                        .cacheEpoch()
                        .visible());
        Assert.assertFalse(
                MobileOverlayInspectors.parseStatusJson("{\"pending_sweep_bytes\":0.9}")
                        .cacheEpoch()
                        .visible());
        Assert.assertEquals(
                MobileOverlayInspectors.parseStatusJson(
                                "{\"pending_sweep_bytes\":" + (Long.MAX_VALUE / 2L) + "}")
                        .cacheEpoch()
                        .pendingSweepBytes(),
                Long.MAX_VALUE / 2L);
        Assert.assertFalse(
                MobileOverlayInspectors.parseStatusJson("{\"compaction_reset_unverified\":\"TRUE \"}")
                        .cacheEpoch()
                        .visible());
        Assert.assertFalse(
                MobileOverlayInspectors.parseStatusJson("{\"compaction_reset_unverified\":1}")
                        .cacheEpoch()
                        .visible());
        // Control chars rejected in mode/epoch.
        Assert.assertFalse(
                MobileOverlayInspectors.parseStatusJson("{\"compaction_epoch\":\"CE-EPOCH-0123abcd\\n\"}")
                        .cacheEpoch()
                        .visible());
        Assert.assertFalse(
                MobileOverlayInspectors.parseStatusJson("{\"token_budget_mode\":\"\\tultra-lean\\u0000\"}")
                        .cacheEpoch()
                        .visible());
        // CamelCase aliases supported across top-level presence and numeric fields.
        MobileOverlayInspectors.Snapshot camel =
                MobileOverlayInspectors.parseStatusJson("{\"cacheHitPct\":65,\"pendingSweepBytes\":128}");
        Assert.assertTrue(camel.cacheEpoch().isAlert());
        Assert.assertEquals(camel.cacheEpoch().pendingSweepBytes(), 128L);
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
        Assert.assertFalse(mergedBig.contains(",}"), mergedBig);
        Assert.assertTrue(mergedBig.length() <= MobileOverlayInspectors.MAX_JSON_CHARS);
        MobileOverlayInspectors.Snapshot reparsedBig = MobileOverlayInspectors.parseStatusJson(mergedBig);
        Assert.assertTrue(reparsedBig.cacheEpoch().isAlert());
        Assert.assertEquals(reparsedBig.cacheEpoch().compactionEpoch(), "CE-EPOCH-aabbccdd");
        Assert.assertFalse(
                MobileOverlayInspectors.parseStatusJson("{\"cache_epoch\":{},\"cache_hit_pct\":50}")
                        .cacheEpoch()
                        .visible());
        Assert.assertFalse(
                MobileOverlayInspectors.parseStatusJson("{\"cache_epoch\":\"bad\",\"cache_hit_pct\":50}")
                        .cacheEpoch()
                        .visible());
        Assert.assertTrue(
                MobileOverlayInspectors.parseStatusJson("{\"cache_epoch\":null,\"cache_hit_pct\":50}")
                        .cacheEpoch()
                        .isAlert());
        Assert.assertFalse(MobileOverlayInspectors.emitsSigwinch());
        Assert.assertFalse(MobileOverlayInspectors.uploadsCloudKeys());
        Assert.assertFalse(MobileOverlayInspectors.opensRemoteTunnel());
    }
}
