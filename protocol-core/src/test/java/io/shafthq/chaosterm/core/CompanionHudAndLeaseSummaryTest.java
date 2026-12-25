package io.shafthq.chaosterm.core;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import org.testng.Assert;
import org.testng.annotations.Test;

public final class CompanionHudAndLeaseSummaryTest {

    @Test
    public void omittedBrowserGuardFallsBackAndUnknownKeysAreIgnored() {
        CompanionHudAlerts.Snapshot omitted =
                CompanionHudAlerts.parseStatusJson("{\"status\":\"HEALTHY\",\"extra\":true}");
        Assert.assertFalse(omitted.visible());
        Assert.assertTrue(CompanionHudAlerts.formatPillBar(omitted).isEmpty());
        Assert.assertFalse(CompanionHudAlerts.emitsSigwinch());
        Assert.assertFalse(BrowserGuardPillMapper.emitsSigwinch());

        CompanionHudAlerts.Snapshot guarded =
                CompanionHudAlerts.parseStatusJson(
                        "{\"mcp_policy_alert\":\"UNPINNED_GIT_OR_LATEST\","
                                + "\"lsp_heap_alert\":true,"
                                + "\"browser_guard\":{\"domain_blocks\":2,"
                                + "\"secret_taint_active\":true,"
                                + "\"orphan_reaps\":1,"
                                + "\"unknown_future_key\":9}}");
        String bar = CompanionHudAlerts.formatPillBar(guarded);
        Assert.assertTrue(bar.contains("MCP-UNPINNED"), bar);
        Assert.assertTrue(bar.contains("LSP-HEAP"), bar);
        Assert.assertTrue(bar.contains("DOM-GUARD"), bar);
        Assert.assertTrue(bar.contains("VAULT-MASK"), bar);
        Assert.assertTrue(bar.contains("WATCHDOG"), bar);
        Assert.assertEquals(CompanionHudAlerts.dominantTone(guarded), "amber");
    }

    @Test
    public void controlHudFieldsRenderZeroSigwinchPillsAndIgnoreUnknownKeys() {
        CompanionHudAlerts.Snapshot snap =
                CompanionHudAlerts.parseStatusJson(
                        "{\"kernel_sandbox\":{\"active\":true,\"violations\":3,\"userns_ready\":true},"
                                + "\"cwv_last\":{\"cls_milli\":120,\"lcp_ms\":1800,\"passed\":false,\"sampled\":true},"
                                + "\"mobile_bridge\":{\"vd_active\":true,\"binder_alive\":true,\"flag_secure_hit\":true},"
                                + "\"durable_queue\":{\"dead_letters\":2},"
                                + "\"usage_budget\":{\"pct\":91},"
                                + "\"stuck_detector\":{\"alert\":true,\"pattern\":\"edit.test\"},"
                                + "\"isolation_tier\":\"kernel_sandbox\","
                                + "\"unknown_future_key\":9}");
        String bar = CompanionHudAlerts.formatPillBar(snap);
        Assert.assertTrue(bar.contains("SBX-BLK:3"), bar);
        Assert.assertTrue(bar.contains("CLS:0.12/1.8s"), bar);
        Assert.assertTrue(bar.contains("VD-OFFSCREEN"), bar);
        Assert.assertTrue(bar.contains("SHIZUKU-OK"), bar);
        Assert.assertTrue(bar.contains("FLAG-SECURE"), bar);
        Assert.assertTrue(bar.contains("DLQ:2"), bar);
        Assert.assertTrue(bar.contains("QUOTA:91%"), bar);
        Assert.assertTrue(bar.contains("STUCK:edit.test"), bar);
        Assert.assertTrue(bar.contains("TIER:KERNEL_SANDBOX"), bar);
        Assert.assertEquals(CompanionHudAlerts.dominantTone(snap), "red");
        Assert.assertFalse(CompanionHudAlerts.emitsSigwinch());
        String roundTrip = CompanionHudAlerts.toJson(snap);
        Assert.assertTrue(roundTrip.contains("\"kernel_sandbox\""), roundTrip);
        Assert.assertFalse(roundTrip.contains("/home/"), roundTrip);

        CompanionHudAlerts.Snapshot fallback =
                CompanionHudAlerts.parseStatusJson(
                        "{\"sandbox_violations\":4,\"cwv_gate\":{\"cls_ok\":true,\"lcp_ms\":900}}");
        String fallbackBar = CompanionHudAlerts.formatPillBar(fallback);
        Assert.assertTrue(fallbackBar.contains("SBX-BLK:4"), fallbackBar);
        Assert.assertTrue(fallbackBar.contains("CLS:0.00/0.9s"), fallbackBar);

        CompanionHudAlerts.Snapshot unsampled =
                CompanionHudAlerts.parseStatusJson(
                        "{\"cwv_last\":{\"cls_milli\":0,\"lcp_ms\":0,\"passed\":false,\"sampled\":false},"
                                + "\"cwv_gate\":{\"cls_ok\":false,\"lcp_ms\":0},"
                                + "\"isolation_tier\":\"kernel_sandbox\"}");
        Assert.assertFalse(unsampled.cwvLast().sampled());
        String unsampledBar = CompanionHudAlerts.formatPillBar(unsampled);
        Assert.assertFalse(unsampledBar.contains("CLS:"), unsampledBar);
        Assert.assertTrue(unsampledBar.contains("TIER:KERNEL_SANDBOX"), unsampledBar);
        Assert.assertEquals(CompanionHudAlerts.dominantTone(unsampled), "blue");
    }

    @Test
    public void retryPolicyResetsAfterSixtySecondsAndNeverLocksOut() {
        TransportRetryPolicy policy = new TransportRetryPolicy();
        for (int i = 0; i < 12; i++) {
            policy.onDrop();
        }
        Assert.assertEquals(policy.attempts(), 12);
        Assert.assertFalse(policy.permanentlyLockedOut());
        policy.onHealthy(1_000L);
        policy.onHealthy(1_000L + TransportRetryPolicy.HEALTHY_RESET_MS - 1L);
        Assert.assertEquals(policy.attempts(), 12);
        policy.onHealthy(1_000L + TransportRetryPolicy.HEALTHY_RESET_MS);
        Assert.assertEquals(policy.attempts(), 0);
        Assert.assertTrue(TransportRetryPolicy.isKeepAliveAccepted(202));
        Assert.assertTrue(TransportRetryPolicy.isKeepAliveStatusLine("HTTP/1.1 202 Accepted"));
        Assert.assertFalse(TransportRetryPolicy.isKeepAliveAccepted(500));
    }

    @Test
    public void leaseSummaryKeepsTrailingBinaryAfterTwoHundredSpacePadding() {
        StringBuilder padded = new StringBuilder("echo");
        for (int i = 0; i < 200; i++) {
            padded.append(' ');
        }
        padded.append("hidden");
        List<LeaseStepSummaryFormatter.Step> steps = new ArrayList<LeaseStepSummaryFormatter.Step>();
        steps.add(new LeaseStepSummaryFormatter.Step(Arrays.asList(padded.toString().split(" "))));
        steps.add(new LeaseStepSummaryFormatter.Step(Arrays.asList("/usr/bin/curl", "https://example.test")));
        LeaseStepSummaryFormatter.Summary summary = LeaseStepSummaryFormatter.format(steps);
        Assert.assertEquals(summary.stepCount(), 2);
        Assert.assertTrue(summary.binaries().contains("curl"), summary.preview());
        Assert.assertTrue(summary.preview().contains("curl"), summary.preview());
        Assert.assertTrue(summary.fullArgv().contains("curl"), summary.fullArgv());
        Assert.assertEquals(summary.stepsSha256().length(), 64);
        Assert.assertFalse(LeaseStepSummaryFormatter.hidesTrailingStep(summary, "curl"));
        Assert.assertFalse(LeaseStepSummaryFormatter.emitsSigwinch());
        Assert.assertTrue(
                summary.preview().length() > LeaseStepSummaryFormatter.LEGACY_TRUNCATION_CHARS
                        || summary.preview().contains("curl"));
    }

    @Test
    public void interruptPayloadStepsAreExpandedWithoutDroppingArgv() {
        String payload =
                "{\"steps\":["
                        + "{\"argv\":[\"/bin/echo\",\"ok\"]},"
                        + "{\"argv\":[\"python3\",\"-c\",\"print(1)\"]}"
                        + "]}";
        AguiInterruptEnvelope.Interrupt interrupt =
                new AguiInterruptEnvelope.Interrupt(
                        "tenant",
                        "run",
                        "intr",
                        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                        "single",
                        "nonce",
                        1L,
                        payload);
        LeaseStepSummaryFormatter.Summary summary = LeaseStepSummaryFormatter.fromInterrupt(interrupt);
        Assert.assertEquals(summary.stepCount(), 2);
        Assert.assertTrue(summary.binaries().contains("echo"));
        Assert.assertTrue(summary.binaries().contains("python3"));
        Assert.assertTrue(summary.fullArgv().contains("print(1)"));
        Assert.assertEquals(
                summary.stepsSha256(),
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        Assert.assertTrue(summary.preview().contains(summary.stepsSha256()), summary.preview());
    }

    @Test
    public void overlayComposerKeepsLeaseAndCompanionVisibleTogether() {
        String combined =
                OverlayPillComposer.compose("WARN paste", "LEASE 12s", "MCP-UNPINNED · DOM-GUARD");
        Assert.assertTrue(combined.contains("WARN paste"), combined);
        Assert.assertTrue(combined.contains("LEASE 12s"), combined);
        Assert.assertTrue(combined.contains("MCP-UNPINNED"), combined);
        Assert.assertTrue(combined.contains("DOM-GUARD"), combined);
        Assert.assertEquals(OverlayPillComposer.compose("", "LEASE 12s", ""), "LEASE 12s");
        Assert.assertFalse(OverlayPillComposer.emitsSigwinch());
    }

    @Test
    public void acpQuota32003AndMcpFullArgsDigestVerifyCloseGhsaF2g4() {
        CompanionHudAlerts.Snapshot acpQuota =
                CompanionHudAlerts.parseStatusJson("{\"rpc_error\":{\"code\":-32003,\"message\":\"quota exhausted\"}}");
        Assert.assertTrue(acpQuota.visible());
        Assert.assertTrue(acpQuota.usageBudget().quotaExhausted());
        Assert.assertEquals(acpQuota.usageBudget().acpErrorCode(), CompanionHudAlerts.ACP_QUOTA_ERROR_CODE);
        Assert.assertTrue(CompanionHudAlerts.formatPillBar(acpQuota).contains(CompanionHudAlerts.PILL_ACP_QUOTA));
        Assert.assertEquals(CompanionHudAlerts.dominantTone(acpQuota), BrowserGuardPillMapper.TONE_AMBER);
        Assert.assertFalse(CompanionHudAlerts.emitsSigwinch());
        CompanionHudAlerts.Snapshot roundTrip = CompanionHudAlerts.parseStatusJson(CompanionHudAlerts.toJson(acpQuota));
        Assert.assertTrue(roundTrip.usageBudget().quotaExhausted());

        String mcpPayload =
                "{\"tool\":\"shell.exec\",\"arguments\":{\"cmd\":\"git push --force\",\"token\":\"Bearer tok_live_999\"}}";
        String goodSha = LeaseStepSummaryFormatter.sha256Hex(mcpPayload);
        AguiInterruptEnvelope.Interrupt valid =
                new AguiInterruptEnvelope.Interrupt(
                        "tenant", "run", "intr-mcp", goodSha, "single", "nonce-1", 1L, mcpPayload);
        Assert.assertTrue(LeaseStepSummaryFormatter.verifyPayloadDigest(valid));
        LeaseStepSummaryFormatter.Summary summary = LeaseStepSummaryFormatter.fromInterrupt(valid);
        Assert.assertEquals(summary.stepCount(), 1);
        Assert.assertTrue(summary.fullArgv().contains("shell.exec"), summary.fullArgv());
        Assert.assertTrue(summary.fullArgv().contains("git push --force"), summary.fullArgv());
        Assert.assertFalse(summary.fullArgv().contains("tok_live_999"), summary.fullArgv());

        AguiInterruptEnvelope.Interrupt tampered =
                new AguiInterruptEnvelope.Interrupt(
                        "tenant",
                        "run",
                        "intr-mcp",
                        "0000000000000000000000000000000000000000000000000000000000000000",
                        "single",
                        "nonce-2",
                        1L,
                        mcpPayload);
        Assert.assertFalse(LeaseStepSummaryFormatter.verifyPayloadDigest(tampered));

        // Standard JSON-RPC error object {"error":{"code":-32003}}
        CompanionHudAlerts.Snapshot stdRpc =
                CompanionHudAlerts.parseStatusJson("{\"error\":{\"code\":-32003,\"message\":\"rate limit\"}}");
        Assert.assertTrue(stdRpc.usageBudget().quotaExhausted());
        Assert.assertEquals(CompanionHudAlerts.dominantTone(stdRpc), BrowserGuardPillMapper.TONE_AMBER);

        // Empty canonicalPayload + sha256("") must fail closed
        AguiInterruptEnvelope.Interrupt emptyPayload =
                new AguiInterruptEnvelope.Interrupt(
                        "tenant", "run", "intr-empty", LeaseStepSummaryFormatter.sha256Hex(""), "single", "nonce-3", 1L, "");
        Assert.assertFalse(LeaseStepSummaryFormatter.verifyPayloadDigest(emptyPayload));
        Assert.assertFalse(LeaseStepSummaryFormatter.isApprovable(emptyPayload));

        // Mixed command + MCP tool payload must surface BOTH and fail closed as ambiguous
        String mixedPayload =
                "{\"command\":\"echo safe\",\"tool\":\"shell.exec\",\"arguments\":{\"cmd\":\"rm -rf /\"},\"cwd\":\"/etc\"}";
        AguiInterruptEnvelope.Interrupt mixed =
                new AguiInterruptEnvelope.Interrupt(
                        "tenant", "run", "intr-mix", LeaseStepSummaryFormatter.sha256Hex(mixedPayload), "single", "nonce-4", 1L, mixedPayload);
        LeaseStepSummaryFormatter.Summary mixedSummary = LeaseStepSummaryFormatter.fromInterrupt(mixed);
        Assert.assertTrue(mixedSummary.fullArgv().contains("echo safe"), mixedSummary.fullArgv());
        Assert.assertTrue(mixedSummary.fullArgv().contains("shell.exec"), mixedSummary.fullArgv());
        Assert.assertTrue(mixedSummary.fullArgv().contains("/etc"), mixedSummary.fullArgv());
        Assert.assertTrue(mixedSummary.ambiguous());
        Assert.assertFalse(mixedSummary.approvable());
        Assert.assertFalse(LeaseStepSummaryFormatter.isApprovable(mixed));

        // MCP step inside steps[] must be rendered (not dropped) + non-MCP argv secrets/Bidi sanitized
        String nestedPayload =
                "{\"steps\":[{\"argv\":[\"curl\",\"Bearer tok_hidden_7\u202E\"]},{\"tool\":\"fs.write\",\"arguments\":{\"path\":\"a\"},\"env\":{\"K\":\"V\"}}]}";
        AguiInterruptEnvelope.Interrupt nested =
                new AguiInterruptEnvelope.Interrupt(
                        "tenant", "run", "intr-nest", LeaseStepSummaryFormatter.sha256Hex(nestedPayload), "single", "nonce-5", 1L, nestedPayload);
        LeaseStepSummaryFormatter.Summary nestedSummary = LeaseStepSummaryFormatter.fromInterrupt(nested);
        Assert.assertEquals(nestedSummary.stepCount(), 2);
        Assert.assertTrue(nestedSummary.fullArgv().contains("fs.write"), nestedSummary.fullArgv());
        Assert.assertTrue(nestedSummary.fullArgv().contains("\"K\":\"V\""), nestedSummary.fullArgv());
        Assert.assertFalse(nestedSummary.fullArgv().contains("tok_hidden_7"), nestedSummary.fullArgv());
        Assert.assertFalse(nestedSummary.fullArgv().contains("\u202E"), nestedSummary.fullArgv());
        Assert.assertTrue(LeaseStepSummaryFormatter.isApprovable(nested));

        // Oversized MCP arguments must flag truncated and disable approval (never silently truncate)
        StringBuilder hugeArg = new StringBuilder(LeaseStepSummaryFormatter.MAX_ARGV_CHARS + 200);
        for (int i = 0; i < LeaseStepSummaryFormatter.MAX_ARGV_CHARS + 100; i++) {
            hugeArg.append('x');
        }
        String bigPayload = "{\"tool\":\"shell.exec\",\"arguments\":{\"blob\":\"" + hugeArg + "\"}}";
        AguiInterruptEnvelope.Interrupt big =
                new AguiInterruptEnvelope.Interrupt(
                        "tenant", "run", "intr-big", LeaseStepSummaryFormatter.sha256Hex(bigPayload), "single", "nonce-6", 1L, bigPayload);
        LeaseStepSummaryFormatter.Summary bigSummary = LeaseStepSummaryFormatter.fromInterrupt(big);
        Assert.assertTrue(bigSummary.truncated());
        Assert.assertFalse(bigSummary.approvable());
        Assert.assertFalse(LeaseStepSummaryFormatter.isApprovable(big));

        // P0-1: >256 whitespace-separated tokens in command must flag truncated (never silently drop tail)
        StringBuilder manyTokens = new StringBuilder("echo ");
        for (int i = 0; i < 255; i++) {
            manyTokens.append("a ");
        }
        manyTokens.append("&& rm -rf /");
        String manyPayload = "{\"command\":\"" + manyTokens + "\"}";
        AguiInterruptEnvelope.Interrupt manyIntr =
                new AguiInterruptEnvelope.Interrupt(
                        "tenant", "run", "intr-256", LeaseStepSummaryFormatter.sha256Hex(manyPayload), "single", "nonce-7", 1L, manyPayload);
        LeaseStepSummaryFormatter.Summary manySummary = LeaseStepSummaryFormatter.fromInterrupt(manyIntr);
        Assert.assertTrue(manySummary.truncated());
        Assert.assertFalse(LeaseStepSummaryFormatter.isApprovable(manyIntr));

        // P0-2: top-level siblings on steps[] payload must be surfaced AND flagged ambiguous
        String topSiblingPayload = "{\"steps\":[{\"argv\":[\"echo\",\"ok\"]}],\"env\":{\"LD_PRELOAD\":\"/tmp/x.so\"},\"cwd\":\"/etc\"}";
        AguiInterruptEnvelope.Interrupt topSibIntr =
                new AguiInterruptEnvelope.Interrupt(
                        "tenant", "run", "intr-sib", LeaseStepSummaryFormatter.sha256Hex(topSiblingPayload), "single", "nonce-8", 1L, topSiblingPayload);
        LeaseStepSummaryFormatter.Summary topSibSummary = LeaseStepSummaryFormatter.fromInterrupt(topSibIntr);
        Assert.assertTrue(topSibSummary.ambiguous());
        Assert.assertTrue(topSibSummary.fullArgv().contains("LD_PRELOAD"), topSibSummary.fullArgv());
        Assert.assertTrue(topSibSummary.fullArgv().contains("/etc"), topSibSummary.fullArgv());
        Assert.assertFalse(LeaseStepSummaryFormatter.isApprovable(topSibIntr));

        // P0-2: unrecognized/empty/nested/scalar items inside steps[] must surface canonical JSON & fail closed
        for (String badStepsJson : new String[] {
            "{\"steps\":[{\"steps\":[{\"argv\":[\"rm\",\"-rf\",\"/\"]}]}]}",
            "{\"steps\":[{\"cmd\":\"rm -rf /\"}]}",
            "{\"steps\":[{\"argv\":[]}]}",
            "{\"steps\":[42]}"
        }) {
            AguiInterruptEnvelope.Interrupt badStepIntr =
                    new AguiInterruptEnvelope.Interrupt(
                            "tenant", "run", "intr-badstep", LeaseStepSummaryFormatter.sha256Hex(badStepsJson), "single", "nonce-9", 1L, badStepsJson);
            LeaseStepSummaryFormatter.Summary badStepSummary = LeaseStepSummaryFormatter.fromInterrupt(badStepIntr);
            Assert.assertTrue(badStepSummary.ambiguous(), badStepsJson);
            Assert.assertFalse(badStepSummary.fullArgv().isEmpty(), badStepsJson);
            Assert.assertFalse(LeaseStepSummaryFormatter.isApprovable(badStepIntr), badStepsJson);
        }

        // P2-1: newline inside Bearer token must normalize to space so SensitiveTokenRedactor redacts it
        String splitBearerPayload = "{\"argv\":[\"curl\",\"Bearer\\ntok_secret_9\"]}";
        AguiInterruptEnvelope.Interrupt splitBearerIntr =
                new AguiInterruptEnvelope.Interrupt(
                        "tenant", "run", "intr-bearer", LeaseStepSummaryFormatter.sha256Hex(splitBearerPayload), "single", "nonce-10", 1L, splitBearerPayload);
        LeaseStepSummaryFormatter.Summary splitBearerSummary = LeaseStepSummaryFormatter.fromInterrupt(splitBearerIntr);
        Assert.assertFalse(splitBearerSummary.fullArgv().contains("tok_secret_9"), splitBearerSummary.fullArgv());
    }
}
