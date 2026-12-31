package io.shafthq.chaosterm.core;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import org.assertj.core.api.Assertions;
import org.testng.annotations.Test;

public final class CompanionHudAndLeaseSummaryTest {

    @Test
    public void omittedBrowserGuardFallsBackAndUnknownKeysAreIgnored() {
        CompanionHudAlerts.Snapshot omitted =
                CompanionHudAlerts.parseStatusJson("{\"status\":\"HEALTHY\",\"extra\":true}");
        Assertions.assertThat(omitted.visible()).isFalse();
        Assertions.assertThat(CompanionHudAlerts.formatPillBar(omitted).isEmpty()).isTrue();
        Assertions.assertThat(CompanionHudAlerts.emitsSigwinch()).isFalse();
        Assertions.assertThat(BrowserGuardPillMapper.emitsSigwinch()).isFalse();

        CompanionHudAlerts.Snapshot guarded =
                CompanionHudAlerts.parseStatusJson(
                        "{\"mcp_policy_alert\":\"UNPINNED_GIT_OR_LATEST\","
                                + "\"lsp_heap_alert\":true,"
                                + "\"browser_guard\":{\"domain_blocks\":2,"
                                + "\"secret_taint_active\":true,"
                                + "\"orphan_reaps\":1,"
                                + "\"unknown_future_key\":9}}");
        String bar = CompanionHudAlerts.formatPillBar(guarded);
        Assertions.assertThat(bar.contains("MCP-UNPINNED")).as("%s", bar).isTrue();
        Assertions.assertThat(bar.contains("LSP-HEAP")).as("%s", bar).isTrue();
        Assertions.assertThat(bar.contains("DOM-GUARD")).as("%s", bar).isTrue();
        Assertions.assertThat(bar.contains("VAULT-MASK")).as("%s", bar).isTrue();
        Assertions.assertThat(bar.contains("WATCHDOG")).as("%s", bar).isTrue();
        Assertions.assertThat(CompanionHudAlerts.dominantTone(guarded)).isEqualTo("amber");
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
        Assertions.assertThat(bar.contains("SBX-BLK:3")).as("%s", bar).isTrue();
        Assertions.assertThat(bar.contains("CLS:0.12/1.8s")).as("%s", bar).isTrue();
        Assertions.assertThat(bar.contains("VD-OFFSCREEN")).as("%s", bar).isTrue();
        Assertions.assertThat(bar.contains("SHIZUKU-OK")).as("%s", bar).isTrue();
        Assertions.assertThat(bar.contains("FLAG-SECURE")).as("%s", bar).isTrue();
        Assertions.assertThat(bar.contains("DLQ:2")).as("%s", bar).isTrue();
        Assertions.assertThat(bar.contains("QUOTA:91%")).as("%s", bar).isTrue();
        Assertions.assertThat(bar.contains("STUCK:edit.test")).as("%s", bar).isTrue();
        Assertions.assertThat(bar.contains("TIER:KERNEL_SANDBOX")).as("%s", bar).isTrue();
        Assertions.assertThat(CompanionHudAlerts.dominantTone(snap)).isEqualTo("red");
        Assertions.assertThat(CompanionHudAlerts.emitsSigwinch()).isFalse();
        String roundTrip = CompanionHudAlerts.toJson(snap);
        Assertions.assertThat(roundTrip.contains("\"kernel_sandbox\"")).as("%s", roundTrip).isTrue();
        Assertions.assertThat(roundTrip.contains("/home/")).as("%s", roundTrip).isFalse();

        CompanionHudAlerts.Snapshot fallback =
                CompanionHudAlerts.parseStatusJson(
                        "{\"sandbox_violations\":4,\"cwv_gate\":{\"cls_ok\":true,\"lcp_ms\":900}}");
        String fallbackBar = CompanionHudAlerts.formatPillBar(fallback);
        Assertions.assertThat(fallbackBar.contains("SBX-BLK:4")).as("%s", fallbackBar).isTrue();
        Assertions.assertThat(fallbackBar.contains("CLS:0.00/0.9s")).as("%s", fallbackBar).isTrue();

        CompanionHudAlerts.Snapshot unsampled =
                CompanionHudAlerts.parseStatusJson(
                        "{\"cwv_last\":{\"cls_milli\":0,\"lcp_ms\":0,\"passed\":false,\"sampled\":false},"
                                + "\"cwv_gate\":{\"cls_ok\":false,\"lcp_ms\":0},"
                                + "\"isolation_tier\":\"kernel_sandbox\"}");
        Assertions.assertThat(unsampled.cwvLast().sampled()).isFalse();
        String unsampledBar = CompanionHudAlerts.formatPillBar(unsampled);
        Assertions.assertThat(unsampledBar.contains("CLS:")).as("%s", unsampledBar).isFalse();
        Assertions.assertThat(unsampledBar.contains("TIER:KERNEL_SANDBOX")).as("%s", unsampledBar).isTrue();
        Assertions.assertThat(CompanionHudAlerts.dominantTone(unsampled)).isEqualTo("blue");
    }

    @Test
    public void retryPolicyResetsAfterSixtySecondsAndNeverLocksOut() {
        TransportRetryPolicy policy = new TransportRetryPolicy();
        for (int i = 0; i < 12; i++) {
            policy.onDrop();
        }
        Assertions.assertThat(policy.attempts()).isEqualTo(12);
        Assertions.assertThat(policy.permanentlyLockedOut()).isFalse();
        policy.onHealthy(1_000L);
        policy.onHealthy(1_000L + TransportRetryPolicy.HEALTHY_RESET_MS - 1L);
        Assertions.assertThat(policy.attempts()).isEqualTo(12);
        policy.onHealthy(1_000L + TransportRetryPolicy.HEALTHY_RESET_MS);
        Assertions.assertThat(policy.attempts()).isEqualTo(0);
        Assertions.assertThat(TransportRetryPolicy.isKeepAliveAccepted(202)).isTrue();
        Assertions.assertThat(TransportRetryPolicy.isKeepAliveStatusLine("HTTP/1.1 202 Accepted")).isTrue();
        Assertions.assertThat(TransportRetryPolicy.isKeepAliveAccepted(500)).isFalse();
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
        Assertions.assertThat(summary.stepCount()).isEqualTo(2);
        Assertions.assertThat(summary.binaries().contains("curl")).as("%s", summary.preview()).isTrue();
        Assertions.assertThat(summary.preview().contains("curl")).as("%s", summary.preview()).isTrue();
        Assertions.assertThat(summary.fullArgv().contains("curl")).as("%s", summary.fullArgv()).isTrue();
        Assertions.assertThat(summary.stepsSha256().length()).isEqualTo(64);
        Assertions.assertThat(LeaseStepSummaryFormatter.hidesTrailingStep(summary, "curl")).isFalse();
        Assertions.assertThat(LeaseStepSummaryFormatter.emitsSigwinch()).isFalse();
        Assertions.assertThat(summary.preview().length() > LeaseStepSummaryFormatter.LEGACY_TRUNCATION_CHARS
                        || summary.preview().contains("curl")).isTrue();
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
        Assertions.assertThat(summary.stepCount()).isEqualTo(2);
        Assertions.assertThat(summary.binaries().contains("echo")).isTrue();
        Assertions.assertThat(summary.binaries().contains("python3")).isTrue();
        Assertions.assertThat(summary.fullArgv().contains("print(1)")).isTrue();
        Assertions.assertThat(summary.stepsSha256()).isEqualTo("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        Assertions.assertThat(summary.preview().contains(summary.stepsSha256())).as("%s", summary.preview()).isTrue();
    }

    @Test
    public void overlayComposerKeepsLeaseAndCompanionVisibleTogether() {
        String combined =
                OverlayPillComposer.compose("WARN paste", "LEASE 12s", "MCP-UNPINNED · DOM-GUARD");
        Assertions.assertThat(combined.contains("WARN paste")).as("%s", combined).isTrue();
        Assertions.assertThat(combined.contains("LEASE 12s")).as("%s", combined).isTrue();
        Assertions.assertThat(combined.contains("MCP-UNPINNED")).as("%s", combined).isTrue();
        Assertions.assertThat(combined.contains("DOM-GUARD")).as("%s", combined).isTrue();
        Assertions.assertThat(OverlayPillComposer.compose("", "LEASE 12s", "")).isEqualTo("LEASE 12s");
        Assertions.assertThat(OverlayPillComposer.emitsSigwinch()).isFalse();
    }

    @Test
    public void acpQuota32003AndMcpFullArgsDigestVerifyCloseGhsaF2g4() {
        CompanionHudAlerts.Snapshot acpQuota =
                CompanionHudAlerts.parseStatusJson("{\"rpc_error\":{\"code\":-32003,\"message\":\"quota exhausted\"}}");
        Assertions.assertThat(acpQuota.visible()).isTrue();
        Assertions.assertThat(acpQuota.usageBudget().quotaExhausted()).isTrue();
        Assertions.assertThat(acpQuota.usageBudget().acpErrorCode()).isEqualTo(CompanionHudAlerts.ACP_QUOTA_ERROR_CODE);
        Assertions.assertThat(CompanionHudAlerts.formatPillBar(acpQuota).contains(CompanionHudAlerts.PILL_ACP_QUOTA)).isTrue();
        Assertions.assertThat(CompanionHudAlerts.dominantTone(acpQuota)).isEqualTo(BrowserGuardPillMapper.TONE_AMBER);
        Assertions.assertThat(CompanionHudAlerts.emitsSigwinch()).isFalse();
        CompanionHudAlerts.Snapshot roundTrip = CompanionHudAlerts.parseStatusJson(CompanionHudAlerts.toJson(acpQuota));
        Assertions.assertThat(roundTrip.usageBudget().quotaExhausted()).isTrue();

        String mcpPayload =
                "{\"tool\":\"shell.exec\",\"arguments\":{\"cmd\":\"git push --force\",\"token\":\"Bearer tok_live_999\"}}";
        String goodSha = LeaseStepSummaryFormatter.sha256Hex(mcpPayload);
        AguiInterruptEnvelope.Interrupt valid =
                new AguiInterruptEnvelope.Interrupt(
                        "tenant", "run", "intr-mcp", goodSha, "single", "nonce-1", 1L, mcpPayload);
        Assertions.assertThat(LeaseStepSummaryFormatter.verifyPayloadDigest(valid)).isTrue();
        LeaseStepSummaryFormatter.Summary summary = LeaseStepSummaryFormatter.fromInterrupt(valid);
        Assertions.assertThat(summary.stepCount()).isEqualTo(1);
        Assertions.assertThat(summary.fullArgv().contains("shell.exec")).as("%s", summary.fullArgv()).isTrue();
        Assertions.assertThat(summary.fullArgv().contains("git push --force")).as("%s", summary.fullArgv()).isTrue();
        Assertions.assertThat(summary.fullArgv().contains("tok_live_999")).as("%s", summary.fullArgv()).isFalse();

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
        Assertions.assertThat(LeaseStepSummaryFormatter.verifyPayloadDigest(tampered)).isFalse();

        // Standard JSON-RPC error object {"error":{"code":-32003}}
        CompanionHudAlerts.Snapshot stdRpc =
                CompanionHudAlerts.parseStatusJson("{\"error\":{\"code\":-32003,\"message\":\"rate limit\"}}");
        Assertions.assertThat(stdRpc.usageBudget().quotaExhausted()).isTrue();
        Assertions.assertThat(CompanionHudAlerts.dominantTone(stdRpc)).isEqualTo(BrowserGuardPillMapper.TONE_AMBER);

        // Empty canonicalPayload + sha256("") must fail closed
        AguiInterruptEnvelope.Interrupt emptyPayload =
                new AguiInterruptEnvelope.Interrupt(
                        "tenant", "run", "intr-empty", LeaseStepSummaryFormatter.sha256Hex(""), "single", "nonce-3", 1L, "");
        Assertions.assertThat(LeaseStepSummaryFormatter.verifyPayloadDigest(emptyPayload)).isFalse();
        Assertions.assertThat(LeaseStepSummaryFormatter.isApprovable(emptyPayload)).isFalse();

        // Mixed command + MCP tool payload must surface BOTH and fail closed as ambiguous
        String mixedPayload =
                "{\"command\":\"echo safe\",\"tool\":\"shell.exec\",\"arguments\":{\"cmd\":\"rm -rf /\"},\"cwd\":\"/etc\"}";
        AguiInterruptEnvelope.Interrupt mixed =
                new AguiInterruptEnvelope.Interrupt(
                        "tenant", "run", "intr-mix", LeaseStepSummaryFormatter.sha256Hex(mixedPayload), "single", "nonce-4", 1L, mixedPayload);
        LeaseStepSummaryFormatter.Summary mixedSummary = LeaseStepSummaryFormatter.fromInterrupt(mixed);
        Assertions.assertThat(mixedSummary.fullArgv().contains("echo safe")).as("%s", mixedSummary.fullArgv()).isTrue();
        Assertions.assertThat(mixedSummary.fullArgv().contains("shell.exec")).as("%s", mixedSummary.fullArgv()).isTrue();
        Assertions.assertThat(mixedSummary.fullArgv().contains("/etc")).as("%s", mixedSummary.fullArgv()).isTrue();
        Assertions.assertThat(mixedSummary.ambiguous()).isTrue();
        Assertions.assertThat(mixedSummary.approvable()).isFalse();
        Assertions.assertThat(LeaseStepSummaryFormatter.isApprovable(mixed)).isFalse();

        // MCP step inside steps[] must be rendered (not dropped) + non-MCP argv secrets/Bidi sanitized
        String nestedPayload =
                "{\"steps\":[{\"argv\":[\"curl\",\"Bearer tok_hidden_7\u202E\"]},{\"tool\":\"fs.write\",\"arguments\":{\"path\":\"a\"},\"env\":{\"K\":\"V\"}}]}";
        AguiInterruptEnvelope.Interrupt nested =
                new AguiInterruptEnvelope.Interrupt(
                        "tenant", "run", "intr-nest", LeaseStepSummaryFormatter.sha256Hex(nestedPayload), "single", "nonce-5", 1L, nestedPayload);
        LeaseStepSummaryFormatter.Summary nestedSummary = LeaseStepSummaryFormatter.fromInterrupt(nested);
        Assertions.assertThat(nestedSummary.stepCount()).isEqualTo(2);
        Assertions.assertThat(nestedSummary.fullArgv().contains("fs.write")).as("%s", nestedSummary.fullArgv()).isTrue();
        Assertions.assertThat(nestedSummary.fullArgv().contains("\"K\":\"V\"")).as("%s", nestedSummary.fullArgv()).isTrue();
        Assertions.assertThat(nestedSummary.fullArgv().contains("tok_hidden_7")).as("%s", nestedSummary.fullArgv()).isFalse();
        Assertions.assertThat(nestedSummary.fullArgv().contains("\u202E")).as("%s", nestedSummary.fullArgv()).isFalse();
        Assertions.assertThat(LeaseStepSummaryFormatter.isApprovable(nested)).isTrue();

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
        Assertions.assertThat(bigSummary.truncated()).isTrue();
        Assertions.assertThat(bigSummary.approvable()).isFalse();
        Assertions.assertThat(LeaseStepSummaryFormatter.isApprovable(big)).isFalse();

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
        Assertions.assertThat(manySummary.truncated()).isTrue();
        Assertions.assertThat(LeaseStepSummaryFormatter.isApprovable(manyIntr)).isFalse();

        // P0-2: top-level siblings on steps[] payload must be surfaced AND flagged ambiguous
        String topSiblingPayload = "{\"steps\":[{\"argv\":[\"echo\",\"ok\"]}],\"env\":{\"LD_PRELOAD\":\"/tmp/x.so\"},\"cwd\":\"/etc\"}";
        AguiInterruptEnvelope.Interrupt topSibIntr =
                new AguiInterruptEnvelope.Interrupt(
                        "tenant", "run", "intr-sib", LeaseStepSummaryFormatter.sha256Hex(topSiblingPayload), "single", "nonce-8", 1L, topSiblingPayload);
        LeaseStepSummaryFormatter.Summary topSibSummary = LeaseStepSummaryFormatter.fromInterrupt(topSibIntr);
        Assertions.assertThat(topSibSummary.ambiguous()).isTrue();
        Assertions.assertThat(topSibSummary.fullArgv().contains("LD_PRELOAD")).as("%s", topSibSummary.fullArgv()).isTrue();
        Assertions.assertThat(topSibSummary.fullArgv().contains("/etc")).as("%s", topSibSummary.fullArgv()).isTrue();
        Assertions.assertThat(LeaseStepSummaryFormatter.isApprovable(topSibIntr)).isFalse();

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
            Assertions.assertThat(badStepSummary.ambiguous()).as("%s", badStepsJson).isTrue();
            Assertions.assertThat(badStepSummary.fullArgv().isEmpty()).as("%s", badStepsJson).isFalse();
            Assertions.assertThat(LeaseStepSummaryFormatter.isApprovable(badStepIntr)).as("%s", badStepsJson).isFalse();
        }

        // P2-1: newline inside Bearer token must normalize to space so SensitiveTokenRedactor redacts it
        String splitBearerPayload = "{\"argv\":[\"curl\",\"Bearer\\ntok_secret_9\"]}";
        AguiInterruptEnvelope.Interrupt splitBearerIntr =
                new AguiInterruptEnvelope.Interrupt(
                        "tenant", "run", "intr-bearer", LeaseStepSummaryFormatter.sha256Hex(splitBearerPayload), "single", "nonce-10", 1L, splitBearerPayload);
        LeaseStepSummaryFormatter.Summary splitBearerSummary = LeaseStepSummaryFormatter.fromInterrupt(splitBearerIntr);
        Assertions.assertThat(splitBearerSummary.fullArgv().contains("tok_secret_9")).as("%s", splitBearerSummary.fullArgv()).isFalse();
    }

    @Test
    public void mcpUnpinnedCarriesSanitizedPackageScopeInspectorAndDismissHelpers() {
        CompanionHudAlerts.Snapshot legacy =
                CompanionHudAlerts.parseStatusJson("{\"mcp_policy_alert\":\"UNPINNED_GIT_OR_LATEST\"}");
        Assertions.assertThat(legacy.mcpPolicyAlert()).isEqualTo(CompanionHudAlerts.ALERT_UNPINNED);
        Assertions.assertThat(legacy.mcpPolicyPackage()).isEqualTo("");
        Assertions.assertThat(legacy.mcpPolicyScope()).isEqualTo("");

        CompanionHudAlerts.Snapshot scoped =
                CompanionHudAlerts.parseStatusJson(
                        "{\"mcp_policy_alert\":\"UNPINNED_GIT_OR_LATEST\","
                                + "\"lsp_heap_alert\":true,"
                                + "\"mcp_policy_package\":\"chrome-devtools-mcp@latest\","
                                + "\"mcp_policy_scope\":\"session\"}");
        Assertions.assertThat(scoped.mcpPolicyPackage()).isEqualTo("chrome-devtools-mcp@latest");
        Assertions.assertThat(scoped.mcpPolicyScope()).isEqualTo("session");
        String json = CompanionHudAlerts.toJson(scoped);
        Assertions.assertThat(json).contains("\"mcp_policy_package\":\"chrome-devtools-mcp@latest\"");
        Assertions.assertThat(json).contains("\"mcp_policy_scope\":\"session\"");
        CompanionHudAlerts.Snapshot rt = CompanionHudAlerts.parseStatusJson(json);
        Assertions.assertThat(rt.mcpPolicyPackage()).isEqualTo("chrome-devtools-mcp@latest");
        Assertions.assertThat(rt.mcpPolicyScope()).isEqualTo("session");

        String body = CompanionHudAlerts.formatMcpUnpinnedInspector(scoped);
        Assertions.assertThat(body).contains("MCP-UNPINNED");
        Assertions.assertThat(body).contains("session");
        Assertions.assertThat(body).contains("chrome-devtools-mcp@latest");
        Assertions.assertThat(body).contains("unreviewed updates");
        Assertions.assertThat(body).contains("Pin an explicit version or commit SHA");

        CompanionHudAlerts.Snapshot hostScoped =
                CompanionHudAlerts.parseStatusJson(
                        "{\"mcp_policy_alert\":\"UNPINNED_GIT_OR_LATEST\","
                                + "\"mcp_policy_package\":\"git+https://ghp_1234567890abcdef@github.com/org/repo.git?token=abc#main\","
                                + "\"mcp_policy_scope\":\"HOST\"}");
        Assertions.assertThat(hostScoped.mcpPolicyScope()).isEqualTo("host");
        Assertions.assertThat(hostScoped.mcpPolicyPackage()).isEqualTo("git+https://github.com/org/repo.git");
        Assertions.assertThat(hostScoped.mcpPolicyPackage()).doesNotContain("ghp_").doesNotContain("token=");
        Assertions.assertThat(CompanionHudAlerts.formatMcpUnpinnedInspector(hostScoped)).contains("outside ChaosTerminal sessions");

        Assertions.assertThat(CompanionHudAlerts.sanitizeMcpPackage("@modelcontextprotocol/server-filesystem@latest"))
                .isEqualTo("@modelcontextprotocol/server-filesystem@latest");
        Assertions.assertThat(CompanionHudAlerts.sanitizeMcpPackage("/home/user/evil@latest")).isEqualTo("");
        Assertions.assertThat(CompanionHudAlerts.sanitizeMcpPackage("./local/pkg@latest")).isEqualTo("");
        Assertions.assertThat(CompanionHudAlerts.sanitizeMcpPackage("dir/pkg@latest")).isEqualTo("");
        Assertions.assertThat(CompanionHudAlerts.sanitizeMcpPackage("--package=foo@latest")).isEqualTo("");
        Assertions.assertThat(CompanionHudAlerts.sanitizeMcpPackage("foo/../bar@latest")).isEqualTo("");
        Assertions.assertThat(CompanionHudAlerts.sanitizeMcpPackage("a".repeat(81) + "@latest")).isEqualTo("");
        Assertions.assertThat(CompanionHudAlerts.normalizeMcpScope("global")).isEqualTo("");

        String key = CompanionHudAlerts.dismissKeyForMcpUnpinned(scoped);
        Assertions.assertThat(key).isEqualTo("MCP-UNPINNED|session|chrome-devtools-mcp@latest");
        Assertions.assertThat(CompanionHudAlerts.scopedDismissKeyForMcpUnpinned("s-1", scoped))
                .isEqualTo("s-1|MCP-UNPINNED|session|chrome-devtools-mcp@latest");
        Assertions.assertThat(CompanionHudAlerts.scopedDismissKeyForMcpUnpinned("s-2", scoped))
                .isEqualTo("s-2|MCP-UNPINNED|session|chrome-devtools-mcp@latest");
        Assertions.assertThat(CompanionHudAlerts.scopedDismissKeyForMcpUnpinned("s-1", hostScoped))
                .isEqualTo(CompanionHudAlerts.scopedDismissKeyForMcpUnpinned("s-2", hostScoped))
                .startsWith("host|MCP-UNPINNED|host|");
        Assertions.assertThat(CompanionHudAlerts.formatMcpUnpinnedDetails(scoped))
                .doesNotStartWith("MCP-UNPINNED")
                .contains("Scope: session (inside ChaosTerminal)")
                .contains("chrome-devtools-mcp@latest")
                .contains("Pin an explicit version or commit SHA");
        CompanionHudAlerts.Snapshot dismissed = CompanionHudAlerts.withoutMcpAlert(scoped);
        Assertions.assertThat(dismissed.mcpPolicyAlert()).isNull();
        Assertions.assertThat(dismissed.mcpPolicyPackage()).isEqualTo("");
        Assertions.assertThat(dismissed.mcpPolicyScope()).isEqualTo("");
        Assertions.assertThat(dismissed.lspHeapAlert()).isTrue();
        Assertions.assertThat(CompanionHudAlerts.formatMcpUnpinnedInspector(dismissed)).isEqualTo("");
        Assertions.assertThat(CompanionHudAlerts.emitsSigwinch()).isFalse();
    }
}
