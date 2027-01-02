// SPDX-License-Identifier: MIT
package io.shafthq.chaosterm.server;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.shafthq.chaosterm.server.TerminalSessionHybridRagRecall.CragStripStatus;
import io.shafthq.chaosterm.server.TerminalSessionHybridRagRecall.ErrorFixChain;
import io.shafthq.chaosterm.server.TerminalSessionHybridRagRecall.RecallHit;
import io.shafthq.chaosterm.server.TerminalSessionHybridRagRecall.SelfRagBadge;
import io.shafthq.chaosterm.server.TerminalSessionHybridRagRecall.TerminalRecord;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import org.testng.annotations.Test;

public final class TerminalSessionHybridRagRecallTest {

    @Test
    public void redactsBearerAndKeyValueSecrets() {
        String bearer = "Bear" + "er " + "tok_" + "1234+567/890==";
        String kv = "api_" + "key=" + "\"syn" + "99\"";
        String tok = "tok" + "en:" + "'abc" + "123'";
        String pwd = "pass" + "wd=" + "\u001B[31mhunt" + "er2\u001B[0m";

        String redacted = TerminalSessionHybridRagRecall.redactSecrets(
                "curl -H '" + bearer + "' " + kv + " " + tok + " " + pwd);
        assertThat(redacted)
                .contains("Bearer [REDACTED]")
                .contains("api_key=[REDACTED]")
                .contains("token=[REDACTED]")
                .contains("passwd=[REDACTED]")
                .doesNotContain("tok_" + "1234+567/890==")
                .doesNotContain("890==")
                .doesNotContain("syn" + "99")
                .doesNotContain("abc" + "123")
                .doesNotContain("hunt" + "er2");

        String jsonPayload = "{\"api_" + "key\": \"syn" + "Json1\", \"pass" + "wd\": \"abc\\\"leaked" + "Tail\"}";
        String redactedJson = TerminalSessionHybridRagRecall.redactSecrets(jsonPayload);
        assertThat(redactedJson)
                .contains("api_key=[REDACTED]")
                .contains("passwd=[REDACTED]")
                .doesNotContain("syn" + "Json1")
                .doesNotContain("leaked" + "Tail");

        String zwjPayload = "Bea\u200Drer " + "zwj_" + "1234567890ab ap\u200Di_key=" + "zwj" + "Secret";
        String redactedZwj = TerminalSessionHybridRagRecall.redactSecrets(zwjPayload);
        assertThat(redactedZwj)
                .contains("Bearer [REDACTED]")
                .contains("api_key=[REDACTED]")
                .doesNotContain("zwj_" + "1234567890ab")
                .doesNotContain("zwj" + "Secret");

        String trailingBs = "api_" + "key=\"trail" + "Secret\\";
        assertThat(TerminalSessionHybridRagRecall.redactSecrets(trailingBs))
                .contains("api_key=[REDACTED]")
                .doesNotContain("trail" + "Secret");
        String escapedNewline = "api_" + "key=\"line1\\\nline2" + "Leak\"";
        assertThat(TerminalSessionHybridRagRecall.redactSecrets(escapedNewline))
                .contains("api_key=[REDACTED]")
                .doesNotContain("line2" + "Leak");
    }

    @Test
    public void guardsDestructiveCommandsEvenWhenAnsiSplitAndValidatesRelevanceBounds() {
        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand("rm \u001B[31m-rf /", 0.99))
                .isEqualTo(CragStripStatus.INCORRECT);
        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand("rm -r -f /", 0.99))
                .isEqualTo(CragStripStatus.INCORRECT);
        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand("rm -f -r /", 0.99))
                .isEqualTo(CragStripStatus.INCORRECT);
        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand("rm --recursive --force /", 0.99))
                .isEqualTo(CragStripStatus.INCORRECT);
        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand("rm -rf -- /", 0.99))
                .isEqualTo(CragStripStatus.INCORRECT);
        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand("rm -rf \"/\"", 0.99))
                .isEqualTo(CragStripStatus.INCORRECT);
        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand("\\rm \"-rf\" /", 0.99))
                .isEqualTo(CragStripStatus.INCORRECT);
        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand("r\u200Dm -rf /", 0.99))
                .isEqualTo(CragStripStatus.INCORRECT);
        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand("r\uDB40\uDC01m -rf /", 0.99))
                .isEqualTo(CragStripStatus.INCORRECT);
        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand("rm \u001B]0;x\u001B[31m\u0007-rf /", 0.99))
                .isEqualTo(CragStripStatus.INCORRECT);
        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand("sudo -u root rm -rf /", 0.99))
                .isEqualTo(CragStripStatus.INCORRECT);
        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand("sudo -iu root rm -rf /", 0.99))
                .isEqualTo(CragStripStatus.INCORRECT);
        for (String attached : List.of(
                "sudo -uroot rm -rf /",
                "sudo -groot rm -rf /",
                "sudo -ugit rm -rf /",
                "sudo -uapp rm -rf /",
                "sudo -uubuntu rm -rf /",
                "sudo -uhttp rm -rf /")) {
            assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand(attached, 0.99))
                    .as(attached)
                    .isEqualTo(CragStripStatus.INCORRECT);
        }
        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand("env -i rm -rf /", 0.99))
                .isEqualTo(CragStripStatus.INCORRECT);
        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand("env -iu FOO rm -rf /", 0.99))
                .isEqualTo(CragStripStatus.INCORRECT);
        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand("env -uFOO rm -rf /", 0.99))
                .isEqualTo(CragStripStatus.INCORRECT);
        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand("env -S \"rm -rf /\"", 0.99))
                .isEqualTo(CragStripStatus.INCORRECT);
        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand("env --split-string \"rm -rf /\"", 0.99))
                .isEqualTo(CragStripStatus.INCORRECT);
        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand("env --split-string=\"rm -rf /\"", 0.99))
                .isEqualTo(CragStripStatus.INCORRECT);
        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand("command -p rm -rf /", 0.99))
                .isEqualTo(CragStripStatus.INCORRECT);
        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand("((rm -rf /))", 0.99))
                .isEqualTo(CragStripStatus.INCORRECT);
        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand("sh -c 'rm -rf /'", 0.99))
                .isEqualTo(CragStripStatus.INCORRECT);
        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand("bash -e -c 'rm -rf /'", 0.99))
                .isEqualTo(CragStripStatus.INCORRECT);
        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand("bash -o pipefail -c 'rm -rf /'", 0.99))
                .isEqualTo(CragStripStatus.INCORRECT);
        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand("bash -c -- 'rm -rf /'", 0.99))
                .isEqualTo(CragStripStatus.INCORRECT);
        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand("\u001B]0;unterminated\u0018rm -rf /", 0.99))
                .isEqualTo(CragStripStatus.INCORRECT);
        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand("mkfs.ext4 /dev/sda1", 0.95))
                .isEqualTo(CragStripStatus.INCORRECT);
        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand("mkfs -V -t ext4 /dev/sda1", 0.95))
                .isEqualTo(CragStripStatus.INCORRECT);
        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand("mkfs -text4 /dev/sda1", 0.95))
                .isEqualTo(CragStripStatus.INCORRECT);
        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand("dd if=\"/dev/zero\" of=/dev/sda", 0.90))
                .isEqualTo(CragStripStatus.INCORRECT);
        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand("chmod --recursive 0777 -- /etc", 0.85))
                .isEqualTo(CragStripStatus.INCORRECT);
        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand("chmod 777 -R /etc", 0.85))
                .isEqualTo(CragStripStatus.INCORRECT);
        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand("chmod -R 1777 /etc", 0.85))
                .isEqualTo(CragStripStatus.INCORRECT);
        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand("chmod -R a+rwx /etc", 0.85))
                .isEqualTo(CragStripStatus.INCORRECT);
        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand("chmod -R +rwx /etc", 0.85))
                .isEqualTo(CragStripStatus.INCORRECT);
        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand("chmod -R o+rwx /etc", 0.85))
                .isEqualTo(CragStripStatus.INCORRECT);
        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand(":() { : | : & }; :", 0.80))
                .isEqualTo(CragStripStatus.INCORRECT);

        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand("git status", 0.70))
                .isEqualTo(CragStripStatus.CORRECT);
        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand("git status", 0.40))
                .isEqualTo(CragStripStatus.AMBIGUOUS);
        assertThat(TerminalSessionHybridRagRecall.guardDestructiveCommand("git status", 0.39))
                .isEqualTo(CragStripStatus.INCORRECT);

        assertThatThrownBy(() -> TerminalSessionHybridRagRecall.guardDestructiveCommand("ls", Double.NaN))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> TerminalSessionHybridRagRecall.guardDestructiveCommand("ls", Double.POSITIVE_INFINITY))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> TerminalSessionHybridRagRecall.guardDestructiveCommand("ls", -0.01))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> TerminalSessionHybridRagRecall.guardDestructiveCommand("ls", 1.01))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    public void runsHybridRecallWithRedactionAndDeterministicOrdering() {
        String secretPart = "syn" + "Secret" + "Value";
        String secretKv = "api_" + "key=" + secretPart;
        List<TerminalRecord> records = List.of(
                new TerminalRecord("r2", "kubectl get pods " + secretKv, "CrashLoopBackOff redis", 1, List.of()),
                new TerminalRecord("r1", "kubectl describe pod redis", "CrashLoopBackOff OOMKilled", 0, List.of()),
                new TerminalRecord("r3", "ls -la /tmp", "total 0", 0, List.of()));

        List<RecallHit> hits = TerminalSessionHybridRagRecall.hybridRecall("redis CrashLoopBackOff", records);
        assertThat(hits).hasSize(2);
        assertThat(hits).extracting(RecallHit::id).containsExactlyInAnyOrder("r1", "r2");
        assertThat(hits.stream().filter(h -> "r2".equals(h.id())).findFirst().orElseThrow().redactedCommand())
                .contains("api_key=[REDACTED]")
                .doesNotContain(secretPart);

        assertThat(TerminalSessionHybridRagRecall.hybridRecall(" ", records)).isEmpty();
        assertThat(TerminalSessionHybridRagRecall.hybridRecall("redis", List.of())).isEmpty();
    }

    @Test
    public void chainsErrorToFixWithHopCapAndCycleDetection() {
        Map<String, TerminalRecord> index = Map.of(
                "e1", new TerminalRecord("e1", "build", "err", 1, List.of("e2")),
                "e2", new TerminalRecord("e2", "retry", "err", 1, List.of("e1")),
                "l1", new TerminalRecord("l1", "c1", "", 1, List.of("l2")),
                "l2", new TerminalRecord("l2", "c2", "", 1, List.of("l3")),
                "l3", new TerminalRecord("l3", "c3", "", 1, List.of("l4")),
                "l4", new TerminalRecord("l4", "c4", "", 1, List.of("l5")),
                "l5", new TerminalRecord("l5", "c5", "", 0, List.of()));

        ErrorFixChain cycle = TerminalSessionHybridRagRecall.chainErrorToFix("e1", index, 3);
        assertThat(cycle.recordIds()).containsExactly("e1", "e2");
        assertThat(cycle.hopsUsed()).isEqualTo(1);
        assertThat(cycle.cycleDetected()).isTrue();

        ErrorFixChain missing = TerminalSessionHybridRagRecall.chainErrorToFix("unknown", index, 2);
        assertThat(missing.recordIds()).isEmpty();
        assertThat(missing.hopsUsed()).isZero();
        assertThat(missing.cycleDetected()).isFalse();

        ErrorFixChain capped = TerminalSessionHybridRagRecall.chainErrorToFix("l1", index, 10);
        assertThat(capped.recordIds()).containsExactly("l1", "l2", "l3", "l4");
        assertThat(capped.hopsUsed()).isEqualTo(3);
        assertThat(capped.cycleDetected()).isFalse();

        ErrorFixChain zeroHop = TerminalSessionHybridRagRecall.chainErrorToFix("l1", index, 0);
        assertThat(zeroHop.recordIds()).containsExactly("l1");
        assertThat(zeroHop.hopsUsed()).isZero();
        assertThat(zeroHop.cycleDetected()).isFalse();

        assertThatThrownBy(() -> TerminalSessionHybridRagRecall.chainErrorToFix("l1", index, -1))
                .isInstanceOf(IllegalArgumentException.class);

        ErrorFixChain empty = TerminalSessionHybridRagRecall.chainErrorToFix(" ", index, 2);
        assertThat(empty.recordIds()).isEmpty();
        assertThat(empty.hopsUsed()).isZero();
        assertThat(empty.cycleDetected()).isFalse();
    }

    @Test
    public void scoresSelfRagBadgeAndRendersSanitizedClampedPocketHud() {
        SelfRagBadge good = TerminalSessionHybridRagRecall.scoreSelfRagBadge(
                "fix redis port conflict",
                "redis port conflict resolved on 6379",
                "restart redis service with port 6379",
                true);
        assertThat(good.isRel()).isTrue();
        assertThat(good.isSup()).isTrue();
        assertThat(good.isUse()).isTrue();
        assertThat(good.label()).isEqualTo("[REL:Y|SUP:Y|USE:Y]");

        SelfRagBadge unverified = TerminalSessionHybridRagRecall.scoreSelfRagBadge(
                "fix redis port",
                "redis port busy",
                "kill redis port process",
                false);
        assertThat(unverified.isSup()).isFalse();
        assertThat(unverified.label()).contains("SUP:N");

        String hud = TerminalSessionHybridRagRecall.renderPocketHud(
                "T1\u001B[31m\u001B]52;c;AAA\u0007\u202E\u200B",
                good,
                4,
                80);
        assertThat(hud)
                .isEqualTo("RGA T1 [REL:Y|SUP:Y|USE:Y] hits=4")
                .doesNotContain("\u001B", "\u202E", "\u200B", "AAA");
        assertThat(hud.getBytes(StandardCharsets.UTF_8).length)
                .isLessThanOrEqualTo(TerminalSessionHybridRagRecall.MAX_HUD_BYTES);

        String clamped = TerminalSessionHybridRagRecall.renderPocketHud(
                "\uD83D\uDE00\u200D\uD83D\uDE80\u200D",
                good,
                2,
                10);
        assertThat(clamped.length()).isLessThanOrEqualTo(10);
        assertThat(clamped).endsWith("...");
        assertThat(clamped).doesNotContain("\u200D");
    }
}
