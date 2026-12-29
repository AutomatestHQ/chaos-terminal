#!/usr/bin/env python3
"""
test_provisioning_parity.py — Automated Cryptographic Parity & mTLS Integration Test Suite.

Verifies:
  1. MAC normalization, Android 02:00:00:00:00:00 placeholder rejection, LAA/mobile vendor OUI classification,
     and Linux `/proc/net/arp` + `ip neigh show` neighbor parsing.
  2. Strict zero-raw-PII guarantee in `chaos_phone_fingerprint.py` output bundle.
  3. 100% byte-for-byte parity between Python `pbkdf2_hmac('sha256', ..., 210_000)` and
     Java `SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")` across all 4 lock hashes.
  4. End-to-end pipeline `chaos_phone_fingerprint.py` -> `provision_and_lock.py --skip-build`.
  5. 100% byte-for-byte parity between Python/OpenSSL SPKI SHA-256 extraction and Java
     `MessageDigest.getInstance("SHA-256").digest(cert.getPublicKey().getEncoded())`.
  6. Live loopback TLSv1.3 mutual-authenticated socket handshake using the generated
     ECDSA P-256 PKCS#12 keystores + SPKI pinning, plus deterministic rejection of an
     unpinned rogue ECDSA P-256 client certificate.
  7. Exact parity between APK signing keystore SHA-1 / SHA-256 fingerprints and `keytool -list -v`.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

SCRIPTS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS_DIR))

import provision_and_lock as pal  # noqa: E402
import chaos_phone_fingerprint as rpf  # noqa: E402


JAVA_PARITY_AND_MTLS_HARNESS = r"""
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.FileInputStream;
import java.net.InetAddress;
import java.net.Socket;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.Properties;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLHandshakeException;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509ExtendedTrustManager;

public class JavaCryptoAndMtlsVerifier {

    static byte[] hexToBytes(String hex) {
        if (hex.length() % 2 != 0) throw new IllegalArgumentException("Odd hex length");
        byte[] out = new byte[hex.length() / 2];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) Integer.parseInt(hex.substring(i * 2, i * 2 + 2), 16);
        }
        return out;
    }

    static String bytesToHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) sb.append(String.format("%02x", b & 0xff));
        return sb.toString();
    }

    static String pbkdf2Hex(String saltHex, String payload, int iterations) throws Exception {
        PBEKeySpec spec = new PBEKeySpec(payload.toCharArray(), hexToBytes(saltHex), iterations, 256);
        try {
            SecretKeyFactory skf = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
            return bytesToHex(skf.generateSecret(spec).getEncoded());
        } finally {
            spec.clearPassword();
        }
    }

    static final class LeafSpkiPinningTrustManager extends X509ExtendedTrustManager {
        private final byte[] expectedSpkiSha256;

        LeafSpkiPinningTrustManager(String expectedSpkiHex) {
            this.expectedSpkiSha256 = hexToBytes(expectedSpkiHex);
        }

        private void verifyChain(X509Certificate[] chain) throws CertificateException {
            if (chain == null || chain.length != 1) {
                throw new CertificateException("Expected exact 1-certificate ephemeral-CA-free leaf chain");
            }
            X509Certificate leaf = chain[0];
            leaf.checkValidity();
            if (leaf.getBasicConstraints() != -1) {
                throw new CertificateException("Rejected certificate with CA BasicConstraints != -1");
            }
            try {
                byte[] actualDigest = MessageDigest.getInstance("SHA-256")
                        .digest(leaf.getPublicKey().getEncoded());
                if (!MessageDigest.isEqual(actualDigest, expectedSpkiSha256)) {
                    throw new CertificateException("SPKI SHA-256 pin mismatch!");
                }
            } catch (CertificateException ce) {
                throw ce;
            } catch (Exception e) {
                throw new CertificateException("SPKI hash computation error", e);
            }
        }

        @Override public void checkClientTrusted(X509Certificate[] c, String a) throws CertificateException { verifyChain(c); }
        @Override public void checkServerTrusted(X509Certificate[] c, String a) throws CertificateException { verifyChain(c); }
        @Override public void checkClientTrusted(X509Certificate[] c, String a, Socket s) throws CertificateException { verifyChain(c); }
        @Override public void checkServerTrusted(X509Certificate[] c, String a, Socket s) throws CertificateException { verifyChain(c); }
        @Override public void checkClientTrusted(X509Certificate[] c, String a, SSLEngine e) throws CertificateException { verifyChain(c); }
        @Override public void checkServerTrusted(X509Certificate[] c, String a, SSLEngine e) throws CertificateException { verifyChain(c); }
        @Override public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
    }

    static SSLContext buildMtlsContext(KeyStore identityKs, char[] password, String expectedPeerSpkiHex) throws Exception {
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(identityKs, password);
        SSLContext ctx = SSLContext.getInstance("TLSv1.3");
        ctx.init(kmf.getKeyManagers(), new TrustManager[]{new LeafSpkiPinningTrustManager(expectedPeerSpkiHex)}, new SecureRandom());
        return ctx;
    }

    public static void main(String[] args) throws Exception {
        String serverPropsPath = args[0];
        String serverP12Path = args[1];
        String androidPropsPath = args[2];
        String clientP12Path = args[3];
        String rogueP12Path = args[4];
        String roguePass = args[5];
        String rawHostPayload = args[6];
        String rawPhoneMac = args[7];
        String rawPhoneSeal = args[8];
        String rawOidcPayload = args[9];

        Properties sProps = new Properties();
        try (FileInputStream fis = new FileInputStream(serverPropsPath)) { sProps.load(fis); }
        Properties cProps = new Properties();
        try (FileInputStream fis = new FileInputStream(androidPropsPath)) { cProps.load(fis); }

        String salt = sProps.getProperty("INSTALLATION_SALT_HEX");
        int iters = Integer.parseInt(sProps.getProperty("PBKDF2_ITERATIONS"));

        String jHostHash = pbkdf2Hex(salt, rawHostPayload, iters);
        String jMacHash = pbkdf2Hex(salt, rawPhoneMac, iters);
        String jDevHash = pbkdf2Hex(salt, rawPhoneSeal, iters);
        String jGidHash = pbkdf2Hex(salt, rawOidcPayload, iters);

        if (!MessageDigest.isEqual(hexToBytes(jHostHash), hexToBytes(sProps.getProperty("CHAOS_HARDWARE_LOCK_HASH"))))
            throw new AssertionError("CHAOS_HARDWARE_LOCK_HASH mismatch");
        if (!MessageDigest.isEqual(hexToBytes(jMacHash), hexToBytes(sProps.getProperty("ALLOWED_PHONE_MAC_HASH"))))
            throw new AssertionError("ALLOWED_PHONE_MAC_HASH mismatch");
        if (!MessageDigest.isEqual(hexToBytes(jDevHash), hexToBytes(sProps.getProperty("ALLOWED_PHONE_DEVICE_HASH"))))
            throw new AssertionError("ALLOWED_PHONE_DEVICE_HASH mismatch");
        if (!MessageDigest.isEqual(hexToBytes(jGidHash), hexToBytes(sProps.getProperty("ALLOWED_OIDC_IDENTITY_HASH"))))
            throw new AssertionError("ALLOWED_OIDC_IDENTITY_HASH mismatch");

        char[] sPass = sProps.getProperty("SERVER_KEYSTORE_PASSWORD").toCharArray();
        KeyStore serverKs = KeyStore.getInstance("PKCS12");
        try (FileInputStream fis = new FileInputStream(serverP12Path)) { serverKs.load(fis, sPass); }
        Certificate sCert = serverKs.getCertificate(sProps.getProperty("SERVER_KEY_ALIAS"));
        String javaServerSpki = bytesToHex(MessageDigest.getInstance("SHA-256").digest(sCert.getPublicKey().getEncoded()));

        char[] cPass = cProps.getProperty("CLIENT_KEYSTORE_PASSWORD").toCharArray();
        KeyStore clientKs = KeyStore.getInstance("PKCS12");
        try (FileInputStream fis = new FileInputStream(clientP12Path)) { clientKs.load(fis, cPass); }
        Certificate cCert = clientKs.getCertificate(cProps.getProperty("CLIENT_KEY_ALIAS"));
        String javaClientSpki = bytesToHex(MessageDigest.getInstance("SHA-256").digest(cCert.getPublicKey().getEncoded()));

        if (!javaServerSpki.equals(sProps.getProperty("SERVER_SPKI_SHA256_HEX"))
                || !javaServerSpki.equals(cProps.getProperty("SERVER_SPKI_SHA256_HEX"))) {
            throw new AssertionError("SERVER_SPKI_SHA256_HEX mismatch: " + javaServerSpki);
        }
        if (!javaClientSpki.equals(sProps.getProperty("CLIENT_SPKI_SHA256_HEX"))
                || !javaClientSpki.equals(cProps.getProperty("CLIENT_SPKI_SHA256_HEX"))) {
            throw new AssertionError("CLIENT_SPKI_SHA256_HEX mismatch: " + javaClientSpki);
        }

        SSLContext serverCtx = buildMtlsContext(serverKs, sPass, javaClientSpki);
        SSLContext validClientCtx = buildMtlsContext(clientKs, cPass, javaServerSpki);

        KeyStore rogueKs = KeyStore.getInstance("PKCS12");
        try (FileInputStream fis = new FileInputStream(rogueP12Path)) { rogueKs.load(fis, roguePass.toCharArray()); }
        SSLContext rogueClientCtx = buildMtlsContext(rogueKs, roguePass.toCharArray(), javaServerSpki);

        try (SSLServerSocket serverSock = (SSLServerSocket) serverCtx.getServerSocketFactory()
                .createServerSocket(0, 4, InetAddress.getLoopbackAddress())) {
            serverSock.setEnabledProtocols(new String[]{"TLSv1.3"});
            serverSock.setNeedClientAuth(true);
            int port = serverSock.getLocalPort();

            AtomicReference<Throwable> serverErr = new AtomicReference<>();
            CountDownLatch readyLatch = new CountDownLatch(1);

            Thread serverThread = new Thread(() -> {
                readyLatch.countDown();
                try (SSLSocket accepted = (SSLSocket) serverSock.accept()) {
                    DataInputStream in = new DataInputStream(accepted.getInputStream());
                    DataOutputStream out = new DataOutputStream(accepted.getOutputStream());
                    String ping = in.readUTF();
                    if (!"QUANTUM_PING".equals(ping)) {
                        throw new AssertionError("Unexpected payload: " + ping);
                    }
                    out.writeUTF("QUANTUM_PONG_TLS13");
                    out.flush();
                } catch (Throwable t) {
                    serverErr.set(t);
                    return;
                }

                try (SSLSocket rogueAccepted = (SSLSocket) serverSock.accept()) {
                    rogueAccepted.startHandshake();
                    rogueAccepted.getInputStream().read();
                    serverErr.set(new AssertionError("Rogue unpinned client should have failed mTLS handshake!"));
                } catch (SSLHandshakeException expected) {
                    // Expected
                } catch (Throwable ignored) {
                }
            });
            serverThread.start();
            readyLatch.await(5, TimeUnit.SECONDS);

            try (SSLSocket clientSock = (SSLSocket) validClientCtx.getSocketFactory()
                    .createSocket(InetAddress.getLoopbackAddress(), port)) {
                clientSock.setEnabledProtocols(new String[]{"TLSv1.3"});
                clientSock.startHandshake();
                DataOutputStream out = new DataOutputStream(clientSock.getOutputStream());
                DataInputStream in = new DataInputStream(clientSock.getInputStream());
                out.writeUTF("QUANTUM_PING");
                out.flush();
                String reply = in.readUTF();
                if (!"QUANTUM_PONG_TLS13".equals(reply)) {
                    throw new AssertionError("Unexpected server reply: " + reply);
                }
            }

            boolean rogueRejected = false;
            try (SSLSocket rogueSock = (SSLSocket) rogueClientCtx.getSocketFactory()
                    .createSocket(InetAddress.getLoopbackAddress(), port)) {
                rogueSock.setEnabledProtocols(new String[]{"TLSv1.3"});
                rogueSock.startHandshake();
                rogueSock.getOutputStream().write(1);
                rogueSock.getInputStream().read();
            } catch (Exception expected) {
                rogueRejected = true;
            }

            serverThread.join(5000);
            if (serverErr.get() != null) {
                throw new RuntimeException("Server thread error", serverErr.get());
            }
            if (!rogueRejected) {
                throw new AssertionError("Rogue client was not rejected!");
            }
        }

        System.out.println("JAVA_PBKDF2_AND_MTLS13_SPKI_PARITY_OK");
    }
}
"""


class ProvisioningParityTests(unittest.TestCase):
    def test_mac_normalization_and_arp_neighbor_discovery(self) -> None:
        self.assertEqual(rpf.normalize_mac("24-FC-E5-0A-1B-2C"), "24:fc:e5:0a:1b:2c")
        self.assertEqual(rpf.normalize_mac("24fc.e50a.1b2c"), "24:fc:e5:0a:1b:2c")

        with self.assertRaisesRegex(ValueError, "02:00:00:00:00:00"):
            rpf.normalize_mac("02:00:00:00:00:00")

        for bad_mac in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff", "01:00:5e:00:00:fb"):
            with self.assertRaises(ValueError):
                rpf.normalize_mac(bad_mac)

        self.assertFalse(rpf.is_locally_administered_mac("24:fc:e5:11:22:33"))
        hint_mobile, score_mobile = rpf.classify_neighbor_mac("24:fc:e5:11:22:33")
        self.assertIn("Mobile Vendor OUI", hint_mobile)
        self.assertEqual(score_mobile, 100)

        self.assertTrue(rpf.is_locally_administered_mac("da:a1:19:44:55:66"))
        hint_laa, score_laa = rpf.classify_neighbor_mac("da:a1:19:44:55:66")
        self.assertIn("Randomized", hint_laa)
        self.assertEqual(score_laa, 80)

        sample_proc_arp = (
            "IP address       HW type     Flags       HW address            Mask     Device\n"
            "192.168.1.1      0x1         0x2         00:11:22:33:44:55     *        wlp4s0\n"
            "192.168.1.99     0x1         0x0         00:00:00:00:00:00     *        wlp4s0\n"
            "192.168.1.55     0x1         0x2         24:fc:e5:aa:bb:cc     *        wlp4s0\n"
        )
        sample_ip_neigh = (
            "192.168.1.55 dev wlp4s0 lladdr 24:fc:e5:aa:bb:cc REACHABLE\n"
            "192.168.1.77 dev wlp4s0 lladdr da:11:22:33:44:55 STALE\n"
            "192.168.1.105 dev wlp4s0 FAILED\n"
        )
        merged = rpf.parse_linux_arp_and_neigh(
            host_iface="wlp4s0",
            proc_arp_text=sample_proc_arp,
            ip_neigh_text=sample_ip_neigh,
        )
        self.assertEqual(merged["192.168.1.55"], ("24:fc:e5:aa:bb:cc", "wlp4s0", "REACHABLE"))
        self.assertEqual(merged["192.168.1.77"], ("da:11:22:33:44:55", "wlp4s0", "STALE"))
        self.assertNotIn("192.168.1.99", merged)
        self.assertNotIn("192.168.1.105", merged)

    def test_end_to_end_cli_redaction_java_parity_and_mtls13_handshake(self) -> None:
        javac_bin = shutil.which("javac")
        java_bin = shutil.which("java")
        keytool_bin = shutil.which("keytool")
        self.assertIsNotNone(javac_bin, "javac must be available for Java parity verification")
        self.assertIsNotNone(java_bin, "java must be available for Java parity verification")
        self.assertIsNotNone(keytool_bin, "keytool must be available for PKCS#12 fingerprint verification")

        raw_host_mac = "a8:5e:45:aa:bb:cc"
        raw_machine_id = "9f8e7d6c5b4a39281706f5e4d3c2b1a0"
        raw_product_name = "Workstation Pro 14 WS403"
        raw_board_name = "WS403"
        raw_phone_mac = "24:fc:e5:77:88:99"
        raw_phone_seal = "android-strongbox-seal-99887766"
        raw_oidc_sub = "100000000000000000000"
        raw_oidc_email = "Owner@example.com"
        oauth_client_id = "987654321098-abcdef1234567890.apps.exampleoidc.com"

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            bundle_file = tmp / "lock-bundle.json"

            fp_proc = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPTS_DIR / "chaos_phone_fingerprint.py"),
                    "--host-iface",
                    "wlp4s0",
                    "--host-ip",
                    "192.168.1.42",
                    "--host-mac",
                    raw_host_mac.upper(),
                    "--machine-id",
                    raw_machine_id.upper(),
                    "--product-name",
                    raw_product_name,
                    "--board-name",
                    raw_board_name,
                    "--phone-mac",
                    raw_phone_mac.upper().replace(":", "-"),
                    "--phone-seal",
                    raw_phone_seal,
                    "--oidc-sub",
                    raw_oidc_sub,
                    "--oidc-email",
                    raw_oidc_email,
                    "--oauth-client-id",
                    oauth_client_id,
                    "--json-out",
                    str(bundle_file),
                    "--non-interactive",
                ],
                capture_output=True,
                text=True,
                check=True,
            )

            stdout_bundle = fp_proc.stdout
            self.assertEqual(rpf.BUNDLE_BEGIN_MARKER, "=== CHAOSTERMINAL LOCK BUNDLE ===")
            self.assertIn(rpf.BUNDLE_BEGIN_MARKER, stdout_bundle)
            self.assertIn(rpf.BUNDLE_END_MARKER, stdout_bundle)
            legacy_wrapped = stdout_bundle.replace(
                rpf.BUNDLE_BEGIN_MARKER, "=== CHAOS-LEGACY-TERM LOCK BUNDLE ==="
            ).replace(
                rpf.BUNDLE_END_MARKER, "=== END CHAOS-LEGACY-TERM LOCK BUNDLE ==="
            )
            self.assertEqual(
                pal.parse_lock_bundle_text(legacy_wrapped)["INSTALLATION_SALT_HEX"],
                pal.parse_lock_bundle_text(stdout_bundle)["INSTALLATION_SALT_HEX"],
            )

            forbidden_raw_secrets = [
                raw_host_mac,
                raw_host_mac.upper(),
                raw_machine_id,
                raw_machine_id.upper(),
                raw_phone_mac,
                raw_phone_mac.upper(),
                raw_phone_seal,
                raw_oidc_sub,
                raw_oidc_email,
                raw_oidc_email.lower(),
            ]
            file_bundle_text = bundle_file.read_text(encoding="utf-8")
            for secret in forbidden_raw_secrets:
                self.assertNotIn(secret, stdout_bundle, f"Raw secret {secret!r} leaked to stdout!")
                self.assertNotIn(secret, file_bundle_text, f"Raw secret {secret!r} leaked to bundle file!")

            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(os.stat(bundle_file).st_mode), 0o600)

            fake_repo = tmp / "chaos-terminal"
            fake_home = tmp / "user-home"
            fake_xdg = tmp / "xdg-cfg"
            prov_env = {**os.environ, "HOME": str(fake_home), "XDG_CONFIG_HOME": str(fake_xdg)}
            prov_proc = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPTS_DIR / "provision_and_lock.py"),
                    "--bundle",
                    "-",
                    "--project-root",
                    str(fake_repo),
                    "--skip-build",
                ],
                input=stdout_bundle,
                env=prov_env,
                capture_output=True,
                text=True,
                check=True,
            )

            prov_out = prov_proc.stdout
            self.assertIn("OIDC PROVIDER CONSOLE -> CREATE ANDROID OAUTH CLIENT ID", prov_out)
            self.assertIn("io.shafthq.chaosterm.android", prov_out)

            server_props_path = fake_repo / "chaos-server" / "src" / "main" / "resources" / "chaosterm-lock.properties"
            server_p12_path = fake_repo / "chaos-server" / "src" / "main" / "resources" / "certs" / "chaos-server-mtls.p12"
            android_props_path = fake_repo / "android-app" / "src" / "main" / "assets" / "chaosterm-lock.properties"
            client_p12_path = fake_repo / "android-app" / "src" / "main" / "assets" / "certs" / "android-client-mtls.p12"

            for artifact in (server_props_path, server_p12_path, android_props_path, client_p12_path):
                self.assertTrue(artifact.is_file(), f"Missing provisioned artifact: {artifact}")
                if os.name != "nt":
                    self.assertEqual(stat.S_IMODE(os.stat(artifact).st_mode), 0o600)

            # Verify Android 10/11 (API 29-30) compatibility: android-client-mtls.p12 must not use PBES2 (OID 1.2.840.113549.1.5.13)
            pbes2_oid_der = bytes.fromhex("06092a864886f70d01050d")
            self.assertNotIn(
                pbes2_oid_der,
                client_p12_path.read_bytes(),
                "android-client-mtls.p12 must use legacy PKCS#12 PBE algorithms for Android 10/11 compatibility",
            )

            s_text = server_props_path.read_text(encoding="utf-8")
            a_text = android_props_path.read_text(encoding="utf-8")
            self.assertIn("SERVER_KEYSTORE_PASSWORD=", s_text)
            self.assertNotIn("CLIENT_KEYSTORE_PASSWORD=", s_text)
            self.assertIn("CLIENT_KEYSTORE_PASSWORD=", a_text)
            self.assertNotIn("SERVER_KEYSTORE_PASSWORD=", a_text)

            canonical_secrets = fake_xdg / "chaos-terminal" / ".chaosterm-secrets"
            apk_meta = json.loads((canonical_secrets / "android-release-signing.json").read_text(encoding="utf-8"))
            apk_p12 = canonical_secrets / "android-release-signing.p12"
            self.assertFalse((fake_repo / ".chaosterm-secrets").exists())
            kt_list = subprocess.run(
                [
                    keytool_bin,
                    "-list",
                    "-v",
                    "-keystore",
                    str(apk_p12),
                    "-storetype",
                    "PKCS12",
                    "-storepass:env",
                    "KT_VERIFY_PASS",
                    "-alias",
                    pal.APK_SIGNING_ALIAS,
                ],
                env={**os.environ, "KT_VERIFY_PASS": apk_meta["keystore_password"]},
                capture_output=True,
                text=True,
                check=True,
            )
            sha1_match = re.search(r"SHA1:\s+([0-9A-F:]{59})", kt_list.stdout)
            sha256_match = re.search(r"SHA256:\s+([0-9A-F:]{95})", kt_list.stdout)
            self.assertIsNotNone(sha1_match)
            self.assertIsNotNone(sha256_match)
            self.assertIn(sha1_match.group(1), prov_out)
            self.assertIn(sha256_match.group(1), prov_out)

            rogue_leaf = pal.generate_ecdsa_p256_leaf_p12(
                output_p12=tmp / "rogue-client.p12",
                alias="rogue-client",
                common_name="rogue-attacker-phone",
                ext_key_usage="clientAuth",
            )

            java_src = tmp / "JavaCryptoAndMtlsVerifier.java"
            java_src.write_text(JAVA_PARITY_AND_MTLS_HARNESS, encoding="utf-8")
            subprocess.run([javac_bin, str(java_src)], check=True)

            java_verify = subprocess.run(
                [
                    java_bin,
                    "-cp",
                    str(tmp),
                    "JavaCryptoAndMtlsVerifier",
                    str(server_props_path),
                    str(server_p12_path),
                    str(android_props_path),
                    str(client_p12_path),
                    str(rogue_leaf.keystore_path),
                    rogue_leaf.keystore_password,
                    f"{raw_host_mac}|{raw_machine_id}|{raw_product_name}",
                    raw_phone_mac,
                    raw_phone_seal,
                    f"{raw_oidc_sub}|{raw_oidc_email.lower()}",
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertIn("JAVA_PBKDF2_AND_MTLS13_SPKI_PARITY_OK", java_verify.stdout)

    def test_custom_600k_pbkdf2_config_only_and_tracked_manifest_immutability(self) -> None:
        repo_root = SCRIPTS_DIR.parent
        tracked_manifest = repo_root / "android-app" / "src" / "main" / "AndroidManifest.xml"
        manifest_before = tracked_manifest.read_bytes()

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            bundle_file = tmp / "bundle-600k.json"
            ext_cfg_dir = tmp / "xdg-config"

            subprocess.run(
                [
                    sys.executable,
                    str(SCRIPTS_DIR / "chaos_phone_fingerprint.py"),
                    "--host-iface",
                    "enp2s0",
                    "--host-ip",
                    "10.20.30.40",
                    "--host-mac",
                    "A8:5E:45:11:22:33",
                    "--machine-id",
                    "0123456789abcdef0123456789abcdef",
                    "--product-name",
                    "Workstation Dev 15",
                    "--board-name",
                    "WD15",
                    "--phone-mac",
                    "24:FC:E5:44:55:66",
                    "--phone-seal",
                    "seal-600k-test-token",
                    "--test-placeholder-identity",
                    "--pbkdf2-iterations",
                    "600000",
                    "--json-out",
                    str(bundle_file),
                    "--non-interactive",
                ],
                capture_output=True,
                text=True,
                check=True,
            )

            bundle_data = json.loads(bundle_file.read_text(encoding="utf-8"))
            self.assertEqual(bundle_data["PBKDF2_ITERATIONS"], 600000)

            subprocess.run(
                [
                    sys.executable,
                    str(SCRIPTS_DIR / "provision_and_lock.py"),
                    "--bundle",
                    str(bundle_file),
                    "--project-root",
                    str(tmp / "clean-worktree"),
                    "--config-only",
                    "--config-dir",
                    str(ext_cfg_dir),
                    "--skip-build",
                ],
                capture_output=True,
                text=True,
                check=True,
            )

            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(os.stat(ext_cfg_dir).st_mode), 0o700)
            ext_props = ext_cfg_dir / "chaosterm-lock.properties"
            ext_p12 = ext_cfg_dir / "certs" / "chaos-server-mtls.p12"
            self.assertTrue(ext_props.is_file())
            self.assertTrue(ext_p12.is_file())
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(os.stat(ext_props).st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(os.stat(ext_p12).st_mode), 0o600)
            props_text = ext_props.read_text(encoding="utf-8")
            self.assertIn("PBKDF2_ITERATIONS=600000", props_text)
            self.assertIn("CHAOS_NIC_INTERFACE=enp2s0", props_text)
            self.assertIn("SERVER_KEYSTORE_PATH=", props_text)
            self.assertFalse((tmp / "clean-worktree" / "chaos-server").exists())

        self.assertEqual(tracked_manifest.read_bytes(), manifest_before)

    def test_v43_jdk_preflight_canonical_secrets_migration_and_backup_gate(self) -> None:
        from unittest import mock

        self.assertEqual(pal.parse_java_major_version("javac 1.8.0_412"), 8)
        self.assertEqual(pal.parse_java_major_version("openjdk version \"17.0.12\""), 17)
        self.assertEqual(pal.parse_java_major_version("javac 21.0.5"), 21)
        self.assertEqual(pal.parse_java_major_version("javac 25.0.5.1"), 25)
        self.assertEqual(
            pal.parse_java_major_version("Picked up JAVA_TOOL_OPTIONS: -Xmx24g\njavac 21.0.5"),
            21,
        )
        self.assertEqual(
            pal.parse_java_major_version(
                'NOTE: Picked up JDK_JAVA_OPTIONS: -Xmx2g\r\nopenjdk version "21.0.5" 2024-10-15\r'
            ),
            21,
        )
        self.assertEqual(
            pal.parse_java_major_version(
                'Picked up _JAVA_OPTIONS: -Xmx2g\r\njava version "1.8.0_402"\r'
            ),
            8,
        )
        self.assertEqual(
            pal.parse_java_major_version(
                "OpenJDK 64-Bit Server VM warning: Sharing is only supported for boot loader classes\n"
                "openjdk 11.0.22 2024-01-16"
            ),
            11,
        )
        self.assertEqual(pal.parse_java_major_version("17"), 17)
        self.assertEqual(pal.parse_java_major_version("21.0.5+11-LTS"), 21)
        self.assertEqual(pal.parse_java_major_version("21+35"), 21)
        self.assertEqual(pal.parse_java_major_version("17-ea+1"), 17)
        self.assertEqual(pal.parse_java_major_version("javac 21+35"), 21)
        self.assertEqual(pal.parse_java_major_version("javac 21-rc1"), 21)
        self.assertEqual(pal.parse_java_major_version('openjdk version "17.0.12-beta2"'), 17)
        self.assertEqual(pal.parse_java_major_version('openjdk version "1.8.0_412-b08"'), 8)
        self.assertEqual(pal.parse_java_major_version("javac 17.0.12-rc.1"), 17)
        self.assertEqual(pal.parse_java_major_version("javac 17.0.12-ea+1"), 17)
        self.assertEqual(pal.parse_java_major_version("1.8.0_412"), 8)
        self.assertEqual(pal.parse_java_major_version("javac 21.0.5 warning: trailing note"), 21)
        self.assertEqual(pal.parse_java_major_version("javac 21.0.5 (error: ignored note)"), 21)
        self.assertEqual(
            pal.parse_java_major_version("Java HotSpot(TM) 64-Bit Server VM warning: info\njava version \"21.0.5\""),
            21,
        )
        self.assertEqual(pal.parse_java_major_version('openjdk version "21.0.5" warning: tail'), 21)
        for bad_ver in (
            "",
            "   \r\n  ",
            "Picked up JAVA_TOOL_OPTIONS: -Xmx24g",
            "NOTE: Picked up JDK_JAVA_OPTIONS: -Xmx24g\nError: Could not find or load main class",
            "Picked up _JAVA_OPTIONS: -Xmx24g\nOpenJDK 64-Bit Server VM warning: Oops",
            "javac 17abc",
            "javac 21. Something failed",
            "javac 21+invalid",
            "javac 21_bad",
            "openjdk 21. Something failed",
            'java version "21',
            'java version 21"',
            "21.0+invalid",
            "21.0_bad",
            "21.0._foo",
            "21.0.5+invalid",
            "21.0-garbage",
            "2026-12-26",
            "21. Something failed",
            "unknown version output",
        ):
            with self.assertRaises(ValueError, msg=repr(bad_ver)):
                pal.parse_java_major_version(bad_ver)

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            bad_jh = tmp / "jre-only"
            (bad_jh / "bin").mkdir(parents=True)
            with mock.patch.dict(os.environ, {"JAVA_HOME": str(bad_jh)}, clear=False):
                with self.assertRaisesRegex(RuntimeError, "fix-next"):
                    pal.validate_jdk_preflight(require_javac=True)

            # Banner-emitting JDK 11 fails preflight; banner-emitting JDK 21 passes
            if os.name != "nt":
                for tag, javac_out, java_out, should_pass in (
                    (
                        "jto11",
                        "Picked up JAVA_TOOL_OPTIONS: -Xmx24g\njavac 11.0.22",
                        'Picked up JAVA_TOOL_OPTIONS: -Xmx24g\nopenjdk version "11.0.22" 2024-01-16',
                        False,
                    ),
                    (
                        "jto21",
                        "Picked up JAVA_TOOL_OPTIONS: -Xmx2g\r\njavac 21.0.5\r",
                        'NOTE: Picked up JDK_JAVA_OPTIONS: -Xmx2g\r\nopenjdk version "21.0.5" 2024-10-15\r',
                        True,
                    ),
                ):
                    stub_jh = tmp / f"stub-{tag}"
                    (stub_jh / "bin").mkdir(parents=True)
                    for tool_name, ver_out in (
                        ("javac", javac_out),
                        ("java", java_out),
                        ("keytool", "keytool 21"),
                    ):
                        tpath = stub_jh / "bin" / tool_name
                        tpath.write_text(
                            f"#!/bin/sh\nprintf '%s\\n' '{ver_out}' >&2\nexit 0\n",
                            encoding="utf-8",
                            newline="\n",
                        )
                        os.chmod(tpath, 0o700)
                    with mock.patch.dict(
                        os.environ,
                        {"JAVA_HOME": str(stub_jh), "PATH": f"{stub_jh / 'bin'}:/usr/bin:/bin"},
                        clear=False,
                    ):
                        if should_pass:
                            info = pal.validate_jdk_preflight(require_javac=True)
                            self.assertEqual(info["java_major"], 21)
                            self.assertEqual(info["javac_major"], 21)
                        else:
                            with self.assertRaisesRegex(RuntimeError, "unsupported JDK 11"):
                                pal.validate_jdk_preflight(require_javac=True)

            # Canonical secrets dir resolution across XDG_CONFIG_HOME & Windows APPDATA
            xdg_dir = tmp / "xdg"
            with mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": str(xdg_dir)}, clear=False):
                self.assertEqual(pal.resolve_default_secrets_dir(), xdg_dir / "chaos-terminal" / ".chaosterm-secrets")

            appdata_dir = tmp / "AppData" / "Roaming"
            with (
                mock.patch("provision_and_lock.platform.system", return_value="Windows"),
                mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": "", "APPDATA": str(appdata_dir)}, clear=False),
            ):
                self.assertEqual(
                    pal.resolve_default_secrets_dir(),
                    appdata_dir / "chaos-terminal" / ".chaosterm-secrets",
                )

            # Legacy in-repo .chaosterm-secrets migration + Drive backup verification gate
            fake_repo = tmp / "repo"
            legacy_secrets = fake_repo / ".chaosterm-secrets"
            pal.ensure_private_dir(legacy_secrets)
            legacy_id = pal.ensure_apk_release_keystore(secrets_dir=legacy_secrets, rotate=False)
            canonical_secrets = xdg_dir / "chaos-terminal" / ".chaosterm-secrets"

            migrated = pal.migrate_legacy_repo_secrets_dir(fake_repo, canonical_secrets)
            self.assertIn("android-release-signing.p12", migrated)
            self.assertIn("android-release-signing.json", migrated)
            self.assertTrue((canonical_secrets / "android-release-signing.p12").is_file())
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE((canonical_secrets / "android-release-signing.p12").stat().st_mode), 0o600)

            # Unverified backup must fail closed before release APK signing
            with self.assertRaisesRegex(RuntimeError, "fix-next"):
                pal.verify_apk_keystore_backup(
                    secrets_dir=canonical_secrets,
                    apk_signing=legacy_id,
                    project_root=fake_repo,
                    confirm_backup=False,
                )

            # --backup-dir parity sync + receipt generation
            drive_backup = tmp / "cloud-drive-vault"
            receipt = pal.verify_apk_keystore_backup(
                secrets_dir=canonical_secrets,
                apk_signing=legacy_id,
                project_root=fake_repo,
                backup_dir=drive_backup,
            )
            self.assertTrue(receipt.is_file())
            self.assertTrue((drive_backup / "android-release-signing.p12").is_file())
            self.assertTrue((drive_backup / "android-release-signing.json").is_file())

            # Re-verification passes without flags when receipt matches live keystore
            self.assertEqual(
                pal.verify_apk_keystore_backup(
                    secrets_dir=canonical_secrets,
                    apk_signing=legacy_id,
                    project_root=fake_repo,
                ),
                receipt,
            )

            # Standalone --verify-keystore-backup CLI mode (also honors --config-dir without --config-only)
            cfg_vault_base = tmp / "custom-cfg"
            cfg_vault_secrets = cfg_vault_base / ".chaosterm-secrets"
            pal.ensure_private_dir(cfg_vault_secrets)
            cfg_vault_id = pal.ensure_apk_release_keystore(secrets_dir=cfg_vault_secrets, rotate=False)
            rc_cfg_dir = pal.main(
                [
                    "--project-root",
                    str(fake_repo),
                    "--config-dir",
                    str(cfg_vault_base),
                    "--verify-keystore-backup",
                    "--confirm-keystore-backup",
                ]
            )
            self.assertEqual(rc_cfg_dir, 0)
            self.assertTrue((cfg_vault_secrets / pal.APK_BACKUP_RECEIPT_FILENAME).is_file())
            self.assertEqual(
                json.loads((cfg_vault_secrets / pal.APK_BACKUP_RECEIPT_FILENAME).read_text(encoding="utf-8"))[
                    "cert_sha1_colon"
                ],
                cfg_vault_id.sha1_colon,
            )

            if os.name != "nt":
                real_stat = Path.stat
                ks_file = cfg_vault_secrets / "android-release-signing.p12"

                def _insecure_stat(self_path: Path, *args: object, **kwargs: object) -> os.stat_result:
                    st = real_stat(self_path, *args, **kwargs)
                    if self_path == ks_file:
                        return os.stat_result((0o100644, *st[1:]))
                    return st

                with mock.patch.object(Path, "stat", _insecure_stat):
                    with self.assertRaisesRegex(RuntimeError, "Insecure permissions"):
                        pal.ensure_apk_release_keystore(secrets_dir=cfg_vault_secrets, rotate=False)

            rc_cli = pal.main(
                [
                    "--project-root",
                    str(fake_repo),
                    "--secrets-dir",
                    str(canonical_secrets),
                    "--verify-keystore-backup",
                    "--backup-dir",
                    str(drive_backup),
                    "--backup-location",
                    "Cloud Drive Test",
                ]
            )
            self.assertEqual(rc_cli, 0)
            receipt_data = json.loads(receipt.read_text(encoding="utf-8"))
            self.assertEqual(receipt_data["cert_sha1_colon"], legacy_id.sha1_colon)
            self.assertEqual(receipt_data["backup_target"], "Cloud Drive Test")

            # Rotating keystore invalidates previous backup receipt until re-verified
            rotated_id = pal.ensure_apk_release_keystore(secrets_dir=canonical_secrets, rotate=True)
            self.assertNotEqual(rotated_id.sha1_colon, legacy_id.sha1_colon)
            with self.assertRaisesRegex(RuntimeError, "unverified or stale"):
                pal.verify_apk_keystore_backup(
                    secrets_dir=canonical_secrets,
                    apk_signing=rotated_id,
                    project_root=fake_repo,
                )
            with self.assertRaisesRegex(RuntimeError, "different SHA-256"):
                pal.verify_apk_keystore_backup(
                    secrets_dir=canonical_secrets,
                    apk_signing=rotated_id,
                    project_root=fake_repo,
                    backup_dir=drive_backup,
                    confirm_backup=False,
                )

    def test_build_apk_sh_sdk_autodetect_jdk_preflight_and_ephemeral_guard(self) -> None:
        if os.name == "nt":
            bash_exe = shutil.which("bash") or "bash"
        else:
            bash_exe = shutil.which("bash") or "/bin/bash"

        repo_root = SCRIPTS_DIR.parent
        build_apk = repo_root / "android-app" / "build-apk.sh"

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            fake_home = tmp / "home"
            sdk_root = fake_home / "Android" / "Sdk"
            bt35 = sdk_root / "build-tools" / "35.0.0"
            bt37 = sdk_root / "build-tools" / "37.0.0"
            plat35 = sdk_root / "platforms" / "android-35"
            plat37 = sdk_root / "platforms" / "android-37.0"
            for d in (bt35, bt37, plat35, plat37):
                d.mkdir(parents=True, exist_ok=True)
            (plat35 / "android.jar").write_bytes(b"JAR35")
            (plat37 / "android.jar").write_bytes(b"JAR37")
            for bt_dir in (bt35, bt37):
                for tool in ("aapt2", "d8", "zipalign", "apksigner"):
                    tpath = bt_dir / tool
                    tpath.write_text("#!/bin/sh\necho STUB_TOOL\nexit 0\n", encoding="utf-8")
                    if os.name != "nt":
                        os.chmod(tpath, 0o700)

            fake_jdk = tmp / "fake-jdk11"
            (fake_jdk / "bin").mkdir(parents=True)
            for tool in ("javac", "java", "keytool"):
                tpath = fake_jdk / "bin" / tool
                tpath.write_text("#!/bin/sh\necho 'javac 11.0.22' >&2\nexit 0\n", encoding="utf-8")
                if os.name != "nt":
                    os.chmod(tpath, 0o700)

            # 1) JDK < 17 fails fast with fix-next
            env_bad_jdk = {
                "PATH": f"{fake_jdk / 'bin'}:/usr/bin:/bin",
                "JAVA_HOME": str(fake_jdk),
                "HOME": str(fake_home),
                "CHAOSTERM_PYTHON_BIN": sys.executable,
            }
            proc_bad_jdk = subprocess.run(
                [bash_exe, str(build_apk)],
                env=env_bad_jdk,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc_bad_jdk.returncode, 0)
            self.assertIn("fix-next:", proc_bad_jdk.stderr)

            fake_core_jar = tmp / "protocol-core-stub.jar"
            fake_core_jar.write_bytes(b"PK\x05\x06" + (b"\x00" * 18))

            # 1b) Banner/warning/error/malformed lines must not confuse JDK major parsing
            bad_banner_cases = (
                ("jto11", "Picked up JAVA_TOOL_OPTIONS: -Xmx24g\njavac 11.0.22", 'Picked up JAVA_TOOL_OPTIONS: -Xmx24g\nopenjdk version "11.0.22" 2024-01-16'),
                ("jdkopt11", "NOTE: Picked up JDK_JAVA_OPTIONS: -Xmx24g\njavac 11.0.22", "NOTE: Picked up JDK_JAVA_OPTIONS: -Xmx24g\nopenjdk 11.0.22 2024-01-16"),
                ("javaopt11", "Picked up _JAVA_OPTIONS: -Xmx24g\njavac 1.8.0_402\r", 'Picked up _JAVA_OPTIONS: -Xmx24g\njava version "1.8.0_402"\r'),
                ("vmwarn11", "OpenJDK 64-Bit Server VM warning: Sharing is only supported for boot loader classes\nopenjdk 11.0.22 2024-01-16", "OpenJDK 64-Bit Server VM warning: Sharing is only supported for boot loader classes\nopenjdk 11.0.22 2024-01-16"),
                ("banneronly", "NOTE: Picked up JDK_JAVA_OPTIONS: -Xmx24g\nError: Could not find or load main class", "Picked up _JAVA_OPTIONS: -Xmx24g"),
                ("malformed", "javac 17abc", "2026-12-26\n21. Something failed"),
                ("malformed_javac_dot", "javac 21. Something failed", "openjdk 21. Something failed"),
                ("malformed_suffix", "javac 21+invalid", 'java version "21'),
                ("malformed_under", "javac 21_bad", 'java version 21"'),
                ("malformed_bare", "21.0+invalid", "21.0_bad\n21.0._foo\n21.0.5+invalid"),
            )
            for tag, javac_out, java_out in bad_banner_cases:
                fjdk = tmp / f"fake-{tag}"
                (fjdk / "bin").mkdir(parents=True)
                for tool, ver_out in (("javac", javac_out), ("java", java_out), ("keytool", "keytool 11")):
                    tpath = fjdk / "bin" / tool
                    tpath.write_text(
                        f"#!/bin/sh\nprintf '%s\\n' '{ver_out}' >&2\nexit 0\n",
                        encoding="utf-8",
                        newline="\n",
                    )
                    if os.name != "nt":
                        os.chmod(tpath, 0o700)
                proc_bad_case = subprocess.run(
                    [bash_exe, str(build_apk)],
                    env={
                        "PATH": f"{fjdk / 'bin'}:/usr/bin:/bin",
                        "JAVA_HOME": str(fjdk),
                        "HOME": str(fake_home),
                        "XDG_CONFIG_HOME": str(tmp / "xdg-empty"),
                        "CHAOSTERM_CORE_CLASSES": str(fake_core_jar),
                        "CHAOSTERM_PYTHON_BIN": sys.executable,
                    },
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(proc_bad_case.returncode, 0, msg=tag)
                self.assertIn("unsupported JDK major", proc_bad_case.stderr, msg=tag)
                self.assertIn("fix-next:", proc_bad_case.stderr, msg=tag)
                self.assertNotIn("[preflight] JDK verified", proc_bad_case.stdout, msg=tag)

            # PATH-only (unset JAVA_HOME) banner case also rejects JDK 11
            jto11_bin = tmp / "fake-jto11" / "bin"
            proc_path_only_jto = subprocess.run(
                [bash_exe, str(build_apk)],
                env={
                    "PATH": f"{jto11_bin}:/usr/bin:/bin",
                    "HOME": str(fake_home),
                    "XDG_CONFIG_HOME": str(tmp / "xdg-empty"),
                    "CHAOSTERM_CORE_CLASSES": str(fake_core_jar),
                    "CHAOSTERM_PYTHON_BIN": sys.executable,
                },
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc_path_only_jto.returncode, 0)
            self.assertIn("Active javac", proc_path_only_jto.stderr)
            self.assertNotIn("[preflight] JDK verified", proc_path_only_jto.stdout)

            # 2) Auto-detects $HOME/Android/Sdk, highest android-37.0 & 37.0.0, and refuses silent ephemeral fallback
            valid_jdk = tmp / "fake-jdk21"
            (valid_jdk / "bin").mkdir(parents=True)
            for tool, ver in (("javac", "javac 21.0.5"), ("java", 'openjdk version "21.0.5"'), ("keytool", "keytool 21")):
                tpath = valid_jdk / "bin" / tool
                tpath.write_text(f"#!/bin/sh\necho '{ver}' >&2\nexit 0\n", encoding="utf-8", newline="\n")
                if os.name != "nt":
                    os.chmod(tpath, 0o700)

            fake_jdk21_jto = tmp / "fake-jdk21-jto"
            (fake_jdk21_jto / "bin").mkdir(parents=True)
            for tool, ver in (
                ("javac", "Picked up JAVA_TOOL_OPTIONS: -Xmx2g\r\njavac 21.0.5\r"),
                ("java", 'NOTE: Picked up JDK_JAVA_OPTIONS: -Xmx2g\r\nopenjdk version "21.0.5" 2024-10-15\r'),
                ("keytool", "keytool 21"),
            ):
                tpath = fake_jdk21_jto / "bin" / tool
                tpath.write_text(
                    f"#!/bin/sh\nprintf '%s\\n' '{ver}' >&2\nexit 0\n",
                    encoding="utf-8",
                    newline="\n",
                )
                if os.name != "nt":
                    os.chmod(tpath, 0o700)
            proc_jto_ok = subprocess.run(
                [bash_exe, str(build_apk)],
                env={
                    "PATH": f"{fake_jdk21_jto / 'bin'}:/usr/bin:/bin",
                    "JAVA_HOME": str(fake_jdk21_jto),
                    "HOME": str(fake_home),
                    "XDG_CONFIG_HOME": str(tmp / "xdg-empty"),
                    "CHAOSTERM_CORE_CLASSES": str(fake_core_jar),
                    "CHAOSTERM_PYTHON_BIN": sys.executable,
                },
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertIn("[preflight] JDK verified: javac/java major=21", proc_jto_ok.stdout)

            env_auto = {
                "PATH": f"{valid_jdk / 'bin'}:/usr/bin:/bin",
                "JAVA_HOME": str(valid_jdk),
                "HOME": str(fake_home),
                "XDG_CONFIG_HOME": str(tmp / "xdg-empty"),
                "CHAOSTERM_CORE_CLASSES": str(fake_core_jar),
                "CHAOSTERM_PYTHON_BIN": sys.executable,
            }
            proc_no_ks = subprocess.run(
                [bash_exe, str(build_apk)],
                env=env_auto,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc_no_ks.returncode, 0)
            self.assertIn("platform=android-37.0 build-tools=37.0.0", proc_no_ks.stdout)
            self.assertIn("--ephemeral-debug-keystore", proc_no_ks.stderr)

            # 3) Explicit PLATFORM_VERSION / BUILD_TOOLS_VERSION overrides are respected
            env_override = {**env_auto, "PLATFORM_VERSION": "android-35", "BUILD_TOOLS_VERSION": "35.0.0"}
            proc_override = subprocess.run(
                [bash_exe, str(build_apk)],
                env=env_override,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc_override.returncode, 0)
            self.assertIn("platform=android-35 build-tools=35.0.0", proc_override.stdout)

            # 4) Passing CHAOSTERM_RELEASE_STORE_FILE pointing at canonical keystore still enforces backup receipt
            canon_dir = tmp / "xdg-canon" / "chaos-terminal" / ".chaosterm-secrets"
            pal.ensure_private_dir(canon_dir)
            canon_id = pal.ensure_apk_release_keystore(secrets_dir=canon_dir, rotate=False)
            env_canon_bypass = {
                **env_auto,
                "XDG_CONFIG_HOME": str(tmp / "xdg-canon"),
                "CHAOSTERM_RELEASE_STORE_FILE": str(canon_id.keystore_path),
                "CHAOSTERM_RELEASE_STORE_PASSWORD": canon_id.keystore_password,
            }
            proc_canon_bypass = subprocess.run(
                [bash_exe, str(build_apk)],
                env=env_canon_bypass,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc_canon_bypass.returncode, 0)
            self.assertIn("Missing keystore backup verification receipt", proc_canon_bypass.stderr)

    def test_windows_ntfs_acl_hardening_and_posix_parent_dir_fsync(self) -> None:
        from unittest import mock

        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            priv_dir = root / "secrets"
            pal_file = priv_dir / "lock.properties"
            rpf_file = root / "bundle-dir" / "lock-bundle.json"

            calls: list[tuple[list[str], dict[str, object]]] = []

            def fake_run(cmd, **kwargs):  # type: ignore[no-untyped-def]
                calls.append((list(cmd), dict(kwargs)))
                if cmd and "whoami" in str(cmd[0]).lower():
                    return subprocess.CompletedProcess(cmd, 0, stdout="DOMAIN\\owner\n", stderr="")
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            def fake_which(name: str) -> str | None:
                return f"C:\\Windows\\System32\\{name}.exe" if name in ("icacls", "whoami") else None

            # 1. Mock os.name == "nt" across provision_and_lock and chaos_phone_fingerprint.
            with (
                mock.patch.object(pal.os, "name", "nt"),
                mock.patch.object(rpf.os, "name", "nt"),
                mock.patch.object(pal.shutil, "which", side_effect=fake_which),
                mock.patch.object(rpf.shutil, "which", side_effect=fake_which),
                mock.patch.object(pal.subprocess, "run", side_effect=fake_run),
                mock.patch.object(rpf.subprocess, "run", side_effect=fake_run),
            ):
                pal.ensure_private_dir(priv_dir)
                pal.write_private_bytes(pal_file, b"k=v\n")
                rpf.write_private_file(rpf_file, "{}\n")

            icacls_calls = [c for c in calls if c[0] and c[0][0].endswith("icacls.exe")]
            self.assertGreaterEqual(len(icacls_calls), 6)
            for argv, kwargs in icacls_calls:
                self.assertEqual(argv[2:4], ["/inheritance:r", "/grant:r"])
                self.assertIn(
                    argv[4],
                    ("DOMAIN\\owner:(F)", "DOMAIN\\owner:(OI)(CI)(F)"),
                )
                self.assertFalse(kwargs.get("shell", False))
                self.assertEqual(kwargs.get("timeout"), 5.0)
            by_target = {argv[1]: argv[4] for argv, _ in icacls_calls}
            self.assertEqual(by_target.get(str(priv_dir)), "DOMAIN\\owner:(OI)(CI)(F)")
            self.assertEqual(by_target.get(str(rpf_file.parent)), "DOMAIN\\owner:(OI)(CI)(F)")
            self.assertEqual(by_target.get(str(pal_file)), "DOMAIN\\owner:(F)")
            self.assertEqual(by_target.get(str(rpf_file)), "DOMAIN\\owner:(F)")

            # 2. Control characters or non-zero whoami exit code must skip icacls invocation.
            bad_calls: list[list[str]] = []

            def bad_whoami(cmd, **kwargs):  # type: ignore[no-untyped-def]
                bad_calls.append(list(cmd))
                if cmd and "whoami" in str(cmd[0]).lower():
                    return subprocess.CompletedProcess(cmd, 0, stdout="owner\x00evil\n", stderr="")
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            def fail_whoami(cmd, **kwargs):  # type: ignore[no-untyped-def]
                bad_calls.append(list(cmd))
                if cmd and "whoami" in str(cmd[0]).lower():
                    return subprocess.CompletedProcess(cmd, 1, stdout="DOMAIN\\owner\n", stderr="err")
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            with (
                mock.patch.object(pal.os, "name", "nt"),
                mock.patch.object(rpf.os, "name", "nt"),
                mock.patch.object(pal.shutil, "which", side_effect=fake_which),
                mock.patch.object(rpf.shutil, "which", side_effect=fake_which),
                mock.patch.object(pal.subprocess, "run", side_effect=bad_whoami),
                mock.patch.object(rpf.subprocess, "run", side_effect=bad_whoami),
            ):
                pal._apply_windows_owner_only_acl(pal_file)
                rpf._apply_windows_owner_only_acl(rpf_file)
            with (
                mock.patch.object(pal.os, "name", "nt"),
                mock.patch.object(rpf.os, "name", "nt"),
                mock.patch.object(pal.shutil, "which", side_effect=fake_which),
                mock.patch.object(rpf.shutil, "which", side_effect=fake_which),
                mock.patch.object(pal.subprocess, "run", side_effect=fail_whoami),
                mock.patch.object(rpf.subprocess, "run", side_effect=fail_whoami),
            ):
                pal._apply_windows_owner_only_acl(pal_file)
                rpf._apply_windows_owner_only_acl(rpf_file)
            self.assertFalse(any(c[0].endswith("icacls.exe") for c in bad_calls))

            # 2b. Nested newly created parent directories receive (OI)(CI)(F) ACLs once each on Windows.
            import contextlib
            import install_autostart as ia
            import io

            nested_calls: list[tuple[list[str], dict[str, object]]] = []

            def track_nested(cmd, **kwargs):  # type: ignore[no-untyped-def]
                nested_calls.append((list(cmd), dict(kwargs)))
                if cmd and "whoami" in str(cmd[0]).lower():
                    return subprocess.CompletedProcess(cmd, 0, stdout="DOMAIN\\owner\n", stderr="")
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            nested_dir = root / "outer-new" / "inner-new"
            rpf_nested = root / "rpf-outer" / "rpf-inner" / "bundle.json"
            ia_nested = root / "ia-outer" / "ia-inner" / "unit.service"
            with (
                mock.patch.object(pal.os, "name", "nt"),
                mock.patch.object(rpf.os, "name", "nt"),
                mock.patch.object(ia.os, "name", "nt"),
                mock.patch.object(pal.shutil, "which", side_effect=fake_which),
                mock.patch.object(rpf.shutil, "which", side_effect=fake_which),
                mock.patch.object(ia.shutil, "which", side_effect=fake_which),
                mock.patch.object(pal.subprocess, "run", side_effect=track_nested),
                mock.patch.object(rpf.subprocess, "run", side_effect=track_nested),
                mock.patch.object(ia.subprocess, "run", side_effect=track_nested),
            ):
                pal.ensure_private_dir(nested_dir)
                ia.ensure_private_dir(nested_dir)  # existing-dir branch must still apply ACL
                rpf.write_private_file(rpf_nested, "{}\n")
                ia.atomic_write_private_bytes(ia_nested, b"ok\n")
            nested_icacls = [c for c in nested_calls if c[0] and c[0][0].endswith("icacls.exe")]
            for argv, kwargs in nested_icacls:
                self.assertEqual(argv[2:4], ["/inheritance:r", "/grant:r"])
                self.assertFalse(kwargs.get("shell", False))
                self.assertEqual(kwargs.get("timeout"), 5.0)
            nested_by_target = {argv[1]: argv[4] for argv, _ in nested_icacls}
            for dir_target in (
                root / "outer-new",
                root / "rpf-outer",
                rpf_nested.parent,
                root / "ia-outer",
                ia_nested.parent,
            ):
                self.assertEqual(nested_by_target.get(str(dir_target)), "DOMAIN\\owner:(OI)(CI)(F)")
                self.assertEqual(
                    sum(1 for argv, _ in nested_icacls if argv[1] == str(dir_target)),
                    1,
                    f"Expected single icacls call for newly created dir {dir_target}",
                )
            self.assertEqual(nested_by_target.get(str(nested_dir)), "DOMAIN\\owner:(OI)(CI)(F)")
            self.assertEqual(
                sum(1 for argv, _ in nested_icacls if argv[1] == str(nested_dir)),
                2,
                "Expected 1 call on create (pal) + 1 call on existing dir (ia)",
            )
            self.assertEqual(nested_by_target.get(str(rpf_nested)), "DOMAIN\\owner:(F)")
            self.assertEqual(nested_by_target.get(str(ia_nested)), "DOMAIN\\owner:(F)")

            # 2c. Non-zero/ctrl-char whoami skips icacls on ia as well; non-zero icacls logs kind only.
            ia_bad_calls: list[list[str]] = []

            def ia_bad_whoami(cmd, **kwargs):  # type: ignore[no-untyped-def]
                ia_bad_calls.append(list(cmd))
                if cmd and "whoami" in str(cmd[0]).lower():
                    return subprocess.CompletedProcess(cmd, 1, stdout="owner\x00evil\n", stderr="")
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            with (
                mock.patch.object(ia.os, "name", "nt"),
                mock.patch.object(ia.shutil, "which", side_effect=fake_which),
                mock.patch.object(ia.subprocess, "run", side_effect=ia_bad_whoami),
            ):
                ia._apply_windows_owner_only_acl(ia_nested)
            self.assertFalse(any(c[0].endswith("icacls.exe") for c in ia_bad_calls))

            def fail_icacls(cmd, **kwargs):  # type: ignore[no-untyped-def]
                if cmd and "whoami" in str(cmd[0]).lower():
                    return subprocess.CompletedProcess(cmd, 0, stdout="DOMAIN\\owner\n", stderr="")
                return subprocess.CompletedProcess(cmd, 5, stdout="", stderr="denied")

            err_buf = io.StringIO()
            with (
                contextlib.redirect_stderr(err_buf),
                mock.patch.object(pal.os, "name", "nt"),
                mock.patch.object(rpf.os, "name", "nt"),
                mock.patch.object(ia.os, "name", "nt"),
                mock.patch.object(pal.shutil, "which", side_effect=fake_which),
                mock.patch.object(rpf.shutil, "which", side_effect=fake_which),
                mock.patch.object(ia.shutil, "which", side_effect=fake_which),
                mock.patch.object(pal.subprocess, "run", side_effect=fail_icacls),
                mock.patch.object(rpf.subprocess, "run", side_effect=fail_icacls),
                mock.patch.object(ia.subprocess, "run", side_effect=fail_icacls),
            ):
                pal._apply_windows_owner_only_acl(pal_file)
                rpf._apply_windows_owner_only_acl(rpf_file)
                ia._apply_windows_owner_only_acl(ia_nested.parent)
            stderr_text = err_buf.getvalue()
            self.assertEqual(stderr_text.count("icacls returned exit code 5 while hardening file"), 2)
            self.assertEqual(stderr_text.count("icacls returned exit code 5 while hardening directory"), 1)
            self.assertNotIn(str(pal_file), stderr_text)
            self.assertNotIn(str(rpf_file), stderr_text)
            self.assertNotIn(str(ia_nested.parent), stderr_text)

            # 3. POSIX parent-dir fsync runs after os.replace when O_DIRECTORY exists.
            if os.name != "nt" and hasattr(os, "O_DIRECTORY"):
                with mock.patch.object(rpf, "_fsync_parent_dir") as mock_fsync:
                    rpf.write_private_file(root / "posix-dir" / "bundle.json", "{}\n")
                mock_fsync.assert_called_once_with(root / "posix-dir")
                self.assertEqual(stat.S_IMODE((root / "posix-dir" / "bundle.json").stat().st_mode), 0o600)
                with mock.patch.object(ia, "_fsync_parent_dir") as mock_ia_fsync:
                    ia.atomic_write_private_bytes(root / "ia-posix" / "unit.service", b"ok\n")
                mock_ia_fsync.assert_called_once_with(root / "ia-posix")
                copy_dst = root / "ia-copy" / "unit.service"
                with mock.patch.object(ia, "_fsync_parent_dir") as mock_copy_fsync:
                    ia.atomic_copy_file(root / "ia-posix" / "unit.service", copy_dst)
                mock_copy_fsync.assert_called_once_with(copy_dst.parent)

    def test_standalone_private_fs_self_containment_and_parity(self) -> None:
        """Issue #73: verify standalone ZIP self-containment and identical hardening across all 3 scripts."""
        import ast

        script_specs = (
            ("install_autostart.py", "atomic_write_mode_bytes", "bytes"),
            ("provision_and_lock.py", "write_private_bytes", "bytes"),
            ("chaos_phone_fingerprint.py", "write_private_file", "str"),
        )
        shared_helpers = (
            "_private_umask",
            "_apply_windows_owner_only_acl",
            "_mkdir_private_parents",
            "_apply_owner_only_chmod",
            "_fsync_parent_dir",
        )
        local_script_stems = {p.stem for p in SCRIPTS_DIR.glob("*.py")}

        def _exec_tokens(fn_node: ast.FunctionDef) -> set[object]:
            body = fn_node.body
            if (
                body
                and isinstance(body[0], ast.Expr)
                and isinstance(body[0].value, ast.Constant)
                and isinstance(body[0].value.value, str)
            ):
                body = body[1:]
            tokens: set[object] = set()
            for stmt in body:
                for node in ast.walk(stmt):
                    if isinstance(node, ast.Name):
                        tokens.add(node.id)
                    elif isinstance(node, ast.Attribute):
                        tokens.add(node.attr)
                    elif isinstance(node, ast.Constant):
                        tokens.add(node.value)
                    elif isinstance(node, ast.keyword) and node.arg is not None:
                        tokens.add(node.arg)
            return tokens

        def _has_qualified_call(fn_node: ast.FunctionDef, owner: str, attr: str) -> bool:
            body = fn_node.body
            if (
                body
                and isinstance(body[0], ast.Expr)
                and isinstance(body[0].value, ast.Constant)
                and isinstance(body[0].value.value, str)
            ):
                body = body[1:]
            for stmt in body:
                for node in ast.walk(stmt):
                    if (
                        isinstance(node, ast.Call)
                        and isinstance(node.func, ast.Attribute)
                        and isinstance(node.func.value, ast.Name)
                        and node.func.value.id == owner
                        and node.func.attr == attr
                    ):
                        return True
            return False

        required_tokens: dict[str, tuple[object, ...]] = {
            "_private_umask": (0o077,),
            "_apply_windows_owner_only_acl": (
                "icacls",
                "whoami",
                "/inheritance:r",
                "/grant:r",
                ":(OI)(CI)(F)",
                ":(F)",
                "_UNSAFE_CTRL_RE",
                "timeout",
                5.0,
            ),
            "_mkdir_private_parents": ("mode", 0o700, "_apply_owner_only_chmod"),
            "_apply_owner_only_chmod": ("_apply_windows_owner_only_acl", 0o700, 0o600),
            "_fsync_parent_dir": ("O_DIRECTORY", "O_RDONLY"),
        }
        required_calls: dict[str, tuple[tuple[str, str], ...]] = {
            "_private_umask": (("os", "umask"),),
            "_apply_windows_owner_only_acl": (("subprocess", "run"),),
            "_apply_owner_only_chmod": (("os", "chmod"),),
            "_fsync_parent_dir": (("os", "open"), ("os", "fsync"), ("os", "close")),
        }
        required_writer_tokens: tuple[object, ...] = (
            "is_symlink",
            "_private_umask",
            "_mkdir_private_parents",
            "O_WRONLY",
            "O_CREAT",
            "O_EXCL",
            "O_NOFOLLOW",
            "O_BINARY",
            "_apply_owner_only_chmod",
            "_fsync_parent_dir",
            "unlink",
            "missing_ok",
        )
        required_writer_calls: tuple[tuple[str, str], ...] = (
            ("os", "open"),
            ("os", "fsync"),
            ("os", "replace"),
        )

        # 1. Executable AST parity (docstrings excluded) & zero sibling/relative imports.
        for filename, writer_name, _ in script_specs:
            src_path = SCRIPTS_DIR / filename
            source = src_path.read_text(encoding="utf-8")
            tree = ast.parse(source, filename=filename)

            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".", 1)[0]
                        self.assertNotIn(
                            top,
                            local_script_stems,
                            f"{filename} must remain standalone (imports sibling {top!r})",
                        )
                elif isinstance(node, ast.ImportFrom):
                    self.assertEqual(node.level, 0, f"{filename} must not use relative imports")
                    if node.module:
                        top = node.module.split(".", 1)[0]
                        self.assertNotIn(
                            top,
                            local_script_stems,
                            f"{filename} must remain standalone (imports sibling {top!r})",
                        )

            fn_nodes = {
                node.name: node
                for node in tree.body
                if isinstance(node, ast.FunctionDef)
            }
            for helper_name in shared_helpers:
                self.assertIn(helper_name, fn_nodes, f"{filename} missing {helper_name}")
                toks = _exec_tokens(fn_nodes[helper_name])
                for token in required_tokens[helper_name]:
                    if isinstance(token, str) and token.startswith(":("):
                        self.assertTrue(
                            any(isinstance(t, str) and token in t for t in toks),
                            f"{filename}:{helper_name} drifted (missing grant {token!r})",
                        )
                    else:
                        self.assertIn(token, toks, f"{filename}:{helper_name} drifted (missing {token!r})")
                for owner, attr in required_calls.get(helper_name, ()):
                    self.assertTrue(
                        _has_qualified_call(fn_nodes[helper_name], owner, attr),
                        f"{filename}:{helper_name} missing executable call {owner}.{attr}()",
                    )

            self.assertIn(writer_name, fn_nodes, f"{filename} missing {writer_name}")
            writer_toks = _exec_tokens(fn_nodes[writer_name])
            for token in required_writer_tokens:
                self.assertIn(token, writer_toks, f"{filename}:{writer_name} drifted (missing {token!r})")
            for owner, attr in required_writer_calls:
                self.assertTrue(
                    _has_qualified_call(fn_nodes[writer_name], owner, attr),
                    f"{filename}:{writer_name} missing executable call {owner}.{attr}()",
                )
            for call in ast.walk(fn_nodes["_apply_windows_owner_only_acl"]):
                if isinstance(call, ast.Call):
                    for kw in call.keywords:
                        if kw.arg == "shell":
                            self.assertIsInstance(kw.value, ast.Constant, f"{filename}: dynamic shell= forbidden")
                            self.assertIs(kw.value.value, False, f"{filename}: shell=True forbidden")

        # 2. Isolated single-file import test (mimics unpacked daemon-template ZIP layout).
        for filename, _, _ in script_specs:
            with tempfile.TemporaryDirectory() as iso_dir:
                iso_script = Path(iso_dir) / filename
                shutil.copy2(SCRIPTS_DIR / filename, iso_script)
                proc = subprocess.run(
                    [
                        sys.executable,
                        "-I",
                        "-c",
                        (
                            "import importlib.util, sys; "
                            f"spec = importlib.util.spec_from_file_location('m', {str(iso_script)!r}); "
                            "mod = importlib.util.module_from_spec(spec); "
                            "sys.modules['m'] = mod; "
                            "spec.loader.exec_module(mod)"
                        ),
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(
                    proc.returncode,
                    0,
                    f"{filename} failed isolated standalone import: {proc.stderr}",
                )

        # 3. Behavioral parity: symlink refusal (target + parent) & umask restoration.
        import install_autostart as ia

        writers = (
            ("install_autostart", ia._private_umask, ia.atomic_write_mode_bytes, b"ok\n"),
            ("provision_and_lock", pal._private_umask, pal.write_private_bytes, b"ok\n"),
            ("chaos_phone_fingerprint", rpf._private_umask, rpf.write_private_file, "ok\n"),
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            for label, umask_ctx, writer_fn, payload in writers:
                if os.name != "nt":
                    prev_umask = os.umask(0o022)
                    try:
                        with umask_ctx():
                            active_umask = os.umask(0o077)
                            os.umask(active_umask)
                            self.assertEqual(active_umask, 0o077, f"{label}: _private_umask did not set 0077")
                        restored = os.umask(0o022)
                        self.assertEqual(restored, 0o022, f"{label}: _private_umask did not restore prior umask")
                    finally:
                        os.umask(prev_umask)

                    real_dir = root / f"{label}-real-dir"
                    real_dir.mkdir(mode=0o700)
                    real_target = real_dir / "target.txt"
                    real_target.write_text("orig\n", encoding="utf-8")
                    link_target = root / f"{label}-link.txt"
                    link_target.symlink_to(real_target)
                    link_dir = root / f"{label}-link-dir"
                    link_dir.symlink_to(real_dir)

                    with self.assertRaisesRegex(RuntimeError, "symlinked"):
                        writer_fn(link_target, payload)  # type: ignore[arg-type]
                    with self.assertRaisesRegex(RuntimeError, "symlinked parent"):
                        writer_fn(link_dir / "nested.txt", payload)  # type: ignore[arg-type]

                dest = root / f"{label}-out" / "secret.txt"
                writer_fn(dest, payload)  # type: ignore[arg-type]
                self.assertTrue(dest.is_file())
                if os.name != "nt":
                    self.assertEqual(stat.S_IMODE(dest.stat().st_mode), 0o600)
                    self.assertEqual(stat.S_IMODE(dest.parent.stat().st_mode), 0o700)

                # Verify real runtime invocation of O_EXCL/O_NOFOLLOW, os.fsync, and os.replace.
                from unittest import mock

                mod_os = {"install_autostart": ia.os, "provision_and_lock": pal.os, "chaos_phone_fingerprint": rpf.os}[label]
                seen_flags: list[int] = []
                real_open = mod_os.open
                real_fsync = mod_os.fsync
                real_replace = mod_os.replace
                fsync_calls: list[int] = []
                replace_calls: list[tuple[object, object]] = []

                def spy_open(p, flags, mode=0o777, *args, **kwargs):  # type: ignore[no-untyped-def]
                    seen_flags.append(int(flags))
                    return real_open(p, flags, mode, *args, **kwargs)

                def spy_fsync(fd):  # type: ignore[no-untyped-def]
                    fsync_calls.append(int(fd))
                    return real_fsync(fd)

                def spy_replace(src, dst):  # type: ignore[no-untyped-def]
                    replace_calls.append((src, dst))
                    return real_replace(src, dst)

                spied_dest = root / f"{label}-spy" / "secret.txt"
                with (
                    mock.patch.object(mod_os, "open", side_effect=spy_open),
                    mock.patch.object(mod_os, "fsync", side_effect=spy_fsync),
                    mock.patch.object(mod_os, "replace", side_effect=spy_replace),
                ):
                    writer_fn(spied_dest, payload)  # type: ignore[arg-type]
                expected_flags = mod_os.O_WRONLY | mod_os.O_CREAT | mod_os.O_EXCL | getattr(mod_os, "O_NOFOLLOW", 0)
                self.assertTrue(
                    any((fl & expected_flags) == expected_flags for fl in seen_flags),
                    f"{label}: atomic writer did not open temp file with O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW",
                )
                self.assertGreaterEqual(len(fsync_calls), 1, f"{label}: atomic writer did not call os.fsync()")
                self.assertEqual(len(replace_calls), 1, f"{label}: atomic writer did not call os.replace()")

    def test_build_apk_run_apksigner_native_access_gating(self) -> None:
        bash_exe = shutil.which("bash")
        if not bash_exe:
            self.skipTest("bash not available on PATH")
        build_apk = SCRIPTS_DIR.parent / "android-app" / "build-apk.sh"
        script_text = build_apk.read_text(encoding="utf-8")
        marker_start = script_text.index("run_apksigner() {")
        marker_end = script_text.index("\n}\n", marker_start) + 3
        fn_body = script_text[marker_start:marker_end]
        if os.name == "nt":
            self.assertIn("--enable-native-access=ALL-UNNAMED", fn_body)
            self.assertIn("-J-enable-native-access=ALL-UNNAMED", fn_body)
            self.assertNotIn("-J--enable-native-access", fn_body)
            self.assertIn("os.path.realpath", fn_body)
            return

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            stub_java = tmp / "java"
            stub_java.write_text(
                "#!/bin/sh\nprintf 'JAVA %s | PASS=%s\\n' \"$*\" \"${CHAOSTERM_BUILD_KS_PASS:-}\"\n",
                encoding="utf-8",
                newline="\n",
            )
            os.chmod(stub_java, 0o700)

            bt_dir = tmp / "bt with spaces"
            (bt_dir / "lib").mkdir(parents=True)
            jar_path = bt_dir / "lib" / "apksigner.jar"
            jar_path.write_bytes(b"JAR")
            real_jar_path = Path(os.path.realpath(jar_path))
            wrapper = bt_dir / "apksigner"
            wrapper.write_text("#!/bin/sh\nprintf 'WRAP %s\\n' \"$*\"\n", encoding="utf-8", newline="\n")
            os.chmod(wrapper, 0o700)

            sym_dir = tmp / "sym-bin"
            sym_dir.mkdir()
            sym_bin = sym_dir / "apksigner"
            sym_bin.symlink_to(wrapper)

            sib_dir = tmp / "sib"
            sib_dir.mkdir()
            sib_jar = sib_dir / "apksigner.jar"
            sib_jar.write_bytes(b"JAR")
            real_sib_jar = Path(os.path.realpath(sib_jar))
            sib_bin = sib_dir / "apksigner"
            sib_bin.write_text("#!/bin/sh\nprintf 'WRAP %s\\n' \"$*\"\n", encoding="utf-8", newline="\n")
            os.chmod(sib_bin, 0o700)

            cwd_evil = tmp / "evil-cwd"
            (cwd_evil / "lib").mkdir(parents=True)
            (cwd_evil / "lib" / "apksigner.jar").write_bytes(b"EVIL")

            wrapper_only = tmp / "wrapper-only"
            wrapper_only.mkdir()
            wo_bin = wrapper_only / "apksigner"
            wo_bin.write_text("#!/bin/sh\nprintf 'WRAP %s\\n' \"$*\"\n", encoding="utf-8", newline="\n")
            os.chmod(wo_bin, 0o700)

            from unittest import mock

            with mock.patch.dict(os.environ, {"CHAOSTERM_BUILD_KS_PASS": "ambient-leak"}, clear=False):
                env = {
                    **os.environ,
                    "PATH": f"{tmp}{os.pathsep}{wrapper_only}{os.pathsep}{os.environ.get('PATH', '/usr/bin:/bin')}",
                    "PYTHON_BIN": sys.executable,
                    "T_WRAPPER": str(wrapper),
                    "T_SYM": str(sym_bin),
                    "T_SIB": str(sib_bin),
                    "T_EVIL_CWD": str(cwd_evil),
                }
                env.pop("CHAOSTERM_BUILD_KS_PASS", None)
                self.assertEqual(os.environ.get("CHAOSTERM_BUILD_KS_PASS"), "ambient-leak")
                self.assertNotIn("CHAOSTERM_BUILD_KS_PASS", env)
                probe = (
                    "set -euo pipefail\n"
                    "to_host_path() { printf '%s\\n' \"$1\"; }\n"
                    "to_posix_path() { printf '%s\\n' \"$1\"; }\n"
                    + fn_body
                    + "\nAPKSIGNER=\"$T_WRAPPER\"\n"
                    + "CHAOSTERM_BUILD_KS_PASS=secret123 JDK_MAJOR=25 run_apksigner verify foo.apk\n"
                    + "JDK_MAJOR=24 run_apksigner verify foo.apk\n"
                    + "JDK_MAJOR=21 run_apksigner verify foo.apk\n"
                    + "APKSIGNER=\"$T_SYM\"\n"
                    + "JDK_MAJOR=25 run_apksigner verify foo.apk\n"
                    + "APKSIGNER=\"$T_SIB\"\n"
                    + "JDK_MAJOR=25 run_apksigner verify foo.apk\n"
                    + "cd \"$T_EVIL_CWD\" && APKSIGNER=apksigner JDK_MAJOR=25 run_apksigner sign foo.apk\n"
                )
                proc = subprocess.run([bash_exe, "-c", probe], env=env, capture_output=True, text=True, check=True)
                lines = proc.stdout.strip().splitlines()
                self.assertEqual(
                    lines[0],
                    f"JAVA -Xmx1024M --enable-native-access=ALL-UNNAMED -jar {real_jar_path} verify foo.apk | PASS=secret123",
                )
                self.assertEqual(
                    lines[1],
                    f"JAVA -Xmx1024M --enable-native-access=ALL-UNNAMED -jar {real_jar_path} verify foo.apk | PASS=",
                )
                self.assertEqual(lines[2], "WRAP verify foo.apk")
                self.assertEqual(
                    lines[3],
                    f"JAVA -Xmx1024M --enable-native-access=ALL-UNNAMED -jar {real_jar_path} verify foo.apk | PASS=",
                )
                self.assertEqual(
                    lines[4],
                    f"JAVA -Xmx1024M --enable-native-access=ALL-UNNAMED -jar {real_sib_jar} verify foo.apk | PASS=",
                )
                self.assertEqual(lines[5], "WRAP -J-enable-native-access=ALL-UNNAMED sign foo.apk")

                # #253/#258/#260: ambient CHAOSTERM_BUILD_KS_PASS copied from os.environ and popped,
                # backslash APKSIGNER normalized, real to_posix_path spliced into win_probe (no-cygpath fallback),
                # and cygpath -u -- -dashpath option-terminator guard verified.
                tp_start = script_text.index("to_posix_path() {")
                tp_end = script_text.index("\n}\n", tp_start) + 3
                tp_body = script_text[tp_start:tp_end]

                stub_win_py = tmp / "stub-win-py"
                stub_win_py.write_text("#!/bin/sh\nprintf '%s\\n' \"$T_WIN_WRAP\"\n", encoding="utf-8", newline="\n")
                os.chmod(stub_win_py, 0o700)
                iso_env = {**os.environ, "PATH": env["PATH"], "PYTHON_BIN": str(stub_win_py)}
                iso_env.pop("CHAOSTERM_BUILD_KS_PASS", None)
                self.assertNotIn("CHAOSTERM_BUILD_KS_PASS", iso_env)
                win_env = {**iso_env, "T_WIN_WRAP": str(wrapper).replace("/", "\\")}
                win_probe = (
                    "set -euo pipefail\n"
                    "IS_WINDOWS=1\n"
                    "command() { if [ \"${1:-}\" = -v ] && [ \"${2:-}\" = cygpath ]; then return 1; fi; builtin command \"$@\"; }\n"
                    "to_host_path() { printf '%s\\n' \"$1\"; }\n"
                    + tp_body
                    + "\n"
                    + fn_body
                    + "\nAPKSIGNER=\"$T_WIN_WRAP\"\n"
                    + "JDK_MAJOR=25 run_apksigner verify foo.apk\n"
                )
                win_proc = subprocess.run([bash_exe, "-c", win_probe], env=win_env, capture_output=True, text=True, check=True)
                self.assertEqual(
                    win_proc.stdout.strip(),
                    f"JAVA -Xmx1024M --enable-native-access=ALL-UNNAMED -jar {jar_path} verify foo.apk | PASS=",
                )

                tp_probe = (
                    "set -euo pipefail\n"
                    "IS_WINDOWS=1\n"
                    "command() { if [ \"${1:-}\" = -v ] && [ \"${2:-}\" = cygpath ]; then return 1; fi; builtin command \"$@\"; }\n"
                    + tp_body
                    + "\nto_posix_path 'C:\\Android\\build-tools\\apksigner'\n"
                )
                tp_proc = subprocess.run([bash_exe, "-c", tp_probe], env=iso_env, capture_output=True, text=True, check=True)
                self.assertEqual(tp_proc.stdout.strip(), "C:/Android/build-tools/apksigner")

                stub_cygpath = tmp / "cygpath"
                stub_cygpath.write_text("#!/bin/sh\nprintf '%s|' \"$@\"\nprintf '\\n'\n", encoding="utf-8", newline="\n")
                os.chmod(stub_cygpath, 0o700)
                cyg_probe = (
                    "set -euo pipefail\n"
                    "IS_WINDOWS=1\n"
                    + tp_body
                    + "\nto_posix_path '-dashpath'\n"
                )
                cyg_proc = subprocess.run([bash_exe, "-c", cyg_probe], env=iso_env, capture_output=True, text=True, check=True)
                self.assertEqual(cyg_proc.stdout.strip(), "-u|--|-dashpath|")

                # #260: verify build-apk.sh pins TestNG and AssertJ JARs to pom.xml properties instead of dirty newer versions.
                import xml.etree.ElementTree as ET  # noqa: PLC0415

                pom_root = ET.parse(SCRIPTS_DIR.parent / "pom.xml").getroot()
                pom_props: dict[str, str] = {}
                for elem in pom_root:
                    if elem.tag.split("}", 1)[-1] == "properties":
                        for child in elem:
                            if child.text and child.text.strip():
                                pom_props[child.tag.split("}", 1)[-1]] = child.text.strip()
                expected_testng_ver = pom_props["testng.version"]
                expected_assertj_ver = pom_props["assertj.version"]

                pom_prop_start = script_text.index("    pick_pom_property() {")
                pom_prop_end = script_text.index("    PINNED_TESTNG_VERSION=", pom_prop_start)
                pom_helpers = script_text[pom_prop_start:pom_prop_end]
                m2_fake = tmp / "m2"
                for ver in (expected_testng_ver, "9.99.99"):
                    d = m2_fake / "org" / "testng" / "testng" / ver
                    d.mkdir(parents=True)
                    (d / f"testng-{ver}.jar").write_bytes(b"PK")
                for ver in (expected_assertj_ver, "9.99.99"):
                    d = m2_fake / "org" / "assertj" / "assertj-core" / ver
                    d.mkdir(parents=True)
                    (d / f"assertj-core-{ver}.jar").write_bytes(b"PK")
                pin_probe = (
                    "set -euo pipefail\n"
                    "IS_WINDOWS=0\n"
                    "to_host_path() { printf '%s\\n' \"$1\"; }\n"
                    + tp_body
                    + "\n"
                    + pom_helpers
                    + "\nPINNED=\"$(pick_pom_property testng.version)\"\n"
                    + "PINNED_AJ=\"$(pick_pom_property assertj.version)\"\n"
                    + "printf 'TESTNG=%s\\n' \"$(pick_pinned_jar testng \"$PINNED\" \"$M2_REPO/org/testng/testng\")\"\n"
                    + "printf 'ASSERTJ=%s\\n' \"$(pick_pinned_jar assertj-core \"$PINNED_AJ\" \"$M2_REPO/org/assertj/assertj-core\")\"\n"
                )
                pin_env = {
                    **env,
                    "PYTHON_BIN": sys.executable,
                    "REPO_ROOT": SCRIPTS_DIR.parent.as_posix(),
                    "M2_REPO": m2_fake.as_posix(),
                }
                pin_proc = subprocess.run([bash_exe, "-c", pin_probe], env=pin_env, capture_output=True, text=True, check=True)
                pin_lines = dict(ln.split("=", 1) for ln in pin_proc.stdout.strip().splitlines())
                self.assertTrue(
                    pin_lines["TESTNG"].replace("\\", "/").endswith(f"/org/testng/testng/{expected_testng_ver}/testng-{expected_testng_ver}.jar"),
                    f"Expected pinned {expected_testng_ver} JAR, got: {pin_proc.stdout!r}",
                )
                self.assertTrue(
                    pin_lines["ASSERTJ"].replace("\\", "/").endswith(f"/org/assertj/assertj-core/{expected_assertj_ver}/assertj-core-{expected_assertj_ver}.jar"),
                    f"Expected pinned {expected_assertj_ver} JAR, got: {pin_proc.stdout!r}",
                )

                # to_host_path must pass -- option terminator to cygpath -w.
                th_start = script_text.index("to_host_path() {")
                th_end = script_text.index("\n}\n", th_start) + 3
                th_body = script_text[th_start:th_end]
                th_probe = (
                    "set -euo pipefail\n"
                    "IS_WINDOWS=1\n"
                    + th_body
                    + "\nto_host_path '-dashpath'\n"
                )
                th_proc = subprocess.run([bash_exe, "-c", th_probe], env=iso_env, capture_output=True, text=True, check=True)
                self.assertEqual(th_proc.stdout.strip(), "-w|--|-dashpath|")

                # slf4j.version pinning (preferred over newer JAR + cold-cache fallback without mismatch).
                pick_latest_start = script_text.index("    pick_latest_jar() {")
                pick_latest_end = script_text.index("    PINNED_TESTNG_VERSION=", pick_latest_start)
                jar_helpers = script_text[pick_latest_start:pick_latest_end]
                slf4j_start = script_text.index("    PINNED_SLF4J_VERSION=")
                slf4j_end = script_text.index("    JQUERY_JAR=", slf4j_start)
                slf4j_block = script_text[slf4j_start:slf4j_end]

                m2_pinned = tmp / "m2-slf4j-pinned"
                for ver in ("2.0.20", "2.0.99"):
                    for art in ("slf4j-api", "slf4j-simple"):
                        d = m2_pinned / "org" / "slf4j" / art / ver
                        d.mkdir(parents=True)
                        (d / f"{art}-{ver}.jar").write_bytes(b"PK")
                slf4j_probe = (
                    "set -euo pipefail\n"
                    "IS_WINDOWS=0\n"
                    "to_host_path() { printf '%s\\n' \"$1\"; }\n"
                    + tp_body
                    + "\n"
                    + jar_helpers
                    + "\n"
                    + slf4j_block
                    + "\nprintf 'API=%s\\nSIMPLE=%s\\n' \"${SLF4J_API_JAR:-}\" \"${SLF4J_SIMPLE_JAR:-}\"\n"
                )
                slf4j_pinned_proc = subprocess.run(
                    [bash_exe, "-c", slf4j_probe],
                    env={**pin_env, "M2_REPO": m2_pinned.as_posix()},
                    capture_output=True,
                    text=True,
                    check=True,
                )
                self.assertIn("slf4j-api-2.0.20.jar", slf4j_pinned_proc.stdout)
                self.assertIn("slf4j-simple-2.0.20.jar", slf4j_pinned_proc.stdout)

                # Cold protocol-core-only cache: fallback api version != simple version must leave SLF4J_SIMPLE_JAR empty.
                m2_cold = tmp / "m2-slf4j-cold"
                (m2_cold / "org" / "slf4j" / "slf4j-api" / "2.0.17").mkdir(parents=True)
                (m2_cold / "org" / "slf4j" / "slf4j-api" / "2.0.17" / "slf4j-api-2.0.17.jar").write_bytes(b"PK")
                (m2_cold / "org" / "slf4j" / "slf4j-simple" / "2.0.19").mkdir(parents=True)
                (m2_cold / "org" / "slf4j" / "slf4j-simple" / "2.0.19" / "slf4j-simple-2.0.19.jar").write_bytes(b"PK")
                slf4j_cold_proc = subprocess.run(
                    [bash_exe, "-c", slf4j_probe],
                    env={**pin_env, "M2_REPO": m2_cold.as_posix()},
                    capture_output=True,
                    text=True,
                    check=True,
                )
                cold_lines = dict(ln.split("=", 1) for ln in slf4j_cold_proc.stdout.strip().splitlines())
                self.assertTrue(cold_lines["API"].endswith("slf4j-api-2.0.17.jar"))
                self.assertEqual(cold_lines["SIMPLE"], "")

    def test_build_apk_release_meta_manifest_stamping(self) -> None:
        bash_exe = shutil.which("bash")
        if not bash_exe:
            self.skipTest("bash not available on PATH")
        repo_root = SCRIPTS_DIR.parent
        build_apk = repo_root / "android-app" / "build-apk.sh"
        script_text = build_apk.read_text(encoding="utf-8")
        stage_start = script_text.index("# Stage 0600 AndroidManifest.merged.xml")
        stage_end = script_text.index('\necho "[1/7]', stage_start)
        stage_block = script_text[stage_start:stage_end]

        import ct_version  # noqa: PLC0415

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            src_manifest = repo_root / "android-app" / "src" / "main" / "AndroidManifest.xml"
            dst_manifest = tmp / "AndroidManifest.merged.xml"
            meta_valid = tmp / "RELEASE_META.json"
            expected_vc = ct_version.version_to_android_code("4.20260115.2")
            meta_valid.write_text(
                json.dumps({"version": "4.20260115.2", "android_version_code": expected_vc}),
                encoding="utf-8",
            )
            meta_tampered = tmp / "TAMPERED.json"
            meta_tampered.write_text(
                json.dumps({"version": "4.20260115.2", "android_version_code": expected_vc + 1}),
                encoding="utf-8",
            )

            base_env = {
                **os.environ,
                "PYTHON_BIN": sys.executable,
                "SCRIPT_DIR": str(repo_root / "android-app"),
                "MERGED_MANIFEST": str(dst_manifest),
                "IS_WINDOWS": "0",
            }
            base_env.pop("CHAOSTERM_DERIVED_VERSION", None)
            base_env.pop("CHAOSTERM_RELEASE_META_PATH", None)
            runner = "set -euo pipefail\nto_host_path() { printf '%s\\n' \"$1\"; }\n" + stage_block
            runner_sh = tmp / "stage_runner.sh"
            runner_sh.write_text(runner, encoding="utf-8", newline="\n")

            # 1) Valid CHAOSTERM_RELEASE_META_PATH stamps versionName/versionCode.
            rm_proc = subprocess.run(
                [bash_exe, str(runner_sh)],
                env={**base_env, "CHAOSTERM_RELEASE_META_PATH": str(meta_valid)},
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                rm_proc.returncode,
                0,
                msg=f"rm_proc failed:\nstdout={rm_proc.stdout!r}\nstderr={rm_proc.stderr!r}",
            )
            self.assertTrue(
                dst_manifest.exists(),
                msg=f"dst_manifest missing: {dst_manifest} tmp={sorted(p.name for p in tmp.iterdir())} stdout={rm_proc.stdout!r} stderr={rm_proc.stderr!r}",
            )
            merged_xml = dst_manifest.read_text(encoding="utf-8")
            self.assertIn(f'android:versionCode="{expected_vc}"', merged_xml)
            self.assertIn('android:versionName="4.20260115.2"', merged_xml)

            # 2) Valid CHAOSTERM_RELEASE_META_PATH + matching CHAOSTERM_DERIVED_VERSION succeeds.
            subprocess.run(
                [bash_exe, str(runner_sh)],
                env={
                    **base_env,
                    "CHAOSTERM_RELEASE_META_PATH": str(meta_valid),
                    "CHAOSTERM_DERIVED_VERSION": "v4.20260115.2",
                },
                capture_output=True,
                text=True,
                check=True,
            )

            # 3) Conflicting CHAOSTERM_DERIVED_VERSION fails closed.
            conflict = subprocess.run(
                [bash_exe, str(runner_sh)],
                env={
                    **base_env,
                    "CHAOSTERM_RELEASE_META_PATH": str(meta_valid),
                    "CHAOSTERM_DERIVED_VERSION": "4.20260115.3",
                },
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(conflict.returncode, 0)
            self.assertIn("conflicts with", conflict.stderr)

            # 4) Tampered CHAOSTERM_RELEASE_META_PATH fails closed.
            tampered = subprocess.run(
                [bash_exe, str(runner_sh)],
                env={**base_env, "CHAOSTERM_RELEASE_META_PATH": str(meta_tampered)},
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(tampered.returncode, 0)
            self.assertTrue(src_manifest.is_file())

            # 5) Whitespace-only CHAOSTERM_RELEASE_META_PATH does not invoke to_host_path and keeps manifest default.
            ws_runner = (
                "set -euo pipefail\n"
                'to_host_path() { case "$1" in [[:space:]]*|*[[:space:]]) echo "UNEXPECTED_WS_HOST_PATH" >&2; exit 99;; esac; printf \'%s\\n\' "$1"; }\n'
                + stage_block
            )
            ws_runner_sh = tmp / "ws_stage_runner.sh"
            ws_runner_sh.write_text(ws_runner, encoding="utf-8", newline="\n")
            ws_proc = subprocess.run(
                [bash_exe, str(ws_runner_sh)],
                env={**base_env, "CHAOSTERM_RELEASE_META_PATH": "   "},
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertNotIn("UNEXPECTED_WS_HOST_PATH", ws_proc.stderr)

            # 6) Leading/trailing whitespace around CHAOSTERM_RELEASE_META_PATH is trimmed before to_host_path.
            padded_proc = subprocess.run(
                [bash_exe, str(ws_runner_sh)],
                env={**base_env, "CHAOSTERM_RELEASE_META_PATH": f"  {meta_valid}  "},
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertNotIn("UNEXPECTED_WS_HOST_PATH", padded_proc.stderr)
            padded_xml = dst_manifest.read_text(encoding="utf-8")
            self.assertIn(f'android:versionCode="{expected_vc}"', padded_xml)
            self.assertIn('android:versionName="4.20260115.2"', padded_xml)

    def test_build_apk_canonical_calver_auto_derive_and_post_link_check(self) -> None:
        # assert-justified: upgraded literal string greps and regex-only checks to live execution of keystore branches and exact CalVer assertions in an isolated non-shallow git repo.
        bash_exe = shutil.which("bash")
        if not bash_exe:
            self.skipTest("bash not available on PATH")
        repo_root = SCRIPTS_DIR.parent
        build_apk = repo_root / "android-app" / "build-apk.sh"
        script_text = build_apk.read_text(encoding="utf-8")
        stage_start = script_text.index("# Stage 0600 AndroidManifest.merged.xml")
        stage_end = script_text.index('\necho "[1/7]', stage_start)
        stage_block = script_text[stage_start:stage_end]
        post_start = script_text.index("# Post-link canonical CalVer sanity check")
        post_end = script_text.index('\necho "[3/7]', post_start)
        post_block = script_text[post_start:post_end]
        ks_start = script_text.index('if [ -n "${CHAOSTERM_RELEASE_STORE_FILE:-}" ]; then')
        ks_end = script_text.index('\n"$PYTHON_BIN" -c \'import pathlib, shutil', ks_start)
        ks_block = script_text[ks_start:ks_end]

        import ct_version  # noqa: PLC0415

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            # 0) Execute actual keystore-branch selection (covers release.yml non-canonical store file,
            #    canonical keystore path, and ephemeral debug keystore).
            ks_other = tmp / "other-release.p12"
            ks_other.write_bytes(b"KS")
            canon_dir = tmp / "canon-secrets"
            canon_dir.mkdir()
            canon_ks = canon_dir / "android-release-signing.p12"
            canon_ks.write_bytes(b"KS")
            canon_meta = canon_dir / "android-release-signing.json"
            canon_meta.write_text(json.dumps({"alias": "a", "keystore_password": "p"}), encoding="utf-8")
            ks_runner = (
                "set -euo pipefail\n"
                "to_posix_path() { printf '%s\\n' \"$1\"; }\n"
                "to_host_path() { printf '%s\\n' \"$1\"; }\n"
                "verify_keystore_perms_and_backup() { return 0; }\n"
                f'BUILD_DIR="{tmp / "build"}"\n'
                f'CANONICAL_KEYSTORE="{canon_ks}"\n'
                f'CANONICAL_META="{canon_meta}"\n'
                f'CANONICAL_SECRETS_DIR="{canon_dir}"\n'
                f'LEGACY_REPO_KEYSTORE="{tmp / "legacy.p12"}"\n'
                f'SEALED_LOCK_ASSETS="{tmp / "absent-lock.properties"}"\n'
                f'PYTHON_BIN="{sys.executable}"\n'
                'IS_WINDOWS=0\nIS_CANONICAL_RELEASE_BUILD=0\nKEYSTORE_PATH=""\nSTORE_PASS=""\nKEY_PASS=""\nKEY_ALIAS=""\n'
                + ks_block
                + '\nprintf "CANON=%s\\n" "$IS_CANONICAL_RELEASE_BUILD"\n'
            )
            ks_runner_sh = tmp / "ks_runner.sh"
            ks_runner_sh.write_text(ks_runner, encoding="utf-8", newline="\n")
            for label, extra_env, expected in (
                (
                    "release-yml-non-canonical-store-file",
                    {"CHAOSTERM_RELEASE_STORE_FILE": str(ks_other), "ALLOW_EPHEMERAL_DEBUG_KEYSTORE": "0"},
                    "CANON=1",
                ),
                (
                    "explicit-canonical-store-file",
                    {"CHAOSTERM_RELEASE_STORE_FILE": str(canon_ks), "ALLOW_EPHEMERAL_DEBUG_KEYSTORE": "0"},
                    "CANON=1",
                ),
                (
                    "implicit-canonical-keystore",
                    {"ALLOW_EPHEMERAL_DEBUG_KEYSTORE": "0"},
                    "CANON=1",
                ),
                (
                    "ephemeral-debug-keystore",
                    {"ALLOW_EPHEMERAL_DEBUG_KEYSTORE": "1"},
                    "CANON=0",
                ),
            ):
                ks_env = {**os.environ, **extra_env}
                if "CHAOSTERM_RELEASE_STORE_FILE" not in extra_env:
                    ks_env.pop("CHAOSTERM_RELEASE_STORE_FILE", None)
                ks_proc = subprocess.run(
                    [bash_exe, str(ks_runner_sh)],
                    env=ks_env,
                    capture_output=True,
                    text=True,
                    check=True,
                )
                self.assertIn(expected, ks_proc.stdout.splitlines(), msg=label)

            # Create a tiny non-shallow git repo so CI shallow clones (fetch-depth: 1) still test auto-derive.
            git_repo = tmp / "non-shallow-repo"
            (git_repo / "scripts").mkdir(parents=True)
            shutil.copy2(repo_root / "scripts" / "ct_version.py", git_repo / "scripts" / "ct_version.py")
            (git_repo / "README.md").write_text("seed\n", encoding="utf-8")
            git_env = {
                **os.environ,
                "GIT_AUTHOR_NAME": "Test",
                "GIT_AUTHOR_EMAIL": "calver@example.com",
                "GIT_AUTHOR_DATE": "2026-01-15T12:00:00Z",
                "GIT_COMMITTER_NAME": "Test",
                "GIT_COMMITTER_EMAIL": "calver@example.com",
                "GIT_COMMITTER_DATE": "2026-01-15T12:00:00Z",
            }
            subprocess.run(["git", "init"], cwd=git_repo, env=git_env, capture_output=True, check=True)
            subprocess.run(["git", "add", "."], cwd=git_repo, env=git_env, capture_output=True, check=True)
            subprocess.run(["git", "commit", "-m", "seed"], cwd=git_repo, env=git_env, capture_output=True, check=True)
            expected_auto_ver = "4.20260115.0"
            expected_auto_vc = ct_version.version_to_android_code(expected_auto_ver)

            dst_manifest = tmp / "AndroidManifest.merged.xml"
            runner = "set -euo pipefail\nto_host_path() { printf '%s\\n' \"$1\"; }\n" + stage_block
            runner_sh = tmp / "stage_runner.sh"
            runner_sh.write_text(runner, encoding="utf-8", newline="\n")
            base_env = {
                **os.environ,
                "PYTHON_BIN": sys.executable,
                "SCRIPT_DIR": str(repo_root / "android-app"),
                "REPO_ROOT": str(git_repo),
                "MERGED_MANIFEST": str(dst_manifest),
                "IS_WINDOWS": "0",
            }
            base_env.pop("CHAOSTERM_DERIVED_VERSION", None)
            base_env.pop("CHAOSTERM_RELEASE_META_PATH", None)

            # 1) Canonical build with unset version env auto-derives via ct_version.py --derive-from-git.
            auto_proc = subprocess.run(
                [bash_exe, str(runner_sh)],
                env={**base_env, "IS_CANONICAL_RELEASE_BUILD": "1"},
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                auto_proc.returncode,
                0,
                msg=f"auto_proc failed:\nstdout={auto_proc.stdout}\nstderr={auto_proc.stderr}",
            )
            self.assertIn(f"Auto-derived canonical release CalVer: {expected_auto_ver}", auto_proc.stdout)
            self.assertTrue(
                dst_manifest.exists(),
                msg=f"dst_manifest missing: {dst_manifest} tmp={sorted(p.name for p in tmp.iterdir())} stdout={auto_proc.stdout!r} stderr={auto_proc.stderr!r}",
            )
            auto_xml = dst_manifest.read_text(encoding="utf-8")
            vc_m = re.search(r'android:versionCode="(\d+)"', auto_xml)
            vn_m = re.search(r'android:versionName="([^"]+)"', auto_xml)
            self.assertIsNotNone(vc_m)
            self.assertIsNotNone(vn_m)
            if vc_m is None or vn_m is None:
                self.fail("Missing android:versionCode or android:versionName in staged canonical manifest")
            self.assertEqual(int(vc_m.group(1)), expected_auto_vc)
            self.assertEqual(vn_m.group(1), expected_auto_ver)
            self.assertGreater(int(vc_m.group(1)), ct_version.FALLBACK_VERSION_CODE)

            # 2) Whitespace-only CHAOSTERM_DERIVED_VERSION / CHAOSTERM_RELEASE_META_PATH still auto-derive.
            ws_canon = subprocess.run(
                [bash_exe, str(runner_sh)],
                env={
                    **base_env,
                    "IS_CANONICAL_RELEASE_BUILD": "1",
                    "CHAOSTERM_DERIVED_VERSION": "   ",
                    "CHAOSTERM_RELEASE_META_PATH": "   ",
                },
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                ws_canon.returncode,
                0,
                msg=f"ws_canon failed:\nstdout={ws_canon.stdout}\nstderr={ws_canon.stderr}",
            )
            self.assertIn(f"Auto-derived canonical release CalVer: {expected_auto_ver}", ws_canon.stdout)

            # 3) Canonical build fails closed when git is unavailable for --derive-from-git.
            no_git_bin = tmp / "no-git-bin"
            no_git_bin.mkdir()
            no_git_env = {
                k: os.environ[k]
                for k in ("SYSTEMROOT", "SystemRoot", "WINDIR", "TEMP", "TMP", "PATHEXT", "COMSPEC")
                if k in os.environ
            }
            no_git_env.update(
                {
                    "PATH": str(no_git_bin),
                    "PYTHON_BIN": sys.executable,
                    "SCRIPT_DIR": str(repo_root / "android-app"),
                    "REPO_ROOT": str(git_repo),
                    "MERGED_MANIFEST": str(dst_manifest),
                    "IS_WINDOWS": "0",
                    "IS_CANONICAL_RELEASE_BUILD": "1",
                }
            )
            fail_canon = subprocess.run(
                [bash_exe, str(runner_sh)],
                env=no_git_env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(fail_canon.returncode, 0)
            self.assertIn("auto-derive CalVer", fail_canon.stderr)

            # 4) Canonical build rejects wrong major or 'v'-prefixed version stamped explicitly.
            bad_major = subprocess.run(
                [bash_exe, str(runner_sh)],
                env={
                    **base_env,
                    "IS_CANONICAL_RELEASE_BUILD": "1",
                    "CHAOSTERM_DERIVED_VERSION": "3.20261228.5",
                },
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(bad_major.returncode, 0)
            self.assertIn("major 3 != expected 4", bad_major.stderr)

            # 5) Ephemeral build works offline without git and keeps fallback versionCode/versionName.
            eph_proc = subprocess.run(
                [bash_exe, str(runner_sh)],
                env={**no_git_env, "IS_CANONICAL_RELEASE_BUILD": "0"},
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                eph_proc.returncode,
                0,
                msg=f"eph_proc failed:\nstdout={eph_proc.stdout}\nstderr={eph_proc.stderr}",
            )
            self.assertNotIn("Auto-derived", eph_proc.stdout)
            eph_xml = dst_manifest.read_text(encoding="utf-8")
            self.assertIn(f'android:versionCode="{ct_version.FALLBACK_VERSION_CODE}"', eph_xml)
            self.assertIn(f'android:versionName="{ct_version.FALLBACK_VERSION}"', eph_xml)

            # 6) Post-link badging check accepts valid CalVer > 31 and fails closed on downgrade/mismatch/missing/'v'/non-ASCII.
            stub_aapt2 = tmp / "aapt2"
            stub_aapt2.write_text('#!/bin/sh\nprintf \'%s\\n\' "$STUB_BADGING"\n', encoding="utf-8", newline="\n")
            if os.name != "nt":
                os.chmod(stub_aapt2, 0o700)
            post_runner = (
                "set -euo pipefail\n"
                "to_host_path() { printf '%s\\n' \"$1\"; }\n"
                f'AAPT2="{stub_aapt2}"\n'
                f'UNALIGNED_APK="{tmp / "dummy.apk"}"\n'
                + post_block
            )
            post_runner_sh = tmp / "post_runner.sh"
            post_runner_sh.write_text(post_runner, encoding="utf-8", newline="\n")
            valid_vc = ct_version.version_to_android_code("4.20261228.5")
            ok_post = subprocess.run(
                [bash_exe, str(post_runner_sh)],
                env={
                    **base_env,
                    "IS_CANONICAL_RELEASE_BUILD": "1",
                    "STUB_BADGING": f"package: name='io.shafthq.chaosterm.android' versionCode='{valid_vc}' versionName='4.20261228.5'",
                },
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                ok_post.returncode,
                0,
                msg=f"ok_post failed:\nstdout={ok_post.stdout}\nstderr={ok_post.stderr}",
            )
            self.assertIn("versionCode=400361005", ok_post.stdout)

            for bad_label, bad_badging, expected_err in (
                ("fallback-31", "package: name='io.shafthq.chaosterm.android' versionCode='31' versionName='4.3.5'", "Invalid commit-derived version"),
                ("low-vc", "package: name='io.shafthq.chaosterm.android' versionCode='31' versionName='4.20261228.5'", "must be > fallback"),
                ("mismatch", f"package: name='io.shafthq.chaosterm.android' versionCode='{valid_vc + 1}' versionName='4.20261228.5'", "!= expected"),
                ("wrong-major", f"package: name='io.shafthq.chaosterm.android' versionCode='{ct_version.version_to_android_code('3.20261228.5')}' versionName='3.20261228.5'", "major 3 != expected 4"),
                ("v-prefix", f"package: name='io.shafthq.chaosterm.android' versionCode='{valid_vc}' versionName='v4.20261228.5'", "must not have v prefix"),
                ("non-ascii-digits", "package: name='io.shafthq.chaosterm.android' versionCode='\u0664\u0660\u0660' versionName='4.20261228.5'", "not an ASCII positive integer"),
                ("missing", "package: name='io.shafthq.chaosterm.android'", "missing versionCode or versionName"),
            ):
                bad_post = subprocess.run(
                    [bash_exe, str(post_runner_sh)],
                    env={**base_env, "IS_CANONICAL_RELEASE_BUILD": "1", "STUB_BADGING": bad_badging},
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(bad_post.returncode, 0, msg=bad_label)
                self.assertIn(expected_err, bad_post.stderr, msg=bad_label)

    def test_extract_cert_sha1_colon_openssl_and_keytool_parity_no_hashlib_sha1(self) -> None:
        src = (SCRIPTS_DIR / "provision_and_lock.py").read_text(encoding="utf-8")
        self.assertNotIn("hashlib.sha1", src)

        keytool_bin, openssl_bin = pal._require_keytool_or_openssl()
        with tempfile.TemporaryDirectory() as tmpdir:
            identity = pal.ensure_apk_release_keystore(Path(tmpdir))
            cert_der = pal._export_apk_cert_der(
                keystore_path=identity.keystore_path,
                password=identity.keystore_password,
                alias=identity.alias,
                keytool_bin=keytool_bin,
                openssl_bin=openssl_bin,
            )
            self.assertRegex(identity.sha1_colon, r"^[0-9A-F]{2}(:[0-9A-F]{2}){19}$")
            if openssl_bin:
                fp_openssl = pal._extract_cert_sha1_colon(cert_der, keytool_bin=None, openssl_bin=openssl_bin)
                self.assertEqual(fp_openssl, identity.sha1_colon)
            if keytool_bin:
                fp_keytool = pal._extract_cert_sha1_colon(cert_der, keytool_bin=keytool_bin, openssl_bin=None)
                self.assertEqual(fp_keytool, identity.sha1_colon)
                fp_fallback = pal._extract_cert_sha1_colon(
                    cert_der,
                    keytool_bin=keytool_bin,
                    openssl_bin="/nonexistent-openssl-fallback-probe",
                )
                self.assertEqual(fp_fallback, identity.sha1_colon)
            with self.assertRaises(RuntimeError):
                pal._extract_cert_sha1_colon(b"", keytool_bin=keytool_bin, openssl_bin=openssl_bin)
            with self.assertRaises(RuntimeError):
                pal._extract_cert_sha1_colon(cert_der, keytool_bin=None, openssl_bin=None)


if __name__ == "__main__":
    unittest.main(verbosity=2)
