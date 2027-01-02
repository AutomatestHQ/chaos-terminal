import Foundation
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif
import XCTest
@testable import CaliberTerminalKit

final class CaliberLiveTransportE2ETests: XCTestCase {

    // MARK: - Loopback TLS 1.3 WebSocket Daemon Harness

    private static let serverScript = #"""
import base64
import hashlib
import json
import os
import select
import signal
import socket
import ssl
import struct
import sys
import threading

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

def parse_args(argv):
    opts = {"cert": None, "key": None, "log": None, "tls12_only": False, "stall_auth": False}
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--cert":
            opts["cert"] = argv[i + 1]
            i += 2
        elif a == "--key":
            opts["key"] = argv[i + 1]
            i += 2
        elif a == "--log":
            opts["log"] = argv[i + 1]
            i += 2
        elif a == "--tls12-only":
            opts["tls12_only"] = True
            i += 1
        elif a == "--stall-auth":
            opts["stall_auth"] = True
            i += 1
        else:
            i += 1
    return opts

def read_exact(conn, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)

def read_http_headers(conn):
    buf = bytearray()
    while b"\r\n\r\n" not in buf:
        chunk = conn.recv(4096)
        if not chunk:
            return None
        buf.extend(chunk)
        if len(buf) > 32768:
            return None
    idx = buf.index(b"\r\n\r\n")
    return bytes(buf[:idx + 4]), bytes(buf[idx + 4:])

def read_ws_frame(conn, leftover):
    def need(n):
        while len(leftover) < n:
            chunk = conn.recv(4096)
            if not chunk:
                return False
            leftover.extend(chunk)
        return True

    if not need(2):
        return None
    b0 = leftover[0]
    b1 = leftover[1]
    del leftover[:2]
    opcode = b0 & 0x0F
    masked = (b1 & 0x80) != 0
    length = b1 & 0x7F
    if length == 126:
        if not need(2):
            return None
        length = struct.unpack("!H", bytes(leftover[:2]))[0]
        del leftover[:2]
    elif length == 127:
        if not need(8):
            return None
        length = struct.unpack("!Q", bytes(leftover[:8]))[0]
        del leftover[:8]
    mask = b""
    if masked:
        if not need(4):
            return None
        mask = bytes(leftover[:4])
        del leftover[:4]
    if not need(length):
        return None
    payload = bytes(leftover[:length])
    del leftover[:length]
    if masked:
        payload = bytes(payload[i] ^ mask[i & 3] for i in range(length))
    return opcode, payload

def send_ws_frame(conn, opcode, payload):
    header = bytearray([0x80 | opcode])
    n = len(payload)
    if n <= 125:
        header.append(n)
    elif n <= 0xFFFF:
        header.append(126)
        header.extend(struct.pack("!H", n))
    else:
        header.append(127)
        header.extend(struct.pack("!Q", n))
    conn.sendall(bytes(header) + payload)

def log_frame(log_lock, log_path, obj):
    with log_lock:
        with open(log_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(obj, separators=(",", ":")) + "\n")
            fh.flush()

def handle_client(raw_conn, ctx, log_lock, log_path, stall_auth=False):
    conn = None
    try:
        raw_conn.settimeout(10.0)
        conn = ctx.wrap_socket(raw_conn, server_side=True)
        conn.settimeout(15.0)
        hdr = read_http_headers(conn)
        if hdr is None:
            return
        header_bytes, rest = hdr
        lines = header_bytes.decode("utf-8", errors="replace").split("\r\n")
        ws_key = None
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                if k.strip().lower() == "sec-websocket-key":
                    ws_key = v.strip()
        if not ws_key:
            return
        accept = base64.b64encode(hashlib.sha1((ws_key + WS_GUID).encode("ascii")).digest()).decode("ascii")
        resp = (
            "HTTP/1.1 101 Switching Protocols\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
        ).encode("ascii")
        conn.sendall(resp)
        leftover = bytearray(rest)
        while True:
            frame = read_ws_frame(conn, leftover)
            if frame is None:
                break
            opcode, payload = frame
            if opcode == 0x8:
                try:
                    send_ws_frame(conn, 0x8, b"")
                except Exception:
                    pass
                break
            if opcode == 0x9:
                send_ws_frame(conn, 0xA, payload)
                continue
            if opcode == 0xA:
                continue
            if opcode != 0x1:
                continue
            msg = json.loads(payload.decode("utf-8"))
            log_frame(log_lock, log_path, msg)
            mtype = msg.get("type")
            req_id = msg.get("requestId")
            if mtype == "AUTH_HELLO":
                if stall_auth:
                    continue
                reply = {
                    "type": "AUTH_OK",
                    "requestId": req_id,
                    "code": "OK",
                    "message": "authenticated",
                    "sudoSupported": True,
                    "allowSudo": False,
                    "hostOsFamily": "linux",
                    "sessions": [
                        {
                            "sessionId": "sess-1",
                            "id": "sess-1",
                            "title": "Main Shell",
                            "cwd": "/tmp",
                            "cols": 80,
                            "rows": 24,
                            "backend": "tmux",
                            "alive": True,
                            "running": True,
                            "exitCode": 0,
                            "lastLine": "ready",
                        }
                    ],
                }
                send_ws_frame(conn, 0x1, json.dumps(reply).encode("utf-8"))
            elif mtype == "SESSION_LIST":
                reply = {
                    "type": "SESSION_LIST",
                    "requestId": req_id,
                    "sessions": [
                        {
                            "sessionId": "sess-1",
                            "title": "Main Shell",
                            "cwd": "/tmp",
                            "cols": 80,
                            "rows": 24,
                            "backend": "tmux",
                            "alive": True,
                            "exitCode": 0,
                            "lastLine": "ready",
                        }
                    ],
                }
                send_ws_frame(conn, 0x1, json.dumps(reply).encode("utf-8"))
            elif mtype == "SESSION_INPUT":
                sid = msg.get("sessionId") or ""
                raw_b64 = msg.get("dataBase64") or ""
                raw_in = base64.b64decode(raw_b64) if raw_b64 else b""
                if raw_in == b"\x03":
                    out_bytes = b"^C\n"
                else:
                    out_bytes = b"echo:" + raw_in
                reply = {
                    "type": "SESSION_OUTPUT",
                    "sessionId": sid,
                    "dataBase64": base64.b64encode(out_bytes).decode("ascii"),
                    "isReplay": False,
                }
                send_ws_frame(conn, 0x1, json.dumps(reply).encode("utf-8"))
            elif mtype == "PING":
                reply = {"type": "PONG", "requestId": req_id}
                send_ws_frame(conn, 0x1, json.dumps(reply).encode("utf-8"))
            elif mtype == "SESSION_STOP":
                reply = {
                    "type": "SESSION_EXITED",
                    "sessionId": msg.get("sessionId") or "",
                    "exitCode": 0,
                }
                send_ws_frame(conn, 0x1, json.dumps(reply).encode("utf-8"))
    except Exception:
        pass
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
        else:
            try:
                raw_conn.close()
            except Exception:
                pass

def main():
    opts = parse_args(sys.argv[1:])
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=opts["cert"], keyfile=opts["key"])
    if opts["tls12_only"]:
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    else:
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.maximum_version = ssl.TLSVersion.TLSv1_3

    log_lock = threading.Lock()
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(16)
    srv.settimeout(0.2)
    port = srv.getsockname()[1]

    stop_flag = threading.Event()

    def on_term(_sig, _frame):
        stop_flag.set()
        try:
            srv.close()
        except Exception:
            pass
        raise SystemExit(0)

    signal.signal(signal.SIGTERM, on_term)
    signal.signal(signal.SIGINT, on_term)

    stdin_fd = sys.stdin.fileno()
    print(f"READY {port}", flush=True)
    try:
        while not stop_flag.is_set():
            readable, _, _ = select.select([srv, stdin_fd], [], [], 0.2)
            if stdin_fd in readable:
                break
            if srv in readable:
                try:
                    client, _addr = srv.accept()
                except OSError:
                    break
                t = threading.Thread(
                    target=handle_client,
                    args=(client, ctx, log_lock, opts["log"], opts["stall_auth"]),
                    daemon=True,
                )
                t.start()
    except SystemExit:
        pass
    finally:
        try:
            srv.close()
        except Exception:
            pass
        os._exit(0)

if __name__ == "__main__":
    main()
"""#

    private final class EphemeralCertBundle {
        let dir: URL
        let certPem: URL
        let keyPem: URL
        let certDer: Data
        let spkiSha256Hex: String

        init(isCa: Bool) throws {
            let fm = FileManager.default
            let tmp = fm.temporaryDirectory.appendingPathComponent("ct-e2e-\(UUID().uuidString)")
            try fm.createDirectory(at: tmp, withIntermediateDirectories: true)
            self.dir = tmp
            self.certPem = tmp.appendingPathComponent("cert.pem")
            self.keyPem = tmp.appendingPathComponent("key.pem")
            let cfgUrl = tmp.appendingPathComponent("openssl.cnf")
            let derUrl = tmp.appendingPathComponent("cert.der")
            let bcLine = isCa
                ? "basicConstraints=critical,CA:TRUE"
                : "basicConstraints=critical,CA:FALSE"
            let kuLine = isCa
                ? "keyUsage = critical, keyCertSign, cRLSign"
                : "keyUsage = critical, digitalSignature"
            let cfg = """
            [req]
            distinguished_name = dn
            x509_extensions = v3_ext
            prompt = no

            [dn]
            CN = 127.0.0.1

            [v3_ext]
            \(bcLine)
            \(kuLine)
            subjectAltName = IP:127.0.0.1
            """
            try cfg.write(to: cfgUrl, atomically: true, encoding: .utf8)

            try Self.runProcess(
                "/usr/bin/env",
                args: [
                    "openssl", "req", "-x509",
                    "-newkey", "ec",
                    "-pkeyopt", "ec_paramgen_curve:prime256v1",
                    "-nodes",
                    "-days", "1",
                    "-config", cfgUrl.path,
                    "-keyout", keyPem.path,
                    "-out", certPem.path,
                ]
            )
            try Self.runProcess(
                "/usr/bin/env",
                args: [
                    "openssl", "x509",
                    "-in", certPem.path,
                    "-outform", "DER",
                    "-out", derUrl.path,
                ]
            )
            let der = try Data(contentsOf: derUrl)
            self.certDer = der
            let spkiDer = try CaliberSpkiPinVerifier.extractSpkiDer(fromX509CertificateDer: der)
            self.spkiSha256Hex = CaliberSpkiPinVerifier.sha256Hex(spkiDer)
        }

        func cleanup() {
            try? FileManager.default.removeItem(at: dir)
        }

        static func runProcess(_ exec: String, args: [String]) throws {
            let p = Process()
            p.executableURL = URL(fileURLWithPath: exec)
            p.arguments = args
            let errPipe = Pipe()
            p.standardOutput = Pipe()
            p.standardError = errPipe
            try p.run()
            p.waitUntilExit()
            guard p.terminationStatus == 0 else {
                let errData = errPipe.fileHandleForReading.readDataToEndOfFile()
                let errStr = String(decoding: errData, as: UTF8.self)
                throw NSError(
                    domain: "CaliberE2ECert",
                    code: Int(p.terminationStatus),
                    userInfo: [NSLocalizedDescriptionKey: "openssl failed: \(errStr)"]
                )
            }
        }
    }

    private final class LoopbackWsServer {
        let process: Process
        let port: Int
        let logUrl: URL
        private let scriptUrl: URL
        private let stopPipe: Pipe
        private let outPipe: Pipe

        init(cert: EphemeralCertBundle, tls12Only: Bool = false, stallAuth: Bool = false) throws {
            self.scriptUrl = cert.dir.appendingPathComponent("ws_server.py")
            self.logUrl = cert.dir.appendingPathComponent("received_\(UUID().uuidString).jsonl")
            FileManager.default.createFile(atPath: logUrl.path, contents: Data())
            try CaliberLiveTransportE2ETests.serverScript.write(to: scriptUrl, atomically: true, encoding: .utf8)

            let proc = Process()
            proc.executableURL = URL(fileURLWithPath: "/usr/bin/env")
            var args = ["python3", "-u", scriptUrl.path, "--cert", cert.certPem.path, "--key", cert.keyPem.path, "--log", logUrl.path]
            if tls12Only {
                args.append("--tls12-only")
            }
            if stallAuth {
                args.append("--stall-auth")
            }
            proc.arguments = args
            let inPipe = Pipe()
            let outPipe = Pipe()
            proc.standardInput = inPipe
            proc.standardOutput = outPipe
            proc.standardError = Pipe()
            try proc.run()
            self.process = proc
            self.stopPipe = inPipe
            self.outPipe = outPipe

            let readyLine = PipeLineReader(handle: outPipe.fileHandleForReading).readLine()
            guard let line = readyLine, line.hasPrefix("READY "),
                  let parsedPort = Int(line.dropFirst("READY ".count).trimmingCharacters(in: .whitespacesAndNewlines))
            else {
                try? inPipe.fileHandleForWriting.close()
                proc.terminate()
                proc.waitUntilExit()
                throw NSError(
                    domain: "CaliberE2EServer",
                    code: 1,
                    userInfo: [NSLocalizedDescriptionKey: "Server did not emit READY <port>"]
                )
            }
            self.port = parsedPort
        }

        func receivedFrames() throws -> [[String: Any]] {
            let data = try Data(contentsOf: logUrl)
            guard !data.isEmpty, let text = String(data: data, encoding: .utf8) else {
                return []
            }
            var frames: [[String: Any]] = []
            for line in text.split(separator: "\n") {
                if let obj = try JSONSerialization.jsonObject(with: Data(line.utf8)) as? [String: Any] {
                    frames.append(obj)
                }
            }
            return frames
        }

        private let stopLock = NSLock()
        private var stopped = false

        func stop() {
            stopLock.lock()
            if stopped {
                stopLock.unlock()
                return
            }
            stopped = true
            stopLock.unlock()
            try? stopPipe.fileHandleForWriting.write(contentsOf: Data("STOP\n".utf8))
            try? stopPipe.fileHandleForWriting.close()
            try? outPipe.fileHandleForReading.close()
            if process.isRunning {
                process.terminate()
                let deadline = Date().addingTimeInterval(2.0)
                while process.isRunning && Date() < deadline {
                    Thread.sleep(forTimeInterval: 0.02)
                }
                if process.isRunning {
                    #if canImport(Darwin) || canImport(Glibc)
                    _ = kill(process.processIdentifier, SIGKILL)
                    #endif
                }
            }
            process.waitUntilExit()
        }
    }

    private final class PipeLineReader: @unchecked Sendable {
        private let handle: FileHandle
        private var buffer = Data()

        init(handle: FileHandle) {
            self.handle = handle
        }

        func readLine() -> String? {
            while true {
                if let nl = buffer.firstIndex(of: 0x0A) {
                    let lineData = buffer[buffer.startIndex..<nl]
                    buffer = Data(buffer[buffer.index(after: nl)...])
                    return String(data: Data(lineData), encoding: .utf8)
                }
                let chunk = handle.availableData
                if chunk.isEmpty {
                    if buffer.isEmpty { return nil }
                    let tail = String(data: buffer, encoding: .utf8)
                    buffer = Data()
                    return tail
                }
                buffer.append(chunk)
            }
        }
    }

    #if os(Linux)
    /// Linux test-only real TLS 1.3 socket relay calling `CaliberSpkiPinVerifier.verifyLeafCertificateDer`.
    private final class LoopbackLinuxTlsWebSocketChannel: CaliberWebSocketChannel, @unchecked Sendable {
        private static let relayScript = #"""
import base64
import json
import os
import select
import signal
import socket
import ssl
import sys

def main():
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    signal.signal(signal.SIGINT, lambda *_: sys.exit(0))
    host = sys.argv[1]
    port = int(sys.argv[2])
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    raw = socket.create_connection((host, port), timeout=10.0)
    tls_sock = ctx.wrap_socket(raw, server_hostname=host)
    tls_ver = tls_sock.version() or ""
    der = tls_sock.getpeercert(binary_form=True)
    chain_b64 = [base64.b64encode(der).decode("ascii")] if der else []
    print(json.dumps({"tlsVersion": tls_ver, "chainDer": chain_b64}), flush=True)

    stdin_fd = sys.stdin.fileno()
    in_buf = bytearray()

    def read_cmd_line():
        while b"\n" not in in_buf:
            chunk = os.read(stdin_fd, 65536)
            if not chunk:
                return None
            in_buf.extend(chunk)
        idx = in_buf.index(b"\n")
        line = bytes(in_buf[:idx]).decode("utf-8", errors="replace").strip()
        del in_buf[:idx + 1]
        return line

    decision = read_cmd_line()
    if decision != "PROCEED":
        tls_sock.close()
        return

    # Single-threaded select loop avoids concurrent recv/sendall on TLS 1.3 SSLSocket.
    # Drain stdin before non-blocking recv so TLS 1.3 NewSessionTicket records never deadlock TX.
    tls_open = True
    stdin_open = True

    def drain_stdin_lines():
        nonlocal stdin_open
        while b"\n" in in_buf:
            idx = in_buf.index(b"\n")
            line = bytes(in_buf[:idx]).decode("utf-8", errors="replace").strip()
            del in_buf[:idx + 1]
            if line == "CLOSE":
                stdin_open = False
                return
            if line.startswith("TX "):
                tls_sock.settimeout(10.0)
                tls_sock.sendall(base64.b64decode(line[3:]))

    try:
        while tls_open and stdin_open:
            drain_stdin_lines()
            if not stdin_open:
                break
            readable, _, _ = select.select([tls_sock, stdin_fd], [], [], 15.0)
            if not readable:
                continue
            if stdin_fd in readable:
                chunk = os.read(stdin_fd, 65536)
                if not chunk:
                    stdin_open = False
                else:
                    in_buf.extend(chunk)
                    drain_stdin_lines()
            if tls_sock in readable and stdin_open:
                try:
                    tls_sock.settimeout(0.0)
                    data = tls_sock.recv(65536)
                    if not data:
                        print("EOF", flush=True)
                        tls_open = False
                    else:
                        print("RX " + base64.b64encode(data).decode("ascii"), flush=True)
                except (ssl.SSLWantReadError, ssl.SSLWantWriteError, BlockingIOError):
                    pass
                except Exception:
                    print("EOF", flush=True)
                    tls_open = False
    finally:
        try:
            tls_sock.close()
        except Exception:
            pass
        os._exit(0)

if __name__ == "__main__":
    main()
"""#

        private let lock = NSLock()
        private let writeLock = NSLock()
        private let ioQueue = DispatchQueue(label: "io.shafthq.chaosterm.e2e.linux-tls-io", attributes: .concurrent)
        private var process: Process?
        private var stdinHandle: FileHandle?
        private var lineReader: PipeLineReader?
        private var scriptUrl: URL?
        private var verifiedPeerSpkiStorage: String?
        private var receiveBuffer = Data()
        private var fragmentedOpcode: UInt8?
        private var fragmentedPayload = Data()
        private var closed = false

        var verifiedPeerSpkiSha256Hex: String? {
            withLock { verifiedPeerSpkiStorage }
        }

        private func withLock<T>(_ body: () throws -> T) rethrows -> T {
            lock.lock()
            defer { lock.unlock() }
            return try body()
        }

        private func withWriteLock<T>(_ body: () throws -> T) rethrows -> T {
            writeLock.lock()
            defer { writeLock.unlock() }
            return try body()
        }

        func connect(target: CaliberTransportTarget) async throws {
            let tmpScript = FileManager.default.temporaryDirectory
                .appendingPathComponent("ct-linux-tls-\(UUID().uuidString).py")
            try Self.relayScript.write(to: tmpScript, atomically: true, encoding: .utf8)

            let proc = Process()
            proc.executableURL = URL(fileURLWithPath: "/usr/bin/env")
            proc.arguments = ["python3", "-u", tmpScript.path, target.host, String(target.port)]
            let inPipe = Pipe()
            let outPipe = Pipe()
            proc.standardInput = inPipe
            proc.standardOutput = outPipe
            proc.standardError = Pipe()
            try proc.run()

            let reader = PipeLineReader(handle: outPipe.fileHandleForReading)
            withWriteLock {
                self.stdinHandle = inPipe.fileHandleForWriting
            }
            withLock {
                self.process = proc
                self.lineReader = reader
                self.scriptUrl = tmpScript
                self.verifiedPeerSpkiStorage = nil
                self.receiveBuffer = Data()
                self.fragmentedOpcode = nil
                self.fragmentedPayload = Data()
                self.closed = false
            }

            guard let hsLine = await readLineAsync(reader: reader),
                  let hsObj = try? JSONSerialization.jsonObject(with: Data(hsLine.utf8)) as? [String: Any],
                  let tlsVersion = hsObj["tlsVersion"] as? String,
                  let chainB64 = hsObj["chainDer"] as? [String]
            else {
                await close()
                throw CaliberTransportError.handshakeFailed("TLS relay did not report handshake")
            }

            let chainDer = chainB64.compactMap { Data(base64Encoded: $0) }
            let verification = CaliberSpkiPinVerifier.verifyLeafCertificateDer(
                chainDer: chainDer,
                tlsProtocol: tlsVersion,
                currentSpkiHex: target.currentSpkiSha256Hex,
                nextSpkiHex: target.nextSpkiSha256Hex
            )
            switch verification {
            case .success(let verifiedSpki):
                withLock { self.verifiedPeerSpkiStorage = verifiedSpki }
                writeLine("PROCEED")
            case .failure(let err):
                writeLine("ABORT")
                await close()
                throw err
            }

            let wsKey = CaliberRfc6455Codec.generateWebSocketKey()
            let expectedAccept = CaliberRfc6455Codec.expectedAcceptHeader(for: wsKey)
            let upgradeReq = try CaliberRfc6455Codec.buildUpgradeRequest(
                host: target.host,
                port: target.port,
                path: target.wsPath,
                webSocketKey: wsKey
            )
            try sendRaw(upgradeReq)
            let headerData = try await readUpgradeHeaders()
            try CaliberRfc6455Codec.validateUpgradeResponse(headerData, expectedAccept: expectedAccept)
        }

        func send(text: String) async throws {
            guard !isChannelClosed() else {
                throw CaliberTransportError.notConnected
            }
            let frame = try CaliberRfc6455Codec.encodeClientFrame(
                opcode: CaliberRfc6455Codec.opcodeText,
                payload: Data(text.utf8)
            )
            try sendRaw(frame)
        }

        private enum ReceiveStep {
            case closed
            case needData(PipeLineReader?)
            case sendPong(Data)
            case continueReading
            case closeAndReturnNil
            case emitText(String)
        }

        private func pollNextReceiveStep() throws -> ReceiveStep {
            try withLock {
                if closed {
                    return .closed
                }
                guard let frame = try CaliberRfc6455Codec.decodeServerFrame(from: &receiveBuffer) else {
                    return .needData(lineReader)
                }
                if frame.opcode == CaliberRfc6455Codec.opcodePing {
                    return .sendPong(frame.payload)
                }
                if frame.opcode == CaliberRfc6455Codec.opcodePong {
                    return .continueReading
                }
                if frame.opcode == CaliberRfc6455Codec.opcodeClose {
                    return .closeAndReturnNil
                }
                if frame.opcode == CaliberRfc6455Codec.opcodeText
                    || frame.opcode == CaliberRfc6455Codec.opcodeBinary {
                    if fragmentedOpcode != nil {
                        throw CaliberTransportError.protocolError("New data frame started before FIN")
                    }
                    if frame.fin {
                        guard let text = String(data: frame.payload, encoding: .utf8) else {
                            throw CaliberTransportError.protocolError("Invalid UTF-8 frame")
                        }
                        return .emitText(text)
                    }
                    fragmentedOpcode = frame.opcode
                    fragmentedPayload = frame.payload
                    return .continueReading
                }
                if frame.opcode == CaliberRfc6455Codec.opcodeContinuation {
                    guard fragmentedOpcode != nil else {
                        throw CaliberTransportError.protocolError("Unexpected continuation frame")
                    }
                    if fragmentedPayload.count + frame.payload.count > CaliberRfc6455Codec.maxPayloadBytes {
                        throw CaliberTransportError.frameTooLarge
                    }
                    fragmentedPayload.append(frame.payload)
                    if frame.fin {
                        let full = fragmentedPayload
                        fragmentedOpcode = nil
                        fragmentedPayload = Data()
                        guard let text = String(data: full, encoding: .utf8) else {
                            throw CaliberTransportError.protocolError("Invalid UTF-8 fragmented frame")
                        }
                        return .emitText(text)
                    }
                    return .continueReading
                }
                throw CaliberTransportError.protocolError("Unsupported opcode")
            }
        }

        func receive() async throws -> String? {
            while true {
                switch try pollNextReceiveStep() {
                case .closed:
                    return nil
                case .closeAndReturnNil:
                    await close()
                    return nil
                case .continueReading:
                    continue
                case .sendPong(let payload):
                    if let pong = try? CaliberRfc6455Codec.encodeClientFrame(
                        opcode: CaliberRfc6455Codec.opcodePong,
                        payload: payload
                    ) {
                        try? sendRaw(pong)
                    }
                    continue
                case .emitText(let text):
                    return text
                case .needData(let reader):
                    guard let chunk = await readNextRxChunkAsync(reader: reader), !chunk.isEmpty else {
                        await close()
                        return nil
                    }
                    withLock {
                        receiveBuffer.append(chunk)
                    }
                }
            }
        }

        func close() async {
            let (proc, script): (Process?, URL?) = withLock {
                if closed {
                    return (nil, nil)
                }
                closed = true
                let p = process
                process = nil
                let s = scriptUrl
                scriptUrl = nil
                lineReader = nil
                receiveBuffer = Data()
                fragmentedOpcode = nil
                fragmentedPayload = Data()
                return (p, s)
            }

            withWriteLock {
                let inH = stdinHandle
                stdinHandle = nil
                if let inH {
                    try? inH.write(contentsOf: Data("CLOSE\n".utf8))
                    try? inH.close()
                }
            }

            if let proc {
                await withCheckedContinuation { (cont: CheckedContinuation<Void, Never>) in
                    ioQueue.async {
                        if proc.isRunning {
                            proc.terminate()
                        }
                        proc.waitUntilExit()
                        cont.resume()
                    }
                }
            }
            if let script {
                try? FileManager.default.removeItem(at: script)
            }
        }

        private func isChannelClosed() -> Bool {
            withLock { closed }
        }

        private func writeLine(_ line: String) {
            withWriteLock {
                guard let handle = stdinHandle else { return }
                try? handle.write(contentsOf: Data((line + "\n").utf8))
            }
        }

        private func sendRaw(_ data: Data) throws {
            try withWriteLock {
                guard !isChannelClosed(), let handle = stdinHandle else {
                    throw CaliberTransportError.notConnected
                }
                let line = "TX \(data.base64EncodedString())\n"
                try handle.write(contentsOf: Data(line.utf8))
            }
        }

        private func readLineAsync(reader: PipeLineReader?) async -> String? {
            guard let reader else { return nil }
            return await withCheckedContinuation { cont in
                ioQueue.async {
                    cont.resume(returning: reader.readLine())
                }
            }
        }

        private func readNextRxChunkAsync(reader: PipeLineReader?) async -> Data? {
            guard let reader else { return nil }
            return await withCheckedContinuation { cont in
                ioQueue.async {
                    while let line = reader.readLine() {
                        if line == "EOF" {
                            cont.resume(returning: nil)
                            return
                        }
                        if line.hasPrefix("RX ") {
                            cont.resume(returning: Data(base64Encoded: String(line.dropFirst(3))))
                            return
                        }
                    }
                    cont.resume(returning: nil)
                }
            }
        }

        private func readUpgradeHeaders() async throws -> Data {
            let delimiter = Data([0x0D, 0x0A, 0x0D, 0x0A])
            while true {
                let (hdr, reader): (Data?, PipeLineReader?) = withLock {
                    if let range = receiveBuffer.range(of: delimiter) {
                        let h = Data(receiveBuffer[receiveBuffer.startIndex..<range.upperBound])
                        receiveBuffer = Data(receiveBuffer[range.upperBound...])
                        return (h, nil)
                    }
                    return (nil, lineReader)
                }
                if let hdr {
                    return hdr
                }
                guard let chunk = await readNextRxChunkAsync(reader: reader), !chunk.isEmpty else {
                    throw CaliberTransportError.handshakeFailed("EOF before HTTP 101 headers")
                }
                withLock {
                    receiveBuffer.append(chunk)
                }
            }
        }
    }
    #endif

    private static func makeChannel() -> CaliberWebSocketChannel {
        #if canImport(Network) && canImport(Security)
        return CaliberNwTlsWebSocketChannel(connectTimeoutSeconds: 8.0)
        #elseif os(Linux)
        return LoopbackLinuxTlsWebSocketChannel()
        #else
        fatalError("Unsupported test platform")
        #endif
    }

    private final class EventCollector: @unchecked Sendable {
        private let lock = NSLock()
        private let timeoutQueue = DispatchQueue(label: "io.shafthq.chaosterm.e2e.waiter-timeout")
        private var events: [CaliberTransportEvent] = []
        private var nextWaiterId: UInt64 = 1
        private var outputWaiters: [(UInt64, String, CheckedContinuation<Bool, Never>)] = []
        private var exitWaiters: [(UInt64, String, CheckedContinuation<Bool, Never>)] = []

        func record(_ event: CaliberTransportEvent) {
            var toResume: [CheckedContinuation<Bool, Never>] = []
            lock.lock()
            events.append(event)
            if case .outputReceived(_, let text, _) = event {
                var remaining: [(UInt64, String, CheckedContinuation<Bool, Never>)] = []
                for entry in outputWaiters {
                    if text.contains(entry.1) {
                        toResume.append(entry.2)
                    } else {
                        remaining.append(entry)
                    }
                }
                outputWaiters = remaining
            } else if case .sessionExited(let sid, _) = event {
                var remaining: [(UInt64, String, CheckedContinuation<Bool, Never>)] = []
                for entry in exitWaiters {
                    if sid == entry.1 {
                        toResume.append(entry.2)
                    } else {
                        remaining.append(entry)
                    }
                }
                exitWaiters = remaining
            }
            lock.unlock()
            for cont in toResume {
                cont.resume(returning: true)
            }
        }

        func snapshot() -> [CaliberTransportEvent] {
            lock.lock()
            defer { lock.unlock() }
            return events
        }

        func waitForOutput(containing needle: String, timeoutSeconds: Double = 10.0) async -> Bool {
            await withCheckedContinuation { (cont: CheckedContinuation<Bool, Never>) in
                lock.lock()
                let alreadyFound = events.contains {
                    if case .outputReceived(_, let text, _) = $0 {
                        return text.contains(needle)
                    }
                    return false
                }
                if alreadyFound {
                    lock.unlock()
                    cont.resume(returning: true)
                    return
                }
                let wid = nextWaiterId
                nextWaiterId &+= 1
                outputWaiters.append((wid, needle, cont))
                lock.unlock()
                timeoutQueue.asyncAfter(deadline: .now() + timeoutSeconds) { [weak self] in
                    guard let self else { return }
                    self.lock.lock()
                    if let idx = self.outputWaiters.firstIndex(where: { $0.0 == wid }) {
                        let removed = self.outputWaiters.remove(at: idx)
                        self.lock.unlock()
                        removed.2.resume(returning: false)
                    } else {
                        self.lock.unlock()
                    }
                }
            }
        }

        func waitForSessionExited(sessionId: String, timeoutSeconds: Double = 10.0) async -> Bool {
            await withCheckedContinuation { (cont: CheckedContinuation<Bool, Never>) in
                lock.lock()
                let alreadyFound = events.contains {
                    if case .sessionExited(let sid, _) = $0 {
                        return sid == sessionId
                    }
                    return false
                }
                if alreadyFound {
                    lock.unlock()
                    cont.resume(returning: true)
                    return
                }
                let wid = nextWaiterId
                nextWaiterId &+= 1
                exitWaiters.append((wid, sessionId, cont))
                lock.unlock()
                timeoutQueue.asyncAfter(deadline: .now() + timeoutSeconds) { [weak self] in
                    guard let self else { return }
                    self.lock.lock()
                    if let idx = self.exitWaiters.firstIndex(where: { $0.0 == wid }) {
                        let removed = self.exitWaiters.remove(at: idx)
                        self.lock.unlock()
                        removed.2.resume(returning: false)
                    } else {
                        self.lock.unlock()
                    }
                }
            }
        }
    }

    // MARK: - E2E Tests

    func testLoopbackTls13ValidPrimaryPinFullRpcRoundTrip() async throws {
        let cert = try EphemeralCertBundle(isCa: false)
        defer { cert.cleanup() }
        let server = try LoopbackWsServer(cert: cert)
        defer { server.stop() }

        let collector = EventCollector()
        let client = CaliberLiveTransportClient(
            channelFactory: { Self.makeChannel() },
            onEvent: { collector.record($0) }
        )

        let profile = CaliberPersistedHostProfile(
            hostId: "loopback-e2e",
            displayName: "Loopback Daemon",
            lanHost: "127.0.0.1",
            lanPort: server.port,
            currentSpkiSha256Hex: cert.spkiSha256Hex
        )

        try await client.connect(profile: profile, preference: .lanOnly, authIdToken: "test-token")
        let snap = await client.currentSnapshot()
        XCTAssertEqual(snap.state, .connected(path: .lanMtls))
        let sessions = await client.activeSessions()
        XCTAssertEqual(sessions.count, 1)
        XCTAssertEqual(sessions[0].sessionId, "sess-1")

        try await client.sendCommandLine("echo hello-pdca2", sessionId: "sess-1")
        let gotEcho = await collector.waitForOutput(containing: "hello-pdca2")
        XCTAssertTrue(gotEcho, "Timed out waiting for SESSION_OUTPUT echo")

        try await client.sendControlKey("CTRL+C", sessionId: "sess-1")
        let gotCtrlC = await collector.waitForOutput(containing: "^C")
        XCTAssertTrue(gotCtrlC, "Timed out waiting for CTRL+C echo")

        try await client.sendResize(sessionId: "sess-1", cols: 120, rows: 40)
        try await client.renameSession(sessionId: "sess-1", title: "Build Shell")
        try await client.detachSession(sessionId: "sess-1")
        try await client.terminateSession(sessionId: "sess-1", force: true)
        let gotExit = await collector.waitForSessionExited(sessionId: "sess-1")
        XCTAssertTrue(gotExit, "Timed out waiting for SESSION_EXITED")
        await client.disconnect()

        server.stop()
        let frames = try server.receivedFrames()
        let types = frames.compactMap { $0["type"] as? String }
        XCTAssertTrue(types.contains("AUTH_HELLO"))
        XCTAssertTrue(types.contains("SESSION_INPUT"))
        XCTAssertTrue(types.contains("SESSION_RESIZE"))
        XCTAssertTrue(types.contains("SESSION_RENAME"))
        XCTAssertTrue(types.contains("SESSION_DETACH"))
        XCTAssertTrue(types.contains("SESSION_STOP"))

        let ctrlCFound = frames.contains {
            ($0["type"] as? String) == "SESSION_INPUT"
                && ($0["dataBase64"] as? String) == Data([0x03]).base64EncodedString()
        }
        XCTAssertTrue(ctrlCFound, "Server must receive raw 0x03 CTRL+C byte")

        let resizeFound = frames.contains {
            ($0["type"] as? String) == "SESSION_RESIZE"
                && ($0["cols"] as? Int) == 120
                && ($0["rows"] as? Int) == 40
        }
        XCTAssertTrue(resizeFound)

        let renameFound = frames.contains {
            ($0["type"] as? String) == "SESSION_RENAME"
                && ($0["title"] as? String) == "Build Shell"
        }
        XCTAssertTrue(renameFound)

        let stopFound = frames.contains {
            ($0["type"] as? String) == "SESSION_STOP"
                && ($0["force"] as? Bool) == true
        }
        XCTAssertTrue(stopFound)
    }

    func testLoopbackTls13RotationNextSpkiPinSucceeds() async throws {
        let cert = try EphemeralCertBundle(isCa: false)
        defer { cert.cleanup() }
        let server = try LoopbackWsServer(cert: cert)
        defer { server.stop() }

        let client = CaliberLiveTransportClient(channelFactory: { Self.makeChannel() })
        let dummyPrimary = String(repeating: "0", count: 64)
        let profile = CaliberPersistedHostProfile(
            hostId: "rotation-e2e",
            displayName: "Rotated Daemon",
            lanHost: "127.0.0.1",
            lanPort: server.port,
            currentSpkiSha256Hex: dummyPrimary,
            nextSpkiSha256Hex: cert.spkiSha256Hex
        )

        let saltHex = "00112233445566778899aabbccddeeff"
        try await client.connect(
            profile: profile,
            preference: .lanOnly,
            authIdToken: "rot-token",
            clientDeviceSealHash: "seal-hash",
            installationSaltHex: saltHex
        )
        let snap = await client.currentSnapshot()
        XCTAssertEqual(snap.state, .connected(path: .lanMtls))
        await client.disconnect()

        server.stop()
        let frames = try server.receivedFrames()
        let hello = try XCTUnwrap(frames.first { ($0["type"] as? String) == "AUTH_HELLO" })
        let ts = try XCTUnwrap((hello["timestampMs"] as? NSNumber)?.int64Value)
        let nonce = try XCTUnwrap(hello["nonceHex"] as? String)
        let actualHmac = try XCTUnwrap(hello["transcriptHmacHex"] as? String)
        let expectedRotatedHmac = try XCTUnwrap(
            CaliberSpkiPinVerifier.computeAuthHelloTranscriptHmacHex(
                installationSaltHex: saltHex,
                idToken: "rot-token",
                clientAndroidIdHash: nil,
                clientDeviceSealHash: "seal-hash",
                timestampMs: ts,
                nonceHex: nonce,
                serverSpkiHex: cert.spkiSha256Hex
            )
        )
        XCTAssertEqual(actualHmac, expectedRotatedHmac, "AUTH_HELLO HMAC must bind verified rotated peer SPKI")
    }

    func testLoopbackTls13WrongSpkiPinFailsClosed() async throws {
        let cert = try EphemeralCertBundle(isCa: false)
        defer { cert.cleanup() }
        let server = try LoopbackWsServer(cert: cert)
        defer { server.stop() }

        let client = CaliberLiveTransportClient(channelFactory: { Self.makeChannel() })
        let wrongPin = String(repeating: "f", count: 64)
        let profile = CaliberPersistedHostProfile(
            hostId: "wrong-pin-e2e",
            displayName: "Wrong Pin",
            lanHost: "127.0.0.1",
            lanPort: server.port,
            currentSpkiSha256Hex: wrongPin
        )

        do {
            try await client.connect(profile: profile, preference: .lanOnly)
            XCTFail("Expected pinMismatch error")
        } catch let err as CaliberTransportError {
            XCTAssertEqual(err, .pinMismatch)
            XCTAssertEqual(err.redactedErrorCode, "PinMismatch")
        }

        let snap = await client.currentSnapshot()
        XCTAssertEqual(snap.state, .offline(errorCode: "PinMismatch"))
        server.stop()
        let frames = try server.receivedFrames()
        XCTAssertFalse(frames.contains { ($0["type"] as? String) == "AUTH_HELLO" })
    }

    func testLoopbackTls12DowngradeRejectedFailClosed() async throws {
        let cert = try EphemeralCertBundle(isCa: false)
        defer { cert.cleanup() }
        let server = try LoopbackWsServer(cert: cert, tls12Only: true)
        defer { server.stop() }

        let client = CaliberLiveTransportClient(channelFactory: { Self.makeChannel() })
        let profile = CaliberPersistedHostProfile(
            hostId: "tls12-e2e",
            displayName: "TLS 1.2 Only",
            lanHost: "127.0.0.1",
            lanPort: server.port,
            currentSpkiSha256Hex: cert.spkiSha256Hex
        )

        do {
            try await client.connect(profile: profile, preference: .lanOnly)
            XCTFail("Expected TLS 1.2 downgrade rejection")
        } catch let err as CaliberTransportError {
            let rejected = (err == .tlsVersionDowngrade) || {
                if case .handshakeFailed = err { return true }
                return false
            }()
            XCTAssertTrue(rejected, "Unexpected error: \(err)")
        }

        server.stop()
        let frames = try server.receivedFrames()
        XCTAssertFalse(frames.contains { ($0["type"] as? String) == "AUTH_HELLO" })
    }

    func testLoopbackTls13StalledAuthTimesOutFailClosed() async throws {
        let cert = try EphemeralCertBundle(isCa: false)
        defer { cert.cleanup() }
        let server = try LoopbackWsServer(cert: cert, stallAuth: true)
        defer { server.stop() }

        let client = CaliberLiveTransportClient(
            channelFactory: { Self.makeChannel() },
            authTimeoutSeconds: 0.6
        )
        let profile = CaliberPersistedHostProfile(
            hostId: "stall-auth-e2e",
            displayName: "Stalled Auth Daemon",
            lanHost: "127.0.0.1",
            lanPort: server.port,
            currentSpkiSha256Hex: cert.spkiSha256Hex
        )

        do {
            try await client.connect(profile: profile, preference: .lanOnly)
            XCTFail("Expected auth timeout error")
        } catch let err as CaliberTransportError {
            XCTAssertEqual(err, .timeout)
            XCTAssertEqual(err.redactedErrorCode, "Timeout")
        }

        let snap = await client.currentSnapshot()
        XCTAssertEqual(snap.state, .offline(errorCode: "Timeout"))
        server.stop()
        let frames = try server.receivedFrames()
        XCTAssertTrue(
            frames.contains { ($0["type"] as? String) == "AUTH_HELLO" },
            "Server must receive AUTH_HELLO before client times out waiting for AUTH_OK"
        )
    }

    func testSpkiVerifierRejectsCaCertMultiCertChainAndMalformedDer() throws {
        let caCert = try EphemeralCertBundle(isCa: true)
        defer { caCert.cleanup() }
        let leafCert = try EphemeralCertBundle(isCa: false)
        defer { leafCert.cleanup() }

        XCTAssertTrue(try CaliberSpkiPinVerifier.isCaCertificate(x509CertificateDer: caCert.certDer))
        XCTAssertFalse(try CaliberSpkiPinVerifier.isCaCertificate(x509CertificateDer: leafCert.certDer))

        let caResult = CaliberSpkiPinVerifier.verifyLeafCertificateDer(
            chainDer: [caCert.certDer],
            tlsProtocol: "TLSv1.3",
            currentSpkiHex: caCert.spkiSha256Hex,
            nextSpkiHex: nil
        )
        XCTAssertEqual(caResult, .failure(.caCertificateRejected))

        let chain2Result = CaliberSpkiPinVerifier.verifyLeafCertificateDer(
            chainDer: [leafCert.certDer, caCert.certDer],
            tlsProtocol: "TLSv1.3",
            currentSpkiHex: leafCert.spkiSha256Hex,
            nextSpkiHex: nil
        )
        XCTAssertEqual(chain2Result, .failure(.invalidCertificateChain))

        let truncated = leafCert.certDer.prefix(max(1, leafCert.certDer.count / 2))
        XCTAssertThrowsError(try CaliberSpkiPinVerifier.extractSpkiDer(fromX509CertificateDer: Data(truncated)))
        let malformedResult = CaliberSpkiPinVerifier.verifyLeafCertificateDer(
            chainDer: [Data(truncated)],
            tlsProtocol: "TLSv1.3",
            currentSpkiHex: leafCert.spkiSha256Hex,
            nextSpkiHex: nil
        )
        XCTAssertEqual(malformedResult, .failure(.invalidCertificateChain))

        let sha256Abc = CaliberSpkiPinVerifier.sha256Hex(Data("abc".utf8))
        XCTAssertEqual(
            sha256Abc,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        )
    }

    func testWsEnvelopeAndRfc6455CodecAndFailoverTargetResolution() throws {
        // WsEnvelope round-trip checks including legacy id/running keys.
        let legacyJson = """
        {"type":"AUTH_OK","requestId":"r1","code":"OK","sudoSupported":true,"allowSudo":false,"hostOsFamily":"darwin","sessions":[{"id":"s-legacy","title":"Old","running":true,"cols":100,"rows":30}]}
        """
        let decodedLegacy = try CaliberWsEnvelopeCodec.decode(legacyJson)
        XCTAssertEqual(decodedLegacy.type, CaliberWsEnvelope.typeAuthOk)
        XCTAssertEqual(decodedLegacy.sessions.count, 1)
        XCTAssertEqual(decodedLegacy.sessions[0].sessionId, "s-legacy")
        XCTAssertTrue(decodedLegacy.sessions[0].alive)
        XCTAssertEqual(decodedLegacy.sudoSupported, true)
        XCTAssertEqual(decodedLegacy.allowSudo, false)
        XCTAssertEqual(decodedLegacy.hostOsFamily, "darwin")

        let builders: [CaliberWsEnvelope] = [
            CaliberWsEnvelope.authHello(requestId: "1", idToken: "tok", deviceSeal: "seal", nonceHex: "abcd"),
            CaliberWsEnvelope.sessionList(requestId: "2"),
            CaliberWsEnvelope.sessionAttach(requestId: "3", sessionId: "s1"),
            CaliberWsEnvelope.sessionInput(requestId: "4", sessionId: "s1", rawBytes: Data("ls\n".utf8)),
            CaliberWsEnvelope.sessionResize(requestId: "5", sessionId: "s1", cols: 90, rows: 32, forceRedraw: true),
            CaliberWsEnvelope.sessionSignal(requestId: "6", sessionId: "s1", signal: "SIGINT"),
            CaliberWsEnvelope.sessionRename(requestId: "7", sessionId: "s1", title: "Renamed"),
            CaliberWsEnvelope.sessionDetach(requestId: "8", sessionId: "s1"),
            CaliberWsEnvelope.sessionStop(requestId: "9", sessionId: "s1", force: true),
            CaliberWsEnvelope.updateHostSettings(requestId: "10", allowSudo: true),
            CaliberWsEnvelope.ping(requestId: "11"),
            CaliberWsEnvelope.pong(requestId: "12"),
        ]
        for env in builders {
            let enc = try CaliberWsEnvelopeCodec.encode(env)
            let dec = try CaliberWsEnvelopeCodec.decode(enc)
            XCTAssertEqual(dec.type, env.type)
            XCTAssertEqual(dec.requestId, env.requestId)
        }
        XCTAssertEqual(
            String(data: builders[3].decodedOutputData(), encoding: .utf8),
            "ls\n"
        )

        // Control key encoder.
        XCTAssertEqual(CaliberControlKeyEncoder.wireBytes(for: "ESC"), Data([0x1B]))
        XCTAssertEqual(CaliberControlKeyEncoder.wireBytes(for: "TAB"), Data([0x09]))
        XCTAssertEqual(CaliberControlKeyEncoder.wireBytes(for: "CTRL+C"), Data([0x03]))
        XCTAssertEqual(CaliberControlKeyEncoder.wireBytes(for: "UP"), Data("\u{1B}[A".utf8))
        XCTAssertEqual(CaliberControlKeyEncoder.wireBytes(for: "DOWN"), Data("\u{1B}[B".utf8))
        XCTAssertEqual(CaliberControlKeyEncoder.wireBytes(for: "LEFT"), Data("\u{1B}[D".utf8))
        XCTAssertEqual(CaliberControlKeyEncoder.wireBytes(for: "RIGHT"), Data("\u{1B}[C".utf8))
        XCTAssertEqual(CaliberControlKeyEncoder.wireBytes(for: "ENTER"), Data([0x0D]))
        XCTAssertNil(CaliberControlKeyEncoder.wireBytes(for: "UNKNOWN"))

        // RFC 6455 known test vector (RFC 6455 Section 4.2.2).
        XCTAssertEqual(
            CaliberRfc6455Codec.expectedAcceptHeader(for: "dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        )

        let reqBytes = try CaliberRfc6455Codec.buildUpgradeRequest(
            host: "127.0.0.1",
            port: 9443,
            path: "/chaosterm/ws",
            webSocketKey: "dGhlIHNhbXBsZSBub25jZQ=="
        )
        XCTAssertTrue(String(decoding: reqBytes, as: UTF8.self).contains("GET /chaosterm/ws HTTP/1.1\r\n"))

        // CRLF / header-injection rejection in buildUpgradeRequest & resolveTargets.
        XCTAssertThrowsError(
            try CaliberRfc6455Codec.buildUpgradeRequest(
                host: "127.0.0.1",
                port: 9443,
                path: "/ws\r\nX-Injected: 1",
                webSocketKey: "dGhlIHNhbXBsZSBub25jZQ=="
            )
        )
        XCTAssertThrowsError(
            try CaliberRfc6455Codec.buildUpgradeRequest(
                host: "127.0.0.1\r\nEvil: 1",
                port: 9443,
                path: "/ws",
                webSocketKey: "dGhlIHNhbXBsZSBub25jZQ=="
            )
        )
        let crlfRelayProfile = CaliberPersistedHostProfile(
            hostId: "crlf-test",
            displayName: "CRLF",
            lanHost: "",
            lanPort: 9443,
            internetEndpoint: "wss://relay.example.invalid/ws%0D%0AX-Injected:%201",
            currentSpkiSha256Hex: String(repeating: "a", count: 64)
        )
        XCTAssertTrue(
            CaliberTransportTarget.resolveTargets(for: crlfRelayProfile, preference: .internetOnly).isEmpty,
            "Percent-encoded CRLF in relay path must be rejected fail-closed"
        )

        let goodResp = Data(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: keep-alive, Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n".utf8
        )
        XCTAssertNoThrow(
            try CaliberRfc6455Codec.validateUpgradeResponse(goodResp, expectedAccept: "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")
        )
        let badResp = Data(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: wrong==\r\n\r\n".utf8
        )
        XCTAssertThrowsError(
            try CaliberRfc6455Codec.validateUpgradeResponse(badResp, expectedAccept: "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")
        )

        // Client frame is masked (RFC 6455 §5.1); decodeServerFrame must reject masked server frames.
        let payload = Data("hello-rfc6455".utf8)
        let clientEncoded = try CaliberRfc6455Codec.encodeClientFrame(
            opcode: CaliberRfc6455Codec.opcodeText,
            payload: payload,
            maskKey: [0x12, 0x34, 0x56, 0x78]
        )
        XCTAssertEqual(clientEncoded[1] & 0x80, 0x80)
        var maskedServerFrame = clientEncoded
        XCTAssertThrowsError(
            try CaliberRfc6455Codec.decodeServerFrame(from: &maskedServerFrame),
            "Masked server-to-client frame must be rejected per RFC 6455"
        )

        // Unmasked server frame round-trip & partial read.
        var unmaskedServer = Data([0x81, UInt8(payload.count)])
        unmaskedServer.append(payload)
        var partial = Data(unmaskedServer.prefix(4))
        XCTAssertNil(try CaliberRfc6455Codec.decodeServerFrame(from: &partial))
        var full = unmaskedServer
        let decoded = try CaliberRfc6455Codec.decodeServerFrame(from: &full)
        XCTAssertEqual(decoded?.fin, true)
        XCTAssertEqual(decoded?.opcode, CaliberRfc6455Codec.opcodeText)
        XCTAssertEqual(decoded?.payload, payload)
        XCTAssertTrue(full.isEmpty)

        // Non-minimal 16-bit length rejected.
        var nonMinimal16 = Data([0x81, 126, 0x00, 0x05, 0x61, 0x62, 0x63, 0x64, 0x65])
        XCTAssertThrowsError(try CaliberRfc6455Codec.decodeServerFrame(from: &nonMinimal16))

        // Locked-build AUTH_HELLO HMAC-SHA256 transcript helper (RFC 4231 test vector check too).
        let rfc4231Mac = CaliberSpkiPinVerifier.hmacSha256Hex(
            key: Data(repeating: 0x0b, count: 20),
            message: Data("Hi There".utf8)
        )
        XCTAssertEqual(
            rfc4231Mac,
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        )
        let transcriptMac = CaliberSpkiPinVerifier.computeAuthHelloTranscriptHmacHex(
            installationSaltHex: "00112233445566778899aabbccddeeff",
            idToken: "tok",
            clientAndroidIdHash: nil,
            clientDeviceSealHash: "seal",
            timestampMs: 1_700_000_000_000,
            nonceHex: String(repeating: "a", count: 32),
            serverSpkiHex: String(repeating: "b", count: 64)
        )
        XCTAssertEqual(transcriptMac?.count, 64)

        // Oversized payload rejected.
        let huge = Data(repeating: 0x41, count: CaliberRfc6455Codec.maxPayloadBytes + 1)
        XCTAssertThrowsError(
            try CaliberRfc6455Codec.encodeClientFrame(opcode: CaliberRfc6455Codec.opcodeText, payload: huge)
        ) { err in
            XCTAssertEqual(err as? CaliberTransportError, .frameTooLarge)
        }

        // RSV bit violation rejected.
        var badRsv = Data([0xC1, 0x00])
        XCTAssertThrowsError(try CaliberRfc6455Codec.decodeServerFrame(from: &badRsv))

        // Failover target resolution.
        let pin = String(repeating: "a", count: 64)
        let profile = CaliberPersistedHostProfile(
            hostId: "h1",
            displayName: "Workstation",
            lanHost: "192.0.2.10",
            lanPort: 9443,
            internetEndpoint: "wss://relay.example.invalid:8443/custom/ws",
            currentSpkiSha256Hex: pin
        )
        let autoTargets = CaliberTransportTarget.resolveTargets(for: profile, preference: .auto)
        XCTAssertEqual(autoTargets.map(\.path), [.lanMtls, .internetWssE2ee])
        XCTAssertEqual(autoTargets[0].host, "192.0.2.10")
        XCTAssertEqual(autoTargets[0].port, 9443)
        XCTAssertEqual(autoTargets[1].host, "relay.example.invalid")
        XCTAssertEqual(autoTargets[1].port, 8443)
        XCTAssertEqual(autoTargets[1].wsPath, "/custom/ws")

        XCTAssertEqual(
            CaliberTransportTarget.resolveTargets(for: profile, preference: .lanOnly).map(\.path),
            [.lanMtls]
        )
        XCTAssertEqual(
            CaliberTransportTarget.resolveTargets(for: profile, preference: .internetOnly).map(\.path),
            [.internetWssE2ee]
        )
        XCTAssertTrue(
            CaliberTransportTarget.resolveTargets(for: profile, preference: .beaconOnly).isEmpty
        )
    }
}
