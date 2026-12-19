Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if ($args.Count -lt 4) {
    [Console]::Error.WriteLine("Usage: windows_conpty_bridge.ps1 <cols> <rows> <cwd> <cmd> [args...]")
    exit 2
}

$initCols = [int]$args[0]
$initRows = [int]$args[1]
$workDir = [string]$args[2]
$cmdVec = @()
for ($i = 3; $i -lt $args.Count; $i++) {
    $cmdVec += [string]$args[$i]
}

Add-Type -Language CSharp -TypeDefinition @"
using System;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using Microsoft.Win32.SafeHandles;

public static class HostWinConPtyBridge {
    private const uint EXTENDED_STARTUPINFO_PRESENT = 0x00080000;
    private static readonly IntPtr PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE = (IntPtr)0x00020016;
    private const uint HANDLE_FLAG_INHERIT = 0x00000001;
    private const int STARTF_USESTDHANDLES = 0x00000100;
    private const uint INFINITE = 0xFFFFFFFF;

    private const byte OP_DATA = 0x01;
    private const byte OP_RESIZE = 0x02;
    private const byte OP_SIGNAL = 0x03;
    private const byte OP_CLOSE = 0x04;

    private static readonly byte[] PM_9001_ON = new byte[] { 0x1B, 0x5B, 0x3F, 0x39, 0x30, 0x30, 0x31, 0x68 };
    private static readonly byte[] PM_9001_OFF = new byte[] { 0x1B, 0x5B, 0x3F, 0x39, 0x30, 0x30, 0x31, 0x6C };
    private static readonly byte[] PM_1004_ON = new byte[] { 0x1B, 0x5B, 0x3F, 0x31, 0x30, 0x30, 0x34, 0x68 };
    private static readonly byte[] PM_1004_OFF = new byte[] { 0x1B, 0x5B, 0x3F, 0x31, 0x30, 0x30, 0x34, 0x6C };
    private static readonly byte[][] STRIPPED_PRIVATE_MODES = new byte[][] { PM_9001_ON, PM_9001_OFF, PM_1004_ON, PM_1004_OFF };

    private static bool BytesEqualAt(byte[] buf, int offset, byte[] pattern, int count) {
        for (int k = 0; k < count; k++) {
            if (buf[offset + k] != pattern[k]) return false;
        }
        return true;
    }

    private static bool MatchesStrippedPrivateMode(byte[] buf, int offset, int rem) {
        if (rem < 8) return false;
        for (int p = 0; p < STRIPPED_PRIVATE_MODES.Length; p++) {
            if (BytesEqualAt(buf, offset, STRIPPED_PRIVATE_MODES[p], 8)) return true;
        }
        return false;
    }

    private static bool IsStrippedPrivateModePrefix(byte[] buf, int offset, int rem) {
        if (rem <= 0 || rem >= 8) return false;
        for (int p = 0; p < STRIPPED_PRIVATE_MODES.Length; p++) {
            if (BytesEqualAt(buf, offset, STRIPPED_PRIVATE_MODES[p], rem)) return true;
        }
        return false;
    }

    public static int FilterConPtyPrivateModes(
            byte[] readBuf, int readLen, byte[] carry, ref int carryLen, byte[] workBuf, byte[] outBuf) {
        int total = carryLen + readLen;
        if (carryLen > 0) {
            Buffer.BlockCopy(carry, 0, workBuf, 0, carryLen);
        }
        if (readLen > 0) {
            Buffer.BlockCopy(readBuf, 0, workBuf, carryLen, readLen);
        }
        carryLen = 0;
        int outLen = 0;
        int i = 0;
        while (i < total) {
            if (workBuf[i] == 0x1B) {
                int rem = total - i;
                if (MatchesStrippedPrivateMode(workBuf, i, rem)) {
                    i += 8;
                    continue;
                }
                if (IsStrippedPrivateModePrefix(workBuf, i, rem)) {
                    Buffer.BlockCopy(workBuf, i, carry, 0, rem);
                    carryLen = rem;
                    break;
                }
            }
            outBuf[outLen++] = workBuf[i++];
        }
        return outLen;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct COORD {
        public short X;
        public short Y;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SECURITY_ATTRIBUTES {
        public int nLength;
        public IntPtr lpSecurityDescriptor;
        public int bInheritHandle;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct STARTUPINFOEX {
        public STARTUPINFO StartupInfo;
        public IntPtr lpAttributeList;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct STARTUPINFO {
        public int cb;
        public string lpReserved;
        public string lpDesktop;
        public string lpTitle;
        public int dwX;
        public int dwY;
        public int dwXSize;
        public int dwYSize;
        public int dwXCountChars;
        public int dwYCountChars;
        public int dwFillAttribute;
        public int dwFlags;
        public short wShowWindow;
        public short cbReserved2;
        public IntPtr lpReserved2;
        public IntPtr hStdInput;
        public IntPtr hStdOutput;
        public IntPtr hStdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PROCESS_INFORMATION {
        public IntPtr hProcess;
        public IntPtr hThread;
        public int dwProcessId;
        public int dwThreadId;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CreatePipe(out IntPtr hReadPipe, out IntPtr hWritePipe, ref SECURITY_ATTRIBUTES lpPipeAttributes, int nSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetHandleInformation(IntPtr hObject, uint dwMask, uint dwFlags);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern int CreatePseudoConsole(COORD size, IntPtr hInput, IntPtr hOutput, uint dwFlags, out IntPtr phPC);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern int ResizePseudoConsole(IntPtr hPC, COORD size);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern void ClosePseudoConsole(IntPtr hPC);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool InitializeProcThreadAttributeList(IntPtr lpAttributeList, int dwAttributeCount, int dwFlags, ref IntPtr lpSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool UpdateProcThreadAttribute(IntPtr lpAttributeList, uint dwFlags, IntPtr attribute, IntPtr lpValue, IntPtr cbSize, IntPtr lpPreviousValue, IntPtr lpReturnSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern void DeleteProcThreadAttributeList(IntPtr lpAttributeList);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CreateProcessW(
        string lpApplicationName,
        StringBuilder lpCommandLine,
        IntPtr lpProcessAttributes,
        IntPtr lpThreadAttributes,
        bool bInheritHandles,
        uint dwCreationFlags,
        IntPtr lpEnvironment,
        string lpCurrentDirectory,
        ref STARTUPINFOEX lpStartupInfo,
        out PROCESS_INFORMATION lpProcessInformation);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint WaitForSingleObject(IntPtr hHandle, uint dwMilliseconds);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetExitCodeProcess(IntPtr hProcess, out uint lpExitCode);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool TerminateProcess(IntPtr hProcess, uint uExitCode);

    private static short ClampShort(int v, int min, int max) {
        return (short)(v < min ? min : (v > max ? max : v));
    }

    private static string QuoteWinArg(string arg) {
        if (string.IsNullOrEmpty(arg)) return "\"\"";
        bool needsQuotes = false;
        foreach (char c in arg) {
            if (c == ' ' || c == '\t' || c == '"') {
                needsQuotes = true;
                break;
            }
        }
        if (!needsQuotes) return arg;
        StringBuilder sb = new StringBuilder();
        sb.Append('"');
        int backslashes = 0;
        foreach (char c in arg) {
            if (c == '\\') {
                backslashes++;
            } else if (c == '"') {
                sb.Append('\\', backslashes * 2 + 1);
                sb.Append('"');
                backslashes = 0;
            } else {
                if (backslashes > 0) {
                    sb.Append('\\', backslashes);
                    backslashes = 0;
                }
                sb.Append(c);
            }
        }
        if (backslashes > 0) {
            sb.Append('\\', backslashes * 2);
        }
        sb.Append('"');
        return sb.ToString();
    }

    private static bool ReadExact(Stream s, byte[] buf, int len) {
        int off = 0;
        while (off < len) {
            int n = s.Read(buf, off, len - off);
            if (n <= 0) return false;
            off += n;
        }
        return true;
    }

    public static int Run(int cols, int rows, string cwd, string[] argv) {
        SECURITY_ATTRIBUTES sa = new SECURITY_ATTRIBUTES();
        sa.nLength = Marshal.SizeOf(typeof(SECURITY_ATTRIBUTES));
        sa.bInheritHandle = 1;

        IntPtr ptyInRead = IntPtr.Zero, ptyInWrite = IntPtr.Zero;
        IntPtr ptyOutRead = IntPtr.Zero, ptyOutWrite = IntPtr.Zero;
        IntPtr hPC = IntPtr.Zero;
        object pcLock = new object();
        bool pcClosed = false;
        Action closePseudoConsole = () => {
            lock (pcLock) {
                if (!pcClosed && hPC != IntPtr.Zero) {
                    pcClosed = true;
                    IntPtr pcToClose = hPC;
                    hPC = IntPtr.Zero;
                    ClosePseudoConsole(pcToClose);
                }
            }
        };
        IntPtr attrList = IntPtr.Zero;
        PROCESS_INFORMATION pi = new PROCESS_INFORMATION();
        object procLock = new object();
        bool procClosed = false;
        Action closeProcessHandle = () => {
            lock (procLock) {
                if (!procClosed && pi.hProcess != IntPtr.Zero) {
                    procClosed = true;
                    IntPtr hp = pi.hProcess;
                    pi.hProcess = IntPtr.Zero;
                    CloseHandle(hp);
                }
            }
        };

        try {
            if (!CreatePipe(out ptyInRead, out ptyInWrite, ref sa, 0)) return 71;
            if (!CreatePipe(out ptyOutRead, out ptyOutWrite, ref sa, 0)) return 71;

            if (!SetHandleInformation(ptyInWrite, HANDLE_FLAG_INHERIT, 0)) return 71;
            if (!SetHandleInformation(ptyOutRead, HANDLE_FLAG_INHERIT, 0)) return 71;

            COORD size = new COORD();
            size.X = ClampShort(cols, 20, 240);
            size.Y = ClampShort(rows, 5, 200);

            int hr = CreatePseudoConsole(size, ptyInRead, ptyOutWrite, 0, out hPC);
            CloseHandle(ptyInRead);
            ptyInRead = IntPtr.Zero;
            CloseHandle(ptyOutWrite);
            ptyOutWrite = IntPtr.Zero;
            if (hr != 0) {
                hPC = IntPtr.Zero;
                return 71;
            }

            IntPtr lpSize = IntPtr.Zero;
            InitializeProcThreadAttributeList(IntPtr.Zero, 1, 0, ref lpSize);
            if (lpSize == IntPtr.Zero || lpSize.ToInt64() <= 0) return 71;
            attrList = Marshal.AllocHGlobal(lpSize);
            if (!InitializeProcThreadAttributeList(attrList, 1, 0, ref lpSize)) {
                Marshal.FreeHGlobal(attrList);
                attrList = IntPtr.Zero;
                return 71;
            }
            if (!UpdateProcThreadAttribute(attrList, 0, PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, hPC, (IntPtr)IntPtr.Size, IntPtr.Zero, IntPtr.Zero)) {
                return 71;
            }

            STARTUPINFOEX si = new STARTUPINFOEX();
            si.StartupInfo.cb = Marshal.SizeOf(typeof(STARTUPINFOEX));
            si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
            si.StartupInfo.hStdInput = IntPtr.Zero;
            si.StartupInfo.hStdOutput = IntPtr.Zero;
            si.StartupInfo.hStdError = IntPtr.Zero;
            si.lpAttributeList = attrList;

            StringBuilder cmdLine = new StringBuilder();
            for (int i = 0; i < argv.Length; i++) {
                if (i > 0) cmdLine.Append(' ');
                cmdLine.Append(QuoteWinArg(argv[i]));
            }

            string targetDir = (!string.IsNullOrWhiteSpace(cwd) && Directory.Exists(cwd)) ? cwd : null;
            if (!CreateProcessW(null, cmdLine, IntPtr.Zero, IntPtr.Zero, false, EXTENDED_STARTUPINFO_PRESENT, IntPtr.Zero, targetDir, ref si, out pi)) {
                return 71;
            }
            CloseHandle(pi.hThread);
            pi.hThread = IntPtr.Zero;

            IntPtr rawInWrite = ptyInWrite;
            ptyInWrite = IntPtr.Zero;
            SafeFileHandle inHandle = new SafeFileHandle(rawInWrite, true);
            FileStream ptyIn;
            try {
                ptyIn = new FileStream(inHandle, FileAccess.Write, 8192, false);
            } catch {
                inHandle.Dispose();
                throw;
            }
            IntPtr rawOutRead = ptyOutRead;
            ptyOutRead = IntPtr.Zero;
            SafeFileHandle outHandle = new SafeFileHandle(rawOutRead, true);
            FileStream ptyOut;
            try {
                ptyOut = new FileStream(outHandle, FileAccess.Read, 16384, false);
            } catch {
                outHandle.Dispose();
                ptyIn.Dispose();
                throw;
            }

            Stream stdIn = Console.OpenStandardInput();
            Stream stdOut = Console.OpenStandardOutput();
            object ptyWriteLock = new object();
            long outProgressTs = Stopwatch.GetTimestamp();

            Thread outPump = new Thread(() => {
                byte[] buf = new byte[16384];
                byte[] work = new byte[buf.Length + 8];
                byte[] filtered = new byte[buf.Length + 8];
                byte[] carry = new byte[8];
                int carryLen = 0;
                try {
                    while (true) {
                        int n = ptyOut.Read(buf, 0, buf.Length);
                        if (n <= 0) break;
                        Interlocked.Exchange(ref outProgressTs, Stopwatch.GetTimestamp());
                        int outLen = FilterConPtyPrivateModes(buf, n, carry, ref carryLen, work, filtered);
                        if (outLen > 0) {
                            stdOut.Write(filtered, 0, outLen);
                            stdOut.Flush();
                            Interlocked.Exchange(ref outProgressTs, Stopwatch.GetTimestamp());
                        }
                    }
                    if (carryLen > 0) {
                        stdOut.Write(carry, 0, carryLen);
                        stdOut.Flush();
                        Interlocked.Exchange(ref outProgressTs, Stopwatch.GetTimestamp());
                    }
                } catch {
                }
            });
            outPump.IsBackground = true;
            outPump.Start();

            Thread inPump = new Thread(() => {
                byte[] hdr = new byte[5];
                try {
                    while (ReadExact(stdIn, hdr, 5)) {
                        byte op = hdr[0];
                        int len = ((hdr[1] & 0xFF) << 24) | ((hdr[2] & 0xFF) << 16) | ((hdr[3] & 0xFF) << 8) | (hdr[4] & 0xFF);
                        if (len < 0 || len > 1048576) break;
                        byte[] payload = len > 0 ? new byte[len] : null;
                        if (len > 0 && !ReadExact(stdIn, payload, len)) break;

                        if (op == OP_DATA && len > 0) {
                            lock (ptyWriteLock) {
                                ptyIn.Write(payload, 0, len);
                                ptyIn.Flush();
                            }
                        } else if (op == OP_RESIZE && len == 4) {
                            COORD rz = new COORD();
                            rz.X = ClampShort(((payload[0] & 0xFF) << 8) | (payload[1] & 0xFF), 20, 240);
                            rz.Y = ClampShort(((payload[2] & 0xFF) << 8) | (payload[3] & 0xFF), 5, 200);
                            lock (pcLock) {
                                if (!pcClosed && hPC != IntPtr.Zero) {
                                    ResizePseudoConsole(hPC, rz);
                                }
                            }
                        } else if (op == OP_SIGNAL && (len == 1 || len == 4)) {
                            int sig = (len == 1)
                                ? (payload[0] & 0xFF)
                                : (((payload[0] & 0xFF) << 24) | ((payload[1] & 0xFF) << 16) | ((payload[2] & 0xFF) << 8) | (payload[3] & 0xFF));
                            if (sig == 2) {
                                lock (ptyWriteLock) {
                                    ptyIn.WriteByte(0x03);
                                    ptyIn.Flush();
                                }
                            } else if (sig == 3) {
                                lock (ptyWriteLock) {
                                    ptyIn.WriteByte(0x1C);
                                    ptyIn.Flush();
                                }
                            } else if (sig == 9 || sig == 15) {
                                lock (procLock) {
                                    if (!procClosed && pi.hProcess != IntPtr.Zero) {
                                        TerminateProcess(pi.hProcess, (uint)(128 + sig));
                                    }
                                }
                            }
                        } else if (op == OP_CLOSE) {
                            try { ptyIn.Close(); } catch { }
                            break;
                        }
                    }
                } catch {
                }
            });
            inPump.IsBackground = true;
            inPump.Start();

            WaitForSingleObject(pi.hProcess, INFINITE);
            uint code = 0;
            GetExitCodeProcess(pi.hProcess, out code);

            closePseudoConsole();
            long drainStartTs = Stopwatch.GetTimestamp();
            Interlocked.Exchange(ref outProgressTs, drainStartTs);
            long idleCapTs = Stopwatch.Frequency * 2L;
            long totalCapTs = Stopwatch.Frequency * 10L;
            while (outPump.IsAlive) {
                if (outPump.Join(100)) break;
                long nowTs = Stopwatch.GetTimestamp();
                long lastTs = Interlocked.Read(ref outProgressTs);
                if ((nowTs - lastTs) >= idleCapTs || (nowTs - drainStartTs) >= totalCapTs) {
                    break;
                }
            }
            try { ptyIn.Dispose(); } catch { }
            try { ptyOut.Dispose(); } catch { }
            return (int)(code & 0xFF);
        } finally {
            if (pi.hThread != IntPtr.Zero) CloseHandle(pi.hThread);
            closeProcessHandle();
            closePseudoConsole();
            if (attrList != IntPtr.Zero) {
                DeleteProcThreadAttributeList(attrList);
                Marshal.FreeHGlobal(attrList);
            }
            if (ptyInRead != IntPtr.Zero) CloseHandle(ptyInRead);
            if (ptyInWrite != IntPtr.Zero) CloseHandle(ptyInWrite);
            if (ptyOutRead != IntPtr.Zero) CloseHandle(ptyOutRead);
            if (ptyOutWrite != IntPtr.Zero) CloseHandle(ptyOutWrite);
        }
    }
}
"@

$exitCode = [HostWinConPtyBridge]::Run($initCols, $initRows, $workDir, [string[]]$cmdVec)
exit $exitCode
