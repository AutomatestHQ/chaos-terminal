param(
    [Parameter(Mandatory = $true)]
    [ValidateRange(1, 65535)]
    [int]$Port,
    [string]$Title = "ChaosTerminal"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$tokFile = $env:CHAOS_DESKTOP_ATTACH_TOKEN_FILE
$env:CHAOS_DESKTOP_ATTACH_TOKEN_FILE = $null
if ([string]::IsNullOrWhiteSpace($tokFile)) {
    [Console]::Error.WriteLine("Missing CHAOS_DESKTOP_ATTACH_TOKEN_FILE capability grant.")
    exit 78
}

try {
    $tokAttrs = [System.IO.File]::GetAttributes($tokFile)
} catch {
    [Console]::Error.WriteLine("Missing CHAOS_DESKTOP_ATTACH_TOKEN_FILE capability grant.")
    exit 78
}
if (($tokAttrs -band [System.IO.FileAttributes]::ReparsePoint) -ne 0 -or ($tokAttrs -band [System.IO.FileAttributes]::Directory) -ne 0) {
    [Console]::Error.WriteLine("Rejected reparse point or non-file CHAOS_DESKTOP_ATTACH_TOKEN_FILE.")
    exit 78
}
$tokCheckDir = [System.IO.Path]::GetDirectoryName([System.IO.Path]::GetFullPath($tokFile))
while (-not [string]::IsNullOrEmpty($tokCheckDir)) {
    try {
        $dirAttrs = [System.IO.File]::GetAttributes($tokCheckDir)
    } catch {
        [Console]::Error.WriteLine("Missing CHAOS_DESKTOP_ATTACH_TOKEN_FILE capability grant.")
        exit 78
    }
    if (($dirAttrs -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        [Console]::Error.WriteLine("Rejected reparse point in CHAOS_DESKTOP_ATTACH_TOKEN_FILE ancestor directory.")
        exit 78
    }
    $tokParent = [System.IO.Path]::GetDirectoryName($tokCheckDir)
    if ($tokParent -eq $tokCheckDir) { break }
    $tokCheckDir = $tokParent
}

if (-not [System.IO.File]::Exists($tokFile)) {
    [Console]::Error.WriteLine("Missing CHAOS_DESKTOP_ATTACH_TOKEN_FILE capability grant.")
    exit 78
}

try {
    [Console]::TreatControlCAsInput = $true
} catch {
}

Add-Type -Language CSharp -TypeDefinition @"
using System;
using System.IO;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using Microsoft.Win32.SafeHandles;

public static class HostWinConsoleAttach {
    private const int STD_INPUT_HANDLE = -10;
    private const int STD_OUTPUT_HANDLE = -11;

    private const uint ENABLE_PROCESSED_INPUT = 0x0001;
    private const uint ENABLE_LINE_INPUT = 0x0002;
    private const uint ENABLE_ECHO_INPUT = 0x0004;
    private const uint ENABLE_MOUSE_INPUT = 0x0010;
    private const uint ENABLE_QUICK_EDIT_MODE = 0x0040;
    private const uint ENABLE_EXTENDED_FLAGS = 0x0080;
    private const uint ENABLE_VIRTUAL_TERMINAL_INPUT = 0x0200;

    private const uint ENABLE_PROCESSED_OUTPUT = 0x0001;
    private const uint ENABLE_VIRTUAL_TERMINAL_PROCESSING = 0x0004;
    private const uint DISABLE_NEWLINE_AUTO_RETURN = 0x0008;

    private const uint CP_UTF8 = 65001;

    private const int CTRL_C_EVENT = 0;
    private const int CTRL_BREAK_EVENT = 1;
    private const int CTRL_CLOSE_EVENT = 2;
    private const int CTRL_LOGOFF_EVENT = 5;
    private const int CTRL_SHUTDOWN_EVENT = 6;

    private const byte OP_DATA = 0x01;
    private const byte OP_RESIZE = 0x02;
    private const byte OP_EXIT = 0x03;
    private const byte OP_PING = 0x04;
    private const byte OP_PONG = 0x05;
    private const byte OP_WINDOW_CLOSED = 0x06;
    private const int CONNECT_TIMEOUT_MS = 5000;
    private const int HANDSHAKE_TIMEOUT_MS = 5000;
    private const int WRITE_TIMEOUT_MS = 2000;
    private const int READ_IDLE_TIMEOUT_MS = 45000;
    private const int CTRL_CLOSE_LOCK_TIMEOUT_MS = 250;
    private const int MAX_TOKEN_FILE_BYTES = 256;

    private const uint GENERIC_READ = 0x80000000;
    private const uint DELETE_ACCESS = 0x00010000;
    private const uint OPEN_EXISTING = 3;
    private const uint FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000;
    private const uint FILE_ATTRIBUTE_DIRECTORY = 0x00000010;
    private const uint FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400;
    private const uint FILE_TYPE_DISK = 0x0001;
    private const int FileDispositionInfo = 4;

    [StructLayout(LayoutKind.Sequential)]
    private struct FILETIME {
        public uint dwLowDateTime;
        public uint dwHighDateTime;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct BY_HANDLE_FILE_INFORMATION {
        public uint dwFileAttributes;
        public FILETIME ftCreationTime;
        public FILETIME ftLastAccessTime;
        public FILETIME ftLastWriteTime;
        public uint dwVolumeSerialNumber;
        public uint nFileSizeHigh;
        public uint nFileSizeLow;
        public uint nNumberOfLinks;
        public uint nFileIndexHigh;
        public uint nFileIndexLow;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FILE_DISPOSITION_INFO {
        [MarshalAs(UnmanagedType.U1)]
        public bool DeleteFile;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct COORD {
        public short X;
        public short Y;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SMALL_RECT {
        public short Left;
        public short Top;
        public short Right;
        public short Bottom;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct CONSOLE_SCREEN_BUFFER_INFO {
        public COORD dwSize;
        public COORD dwCursorPosition;
        public ushort wAttributes;
        public SMALL_RECT srWindow;
        public COORD dwMaximumWindowSize;
    }

    private delegate bool ConsoleCtrlDelegate(int ctrlType);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr GetStdHandle(int nStdHandle);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetConsoleMode(IntPtr hConsoleHandle, out uint lpMode);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetConsoleMode(IntPtr hConsoleHandle, uint dwMode);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint GetConsoleCP();

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint GetConsoleOutputCP();

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetConsoleCP(uint wCodePageID);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetConsoleOutputCP(uint wCodePageID);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool SetConsoleTitleW(string lpConsoleTitle);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetConsoleScreenBufferInfo(IntPtr hConsoleOutput, out CONSOLE_SCREEN_BUFFER_INFO info);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool WriteFile(IntPtr hFile, byte[] lpBuffer, uint nNumberOfBytesToWrite, out uint lpNumberOfBytesWritten, IntPtr lpOverlapped);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool ReadConsoleW(IntPtr hConsoleInput, [Out] char[] lpBuffer, uint nNumberOfCharsToRead, out uint lpNumberOfCharsRead, IntPtr pInputControl);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetConsoleCtrlHandler(ConsoleCtrlDelegate handlerRoutine, bool add);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr CreateFileW(
        string lpFileName,
        uint dwDesiredAccess,
        uint dwShareMode,
        IntPtr lpSecurityAttributes,
        uint dwCreationDisposition,
        uint dwFlagsAndAttributes,
        IntPtr hTemplateFile);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint GetFileType(IntPtr hFile);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetFileInformationByHandle(IntPtr hFile, out BY_HANDLE_FILE_INFORMATION lpFileInformation);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetFileInformationByHandle(
        IntPtr hFile,
        int fileInformationClass,
        ref FILE_DISPOSITION_INFO lpFileInformation,
        uint dwBufferSize);

    private static volatile bool sStopping = false;
    private static volatile TcpClient sClient;
    private static volatile Stream sStream;
    private static readonly object sWriteLock = new object();
    private static ConsoleCtrlDelegate sCtrlHandler;

    public static string ReadAndConsumeTokenFile(string tokFile) {
        if (string.IsNullOrWhiteSpace(tokFile)) {
            return null;
        }
        string fullPath = Path.GetFullPath(tokFile);
        string dir = Path.GetDirectoryName(fullPath);
        while (!string.IsNullOrEmpty(dir)) {
            FileAttributes dirAttrs;
            try {
                dirAttrs = File.GetAttributes(dir);
            } catch {
                return null;
            }
            if ((dirAttrs & FileAttributes.ReparsePoint) != 0) {
                return null;
            }
            string parent = Path.GetDirectoryName(dir);
            if (parent == dir) {
                break;
            }
            dir = parent;
        }
        IntPtr rawHandle = CreateFileW(
            fullPath,
            GENERIC_READ | DELETE_ACCESS,
            0,
            IntPtr.Zero,
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            IntPtr.Zero);
        if (rawHandle == IntPtr.Zero || rawHandle == new IntPtr(-1)) {
            return null;
        }
        using (SafeFileHandle sfh = new SafeFileHandle(rawHandle, true)) {
            uint fileType = GetFileType(sfh.DangerousGetHandle());
            GC.KeepAlive(sfh);
            if (fileType != FILE_TYPE_DISK) {
                return null;
            }
            BY_HANDLE_FILE_INFORMATION info;
            bool gotInfo = GetFileInformationByHandle(sfh.DangerousGetHandle(), out info);
            GC.KeepAlive(sfh);
            if (!gotInfo) {
                return null;
            }
            if ((info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0
                    || (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0
                    || info.nNumberOfLinks != 1) {
                return null;
            }
            if (info.nFileSizeHigh != 0 || info.nFileSizeLow > MAX_TOKEN_FILE_BYTES) {
                return null;
            }
            byte[] buf = new byte[MAX_TOKEN_FILE_BYTES + 1];
            int total = 0;
            using (FileStream fs = new FileStream(sfh, FileAccess.Read, 512, false)) {
                while (total < buf.Length) {
                    int n = fs.Read(buf, total, buf.Length - total);
                    if (n <= 0) {
                        break;
                    }
                    total += n;
                }
                if (total > MAX_TOKEN_FILE_BYTES) {
                    return null;
                }
                FILE_DISPOSITION_INFO disp = new FILE_DISPOSITION_INFO();
                disp.DeleteFile = true;
                bool markedDelete = SetFileInformationByHandle(
                    sfh.DangerousGetHandle(),
                    FileDispositionInfo,
                    ref disp,
                    (uint)Marshal.SizeOf(typeof(FILE_DISPOSITION_INFO)));
                GC.KeepAlive(sfh);
                if (!markedDelete) {
                    return null;
                }
            }
            return Encoding.ASCII.GetString(buf, 0, total).Trim();
        }
    }

    private static int Clamp(int val, int min, int max) {
        return val < min ? min : (val > max ? max : val);
    }

    private static void QueryViewport(IntPtr hOut, out int cols, out int rows) {
        CONSOLE_SCREEN_BUFFER_INFO info;
        if (GetConsoleScreenBufferInfo(hOut, out info)) {
            cols = Clamp(info.srWindow.Right - info.srWindow.Left + 1, 20, 240);
            rows = Clamp(info.srWindow.Bottom - info.srWindow.Top + 1, 5, 200);
        } else {
            cols = 80;
            rows = 24;
        }
    }

    private static void ReadFully(Stream stream, byte[] buffer, int count) {
        int off = 0;
        while (off < count) {
            int n = stream.Read(buffer, off, count - off);
            if (n <= 0) {
                throw new EndOfStreamException();
            }
            off += n;
        }
    }

    private static bool TrySendFrame(byte opcode, byte[] payload, int len, int lockTimeoutMs) {
        bool lockTaken = false;
        try {
            Monitor.TryEnter(sWriteLock, lockTimeoutMs, ref lockTaken);
            if (!lockTaken) {
                return false;
            }
            Stream st = sStream;
            if (st == null) {
                return false;
            }
            byte[] hdr = new byte[5];
            hdr[0] = opcode;
            hdr[1] = (byte)((len >> 24) & 0xFF);
            hdr[2] = (byte)((len >> 16) & 0xFF);
            hdr[3] = (byte)((len >> 8) & 0xFF);
            hdr[4] = (byte)(len & 0xFF);
            st.Write(hdr, 0, 5);
            if (len > 0 && payload != null) {
                st.Write(payload, 0, len);
            }
            st.Flush();
            return true;
        } finally {
            if (lockTaken) {
                Monitor.Exit(sWriteLock);
            }
        }
    }

    private static void SendFrame(byte opcode, byte[] payload, int len) {
        if (!TrySendFrame(opcode, payload, len, WRITE_TIMEOUT_MS)) {
            throw new IOException("Timed out acquiring desktop attach write lock.");
        }
    }

    private static bool OnConsoleCtrl(int ctrlType) {
        if (ctrlType == CTRL_C_EVENT || ctrlType == CTRL_BREAK_EVENT) {
            return true;
        }
        if (ctrlType == CTRL_CLOSE_EVENT || ctrlType == CTRL_LOGOFF_EVENT || ctrlType == CTRL_SHUTDOWN_EVENT) {
            sStopping = true;
            try {
                TrySendFrame(OP_WINDOW_CLOSED, null, 0, CTRL_CLOSE_LOCK_TIMEOUT_MS);
            } catch {
            }
            try {
                if (sClient != null) {
                    sClient.Close();
                }
            } catch {
            }
            return false;
        }
        return false;
    }

    public static int Run(int port, string tokenHex, string title) {
        IntPtr hIn = GetStdHandle(STD_INPUT_HANDLE);
        IntPtr hOut = GetStdHandle(STD_OUTPUT_HANDLE);

        uint origInMode = 0, origOutMode = 0;
        bool hasInMode = GetConsoleMode(hIn, out origInMode);
        bool hasOutMode = GetConsoleMode(hOut, out origOutMode);
        uint origInCp = GetConsoleCP();
        uint origOutCp = GetConsoleOutputCP();

        int exitCode = 0;
        try {
            if (!string.IsNullOrEmpty(title)) {
                SetConsoleTitleW(title);
            }
            SetConsoleCP(CP_UTF8);
            SetConsoleOutputCP(CP_UTF8);

            if (hasOutMode) {
                uint desiredOut = origOutMode | ENABLE_PROCESSED_OUTPUT | ENABLE_VIRTUAL_TERMINAL_PROCESSING | DISABLE_NEWLINE_AUTO_RETURN;
                if (!SetConsoleMode(hOut, desiredOut)) {
                    SetConsoleMode(hOut, origOutMode | ENABLE_PROCESSED_OUTPUT | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
                }
            }
            if (hasInMode) {
                uint desiredIn = (origInMode | ENABLE_VIRTUAL_TERMINAL_INPUT | ENABLE_EXTENDED_FLAGS)
                    & ~(ENABLE_PROCESSED_INPUT | ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT | ENABLE_QUICK_EDIT_MODE | ENABLE_MOUSE_INPUT);
                SetConsoleMode(hIn, desiredIn);
            }

            sCtrlHandler = new ConsoleCtrlDelegate(OnConsoleCtrl);
            SetConsoleCtrlHandler(sCtrlHandler, true);

            int initCols, initRows;
            QueryViewport(hOut, out initCols, out initRows);

            sClient = new TcpClient();
            sClient.NoDelay = true;
            sClient.ReceiveTimeout = HANDSHAKE_TIMEOUT_MS;
            sClient.SendTimeout = WRITE_TIMEOUT_MS;
            IAsyncResult ar = sClient.BeginConnect("127.0.0.1", port, null, null);
            WaitHandle wh = ar.AsyncWaitHandle;
            try {
                if (!wh.WaitOne(CONNECT_TIMEOUT_MS, false)) {
                    try { sClient.Close(); } catch { }
                    return 1;
                }
                try {
                    sClient.EndConnect(ar);
                } catch (ObjectDisposedException) {
                    if (sStopping) {
                        return 0;
                    }
                    throw;
                }
            } finally {
                wh.Close();
            }
            try {
                sStream = sClient.GetStream();
                sStream.ReadTimeout = HANDSHAKE_TIMEOUT_MS;
                sStream.WriteTimeout = WRITE_TIMEOUT_MS;
            } catch (ObjectDisposedException) {
                if (sStopping) {
                    return 0;
                }
                throw;
            }

            byte[] hs = new byte[76];
            byte[] magic = Encoding.ASCII.GetBytes("CHAOSDM1");
            byte[] tokBytes = Encoding.ASCII.GetBytes(tokenHex);
            Buffer.BlockCopy(magic, 0, hs, 0, 8);
            Buffer.BlockCopy(tokBytes, 0, hs, 8, 64);
            hs[72] = (byte)((initCols >> 8) & 0xFF);
            hs[73] = (byte)(initCols & 0xFF);
            hs[74] = (byte)((initRows >> 8) & 0xFF);
            hs[75] = (byte)(initRows & 0xFF);
            Array.Clear(tokBytes, 0, tokBytes.Length);

            sStream.Write(hs, 0, 76);
            sStream.Flush();

            byte[] ack = new byte[10];
            ReadFully(sStream, ack, 10);
            string ackMagic = Encoding.ASCII.GetString(ack, 0, 8);
            if (ackMagic != "CHAOSDOK" || ack[8] != 0x00) {
                return 78;
            }
            try {
                sClient.ReceiveTimeout = READ_IDLE_TIMEOUT_MS;
                sStream.ReadTimeout = READ_IDLE_TIMEOUT_MS;
            } catch (ObjectDisposedException) {
                if (sStopping) {
                    return 0;
                }
                throw;
            }

            Thread inputThread = new Thread(() => {
                char[] cbuf = new char[256];
                byte[] ubuf = new byte[1024];
                Encoder utf8Enc = Encoding.UTF8.GetEncoder();
                while (!sStopping) {
                    uint readChars = 0;
                    if (!ReadConsoleW(hIn, cbuf, (uint)cbuf.Length, out readChars, IntPtr.Zero) || readChars == 0) {
                        if (sStopping) break;
                        Thread.Sleep(10);
                        continue;
                    }
                    try {
                        int byteCount = utf8Enc.GetBytes(cbuf, 0, (int)readChars, ubuf, 0, false);
                        if (byteCount > 0) {
                            SendFrame(OP_DATA, ubuf, byteCount);
                        }
                    } catch {
                        break;
                    }
                }
            });
            inputThread.IsBackground = true;
            inputThread.Start();

            Thread resizeThread = new Thread(() => {
                int lastC = initCols;
                int lastR = initRows;
                while (!sStopping) {
                    Thread.Sleep(120);
                    if (sStopping) break;
                    int curC, curR;
                    QueryViewport(hOut, out curC, out curR);
                    if (curC != lastC || curR != lastR) {
                        lastC = curC;
                        lastR = curR;
                        byte[] rz = new byte[4];
                        rz[0] = (byte)((curC >> 8) & 0xFF);
                        rz[1] = (byte)(curC & 0xFF);
                        rz[2] = (byte)((curR >> 8) & 0xFF);
                        rz[3] = (byte)(curR & 0xFF);
                        try {
                            SendFrame(OP_RESIZE, rz, 4);
                        } catch {
                            break;
                        }
                    }
                }
            });
            resizeThread.IsBackground = true;
            resizeThread.Start();

            byte[] hdr = new byte[5];
            while (!sStopping) {
                ReadFully(sStream, hdr, 5);
                byte op = hdr[0];
                int len = ((hdr[1] & 0xFF) << 24) | ((hdr[2] & 0xFF) << 16) | ((hdr[3] & 0xFF) << 8) | (hdr[4] & 0xFF);
                if (len < 0 || len > 1048576) {
                    break;
                }
                byte[] payload = len > 0 ? new byte[len] : null;
                if (len > 0) {
                    ReadFully(sStream, payload, len);
                }
                if (op == OP_DATA && len > 0) {
                    uint written = 0;
                    WriteFile(hOut, payload, (uint)len, out written, IntPtr.Zero);
                } else if (op == OP_PING) {
                    SendFrame(OP_PONG, payload, len);
                } else if (op == OP_EXIT && len == 4) {
                    int rawExit = ((payload[0] & 0xFF) << 24) | ((payload[1] & 0xFF) << 16) | ((payload[2] & 0xFF) << 8) | (payload[3] & 0xFF);
                    exitCode = rawExit & 0xFF;
                    sStopping = true;
                    break;
                }
            }
        } catch (ObjectDisposedException) {
            if (!sStopping) {
                throw;
            }
        } catch (EndOfStreamException) {
        } catch (SocketException) {
            exitCode = 1;
        } catch (IOException) {
        } finally {
            sStopping = true;
            try {
                if (sClient != null) sClient.Close();
            } catch {
            }
            if (sCtrlHandler != null) {
                SetConsoleCtrlHandler(sCtrlHandler, false);
            }
            if (hasInMode) SetConsoleMode(hIn, origInMode | ENABLE_EXTENDED_FLAGS);
            if (hasOutMode) SetConsoleMode(hOut, origOutMode);
            if (origInCp != 0) SetConsoleCP(origInCp);
            if (origOutCp != 0) SetConsoleOutputCP(origOutCp);
        }
        return exitCode;
    }
}
"@

$tokenHex = [HostWinConsoleAttach]::ReadAndConsumeTokenFile($tokFile)
if ($null -eq $tokenHex -or $tokenHex.Length -ne 64) {
    [Console]::Error.WriteLine("Invalid or unsafe desktop capability token file.")
    exit 78
}

$rc = [HostWinConsoleAttach]::Run($Port, $tokenHex, $Title)
exit $rc
