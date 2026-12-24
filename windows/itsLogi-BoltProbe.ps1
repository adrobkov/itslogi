# itsLogi: read-only Bolt link notification diagnostic (Windows).
# Native HID enumeration adapted from mxswitch.ps1, under this repository's MIT license.
# Protocol reference (independent decoder, no Solaar code incorporated):
# https://github.com/pwr-Solaar/Solaar/blob/master/lib/logitech_receiver/notifications.py
# https://github.com/pwr-Solaar/Solaar/blob/master/lib/logitech_receiver/common.py
# https://github.com/pwr-Solaar/Solaar/blob/master/lib/logitech_receiver/base_usb.py
# No device writes, key capture, switching, pairing changes, or network traffic.
[CmdletBinding()]
param(
    [ValidateRange(1,300)][int]$Seconds = 90,
    [ValidateRange(1,65535)][int]$ReceiverPid = 0xC548,
    [switch]$SelfTest,
    [switch]$LoadOnly
)

$ErrorActionPreference = 'Stop'
if (-not ('ItsLogiBoltListenerV2' -as [type])) {
Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using System.IO;
using System.Threading.Tasks;

public sealed class ItsLogiBoltListenerV2 : IDisposable {
    const int  DIGCF_PRESENT = 0x02, DIGCF_DEVICEINTERFACE = 0x10;
    const uint GENERIC_READ = 0x80000000;
    const uint FILE_SHARE_RW = 0x03, OPEN_EXISTING = 3, FILE_FLAG_OVERLAPPED = 0x40000000;
    const int  HIDP_STATUS_SUCCESS = 0x00110000;

    [StructLayout(LayoutKind.Sequential)]
    struct GUID { public uint a; public ushort b, c; [MarshalAs(UnmanagedType.ByValArray, SizeConst=8)] public byte[] d; }

    [StructLayout(LayoutKind.Sequential)]
    struct SP_DEVICE_INTERFACE_DATA { public int cbSize; public GUID guid; public int flags; public IntPtr reserved; }

    [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)]
    struct SP_DEVICE_INTERFACE_DETAIL_DATA_W {
        public int cbSize;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst=512)] public string DevicePath;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct HIDD_ATTRIBUTES { public int Size; public ushort Vid, Pid, Ver; }

    [StructLayout(LayoutKind.Sequential)]
    struct HIDP_CAPS {
        public ushort Usage, UsagePage, InputLen, OutputLen, FeatureLen;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst=17)] public ushort[] Reserved;
        public ushort LinkNodes, InBtn, InVal, InIdx, OutBtn, OutVal, OutIdx, FtBtn, FtVal, FtIdx;
    }

    [DllImport("hid.dll")] static extern void HidD_GetHidGuid(ref GUID g);
    [DllImport("hid.dll")] static extern bool HidD_GetAttributes(SafeFileHandle h, ref HIDD_ATTRIBUTES a);
    [DllImport("hid.dll")] static extern bool HidD_GetPreparsedData(SafeFileHandle h, out IntPtr pp);
    [DllImport("hid.dll")] static extern bool HidD_FreePreparsedData(IntPtr pp);
    [DllImport("hid.dll")] static extern int  HidP_GetCaps(IntPtr pp, ref HIDP_CAPS c);
    [DllImport("hid.dll", CharSet=CharSet.Unicode)] static extern bool HidD_GetProductString(SafeFileHandle h, char[] buf, int len);

    [DllImport("setupapi.dll", CharSet=CharSet.Unicode)]
    static extern IntPtr SetupDiGetClassDevsW(ref GUID g, IntPtr e, IntPtr w, int f);
    [DllImport("setupapi.dll")]
    static extern bool SetupDiEnumDeviceInterfaces(IntPtr s, IntPtr d, ref GUID g, int i, ref SP_DEVICE_INTERFACE_DATA a);
    [DllImport("setupapi.dll", CharSet=CharSet.Unicode)]
    static extern bool SetupDiGetDeviceInterfaceDetailW(IntPtr s, ref SP_DEVICE_INTERFACE_DATA a, ref SP_DEVICE_INTERFACE_DETAIL_DATA_W d, int size, IntPtr req, IntPtr info);
    [DllImport("setupapi.dll")]
    static extern bool SetupDiDestroyDeviceInfoList(IntPtr s);

    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern SafeFileHandle CreateFileW(string path, uint access, uint share, IntPtr sec, uint disp, uint flags, IntPtr tmpl);
    // CancelIoEx, not CancelIo: the async read may have been issued on a
    // thread-pool thread, and CancelIo only cancels the calling thread's I/O.
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern bool CancelIoEx(SafeFileHandle h, IntPtr overlapped);

    public class Iface {
        public string Path, Product;
        public ushort UsagePage, Usage, Pid, InLen, OutLen;
    }

    public static List<Iface> Enumerate(ushort vid, ushort pid) {
        var result = new List<Iface>();
        var guid = new GUID();
        HidD_GetHidGuid(ref guid);
        IntPtr set = SetupDiGetClassDevsW(ref guid, IntPtr.Zero, IntPtr.Zero,
                                          DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);
        if (set == new IntPtr(-1)) return result;   // INVALID_HANDLE_VALUE
        try {
            var did = new SP_DEVICE_INTERFACE_DATA();
            did.cbSize = Marshal.SizeOf(did);
            for (int i = 0; SetupDiEnumDeviceInterfaces(set, IntPtr.Zero, ref guid, i, ref did); i++) {
                var detail = new SP_DEVICE_INTERFACE_DETAIL_DATA_W();
                // Documented fixed value, NOT SizeOf(): 8 on x64, 6 on x86.
                detail.cbSize = IntPtr.Size == 8 ? 8 : 6;
                if (!SetupDiGetDeviceInterfaceDetailW(set, ref did, ref detail,
                        Marshal.SizeOf(detail), IntPtr.Zero, IntPtr.Zero)) continue;

                using (var h = CreateFileW(detail.DevicePath, 0, FILE_SHARE_RW,
                                           IntPtr.Zero, OPEN_EXISTING, 0, IntPtr.Zero)) {
                    if (h.IsInvalid) continue;
                    var attrs = new HIDD_ATTRIBUTES(); attrs.Size = Marshal.SizeOf(attrs);
                    if (!HidD_GetAttributes(h, ref attrs) || attrs.Vid != vid || attrs.Pid != pid) continue;

                    IntPtr pp;
                    if (!HidD_GetPreparsedData(h, out pp)) continue;
                    var caps = new HIDP_CAPS();
                    int ok = HidP_GetCaps(pp, ref caps);
                    HidD_FreePreparsedData(pp);
                    if (ok != HIDP_STATUS_SUCCESS) continue;
                    if (caps.UsagePage < 0xFF00) continue;   // vendor collections only
                    if (caps.InputLen < 5) continue;        // input reports only

                    var name = new char[128];
                    HidD_GetProductString(h, name, 256);
                    result.Add(new Iface {
                        Path = detail.DevicePath, Product = new string(name).TrimEnd('\0'),
                        UsagePage = caps.UsagePage, Usage = caps.Usage, Pid = attrs.Pid,
                        InLen = caps.InputLen, OutLen = caps.OutputLen });
                }
            }
        } finally { SetupDiDestroyDeviceInfoList(set); }
        return result;
    }


    private readonly FileStream stream;
    private readonly SafeFileHandle handle;
    private readonly int inputLength;
    private byte[] buffer;
    private Task<int> pending;
    public long Reports { get; private set; }
    public bool Pending { get { return pending != null && pending.IsCompleted; } }

    public ItsLogiBoltListenerV2(Iface iface) {
        handle = CreateFileW(iface.Path, GENERIC_READ, FILE_SHARE_RW,
                            IntPtr.Zero, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, IntPtr.Zero);
        if (handle.IsInvalid) {
            handle.Dispose();
            throw new IOException("Cannot open vendor input collection for reading.");
        }
        inputLength = iface.InLen;
        try {
            stream = new FileStream(handle, FileAccess.Read, 1, true);
            StartRead();
        } catch {
            if (stream != null) stream.Dispose();
            else handle.Dispose();
            throw;
        }
    }

    private void StartRead() {
        buffer = new byte[inputLength];
        pending = stream.ReadAsync(buffer, 0, inputLength);
    }

    // Only receiver connectivity notifications are decoded. Other reports,
    // including device input and responses to other software, are discarded.
    // Protocol reference: Solaar notifications.py / common.py (see script header).
    public static string Describe(byte[] b, int n) {
        if (b == null || n < 5 || n > b.Length || b[1] < 1 || b[1] > 6)
            return null;
        int report = b[0], slot = b[1], sub = b[2], address = b[3];
        if ((report == 0x10 || report == 0x11) && sub == 0x41 && address == 0x10) {
            return String.Format("report=0x{0:X2} slot={1} sub=0x41 protocol=Bolt flags=0x{2:X2} link={3}",
                report, slot, b[4], (b[4] & 0x40) == 0 ? "UP" : "DOWN");
        }
        if ((report == 0x10 || report == 0x11) && sub == 0x40 && address == 0x02) {
            return String.Format("report=0x{0:X2} slot={1} sub=0x40 unpair-notification", report, slot);
        }
        if (report == 0x20 && sub == 0x42) {
            return String.Format("report=0x20 slot={0} sub=0x42 status=0x{1:X2} link={2}",
                slot, address, (address & 0x01) == 0 ? "UP" : "DOWN");
        }
        return null;
    }

    public string Poll() {
        if (!pending.IsCompleted) return null;
        int n = pending.GetAwaiter().GetResult();
        if (n == 0) throw new IOException("Input stream ended.");
        Reports++;
        string result = Describe(buffer, n);
        StartRead();
        return result;
    }

    public void Dispose() {
        try {
            CancelIoEx(handle, IntPtr.Zero);
            if (pending != null) {
                try { pending.Wait(1000); } catch (Exception) {}
            }
        } finally { stream.Dispose(); }
    }
}
'@
}
if ($LoadOnly) { return }
if ($SelfTest) {
    $cases = @(
        @{ bytes = [byte[]](0x11,1,0x41,0x10,0x01); expected = 'link=UP' }
        @{ bytes = [byte[]](0x10,2,0x41,0x10,0x41); expected = 'link=DOWN' }
        @{ bytes = [byte[]](0x20,3,0x42,0x01,0); expected = 'link=DOWN' }
        @{ bytes = [byte[]](0x10,1,0x40,0x02,0); expected = 'unpair-notification' }
        @{ bytes = [byte[]](0x11,1,0x41,0x0e,0x41); expected = $null }
        @{ bytes = [byte[]](0x11,1,0x09,0x00,0x41); expected = $null }
        @{ bytes = [byte[]](0x11,0xff,0x41,0x10,0x40); expected = $null }
        @{ bytes = [byte[]](0x11,1,0x41); expected = $null }
    )
    foreach ($case in $cases) {
        $actual = [ItsLogiBoltListenerV2]::Describe($case.bytes, $case.bytes.Length)
        if ($null -eq $case.expected) {
            if ($null -ne $actual) { throw 'Unexpected report classification.' }
        } elseif ($actual -notlike ('*' + $case.expected)) {
            throw ('Expected {0}; got {1}' -f $case.expected, $actual)
        }
    }
    Write-Host ('PASS: {0} decoder cases.' -f $cases.Count)
    return
}

function Write-ProbeLine([string]$Message) {
    Write-Host ('[{0:HH:mm:ss.fff}] {1}' -f (Get-Date), $Message)
}

$readers = @()
$number = 0
try {
    $interfaces = @([ItsLogiBoltListenerV2]::Enumerate(0x046D, [uint16]$ReceiverPid))
    Write-ProbeLine ('PASSIVE Bolt probe PID=0x{0:X4}; {1} candidate input collections.' -f $ReceiverPid, $interfaces.Count)
    foreach ($iface in $interfaces) {
        $number++
        $description = 'collection={0} usagePage=0x{1:X4} usage=0x{2:X4} inputLen={3}' -f $number, $iface.UsagePage, $iface.Usage, $iface.InLen
        try {
            $reader = [ItsLogiBoltListenerV2]::new($iface)
            $readers += [pscustomobject]@{ Number = $number; Reader = $reader; Failed = $false; Events = 0 }
            Write-ProbeLine "$description OPEN"
        } catch {
            Write-ProbeLine "$description OPEN FAILED"
        }
    }
    if ($readers.Count -eq 0) { throw 'No readable Bolt vendor input collections; check receiver PID and USB connection.' }
    Write-ProbeLine "READY: listening for $Seconds seconds; no writes to hardware."
    $timer = [Diagnostics.Stopwatch]::StartNew()
    while ($timer.Elapsed.TotalSeconds -lt $Seconds) {
        foreach ($entry in $readers) {
            if ($entry.Failed) { continue }
            try {
                $eventText = $entry.Reader.Poll()
                if ($null -ne $eventText -and $eventText.Length -gt 0) {
                    $entry.Events++
                    Write-ProbeLine ('collection={0} {1}' -f $entry.Number, $eventText)
                }
            } catch {
                $entry.Failed = $true
                Write-ProbeLine ('collection={0} READ FAILED' -f $entry.Number)
            }
        }
        if (@($readers | Where-Object { -not $_.Failed }).Count -eq 0) { throw 'All receiver input collections failed.' }
        Start-Sleep -Milliseconds 10
    }
} finally {
    foreach ($entry in $readers) {
        try { $entry.Reader.Dispose() } catch {}
        Write-ProbeLine ('collection={0} totalReports={1} linkNotifications={2} readFailed={3}' -f $entry.Number, $entry.Reader.Reports, $entry.Events, $entry.Failed)
    }
}
