# LogiKeySync - experimental Windows peer relay for MX Keys for Business + MX Ergo.
# Uses a separately downloaded, already tested mxswitch.ps1. No Logi Options+ or
# CleverSwitch needed. Default mode is observation only. Use -Apply to switch.
[CmdletBinding(DefaultParameterSetName='Run')]
param(
    [Parameter(Mandatory=$true,ParameterSetName='Init')][switch]$InitKey,
    [Parameter(Mandatory=$true,ParameterSetName='Run')][ValidateSet(1,2)][int]$LocalChannel,
    [Parameter(Mandatory=$true,ParameterSetName='Run')][string]$LocalIP,
    [Parameter(Mandatory=$true,ParameterSetName='Run')][string]$PeerIP,
    [Parameter(ParameterSetName='Run')][string]$MxSwitchPath = (Join-Path $PSScriptRoot 'mxswitch.ps1'),
    [string]$KeyPath = (Join-Path $PSScriptRoot 'LogiKeySync.key'),
    [Parameter(ParameterSetName='Run')][ValidateRange(1024,65535)][int]$Port = 45831,
    [Parameter(ParameterSetName='Run')][ValidateSet('Bluetooth','Bolt')][string]$Profile = 'Bluetooth',
    [Parameter(ParameterSetName='Run')][ValidateRange(1,6)][int]$KeyboardSlot = 1,
    [Parameter(ParameterSetName='Run')][ValidateRange(1,6)][int]$MouseSlot,
    [Parameter(ParameterSetName='Run')][switch]$Fast,
    [Parameter(ParameterSetName='Run')][switch]$Apply
)

$ErrorActionPreference = 'Stop'

if ($InitKey) {
    $target = [IO.Path]::GetFullPath($KeyPath)
    if (Test-Path -LiteralPath $target) {
        throw 'Pairing key already exists. Keep it; copy the same file to the other PC.'
    }
    $newKey = New-Object byte[] 32
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $rng.GetBytes($newKey)
        # CreateNew avoids overwriting an existing key, including a racing process.
        $stream = [IO.File]::Open($target,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
        try { $stream.Write($newKey,0,$newKey.Length) } finally { $stream.Dispose() }
    } finally {
        $rng.Dispose()
        [Array]::Clear($newKey,0,$newKey.Length)
    }
    Write-Host "Created pairing key: $target"
    Write-Host 'Copy this exact key file privately to the same folder on the other PC. Do not share its contents.'
    return
}

if ($Profile -eq 'Bolt' -and $Fast) {
    throw 'Bolt already uses receiver link events; omit -Fast.'
}

if ($Profile -eq 'Bolt' -and (-not $MouseSlot -or $MouseSlot -eq $KeyboardSlot)) {
    throw 'Bolt requires -MouseSlot 1..6, different from -KeyboardSlot (default 1).'
}

$PeerChannel = 3 - $LocalChannel
$WindowSeconds = 15
$mx = (Resolve-Path -LiteralPath $MxSwitchPath).Path
# Stay in the same PowerShell edition as the parent. Windows PowerShell
# and PowerShell 7 may enforce different script policies; do not bypass either.
$psName = if ($PSVersionTable.PSEdition -eq 'Core') { 'pwsh.exe' } else { 'powershell.exe' }
$ps = Join-Path $PSHOME $psName
if (-not (Test-Path -LiteralPath $ps -PathType Leaf)) {
    throw "PowerShell executable for current edition not found: $ps"
}
$localAddress = [Net.IPAddress]::Parse($LocalIP)
$peerAddress = [Net.IPAddress]::Parse($PeerIP)

function Test-PrivateIPv4([Net.IPAddress]$Address) {
    if ($Address.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork) { return $false }
    $b = $Address.GetAddressBytes()
    return ($b[0] -eq 10 -or
        ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) -or
        ($b[0] -eq 192 -and $b[1] -eq 168) -or
        ($b[0] -eq 100 -and $b[1] -ge 64 -and $b[1] -le 127))
}
if (-not (Test-PrivateIPv4 $localAddress) -or -not (Test-PrivateIPv4 $peerAddress) -or $localAddress.Equals($peerAddress)) {
    throw 'Specify two different private IPv4 addresses (LAN or Tailscale).'
}

function Write-Log([string]$Message) {
    Write-Host ('[{0:HH:mm:ss.fff}] {1}' -f [datetime]::Now, $Message)
}

if (-not (Test-Path -LiteralPath $KeyPath -PathType Leaf)) {
    throw 'Missing LogiKeySync.key. Run -InitKey ONCE on one computer, then copy that exact file to both computers.'
}
$key = [IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $KeyPath).Path)
if ($key.Length -ne 32) { throw 'Invalid pairing key. Expected exactly 32 bytes.' }

function Get-Signature([string]$Payload) {
    $h = [Security.Cryptography.HMACSHA256]::new([byte[]]$key)
    try { return [Convert]::ToBase64String($h.ComputeHash([Text.Encoding]::UTF8.GetBytes($Payload))) }
    finally { $h.Dispose() }
}

function Test-Signature([string]$Payload, [string]$Signature) {
    try {
        $a = [Convert]::FromBase64String($Signature)
        $b = [Convert]::FromBase64String((Get-Signature $Payload))
        if ($a.Length -ne $b.Length) { return $false }
        $difference = 0
        for ($i=0; $i -lt $a.Length; $i++) {
            $difference = $difference -bor ($a[$i] -bxor $b[$i])
        }
        return $difference -eq 0
    } catch { return $false }
}

function Invoke-Mx([string[]]$Arguments) {
    # A separate PowerShell process isolates mxswitch's exit codes.
    # Do not bypass execution policy; unblock the vetted scripts if appropriate.
    # Native stderr is captured without treating a nonzero exit as a PS exception.
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $output = & $ps -NoProfile -NonInteractive -File $mx @Arguments 2>&1 | Out-String
        $code = $LASTEXITCODE
        return [pscustomobject]@{ Code=$code; Text=$output.Trim() }
    } finally { $ErrorActionPreference = $previous }
}

function Get-DeviceState {
    $result = Invoke-Mx @('-Info','-All')
    $entries = [regex]::Matches($result.Text,
        '(?im)^ChangeHost\s*:\s*feature index\s*(0x[0-9a-f]+)\s*\r?\nchannels\s*:\s*(\d+),\s*currently on\s*(\d+)')
    $valid = $result.Code -eq 0 -and $entries.Count -gt 0
    if ($entries.Count -eq 0 -and $result.Text -match 'No Logitech device supporting ChangeHost found') {
        $valid = $true
    }
    if (-not $valid) { return [pscustomobject]@{ Valid=$false; Detail=$result.Text } }
    $keyboard = $false
    $mouse = $false
    $unexpected = $false
    foreach ($m in $entries) {
        $feature = [Convert]::ToInt32($m.Groups[1].Value.Substring(2),16)
        $channels = [int]$m.Groups[2].Value
        $current = [int]$m.Groups[3].Value
        if ($feature -eq 0x0a -and $channels -eq 3 -and $current -eq $LocalChannel) {
            $keyboard = $true
        } elseif ($feature -eq 0x15 -and $channels -eq 2 -and $current -eq $LocalChannel) {
            $mouse = $true
        } else {
            $unexpected = $true
        }
    }
    return [pscustomobject]@{ Valid=$true; Keyboard=$keyboard; Mouse=$mouse; Unexpected=$unexpected }
}

# Optional speed mode: subscribe to the same Windows HID-interface
# arrival/removal notifications used by CfgMgr32-based device managers.
# Match the vendor-specific BT HID collections observed on this exact pair:
# MX Keys for Business 046d:b380 Col05; MX Ergo 046d:b01d Col02.
function New-HidMonitor {
    if (-not ('LogiKeySyncNativeV2.Monitor' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;

namespace LogiKeySyncNativeV2 {
    public sealed class HidEvent {
        public string Device;
        public bool Arrived;
        public DateTime At;
    }

    public sealed class Monitor : IDisposable {
        // CM_NOTIFY_FILTER has 16 bytes of header, plus the 400-byte
        // union (MAX_DEVICE_ID_LEN = 200 WCHARs). HID class GUID at +16.
        private const int FilterSize = 416;
        private IntPtr registration;
        private readonly Callback callback;
        private readonly ConcurrentQueue<HidEvent> events = new ConcurrentQueue<HidEvent>();

        [UnmanagedFunctionPointer(CallingConvention.Winapi)]
        private delegate uint Callback(IntPtr handle, IntPtr context,
            uint action, IntPtr eventData, uint eventDataSize);

        [DllImport("cfgmgr32.dll", CallingConvention=CallingConvention.Winapi)]
        private static extern uint CM_Register_Notification(IntPtr filter,
            IntPtr context, Callback callback, out IntPtr handle);

        [DllImport("cfgmgr32.dll", CallingConvention=CallingConvention.Winapi)]
        private static extern uint CM_Unregister_Notification(IntPtr handle);

        public Monitor() {
            callback = OnEvent;
            IntPtr filter = Marshal.AllocHGlobal(FilterSize);
            try {
                byte[] zero = new byte[FilterSize];
                Marshal.Copy(zero, 0, filter, zero.Length);
                Marshal.WriteInt32(filter, 0, FilterSize);
                // Flags = 0, FilterType = DEVICEINTERFACE (0), Reserved = 0.
                byte[] guid = new Guid("4d1e55b2-f16f-11cf-88cb-001111000030").ToByteArray();
                Marshal.Copy(guid, 0, IntPtr.Add(filter, 16), guid.Length);
                uint rc = CM_Register_Notification(filter, IntPtr.Zero, callback, out registration);
                if (rc != 0) throw new InvalidOperationException("CM_Register_Notification: 0x" + rc.ToString("x"));
            } finally { Marshal.FreeHGlobal(filter); }
        }

        private uint OnEvent(IntPtr handle, IntPtr context, uint action, IntPtr data, uint size) {
            // Callback does not perform I/O or call into PowerShell.
            try {
                if (action > 1 || data == IntPtr.Zero || size < 26 || size > 32768 ||
                    Marshal.ReadInt32(data, 0) != 0) return 0;
                // CM_NOTIFY_EVENT_DATA: header 8 bytes + HID GUID 16 bytes.
                string path = Marshal.PtrToStringUni(IntPtr.Add(data, 24), (int)(size - 24) / 2).TrimEnd('\0');
                string kind = null;
                if (Regex.IsMatch(path, @"PID[&_]?B380(?=[_&#]|$).*&Col05(?:[#&]|$)", RegexOptions.IgnoreCase)) kind = "keyboard";
                else if (Regex.IsMatch(path, @"PID[&_]?B01D(?=[_&#]|$).*&Col02(?:[#&]|$)", RegexOptions.IgnoreCase)) kind = "mouse";
                if (kind != null) {
                    events.Enqueue(new HidEvent { Device=kind, Arrived=(action == 0), At=DateTime.UtcNow });
                }
            } catch { /* Never propagate an exception into the Windows callback. */ }
            return 0;
        }

        public HidEvent Take() {
            HidEvent item;
            return events.TryDequeue(out item) ? item : null;
        }
        public bool Pending { get { return !events.IsEmpty; } }

        public void Dispose() {
            IntPtr current=registration;
            registration=IntPtr.Zero;
            if (current != IntPtr.Zero) CM_Unregister_Notification(current);
            GC.KeepAlive(callback);
        }
    }
}
'@
    }
    return [LogiKeySyncNativeV2.Monitor]::new()
}

function New-Arrival {
    $id = [Guid]::NewGuid().ToString('N')
    $stamp = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    $payload = "LKS1|$LocalChannel|$stamp|$id"
    return [pscustomobject]@{
        Id=$id
        Stamp=$stamp
        Bytes=[Text.Encoding]::UTF8.GetBytes("$payload|$(Get-Signature $payload)")
        LocalTime=[datetime]::UtcNow
    }
}

# Bolt: short HID++ 1.0 report 0x10, sub-id 0x41, protocol 0x10.
# No periodic feature discovery. The source creates a new signed challenge on
# an explicit DOWN; the peer answers only after its own recent explicit UP.
# A challenge is consumed once, and a local UP cancels it immediately.
function New-BoltState {
    [pscustomobject]@{ Keyboard=$null; UpAt=$null; DownAt=$null; Nonce=$null; NextRequestAt=0L }
}

function Set-BoltLink($State, [bool]$Up, [long]$At) {
    if ($null -ne $State.Keyboard -and $State.Keyboard -eq $Up) { return $false }
    $State.Keyboard = $Up
    if ($Up) {
        $State.UpAt=$At; $State.DownAt=$null; $State.Nonce=$null
    } else {
        $State.UpAt=$null; $State.DownAt=$At
        $State.Nonce=[Guid]::NewGuid().ToString('N'); $State.NextRequestAt=$At
    }
    return $true
}

function Test-BoltRecentUp($State, [long]$At, [long]$Window) {
    return ($null -ne $State.Keyboard -and $State.Keyboard -and
        $null -ne $State.UpAt -and $At -ge $State.UpAt -and ($At-$State.UpAt) -le $Window)
}

function Test-BoltPending($State, [string]$Nonce, [long]$At, [long]$Window) {
    return ($null -ne $State.Keyboard -and -not $State.Keyboard -and
        $null -ne $State.DownAt -and $State.Nonce -and $State.Nonce -ceq $Nonce -and
        $At -ge $State.DownAt -and ($At-$State.DownAt) -le $Window)
}

# Retry discovery, never a ChangeHost command. The original departure window
# authorizes all attempts; a late ACK cannot extend it.
function Test-BoltProbeDue($State, [string]$Nonce, [long]$At, [long]$Window,
    [long]$NextProbeAt, [bool]$CommandPending, [bool]$LinkEventsPending) {
    return (-not $CommandPending -and -not $LinkEventsPending -and
        $At -ge $NextProbeAt -and (Test-BoltPending $State $Nonce $At $Window))
}

# A DOWN/unknown link can be stale after deep sleep. Only a fresh response
# confirming the actual local channel may override that flag.
function Test-BoltMouseChannel($Target, [int]$Channel) {
    if ($null -eq $Target -or $Channel -notin @(1,2)) { return $false }
    $reply = Invoke-HidppCall $Target.Dev $Target.ReportId $Target.DevIdx $Target.FeatureIdx 0 @() 300
    return ($null -ne $reply -and $reply.Length -ge 6 -and
        [int]$reply[4] -ge $Channel -and [int]$reply[5] -eq ($Channel-1))
}

function Send-BoltPacket($Socket, $Endpoint, [string]$Kind, [string]$Nonce) {
    $payload = "LKS2|$Kind|$LocalChannel|$Nonce"
    $packet = [Text.Encoding]::UTF8.GetBytes("$payload|$(Get-Signature $payload)")
    [void]$Socket.Send($packet,$packet.Length,$Endpoint)
}

function Invoke-BoltRelay {
    $listener = $null
    $socket = $null
    $prepared = $null
    $sent = $null
    $mouseLink = $null
    try {
        $probePath = Join-Path $PSScriptRoot 'itsLogi-BoltProbe.ps1'
        if (-not (Test-Path -LiteralPath $probePath -PathType Leaf)) {
            throw 'Missing itsLogi-BoltProbe.ps1; update all three scripts together.'
        }
        & $probePath -LoadOnly
        if ($Apply) {
            # Load once in the current process. No PowerShell process creation
            # or C# compilation during a handoff. Library mode sends nothing.
            . $mx -Library
        }
        $ifaces = @([ItsLogiBoltListenerV2]::Enumerate(0x046D,0xC548) | Where-Object {
            $_.UsagePage -eq 0xFF00 -and $_.Usage -eq 1 -and $_.InLen -eq 7
        })
        if ($ifaces.Count -ne 1) { throw 'Expected exactly one Bolt short-report input collection.' }
        $listener = [ItsLogiBoltListenerV2]::new($ifaces[0])
        $socket = [Net.Sockets.UdpClient]::new([Net.IPEndPoint]::new($localAddress,$Port))
        $peerEp = [Net.IPEndPoint]::new($peerAddress,$Port)
        $state = New-BoltState
        $timer = [Diagnostics.Stopwatch]::StartNew()
        $window = 8000L
        $confirmed = $null
        $probeAttempts = 0
        $nextProbeAt = 0L
        Write-Log "LogiKeySync profile=Bolt channel $LocalChannel <-> $PeerChannel, $LocalIP -> $PeerIP UDP $Port"
        if ($Apply) { Write-Log 'APPLY: relay active.' } else { Write-Log 'DRY RUN: no devices will be switched.' }
        Write-Log "READY: Bolt link notifications; keyboard slot=$KeyboardSlot, mouse slot=$MouseSlot. No idle polling; wake verification retry up to 8 s; in-process dispatch (Ctrl+C to stop)."

        while ($true) {
            # Drain available reports before considering any network command.
            for ($n=0; $n -lt 128 -and $listener.Pending; $n++) {
                $line = $listener.Poll()
                if ($line -match '^report=0x10 slot=(\d+) sub=0x40 unpair-notification$') {
                    if ([int]$Matches[1] -in @($KeyboardSlot,$MouseSlot)) {
                        throw 'Configured Bolt device unpaired; restart after verifying pairing.'
                    }
                }
                if ($line -match '^report=0x10 slot=(\d+) sub=0x41 protocol=Bolt flags=0x[0-9A-F]{2} link=(UP|DOWN)$') {
                    $slot = [int]$Matches[1]
                    $up = $Matches[2] -eq 'UP'
                    if ($slot -eq $MouseSlot) {
                        if ($null -eq $mouseLink -or $mouseLink -ne $up) {
                            $mouseLink = $up
                            $link = if ($up) { 'UP' } else { 'DOWN' }
                            if ($up -and $state.Keyboard -eq $true -and $null -ne $state.UpAt) {
                                $lag = $timer.ElapsedMilliseconds - $state.UpAt
                                Write-Log "Bolt mouse link=UP (+$lag ms after local keyboard UP)."
                            } else {
                                Write-Log "Bolt mouse link=$link"
                            }
                        }
                        if (-not $up -and $null -ne $sent) {
                            $after = $timer.ElapsedMilliseconds - $sent.At
                            Write-Log "Mouse departure confirmed by Bolt (+$after ms after command)."
                            $sent.Target.Dev.Close()
                            $sent = $null
                        }
                        continue
                    }
                    if ($slot -ne $KeyboardSlot) { continue }
                    if (Set-BoltLink $state $up $timer.ElapsedMilliseconds) {
                        if ($up -and $confirmed -and $probeAttempts -gt 0) {
                            Write-Log 'Mouse recovery cancelled: keyboard returned.'
                        }
                        $confirmed = $null
                        $probeAttempts = 0
                        $nextProbeAt = 0L
                        if ($up) {
                            Write-Log 'Bolt keyboard link=UP; ready to confirm a fresh peer departure.'
                        } else {
                            Write-Log 'Bolt keyboard link=DOWN; requesting authenticated peer confirmation.'
                        }
                    }
                }
            }
            if ($listener.Pending) { continue }

            $now = $timer.ElapsedMilliseconds
            if ($state.Nonce -and -not (Test-BoltPending $state $state.Nonce $now $window)) {
                if ($confirmed) {
                    Write-Log "Confirmed departure expired after $probeAttempts mouse verification attempt(s); no switch."
                } else {
                    Write-Log 'Departure expired without peer confirmation; no switch.'
                }
                $state.Nonce=$null; $confirmed=$null
            }
            if ($null -ne $sent -and ($now-$sent.At) -gt 2500) {
                Write-Log 'Mouse DOWN not observed within 2500 ms; no automatic retry.'
                $sent.Target.Dev.Close()
                $sent=$null
            }
            if ($state.Nonce -and $now -ge $state.NextRequestAt) {
                try { Send-BoltPacket $socket $peerEp 'REQ' $state.Nonce }
                catch { Write-Log "Peer send failed: $($_.Exception.Message)" }
                $state.NextRequestAt=$now+50
            }

            for ($n=0; $n -lt 64 -and $socket.Available -gt 0; $n++) {
                $sender=[Net.IPEndPoint]::new([Net.IPAddress]::Any,0)
                $bytes=$socket.Receive([ref]$sender)
                if (-not $sender.Address.Equals($peerAddress) -or $sender.Port -ne $Port -or $bytes.Length -gt 256) { continue }
                $parts=[Text.Encoding]::UTF8.GetString($bytes).Split('|')
                if ($parts.Length -ne 5 -or $parts[0] -cne 'LKS2' -or
                    $parts[1] -cnotin @('REQ','ACK') -or $parts[2] -cne "$PeerChannel" -or
                    $parts[3] -cnotmatch '^[0-9a-f]{32}$') { continue }
                if (-not (Test-Signature ($parts[0..3] -join '|') $parts[4])) { continue }
                $now=$timer.ElapsedMilliseconds
                if ($parts[1] -ceq 'REQ' -and -not $listener.Pending -and
                    (Test-BoltRecentUp $state $now $window)) {
                    try { Send-BoltPacket $socket $peerEp 'ACK' $parts[3] }
                    catch { Write-Log "Peer response failed: $($_.Exception.Message)" }
                } elseif ($parts[1] -ceq 'ACK' -and (Test-BoltPending $state $parts[3] $now $window)) {
                    if ($confirmed -cne $parts[3]) {
                        $confirmed=$parts[3]
                        $elapsed=$now-$state.DownAt
                        Write-Log "Authenticated peer keyboard confirmation (local departure +$elapsed ms)."
                    }
                }
            }

            $now=$timer.ElapsedMilliseconds
            if ($confirmed -and -not $listener.Pending -and (Test-BoltPending $state $confirmed $now $window)) {
                if (-not $Apply) {
                    $state.Nonce=$null; $confirmed=$null
                    Write-Log "WOULD SWITCH mouse to channel $PeerChannel (Bolt slot $MouseSlot; no hardware command)."
                } elseif (Test-BoltProbeDue $state $confirmed $now $window $nextProbeAt ($null -ne $sent) $listener.Pending) {
                    $probeAttempts++
                    $prepStart=$timer.ElapsedMilliseconds
                    try {
                        $prepared=Find-MxBoltSlot -Slot $MouseSlot -Product 'MX Ergo S'
                        if ($null -ne $prepared -and $mouseLink -ne $true) {
                            if (-not (Test-BoltMouseChannel $prepared $LocalChannel)) {
                                Write-Log 'Mouse link DOWN/unknown and local channel not verified; waiting for wake.'
                                $prepared.Dev.Close()
                                $prepared=$null
                            }
                        }
                    } catch {
                        Write-Log "Mouse target verification failed: $($_.Exception.Message)"
                        if ($null -ne $prepared) {
                            $prepared.Dev.Close()
                            $prepared=$null
                        }
                    }
                    $now=$timer.ElapsedMilliseconds
                    $prepMs=$now-$prepStart
                    # A queued report may cancel the current departure or alter
                    # the mouse link. Discard the freshly probed handle and let
                    # the next iteration drain events before trying again.
                    if ($null -eq $prepared -or $listener.Pending -or
                        -not (Test-BoltPending $state $confirmed $now $window)) {
                        if ($null -ne $prepared) {
                            $prepared.Dev.Close()
                            $prepared=$null
                        }
                        $nextProbeAt=$now+150
                        if (Test-BoltPending $state $confirmed $now $window) {
                            Write-Log "Mouse not ready for safe dispatch (attempt $probeAttempts, $prepMs ms); retrying verification."
                        }
                    } else {
                        Write-Log "Verified Bolt mouse slot $MouseSlot in $prepMs ms (attempt $probeAttempts)."
                        # Re-check after logging: queued return/unpair events and
                        # the original deadline still take precedence over a write.
                        $now=$timer.ElapsedMilliseconds
                        if (-not (Test-BoltProbeDue $state $confirmed $now $window $nextProbeAt ($null -ne $sent) $listener.Pending)) {
                            $prepared.Dev.Close()
                            $prepared=$null
                            $nextProbeAt=$now+150
                            continue
                        }
                        $dispatchMs=$now-$state.DownAt
                        # Consume BEFORE the one write, regardless of its result.
                        # Only verification may retry, never the ChangeHost frame.
                        $state.Nonce=$null; $confirmed=$null
                        $writeStart=$timer.ElapsedMilliseconds
                        try {
                            if (Send-MxBoltChangeHost $prepared $PeerChannel) {
                                $writeMs=$timer.ElapsedMilliseconds-$writeStart
                                $sent=[pscustomobject]@{Target=$prepared;At=$writeStart}
                                $prepared=$null
                                Write-Log "Mouse command accepted: dispatch +$dispatchMs ms after keyboard DOWN; write $writeMs ms; waiting for mouse link=DOWN."
                            } else {
                                Write-Log 'Mouse command rejected by HID driver; no automatic retry.'
                            }
                        } catch { Write-Log "Mouse command failed: $($_.Exception.Message)" }
                        if ($null -ne $prepared) {
                            $prepared.Dev.Close()
                            $prepared=$null
                        }
                    }
                }
            }
            Start-Sleep -Milliseconds 10
        }
    } finally {
        if ($null -ne $prepared) { try { $prepared.Dev.Close() } catch {} }
        if ($null -ne $sent) { try { $sent.Target.Dev.Close() } catch {} }
        if ($null -ne $listener) { try { $listener.Dispose() } catch {} }
        if ($null -ne $socket) { $socket.Dispose() }
        if ($null -ne $key) { [Array]::Clear($key,0,$key.Length) }
    }
}

if ($Profile -eq 'Bolt') {
    Invoke-BoltRelay
    return
}

$udp = $null
$monitor = $null
try {
    $localEp = [Net.IPEndPoint]::new($localAddress,$Port)
    $peerEp = [Net.IPEndPoint]::new($peerAddress,$Port)
    $udp = [Net.Sockets.UdpClient]::new($localEp)
    $previousKeyboard = $null
    $departure = $null
    $arrival = $null
    $candidate = $null
    $used = @{}
    $lastState = ''
    $lastSend = [datetime]::MinValue
    Write-Log "LogiKeySync profile=$Profile channel $LocalChannel <-> $PeerChannel, $LocalIP -> $PeerIP UDP $Port"
    if ($Apply) { Write-Log 'APPLY: relay active.' } else { Write-Log 'DRY RUN: no devices will be switched.' }
    Write-Log ("Child PowerShell: {0} ({1})" -f $psName,$PSVersionTable.PSVersion)
    Write-Log 'Waiting for initial HID++ state (Ctrl+C to stop).'
    if ($Fast) {
        $monitor = New-HidMonitor
        $state = Get-DeviceState
        if (-not $state.Valid) { throw "Initial HID++ probe failed: $($state.Detail)" }
        # The snapshot is taken after registration; discard events accumulated
        # while establishing the initial state. Don't switch during startup.
        while ($null -ne $monitor.Take()) {}
        Write-Log 'FAST: listening to Windows HID arrival/removal events. Initial scan complete.'
    }
    while ($true) {
        if ($Fast) {
            $event = $monitor.Take()
            while ($null -ne $event) {
                if ($event.Device -eq 'keyboard') {
                    if ($state.Keyboard -ne $event.Arrived) {
                        $state.Keyboard = $event.Arrived
                        Write-Log "Native HID keyboard arrived=$($event.Arrived)"
                    }
                } elseif ($event.Device -eq 'mouse') {
                    if ($state.Mouse -ne $event.Arrived) {
                        $state.Mouse = $event.Arrived
                        Write-Log "Native HID mouse arrived=$($event.Arrived)"
                    }
                }
                $event = $monitor.Take()
            }
        } else {
            $state = Get-DeviceState
        }
        $now = [datetime]::UtcNow
        if ($state.Valid) {
            $description = "keyboard=$($state.Keyboard), mouse=$($state.Mouse), unexpected=$($state.Unexpected)"
            if ($description -ne $lastState) { Write-Log $description; $lastState=$description }
            if ($null -ne $previousKeyboard) {
                if ($previousKeyboard -and -not $state.Keyboard) {
                    $departure = $now
                    $arrival = $null
                    Write-Log 'Keyboard departed; waiting for authenticated peer arrival.'
                } elseif (-not $previousKeyboard -and $state.Keyboard) {
                    $departure = $null
                    $candidate = $null
                    $arrival = New-Arrival
                    $lastSend = [datetime]::MinValue
                    Write-Log 'Keyboard arrived; notifying peer.'
                }
            }
            $previousKeyboard = $state.Keyboard
        } else {
            # No action or state transition from a failed probe.
            Write-Log ("Probe failed; no transition: {0}" -f $state.Detail)
        }

        # Repeat arrival briefly, to survive packet loss and slower peer probes.
        if ($null -ne $arrival -and ($now - $arrival.LocalTime).TotalSeconds -le $WindowSeconds) {
            if ($state.Valid -and $state.Keyboard -and ($now-$lastSend).TotalMilliseconds -ge 400) {
                try { [void]$udp.Send($arrival.Bytes,$arrival.Bytes.Length,$peerEp); $lastSend=$now }
                catch { Write-Log "Peer send failed: $($_.Exception.Message)" }
            }
        } else { $arrival = $null }

        # Receive only authenticated packets from the configured peer, with a
        # short timestamp window. Ignore all other data.
        for ($n=0; $n -lt 64 -and $udp.Available -gt 0; $n++) {
            $sender = [Net.IPEndPoint]::new([Net.IPAddress]::Any,0)
            $bytes = $udp.Receive([ref]$sender)
            if (-not $sender.Address.Equals($peerAddress) -or $sender.Port -ne $Port -or $bytes.Length -gt 256) { continue }
            $message = [Text.Encoding]::UTF8.GetString($bytes)
            $parts = $message.Split('|')
            if ($parts.Length -ne 5 -or $parts[0] -cne 'LKS1' -or $parts[1] -ne "$PeerChannel" -or $parts[3] -notmatch '^[0-9a-f]{32}$') { continue }
            $payload = $parts[0..3] -join '|'
            if (-not (Test-Signature $payload $parts[4])) { continue }
            [long]$stamp = 0
            if (-not [long]::TryParse($parts[2],[ref]$stamp)) { continue }
            if ([Math]::Abs([DateTimeOffset]::UtcNow.ToUnixTimeSeconds() - $stamp) -gt 30) { continue }
            $id = $parts[3]
            if ($used.ContainsKey($id)) { continue }
            if ($null -eq $candidate -or $candidate.Id -ne $id) {
                $candidate = [pscustomobject]@{ Id=$id; Seen=[datetime]::UtcNow }
                Write-Log "Authenticated keyboard arrival on peer channel $PeerChannel."
            }
        }

        # Never act on an initial missing keyboard, a failed probe, an unknown
        # device, a local keyboard, or an absent mouse.
        $now = [datetime]::UtcNow
        if ($null -ne $departure -and ($now-$departure).TotalSeconds -gt $WindowSeconds) { $departure=$null }
        if ($null -ne $candidate -and ($now-$candidate.Seen).TotalSeconds -gt $WindowSeconds) { $candidate=$null }
        if ($state.Valid -and -not $state.Keyboard -and $state.Mouse -and -not $state.Unexpected -and
            (-not $Fast -or -not $monitor.Pending) -and
            $null -ne $departure -and $null -ne $candidate -and
            [Math]::Abs(($candidate.Seen-$departure).TotalSeconds) -le $WindowSeconds) {
            $used[$candidate.Id] = $now
            $candidate = $null
            $departure = $null
            if ($Apply) {
                Write-Log "Sending mouse-only switch command to channel $PeerChannel."
                $result = Invoke-Mx @('-Channel', "$PeerChannel")
                Write-Log ("mxswitch exit={0}: {1}" -f $result.Code,$result.Text)
            } else {
                Write-Log "WOULD SWITCH mouse to channel $PeerChannel."
            }
        }
        foreach ($id in @($used.Keys)) {
            if (($now-$used[$id]).TotalMinutes -gt 2) { $used.Remove($id) }
        }
        if ($Fast) { Start-Sleep -Milliseconds 40 } else { Start-Sleep -Milliseconds 500 }
    }
} finally {
    if ($null -ne $monitor) { $monitor.Dispose() }
    if ($null -ne $udp) { $udp.Dispose() }
    if ($null -ne $key) { [Array]::Clear($key,0,$key.Length) }
}
