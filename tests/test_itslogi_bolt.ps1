# Hardware-free checks: parse the two pure functions without running either application.
$ErrorActionPreference = 'Stop'
function Import-TestFunction([string]$Path,[string]$Name) {
    $tokens = $null; $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($Path,[ref]$tokens,[ref]$errors)
    if ($errors.Count -gt 0) { throw "Parse errors in $Path : $errors" }
    $fn = $ast.Find({ param($x) $x -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $x.Name -eq $Name }, $true)
    if (-not $fn) { throw "Function missing: $Name" }
    return [scriptblock]::Create($fn.Extent.Text)
}
$root = Split-Path $PSScriptRoot -Parent
foreach ($name in @('New-BoltState','Set-BoltLink','Test-BoltRecentUp','Test-BoltPending')) {
    . (Import-TestFunction (Join-Path $root 'windows\LogiKeySync.ps1') $name)
}
. (Import-TestFunction (Join-Path $root 'windows\mxswitch.ps1') 'Select-MxExactReceiver')
. (Import-TestFunction (Join-Path $root 'windows\mxswitch.ps1') 'Find-MxBoltSlot')
. (Import-TestFunction (Join-Path $root 'windows\mxswitch.ps1') 'New-HidppFrame')
. (Import-TestFunction (Join-Path $root 'windows\mxswitch.ps1') 'Send-MxBoltChangeHost')
$FRAME_LEN=@{}
$FRAME_LEN[[int]0x11]=20
$SW_ID=0x0A

function Assert($Condition,[string]$Message) {
    if (-not $Condition) { throw "FAIL: $Message" }
    Write-Host "PASS: $Message"
}
$source = New-BoltState
$peer = New-BoltState
Assert (-not (Test-BoltPending $source 'fake' 0 8000)) 'startup does not switch'
Assert (-not (Test-BoltRecentUp $peer 0 8000)) 'startup does not confirm'
Assert (Set-BoltLink $source $false 100) 'first explicit DOWN accepted without initial probe'
$nonce = $source.Nonce
Assert (Test-BoltPending $source $nonce 100 8000) 'fresh departure'
Assert (-not (Test-BoltPending $source 'wrong' 100 8000)) 'wrong or old nonce refused'
Assert (-not (Set-BoltLink $source $false 200)) 'duplicate DOWN does not regenerate nonce'
Assert ($source.Nonce -eq $nonce) 'same challenge'
Assert (Set-BoltLink $peer $true 250) 'first explicit UP accepted'
Assert (Test-BoltRecentUp $peer 250 8000) 'fresh peer UP can confirm'
Assert (-not (Set-BoltLink $peer $true 300)) 'duplicate UP does not extend window'
Assert (-not (Test-BoltRecentUp $peer 8251 8000)) 'old peer UP cannot confirm'
Assert (-not (Test-BoltPending $source $nonce 8101 8000)) 'expired departure cannot switch'
Assert (Set-BoltLink $source $true 500) 'source return'
Assert (-not (Test-BoltPending $source $nonce 501 8000)) 'source return cancels challenge'
Assert (Set-BoltLink $source $false 600) 'new departure'
Assert ($source.Nonce -ne $nonce) 'fresh nonce for new departure'
Assert (-not (Test-BoltPending $source $nonce 601 8000)) 'previous ACK cannot confirm new departure'
$source.Nonce=$null
Assert (-not (Test-BoltPending $source $nonce 602 8000)) 'consumed challenge cannot switch'
Assert (Set-BoltLink $peer $false 700) 'peer departed'
Assert (-not (Test-BoltRecentUp $peer 701 8000)) 'peer DOWN cannot confirm'

$exact = [pscustomobject]@{ DevIdx=2; Iface=[pscustomobject]@{ Product='MX Ergo S' } }
$similar = [pscustomobject]@{ DevIdx=3; Iface=[pscustomobject]@{ Product='MX Ergo S Extra' } }
$direct = [pscustomobject]@{ DevIdx=255; Iface=[pscustomobject]@{ Product='MX Ergo S' } }
Assert ([object]::ReferenceEquals((Select-MxExactReceiver @($exact,$similar,$direct) 'MX Ergo S'),$exact)) 'select exact receiver only'
Assert ($null -eq (Select-MxExactReceiver @($similar,$direct) 'MX Ergo S')) 'no exact receiver'
Assert ($null -eq (Select-MxExactReceiver @($exact,$exact) 'MX Ergo S')) 'ambiguous exact receiver'

# Targeted slot discovery is isolated from hardware using mocks.
$script:ifaces = @([pscustomobject]@{Pid=0xC548;UsagePage=0xFF00;Usage=2;InLen=20;OutLen=20;Path='mock'})
$script:mockName='MX Ergo S'
$script:opened=$null
$script:visited=$null
function Get-MxInterfaces { $script:ifaces }
function Open-MxDevice($iface) {
    $dev=[pscustomobject]@{Closed=$false; Frame=$null}
    $dev | Add-Member ScriptMethod Close { $this.Closed=$true }
    $dev | Add-Member ScriptMethod Write { param([byte[]]$bytes) $this.Frame=$bytes; return $true }
    $script:opened=$dev
    return $dev
}
function Resolve-MxFeature($dev,$report,$slot,$feature) {
    $script:visited=@($report,$slot,$feature)
    return 11
}
function Get-MxMetadata($dev,$iface,$report,$slot,[switch]$ProductOnly) {
    [pscustomobject]@{Product=$script:mockName}
}
$target=Find-MxBoltSlot -Slot 3 -Product 'MX Ergo S'
Assert ($target.DevIdx -eq 3 -and $target.FeatureIdx -eq 11) 'targeted mouse slot and live feature'
Assert ($script:visited[0] -eq 17 -and $script:visited[1] -eq 3 -and $script:visited[2] -eq 0x1814) 'only specified slot is queried'
Assert (Send-MxBoltChangeHost $target 2) 'direct mouse write accepted by mock driver'
$frame=$target.Dev.Frame
Assert ($frame.Count -eq 20 -and $frame[0] -eq 0x11 -and $frame[1] -eq 3 -and $frame[2] -eq 11 -and $frame[3] -eq 0x1A -and $frame[4] -eq 1) 'exact mouse ChangeHost channel 2 frame'
$target.Iface.Product='MX Keys S'
$refused=$false
try { $null=Send-MxBoltChangeHost $target 1 } catch { $refused=$true }
Assert $refused 'direct command refuses a non-mouse context'
$target.Dev.Close()
$script:mockName='MX Keys S'
Assert ($null -eq (Find-MxBoltSlot -Slot 3 -Product 'MX Ergo S')) 'wrong product refused'
Assert $script:opened.Closed 'wrong product closes handle'
$script:ifaces=@($script:ifaces[0],$script:ifaces[0])
$script:opened=$null
Assert ($null -eq (Find-MxBoltSlot -Slot 3 -Product 'MX Ergo S')) 'ambiguous receiver refused'
Assert ($null -eq $script:opened) 'ambiguous receiver not opened'
Write-Host 'All Bolt unit checks passed.'
