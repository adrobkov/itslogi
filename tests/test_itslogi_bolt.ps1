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
. (Import-TestFunction (Join-Path $root 'windows\LogiKeySync.ps1') 'ConvertFrom-BoltProbe')
. (Import-TestFunction (Join-Path $root 'windows\mxswitch.ps1') 'Select-MxExactReceiver')

function Assert($Condition,[string]$Message) {
    if (-not $Condition) { throw "FAIL: $Message" }
    Write-Host "PASS: $Message"
}
$keyboard = [pscustomobject]@{ product='MX Keys S'; transport='receiver'; device_index=1; report_id=17; feature_index=10 }
$mouse = [pscustomobject]@{ product='MX Ergo S'; transport='receiver'; device_index=2; report_id=17; feature_index=11 }
function Probe([object[]]$Entries,[int]$Channel=1) {
    ConvertFrom-BoltProbe ([pscustomobject]@{Code=0;Text=(ConvertTo-Json -InputObject $Entries -Compress)}) $Channel
}

$s = Probe @($keyboard,$mouse)
Assert ($s.Valid -and $s.Keyboard -and $s.Mouse -and -not $s.Unexpected) 'both present, missing channel fields'
$s = Probe @($mouse)
Assert ($s.Valid -and -not $s.Keyboard -and $s.Mouse -and -not $s.Unexpected) 'source: mouse only'
$s = Probe @($keyboard) 2
Assert ($s.Valid -and $s.Keyboard -and -not $s.Mouse -and -not $s.Unexpected) 'destination: keyboard only'
$s = ConvertFrom-BoltProbe ([pscustomobject]@{Code=1;Text='No Logitech device supporting ChangeHost found'}) 2
Assert ($s.Valid -and -not $s.Keyboard -and -not $s.Mouse) 'neither present'
$s = ConvertFrom-BoltProbe ([pscustomobject]@{Code=0;Text='bad json'}) 1
Assert (-not $s.Valid) 'malformed output'
$s = Probe @($keyboard,$mouse,$mouse)
Assert $s.Unexpected 'duplicate exact product'
$other = [pscustomobject]@{ product='Other mouse'; transport='receiver'; device_index=4; report_id=17; feature_index=8 }
$s = Probe @($keyboard,$mouse,$other)
Assert $s.Unexpected 'unknown device'
$wrongChannel = [pscustomobject]@{ product='MX Ergo S'; transport='receiver'; device_index=3; report_id=17; feature_index=11; hosts=2; channel=2 }
$s = Probe @($keyboard,$wrongChannel)
Assert $s.Unexpected 'known wrong channel refuses relay'
$s = Probe @($keyboard,$wrongChannel) 2
Assert ($s.Valid -and $s.Mouse -and -not $s.Unexpected) 'known correct channel'
$exact = [pscustomobject]@{ DevIdx=2; Iface=[pscustomobject]@{ Product='MX Ergo S' } }
$similar = [pscustomobject]@{ DevIdx=3; Iface=[pscustomobject]@{ Product='MX Ergo S Extra' } }
$direct = [pscustomobject]@{ DevIdx=255; Iface=[pscustomobject]@{ Product='MX Ergo S' } }
Assert ([object]::ReferenceEquals((Select-MxExactReceiver @($exact,$similar,$direct) 'MX Ergo S'),$exact)) 'select exact receiver only'
Assert ($null -eq (Select-MxExactReceiver @($similar,$direct) 'MX Ergo S')) 'no exact receiver'
Assert ($null -eq (Select-MxExactReceiver @($exact,$exact) 'MX Ergo S')) 'ambiguous exact receiver'
Write-Host 'All Bolt unit checks passed.'
