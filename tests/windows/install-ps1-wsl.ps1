# install.ps1's decisions about WSL, with WSL simulated: what it does when WSL is ready, broken,
# missing as a plain user, missing as an administrator, and when enabling it fails.
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File tests\windows\install-ps1-wsl.ps1
#
# The functions under test are install.ps1's own (Ensure-WslEngine, Get-Relaunch and the message
# helpers), read out of the file by the PowerShell parser, not copied. Only what touches the machine
# is replaced: `wsl.exe`, `Test-Admin`, `Start-Process` and `New-ItemProperty` (the RunOnce key that
# resumes the install after the reboot). Nothing is enabled, elevated, written or rebooted, so it runs
# on any Windows: a CI runner, a developer's PC with its own WSL. The reboot and the resume themselves
# need a clean Windows (a VM with a checkpoint); this covers every decision leading to them.
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$path = Join-Path $repo 'install.ps1'

$tokens = $null; $errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors)
if ($errors.Count -gt 0) { Write-Host "FAIL install.ps1 does not parse: $($errors[0].Message)"; exit 1 }

$want = @('Ensure-WslEngine', 'Get-Relaunch', 'Info', 'Warn', 'Die')
$defs = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $want -contains $n.Name }, $true)
foreach ($name in $want) {
    if (-not ($defs | Where-Object { $_.Name -eq $name })) { Write-Host "FAIL install.ps1 has no function $name"; exit 1 }
}
foreach ($d in $defs) { . ([scriptblock]::Create($d.Extent.Text)) }

# The script's own $ScriptUrl, read from its assignment: the URL the post-reboot resume runs.
$assign = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq '$ScriptUrl' }, $true) | Select-Object -First 1
if (-not $assign) { Write-Host 'FAIL install.ps1 assigns no $ScriptUrl'; exit 1 }
$ScriptUrl = Invoke-Expression $assign.Right.Extent.Text
# No real waiting for a WSL that does not answer (the default is 120 s); case 1b sets its own.
$env:KERN_WSL_START_WAIT = '0'
function Start-Sleep { param($Seconds, $Milliseconds) }
$RunOnceKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce'

# --- the machine, simulated ---
$script:StatusFailsFirst = 0
$script:WslPresent = $false; $script:WslService = $false; $script:StatusExit = 0; $script:InstallExit = 0; $script:Admin = $false
$script:WslCalls = @(); $script:Elevated = $null; $script:RunOnce = $null
function Get-Command {
    # -ErrorAction is a common parameter of an advanced function: declaring it again breaks the call.
    param([Parameter(Position = 0)] $Name, $CommandType)
    if ($Name -eq 'wsl.exe' -and -not $script:WslPresent) { throw "The term 'wsl.exe' is not recognized" }
    return [pscustomobject]@{ Name = $Name; Source = "C:\Windows\System32\$Name" }
}
# It PRINTS, as the real one does: a native command's lines become part of a PowerShell function's
# result, and an install that let them through returned "<lines>, $false", which reads as true.
function wsl.exe {
    $script:WslCalls += , ($args -join ' ')
    if ($args[0] -eq '--status') {
        # StatusFailsFirst: a WSL that answers only after that many tries (the first logon after enabling it).
        if ($script:StatusFailsFirst -gt 0) { $script:StatusFailsFirst--; $global:LASTEXITCODE = 1 }
        else { $global:LASTEXITCODE = $script:StatusExit }
    }
    elseif ($args[0] -eq '--install') {
        'Downloading: Windows Subsystem for Linux'
        'The requested operation is successful. Changes will not be effective until the system is rebooted.'
        $global:LASTEXITCODE = $script:InstallExit
    }
    else { $global:LASTEXITCODE = 0 }
}
function Get-Service {
    param([Parameter(Position = 0)] $Name)
    if ($script:WslService) { return [pscustomobject]@{ Name = 'WSLService'; Status = 'Running' } }
    if ($ErrorActionPreference -ne 'SilentlyContinue') { throw 'no such service' }
}
function Test-Admin { return $script:Admin }
$script:UacDeclined = $false
function Start-Process {
    param($FilePath, $Verb, $ArgumentList)
    if ($script:UacDeclined) { throw 'This command cannot be run due to the error: The operation was canceled by the user.' }
    $script:Elevated = "$FilePath $Verb $ArgumentList"
}
function New-ItemProperty { param($Path, $Name, $Value, [switch]$Force) $script:RunOnce = @{ Path = $Path; Name = $Name; Value = $Value } }

function Reset-Machine($present, $statusExit, $admin, $installExit, $service = $present) {
    $script:WslPresent = $present; $script:WslService = $service; $script:StatusExit = $statusExit; $script:Admin = $admin
    $script:InstallExit = $installExit; $script:WslCalls = @(); $script:Elevated = $null; $script:RunOnce = $null
}

$fail = 0
function Check($what, $ok) {
    if ($ok) { Write-Host "ok   $what" } else { Write-Host "FAIL $what"; $script:fail++ }
}
function Run-Ensure {
    try { return @{ Result = (Ensure-WslEngine 6>$null); Died = $null } }
    catch { return @{ Result = $null; Died = $_.Exception.Message } }
}

# 1. WSL ready: the install goes on in this window.
Reset-Machine $true 0 $false 0
$r = Run-Ensure
Check 'WSL ready: continue here' ($r.Result -eq $true -and -not $r.Died)
Check 'WSL ready: nothing enabled' (-not ($script:WslCalls -match '--install') -and -not $script:RunOnce)

# 1b. WSL enabled, first logon after the reboot: it answers only after a few tries. The resume must wait
# for it, not stop with "won't start" (MEASURED on a new Windows 11: the resume failed exactly so).
Reset-Machine $true 0 $false 0
$script:StatusFailsFirst = 3
$env:KERN_WSL_START_WAIT = '60'
$r = Run-Ensure
$env:KERN_WSL_START_WAIT = '0'
Check 'WSL slow at first logon: waited for it, continue here' ($r.Result -eq $true -and -not $r.Died)

# 2. WSL there but not starting (virtualization off, policy): stop and say why, enable nothing.
Reset-Machine $true 1 $true 0
$r = Run-Ensure
Check 'WSL broken: stops with the reason' ($r.Died -match 'BIOS' -and $r.Died -match 'wsl --install --no-distribution')
Check 'WSL broken: nothing enabled, no resume armed' (-not ($script:WslCalls -match '--install') -and -not $script:RunOnce)

# 3. WSL missing, plain user: ask for elevation, rerun the same installer there, stop here.
Reset-Machine $false 0 $false 0
$r = Run-Ensure
Check 'WSL missing, not admin: elevation requested' ($script:Elevated -match 'RunAs' -and $script:Elevated -match [regex]::Escape($ScriptUrl))
Check 'WSL missing, not admin: this window stops' ($r.Result -eq $false -and -not $r.Died)
Check 'WSL missing, not admin: nothing enabled here' (-not ($script:WslCalls -match '--install') -and -not $script:RunOnce)

# 3b. The UAC prompt is answered No (or times out): said in one line, and the install stops with an error.
Reset-Machine $false 0 $false 0
$script:UacDeclined = $true
$r = Run-Ensure
$script:UacDeclined = $false
Check 'UAC declined: stops, saying to run again and answer Yes' ($r.Died -match 'answer Yes')
Check 'UAC declined: nothing enabled, no resume armed' (-not ($script:WslCalls -match '--install') -and -not $script:RunOnce)

# 4. WSL missing, administrator: enable it, arm the resume with the site's installer, ask for a reboot.
Reset-Machine $false 0 $true 0
$r = Run-Ensure
Check 'WSL missing, admin: wsl --install --no-distribution' ($script:WslCalls -contains '--install --no-distribution')
Check 'WSL missing, admin: resume armed in RunOnce' ($script:RunOnce -and $script:RunOnce.Path -eq $RunOnceKey -and $script:RunOnce.Name -eq 'kern-install')
Check 'WSL missing, admin: the resume runs the getkern.dev installer' ($script:RunOnce.Value -match [regex]::Escape('https://getkern.dev/install.ps1'))
Check 'WSL missing, admin: the resume window stays open (-NoExit)' ($script:RunOnce.Value -match '-NoExit')
Check 'WSL missing, admin: stops for the reboot (returns exactly $false)' ($r.Result -is [bool] -and $r.Result -eq $false -and -not $r.Died)

# 4b. A FRESH WINDOWS 11: wsl.exe is there, WSL is not (no WSLService/LxssManager; `wsl --status`
# exits 50). MEASURED in a new Windows 11 26H2 VM. It must be enabled, not sent to the BIOS.
Reset-Machine $true 50 $true 0 $false
$r = Run-Ensure
Check 'fresh Windows 11 (wsl.exe, no WSL): not sent to the BIOS' (-not $r.Died)
Check 'fresh Windows 11 (wsl.exe, no WSL): wsl --install --no-distribution' ($script:WslCalls -contains '--install --no-distribution')
Check 'fresh Windows 11 (wsl.exe, no WSL): resume armed, stops for the reboot' ($script:RunOnce -and $r.Result -is [bool] -and $r.Result -eq $false)

# 5. Enabling WSL fails: stop, and NEVER leave a resume that would run a remote script at a later logon.
Reset-Machine $false 0 $true 1
$r = Run-Ensure
Check 'enabling WSL fails: stops with the reason' ($r.Died -match 'wsl --install')
Check 'enabling WSL fails: no resume left behind' (-not $script:RunOnce)

if ($fail -gt 0) { Write-Host "$fail check(s) failed"; exit 1 }
Write-Host 'all WSL decisions of install.ps1 hold'
exit 0
