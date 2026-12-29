# install.ps1 never removes a WSL distro that was there, whatever fails: it holds the user's images, containers and
# volumes. Only a distro that this same run was importing is taken back.
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File tests\windows\install-ps1-distro.ps1 [install.ps1]
#
# The functions under test are install.ps1's own, read out of the file by the PowerShell parser; WSL, its registry list
# and the downloads are simulated, so nothing on the machine is touched.
param([string] $path)
$ErrorActionPreference = 'Stop'
if (-not $path) { $path = Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'install.ps1' }
$ast = [System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path $path).Path, [ref]$null, [ref]$null)
$want = @('Import-Distro', 'Set-DistroUser', 'Test-DistroRegistered', 'Info', 'Warn', 'Die')
foreach ($d in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $want -contains $n.Name }, $true)) {
    . ([scriptblock]::Create($d.Extent.Text))
}
$DistroName = 'kern'; $RootfsUrl = 'https://example.invalid/kern-wsl-rootfs.tar.gz'
$DistroDir = Join-Path $env:TEMP ('kern-distro-' + [guid]::NewGuid().ToString('N'))

# --- the machine, simulated ---
function wsl.exe {
    $line = $args -join ' '; $script:Calls += $line; $global:LASTEXITCODE = 0
    if ($line -like '*wslpath*') { '/mnt/c/setup.sh' }
    elseif ($line -match '-u root (-- )?sh ') { $script:SetupSays }
    elseif ($line -like '*kern ps *') { $script:On }
    elseif ($line -like '-l*') { if ($script:Listed) { 'kern' } }
    elseif ($line -like '*--exec /bin/true') { $global:LASTEXITCODE = $script:StartExit }
    elseif ($line -like '*kern --version') { "kern $($script:Have)" }
    elseif ($line -like '--import*') { $global:LASTEXITCODE = $script:ImportExit }
}
function Get-ChildItem {
    if ($script:InRegistry) { $k = New-Object psobject; $k | Add-Member ScriptMethod GetValue { param($n) 'kern' }; $k }
}
function Get-TargetVersion { return '2.0.0' }
function Update-DistroBinary($v) { $script:SwapWhy = 'the download did not finish'; return $script:SwapWorks }
function Fetch { }
function Run-Import($listed, $registry, $start, $have, $swap, $import) {
    $script:Listed = $listed; $script:InRegistry = $registry; $script:StartExit = $start; $script:Have = $have
    $script:SwapWorks = $swap; $script:ImportExit = $import; $script:Calls = @(); $script:RootfsFetched = $false
    try { Import-Distro 6>$null; return '' } catch { return $_.Exception.Message }
}
$fail = 0
function Check($what, $ok) { if ($ok) { Write-Host "ok   $what" } else { Write-Host "FAIL $what"; $script:fail++ } }
function Kept { return -not ($script:Calls -match '--unregister|--import') }

$d = Run-Import $true $true 0 '1.0.0' $false 0
Check 'the update inside it fails: the distro stays' (Kept)
Check 'the update inside it fails: stops, with why and what to do' ($d -match 'did not finish' -and $d -match 'as they were' -and $d -match 'again')
$d = Run-Import $true $true 1 '1.0.0' $false 0
Check 'it does not start: the distro stays' (Kept)
Check 'it does not start: the command that removes it is given, with what it erases' ($d -match 'wsl --unregister kern' -and $d -match 'ERASES')
$d = Run-Import $false $true 0 '1.0.0' $false 1
Check 'wsl.exe does not list it and the registry does: the distro stays' (Kept)
$d = Run-Import $true $true 0 '' $true 0
Check 'its kern does not answer: replaced, and the distro stays' ($d -eq '' -and (Kept))
$d = Run-Import $true $true 0 '2.0.0' $false 0
Check 'up to date: nothing to do' ($d -eq '' -and (Kept))
New-Item -ItemType Directory $DistroDir | Out-Null; Set-Content (Join-Path $DistroDir 'ext4.vhdx') 'data'
$d = Run-Import $false $false 0 '' $false 1
Check 'a disk that no distro owns: not deleted, and said' ((Kept) -and (Test-Path (Join-Path $DistroDir 'ext4.vhdx')) -and $d -match 'ERASES')
if (Test-Path $DistroDir) { Remove-Item -Recurse -Force $DistroDir }
$d = Run-Import $false $false 0 '' $false 0
Check 'none there: imported' ($d -eq '' -and ($script:Calls -match '^--import kern '))
$d = Run-Import $false $false 0 '' $false 1
Check 'none there and the import fails: only what this run made is taken back' ($d -match 'import failed' -and ($script:Calls -match '^--unregister kern$'))
if (Test-Path $DistroDir) { Remove-Item -Recurse -Force $DistroDir }

# --- the restart of the distro, which ends its containers ---
$KernWslSetup = 'simulated'
function Run-User($says, $imported, $on) {
    $script:SetupSays = $says; $script:Imported = $imported; $script:On = $on; $script:Calls = @()
    return (Set-DistroUser 6>&1 | Out-String)
}
$said = Run-User @('kern-wsl-setup: ok') $false @('db', 'web')
Check 'already set up: the distro is left running' (-not ($script:Calls -match '--terminate'))
$said = Run-User @('kern-wsl-setup: restart', 'kern-wsl-setup: ok') $false @('db', 'web')
Check 'its settings changed: the containers are named, with the command that starts them' ($said -match 'db, web' -and $said -match 'kern start db web')
Check 'its settings changed: they are stopped, then the distro restarts' (($script:Calls -join '|') -match 'kern stop db web\|.*--terminate kern')
$said = Run-User @('kern-wsl-setup: ok') $true @()
Check 'just made: restarted, and no container is spoken of' (($script:Calls -match '--terminate') -and $said -notmatch 'kern start')
if ($fail -gt 0) { Write-Host "$fail check(s) failed"; exit 1 }
Write-Host 'a distro that was there is never removed'
exit 0
