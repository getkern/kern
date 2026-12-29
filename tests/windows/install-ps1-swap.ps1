# install.ps1 puts a new kern.exe in place of the one in use only once it is whole and answers; until then, and when
# anything fails, the one that was there goes on working.
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File tests\windows\install-ps1-swap.ps1 [install.ps1]
#
# The functions under test are install.ps1's own, read out of the file by the PowerShell parser. The download is
# simulated, kern.exe is a small program made here, everything is in a new folder under TEMP, and the PATH is not touched.
param([string] $path)
$ErrorActionPreference = 'Stop'
if (-not $path) { $path = Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'install.ps1' }
$ast = [System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path $path).Path, [ref]$null, [ref]$null)
$want = @('Install-Shim', 'Set-NewExe', 'Test-ExeRuns', 'Info', 'Warn', 'Die')
foreach ($d in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $want -contains $n.Name }, $true)) {
    . ([scriptblock]::Create($d.Extent.Text))
}
$top = Join-Path $env:TEMP ('kern-swap-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory $top | Out-Null
function New-Exe($name, $body) {
    $out = Join-Path $top $name
    $src = "public class P$([guid]::NewGuid().ToString('N')) { public static int Main(string[] a) { $body } }"
    Add-Type -TypeDefinition $src -OutputAssembly $out -OutputType ConsoleApplication
    return $out
}
$oldExe = New-Exe 'old.exe' 'if (a.Length > 0 && a[0] == "wait") System.Threading.Thread.Sleep(20000); System.Console.WriteLine("kern 1.0.0"); return 0;'
$newExe = New-Exe 'good.exe' 'System.Console.WriteLine("kern 2.0.0"); return 0;'
$badExe = New-Exe 'bad.exe' 'System.Console.Error.WriteLine("no"); return 1;'

# --- what touches the machine, simulated ---
$ExeUrl = 'https://example.invalid/kern-windows-x86_64.exe'
$InstallDir = Join-Path $top 'kern'; $ExePath = Join-Path $InstallDir 'kern.exe'; $env:KERN_INSTALL_DIR = $InstallDir
function Get-WingetKern { return $null }
function Add-UserPath($dir) { }
function Install-CmdFallback { return $false }
$script:Served = $null; $script:Refused = $false
function Fetch($url, $dest) {
    [IO.File]::WriteAllBytes($dest, [IO.File]::ReadAllBytes($script:Served))
    if ($script:Refused) { Die 'checksum MISMATCH' }
}
function Reset-Kern {
    if (Test-Path $InstallDir) { Remove-Item -Recurse -Force $InstallDir }
    New-Item -ItemType Directory $InstallDir | Out-Null
    Copy-Item $oldExe $ExePath
}
function Run-Shim { try { Install-Shim 6>$null; return '' } catch { return $_.Exception.Message } }
function Says { try { return ((& $ExePath) + '') } catch { return "does not run: $($_.Exception.Message)" } }
$fail = 0
function Check($what, $ok) { if ($ok) { Write-Host "ok   $what" } else { Write-Host "FAIL $what"; $script:fail++ } }
function No-Leftover { return -not (Get-ChildItem $InstallDir | Where-Object { $_.Name -notin 'kern.exe', 'kern.exe.previous' }) }

$half = Join-Path $top 'half.bin'; [IO.File]::WriteAllBytes($half, [IO.File]::ReadAllBytes($newExe)[0..1500])
Reset-Kern; $script:Served = $half; $script:Refused = $true
$died = Run-Shim; $script:Refused = $false
Check 'a download that is refused: the install stops' ($died -match 'MISMATCH')
Check "a download that is refused: the old kern.exe answers ($(Says))" ((Says) -eq 'kern 1.0.0')
Check 'a download that is refused: nothing left' (No-Leftover)

Reset-Kern; $script:Served = $badExe; $null = Run-Shim
Check "a kern.exe that does not run: the old one stays ($(Says))" ((Says) -eq 'kern 1.0.0')
Check 'a kern.exe that does not run: nothing left' (No-Leftover)

Reset-Kern; $script:Served = $newExe; $died = Run-Shim
Check "a good one takes its place ($(Says)) $died" ((Says) -eq 'kern 2.0.0')
Check 'a good one: nothing left but the previous' (No-Leftover)

Reset-Kern; $p = Start-Process $ExePath -ArgumentList 'wait' -PassThru -WindowStyle Hidden; Start-Sleep -Milliseconds 700
$died = Run-Shim
Check "updated while kern.exe is running ($(Says)) $died" ((Says) -eq 'kern 2.0.0' -and -not $p.HasExited)
Stop-Process -Id $p.Id -Force; $p.WaitForExit()

Remove-Item -Recurse -Force $InstallDir; $died = Run-Shim
Check "the first install ($(Says)) $died" ((Says) -eq 'kern 2.0.0')

Remove-Item -Recurse -Force $top -ErrorAction SilentlyContinue
if ($fail -gt 0) { Write-Host "$fail check(s) failed"; exit 1 }
Write-Host 'kern.exe is replaced only by one that is whole and answers'
exit 0
