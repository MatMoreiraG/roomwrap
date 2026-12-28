# Probe: why PowerShell finds none of its commands inside roomwrap. Throwaway.
$ErrorActionPreference = 'Continue'
$rw = Join-Path $PWD 'target\debug\roomwrap.exe'
$work = Join-Path $env:RUNNER_TEMP 'work'
New-Item -ItemType Directory -Force $work | Out-Null
Set-Content (Join-Path $work 'probe.ps1') @'
"lang=" + $ExecutionContext.SessionState.LanguageMode
"ver=" + $PSVersionTable.PSVersion
"psmp=" + $env:PSModulePath
"pshome=" + $PSHOME
"mods=" + (Get-Module -ListAvailable -ErrorAction SilentlyContinue | Measure-Object).Count
try { Import-Module Microsoft.PowerShell.Management -ErrorAction Stop; "import=ok" } catch { "import=" + $_.Exception.GetType().FullName + ": " + $_.Exception.Message }
try { "content=" + (Get-Content -LiteralPath "$env:SystemRoot\win.ini" -ErrorAction Stop | Select-Object -First 1) } catch { "content-err=" + $_ }
try { "psd1=" + ([IO.File]::ReadAllText("$PSHOME\Modules\Microsoft.PowerShell.Management\Microsoft.PowerShell.Management.psd1").Length) } catch { "psd1-err=" + $_.Exception.Message }
try { [void][Reflection.Assembly]::Load('Microsoft.PowerShell.Commands.Management, Version=3.0.0.0, Culture=neutral, PublicKeyToken=31bf3856ad364e35'); "asm=ok" } catch { "asm-err=" + $_.Exception.Message }
'@
$ps = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
$cases = @(
  @{ n = 'control'; a = @($ps, '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "$work\probe.ps1") },
  @{ n = 'sandbox'; a = @($rw, '--ro-bind', $work, $work, '--', $ps, '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "$work\probe.ps1") },
  @{ n = 'sandbox-share-desktop'; a = @($rw, '--share-desktop', '--ro-bind', $work, $work, '--', $ps, '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "$work\probe.ps1") },
  @{ n = 'sandbox-command'; a = @($rw, '--', $ps, '-NoProfile', '-Command', 'Get-Content $env:SystemRoot\win.ini | Select-Object -First 1; Write-Output done') },
  @{ n = 'sandbox-pwsh'; a = @($rw, '--ro-bind', $work, $work, '--', 'C:\Program Files\PowerShell\7\pwsh.exe', '-NoProfile', '-File', "$work\probe.ps1") }
)
foreach ($c in $cases) {
  Write-Host "===== $($c.n)"
  $exe = $c.a[0]; $rest = $c.a[1..($c.a.Count - 1)]
  & $exe @rest 2>&1 | ForEach-Object { Write-Host $_ }
  Write-Host "exit=$LASTEXITCODE"
}
