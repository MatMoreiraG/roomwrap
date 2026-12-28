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
$cache = Join-Path $env:RUNNER_TEMP 'cache'
New-Item -ItemType Directory -Force $cache | Out-Null
$c1 = @('-NoProfile', '-Command', 'Get-Content $env:SystemRoot\win.ini | Select-Object -First 1; Write-Output done; "cache=" + $env:PSModuleAnalysisCachePath; "temp=" + $env:TEMP')
$cases = @(
  @{ n = 'plain'; a = @($rw, '--', $ps) + $c1 },
  @{ n = 'only-pshome'; a = @($rw, '--setenv', 'PSModulePath', "$env:SystemRoot\System32\WindowsPowerShell\v1.0\Modules", '--', $ps) + $c1 },
  @{ n = 'cache-writable'; a = @($rw, '--bind', $cache, $cache, '--setenv', 'PSModuleAnalysisCachePath', "$cache\c.dat", '--', $ps) + $c1 },
  @{ n = 'cache-nul'; a = @($rw, '--setenv', 'PSModuleAnalysisCachePath', 'NUL', '--', $ps) + $c1 },
  @{ n = 'cache-in-temp'; a = @($rw, '--', 'cmd', '/c', "set PSModuleAnalysisCachePath=%TEMP%\c.dat&& $ps -NoProfile -Command Get-Content `$env:SystemRoot\win.ini; Write-Output done") },
  @{ n = 'both'; a = @($rw, '--bind', $cache, $cache, '--setenv', 'PSModuleAnalysisCachePath', "$cache\d.dat", '--setenv', 'PSModulePath', "$env:SystemRoot\System32\WindowsPowerShell\v1.0\Modules", '--', $ps) + $c1 }
)
foreach ($c in $cases) {
  Write-Host "===== $($c.n)"
  $exe = $c.a[0]; $rest = $c.a[1..($c.a.Count - 1)]
  & $exe @rest 2>&1 | ForEach-Object { Write-Host $_ }
  Write-Host "exit=$LASTEXITCODE"
}
