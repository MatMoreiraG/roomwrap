# Probe: why PowerShell finds none of its commands inside roomwrap. Throwaway.
$ErrorActionPreference = 'Continue'
$rw = Join-Path $PWD 'target\debug\roomwrap.exe'
$work = Join-Path $env:RUNNER_TEMP 'work'
New-Item -ItemType Directory -Force $work | Out-Null
Set-Content (Join-Path $work 'probe.ps1') @'
foreach ($p in $env:PSModulePath.Split(';')) {
  if (-not $p) { continue }
  "path " + $p + " exists=" + [IO.Directory]::Exists($p)
  try { $dirs = [IO.Directory]::GetDirectories($p) } catch { "  list-err " + $_.Exception.InnerException.GetType().Name + " " + $p; continue }
  foreach ($d in $dirs) {
    try { $sub = [IO.Directory]::GetDirectories($d); [void][IO.Directory]::GetFiles($d) } catch { "  denied " + $d + " : " + $_.Exception.InnerException.GetType().Name; continue }
    foreach ($s in $sub) { try { [void][IO.Directory]::GetFiles($s) } catch { "  denied " + $s + " : " + $_.Exception.InnerException.GetType().Name } }
  }
}
'@
$ps = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
$cache = Join-Path $env:RUNNER_TEMP 'cache'
New-Item -ItemType Directory -Force $cache | Out-Null
$c1 = @('-NoProfile', '-Command', 'Get-Content $env:SystemRoot\win.ini | Select-Object -First 1; Write-Output done; "cache=" + $env:PSModuleAnalysisCachePath; "temp=" + $env:TEMP')
$cmd = 'Get-Content $env:SystemRoot\win.ini -TotalCount 1; Write-Output reached-the-end'
icacls 'C:\Program Files\WindowsPowerShell\Modules\ImageHelpers'
icacls 'C:\Program Files\WindowsPowerShell\Modules\PowerShellGet'
icacls 'C:\Program Files\WindowsPowerShell\Modules\ImageHelpers' /grant '*S-1-15-2-1:(OI)(CI)RX' | Out-Null
Set-Content (Join-Path $work 't.ps1') @'
Import-Module Microsoft.PowerShell.Utility
Trace-Command -Name CommandDiscovery,Modules -PSHost -Expression { Get-ChildItem C:\ | Out-Null } 2>&1 | Out-Null
'@
& $rw --ro-bind $work $work -- $ps -NoProfile -ExecutionPolicy Bypass -File "$work\t.ps1" 2>&1 | ForEach-Object { "$_" } | Where-Object { $_ -match 'Started analysis|Files\\|Modules\\|ERROR|xception|denied|non module|Cmdlet found' -and $_ -notmatch 'Caching command' } | Select-Object -Last 40 | ForEach-Object { Write-Host $_ }
