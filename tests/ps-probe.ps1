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
Write-Host '===== before'
& $rw -- $ps -NoProfile -Command $cmd 2>&1 | ForEach-Object { Write-Host $_ }
Write-Host '===== psmodulepath-without-programfiles'
& $rw --setenv PSModulePath "$env:SystemRoot\System32\WindowsPowerShell\v1.0\Modules" -- $ps -NoProfile -Command '$env:PSModulePath; Get-Content $env:SystemRoot\win.ini -TotalCount 1' 2>&1 | ForEach-Object { Write-Host $_ }
# Give the one module folder the runner image locked the read access every other system folder has.
icacls 'C:\Program Files\WindowsPowerShell\Modules\ImageHelpers' /grant '*S-1-15-2-1:(OI)(CI)RX' | Out-Null
Write-Host '===== after-granting-ImageHelpers'
& $rw -- $ps -NoProfile -Command $cmd 2>&1 | ForEach-Object { Write-Host $_ }
Write-Host '===== after-with-user-modules-folder'
New-Item -ItemType Directory -Force "$env:USERPROFILE\Documents\WindowsPowerShell\Modules\Mine" | Out-Null
Set-Content "$env:USERPROFILE\Documents\WindowsPowerShell\Modules\Mine\Mine.psm1" 'function Get-Mine { 1 }'
& $rw -- $ps -NoProfile -Command $cmd 2>&1 | ForEach-Object { Write-Host $_ }
