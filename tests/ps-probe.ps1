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
foreach ($d in 'ImageHelpers', 'TestsHelpers') { icacls "C:\Program Files\WindowsPowerShell\Modules\$d" /grant '*S-1-15-2-1:(OI)(CI)RX' | Out-Null }
Write-Host '===== after-granting-both'
& $rw -- $ps -NoProfile -Command 'Get-Content $env:SystemRoot\win.ini -TotalCount 1; Write-Output reached-the-end; Get-ChildItem C:\Windows\System32\drivers\etc | Select-Object -First 1 -ExpandProperty Name' 2>&1 | ForEach-Object { Write-Host $_ }
Write-Host "exit=$LASTEXITCODE"
Write-Host '===== still-blocked: write into the Windows folder'
& $rw -- $ps -NoProfile -Command 'try { Set-Content $env:SystemRoot\rw-probe.txt x -ErrorAction Stop; "wrote" } catch { "blocked" }' 2>&1 | ForEach-Object { Write-Host $_ }
