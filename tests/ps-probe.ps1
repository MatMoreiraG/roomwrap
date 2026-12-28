# Probe: why PowerShell finds none of its commands inside roomwrap. Throwaway.
$ErrorActionPreference = 'Continue'
$rw = Join-Path $PWD 'target\debug\roomwrap.exe'
$work = Join-Path $env:RUNNER_TEMP 'work'
New-Item -ItemType Directory -Force $work | Out-Null
Set-Content (Join-Path $work 'probe.ps1') @'
"pref=" + $PSModuleAutoLoadingPreference
Import-Module Microsoft.PowerShell.Utility
$out = Trace-Command -Name CommandDiscovery,ModuleCmdlets,Modules -PSHost -Expression { Get-ChildItem C:\ | Out-Null } 2>&1
'@
$ps = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
$cache = Join-Path $env:RUNNER_TEMP 'cache'
New-Item -ItemType Directory -Force $cache | Out-Null
$c1 = @('-NoProfile', '-Command', 'Get-Content $env:SystemRoot\win.ini | Select-Object -First 1; Write-Output done; "cache=" + $env:PSModuleAnalysisCachePath; "temp=" + $env:TEMP')
$cases = @(
  @{ n = 'trace'; a = @($rw, '--ro-bind', $work, $work, '--', $ps, '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "$work\probe.ps1") }
)
foreach ($c in $cases) {
  Write-Host "===== $($c.n)"
  $exe = $c.a[0]; $rest = $c.a[1..($c.a.Count - 1)]
  & $exe @rest 2>&1 | ForEach-Object { Write-Host $_ }
  Write-Host "exit=$LASTEXITCODE"
}
