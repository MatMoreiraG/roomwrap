# Runs the tests again with the user's administrator rights taken off, as in a prompt that
# isn't elevated, which is how most people run roomwrap.
$ErrorActionPreference = "Stop"
$dir = New-Item -ItemType Directory "$env:RUNNER_TEMP\without-admin"
# Some tests bind the folder they were built in, which takes changing its permissions.
icacls $PWD /grant "${env:USERNAME}:(OI)(CI)F" /t /q | Out-Null

$tests = cargo test --no-run --message-format=json 2>$null | ConvertFrom-Json |
  Where-Object { $_.profile.test -and $_.executable } | ForEach-Object executable
if (-not $tests) { throw "no tests" }
$script = @("@echo off", "cd /d `"$PWD`"", "set failed=0", "net session >nul 2>&1 && set failed=1")
foreach ($test in $tests) { $script += "echo == $test", "`"$test`" || set failed=1" }
$script += ">`"$dir\failed.txt`" echo %failed%"
Set-Content $dir\run.cmd "@call `"$dir\tests.cmd`" > `"$dir\out.txt`" 2>&1"
Set-Content $dir\tests.cmd $script

runas /trustlevel:0x20000 "$dir\run.cmd"
for ($i = 0; $i -lt 400 -and -not (Test-Path $dir\failed.txt); $i++) { Start-Sleep 1 }
Get-Content $dir\out.txt
if (-not (Test-Path $dir\failed.txt)) { throw "the tests did not end" }
if ((Get-Content $dir\failed.txt).Trim() -ne "0") { throw "tests failed without an administrator" }
