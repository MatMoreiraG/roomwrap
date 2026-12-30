# What `roomwrap --allow-realpath` and `--disallow-realpath` run, after a line that sets $allow.
$ErrorActionPreference = 'Stop'
# Windows' own modules only, since this runs as an administrator.
$env:PSModulePath = "$PSHOME\Modules"
$user = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $user.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { exit 5 }

# The SID is roomwrap.device.mountmgr, the capability roomwrap gives its containers by name.
$change = @'
$env:PSModulePath = "$PSHOME\Modules"
$device = '\\.\MountPointManager'
$acl = [Security.AccessControl.FileSecurity]::new($device, 'Access')
$roomwrap = [Security.Principal.SecurityIdentifier]'S-1-15-3-1024-3926530552-1805857057-4201131974-2352482112-2310903605-3400573967-3534289078-572543436'
$rule = [Security.AccessControl.FileSystemAccessRule]::new($roomwrap, 'ReadAttributes, Synchronize', 'Allow')
$acl.{0}($rule)
[IO.File]::SetAccessControl($device, $acl)
'@
$name = 'roomwrap realpath'
$tasks = New-Object -ComObject Schedule.Service
$tasks.Connect()
$folder = $tasks.GetFolder('\')

if (-not $allow) {
    try { $folder.DeleteTask($name, 0) } catch [IO.FileNotFoundException] {}
    & ([scriptblock]::Create(($change -f 'RemoveAccessRuleAll')))
    exit 0
}

$open = $change -f 'SetAccessRule'
& ([scriptblock]::Create($open))
# Windows makes the device anew when it starts, without the entry, so a task adds it each time.
$task = $tasks.NewTask(0)
$task.RegistrationInfo.Description = 'Lets programs in roomwrap sandboxes resolve paths. To remove: roomwrap --disallow-realpath'
$task.Settings.DisallowStartIfOnBatteries = $false
$task.Settings.StopIfGoingOnBatteries = $false
$task.Settings.ExecutionTimeLimit = 'PT5M'
$task.Settings.RestartCount = 3
$task.Settings.RestartInterval = 'PT1M'
$trigger = $task.Triggers.Create(8) # at startup
$trigger.Delay = 'PT15S'
$run = $task.Actions.Create(0)
$run.Path = "$PSHOME\powershell.exe"
$code = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($open))
$run.Arguments = "-NoProfile -NonInteractive -EncodedCommand $code"
# As SYSTEM (S-1-5-18), and only administrators can change it.
[void]$folder.RegisterTaskDefinition($name, $task, 6, 'S-1-5-18', $null, 5, 'D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;BU)')
exit 0
