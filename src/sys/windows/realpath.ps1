# What `roomwrap --allow-realpath` and `--disallow-realpath` run, after a line that sets $allow.
$ErrorActionPreference = 'Stop'
$user = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $user.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { exit 5 }

# The startup task runs this part too.
$shared = @'
$ErrorActionPreference = 'Stop'
# Windows' own modules only, since this runs as an administrator or SYSTEM.
$env:PSModulePath = "$PSHOME\Modules"
$name = 'roomwrap realpath'

# One change at a time, until this process ends. The file is where only administrators can make
# or open one, so no one else can hold it.
$only = [Security.AccessControl.FileSecurity]::new()
$only.SetSecurityDescriptorSddlForm('D:P(A;;FA;;;SY)(A;;FA;;;BA)')
$file = [Environment]::SystemDirectory + '\roomwrap-realpath.lock'
$until = [DateTime]::UtcNow.AddSeconds(60)
while (-not $lock) {
    try {
        $lock = [IO.FileStream]::new($file, 'OpenOrCreate', 'FullControl', 'None', 1, 'DeleteOnClose', $only)
    } catch {
        if ([DateTime]::UtcNow -gt $until) { throw }
        [Threading.Thread]::Sleep(200)
    }
}

# Task Scheduler by its class ID, because a user can point its name at something else.
$tasks = [Activator]::CreateInstance([Type]::GetTypeFromCLSID('0f87369f-a4e5-4cfc-bd3e-73e6154572dd'))
$tasks.Connect()
$folder = $tasks.GetFolder('\')
function Test-Task { @($folder.GetTasks(1) | Where-Object Name -eq $name).Count -gt 0 }

function Set-Access($change) {
    $device = '\\.\MountPointManager'
    # roomwrap.device.mountmgr, the capability a run with --realpath holds.
    $sid = [Security.Principal.SecurityIdentifier]'S-1-15-3-1024-3926530552-1805857057-4201131974-2352482112-2310903605-3400573967-3534289078-572543436'
    $rule = [Security.AccessControl.FileSystemAccessRule]::new($sid, 'ReadAttributes, Synchronize', 'Allow')
    $acl = [Security.AccessControl.FileSecurity]::new($device, 'Access')
    $acl.$change($rule)
    [IO.File]::SetAccessControl($device, $acl)
}
'@
. ([scriptblock]::Create($shared))

function Undo {
    try { if (Test-Task) { $folder.DeleteTask($name, 0) } } finally { Set-Access RemoveAccessRuleAll }
}

if (-not $allow) {
    Undo
    exit 0
}

# Windows makes the device anew when it starts, without the entry, so a task adds it each time.
# It looks for itself first: one that --disallow-realpath removed while it ran adds nothing.
$startup = "$shared`nif (Test-Task) { Set-Access SetAccessRule }"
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
$code = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($startup))
$run.Arguments = "-NoProfile -NonInteractive -EncodedCommand $code"
try {
    # As SYSTEM (S-1-5-18), and only administrators can change it.
    [void]$folder.RegisterTaskDefinition($name, $task, 6, 'S-1-5-18', $null, 5, 'D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;BU)')
    Set-Access SetAccessRule
} catch {
    # Both or neither.
    $failed = $_
    try { Undo } catch { throw "$failed Undoing it failed too: $_" }
    throw $failed
}
exit 0
