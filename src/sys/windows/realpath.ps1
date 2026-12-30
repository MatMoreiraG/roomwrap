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
# it, and no one else may open it for more than its attributes, which keeps nobody out. It stays:
# deleting it would let such a handle keep its name taken.
$only = [Security.AccessControl.FileSecurity]::new()
$only.SetSecurityDescriptorSddlForm('O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)')
$file = [Environment]::SystemDirectory + '\roomwrap-realpath.lock'
$until = [DateTime]::UtcNow.AddSeconds(60)
while (-not $lock) {
    try {
        $lock = [IO.FileStream]::new($file, 'OpenOrCreate', 'ReadData, WriteData', 'None', 1, 'None', $only)
    } catch {
        if ([DateTime]::UtcNow -gt $until) { throw }
        [Threading.Thread]::Sleep(200)
    }
}

function Connect-Tasks {
    # By its class ID, because a user can point its name at something else.
    $script:tasks = [Activator]::CreateInstance([Type]::GetTypeFromCLSID('0f87369f-a4e5-4cfc-bd3e-73e6154572dd'))
    $tasks.Connect()
    $script:folder = $tasks.GetFolder('\')
}
function Get-Task { $folder.GetTasks(1) | Where-Object Name -eq $name }

function Set-Access($change) {
    $device = '\\.\MountPointManager'
    # roomwrap.device.mountmgr, the capability a run with --realpath holds.
    $sid = [Security.Principal.SecurityIdentifier]'S-1-15-3-1024-3926530552-1805857057-4201131974-2352482112-2310903605-3400573967-3534289078-572543436'
    $rule = [Security.AccessControl.FileSystemAccessRule]::new($sid, 'ReadAttributes, Synchronize', 'Allow')
    $acl = [Security.AccessControl.FileSecurity]::new($device, 'Access')
    $there = $acl.GetAccessRules($true, $true, $sid.GetType()) | Where-Object IdentityReference -eq $sid
    if ($change -eq 'RemoveAccessRuleAll' -and -not $there) { return }
    $acl.$change($rule)
    [IO.File]::SetAccessControl($device, $acl)
}
'@

# Windows makes the device anew when it starts, without the entry, so a task adds it each time. It
# looks for itself first: once --disallow-realpath has removed it, it adds nothing. Nor does it for
# a task that someone else made under its name since, which can't be one that SYSTEM runs. Task
# Scheduler doesn't try again when a program fails, so the task does.
$startup = @"
foreach (`$pause in 5, 10, 20, 0) {
    try {
$shared
        Connect-Tasks
        `$task = Get-Task
        if (`$task -and ([xml]`$task.Xml).Task.Principals.Principal.UserId -eq 'S-1-5-18') { Set-Access SetAccessRule }
        exit 0
    } catch {
        if (-not `$pause) { throw }
        [Threading.Thread]::Sleep(1000 * `$pause)
    }
}
"@

. ([scriptblock]::Create($shared))

function Undo {
    try {
        Connect-Tasks
        if (Get-Task) { $folder.DeleteTask($name, 0) }
    } finally {
        Set-Access RemoveAccessRuleAll
    }
}

# First, also to set it up: a task someone else made under this name would stay theirs to change.
Undo
if (-not $allow) { exit 0 }

try {
    $task = $tasks.NewTask(0)
    $task.RegistrationInfo.Description = 'Lets programs in roomwrap sandboxes resolve paths. To remove: roomwrap --disallow-realpath'
    $task.Settings.DisallowStartIfOnBatteries = $false
    $task.Settings.StopIfGoingOnBatteries = $false
    $task.Settings.ExecutionTimeLimit = 'PT5M'
    $trigger = $task.Triggers.Create(8) # at startup
    $trigger.Delay = 'PT15S'
    $run = $task.Actions.Create(0)
    $run.Path = "$PSHOME\powershell.exe"
    $code = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($startup))
    $run.Arguments = "-NoProfile -NonInteractive -EncodedCommand $code"
    # A new one (2), as SYSTEM (S-1-5-18), and only administrators can change it.
    [void]$folder.RegisterTaskDefinition($name, $task, 2, 'S-1-5-18', $null, 5, 'D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;BU)')
    Set-Access SetAccessRule
} catch {
    # Both or neither.
    $failed = $_
    try { Undo } catch { throw "$failed Undoing it failed too: $_" }
    throw $failed
}
exit 0
