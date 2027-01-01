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

# One change at a time, until this process ends. Only administrators may open the lock, even to
# look at it, because the folder it is in is closed to everyone else.
$folder = [Environment]::SystemDirectory + '\roomwrap'
$only = [Security.AccessControl.DirectorySecurity]::new()
$only.SetSecurityDescriptorSddlForm('O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)')
[void][IO.Directory]::CreateDirectory($folder, $only)
$until = [DateTime]::UtcNow.AddSeconds(60)
while (-not $lock) {
    try {
        $lock = [IO.File]::Open("$folder\realpath.lock", 'OpenOrCreate', 'ReadWrite', 'None')
    } catch {
        if ([DateTime]::UtcNow -gt $until) { throw }
        [Threading.Thread]::Sleep(200)
    }
}

function Connect-Tasks {
    # Task Scheduler, by its class ID and through COM: a user can point its name, and .NET's own
    # way to make it, at something else.
    $script:tasks = [Runtime.InteropServices.Marshal]::BindToMoniker('new:{0f87369f-a4e5-4cfc-bd3e-73e6154572dd}')
    $tasks.Connect()
    $script:root = $tasks.GetFolder('\')
}
function Get-Task { $root.GetTasks(1) | Where-Object Name -eq $name }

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

# Windows is expected to make the device anew when it starts, without the entry, so a task adds it
# each time. It looks for itself first: once --disallow-realpath has removed it, it adds nothing.
# Nor does it for a task that someone else made under its name since, which can't be one that
# SYSTEM runs. Task Scheduler doesn't try again when a program fails, so the task does.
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

function Undo {
    $left = @()
    try {
        Connect-Tasks
        if (Get-Task) { $root.DeleteTask($name, 0) }
    } catch {
        $left += "The task '$name' may still be there, and let runs resolve paths once Windows starts again: $_"
    }
    try { Set-Access RemoveAccessRuleAll } catch { $left += "Runs may still resolve paths: $_" }
    if ($left) { throw ($left -join ' ') }
}

function Add-Both {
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
    [void]$root.RegisterTaskDefinition($name, $task, 2, 'S-1-5-18', $null, 5, 'D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;BU)')
    Set-Access SetAccessRule
}

try {
    . ([scriptblock]::Create($shared))
    # First, also to set it up: a task someone else made under this name would stay theirs to change.
    Undo
    if ($allow) {
        try { Add-Both } catch {
            $failed = "$_"
            try { Undo } catch { throw "$failed $_" }
            throw $failed
        }
    }
} catch {
    # In UTF-8, which roomwrap reads, and not the console's own code page.
    $told = [Text.Encoding]::UTF8.GetBytes("$_")
    [Console]::OpenStandardError().Write($told, 0, $told.Length)
    exit 1
}
exit 0
