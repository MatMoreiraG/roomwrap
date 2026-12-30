// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `--realpath`, and its setup with `--allow-realpath`, on the real machine.
//! The setup is machine-wide, so its tests run one at a time, only where
//! `ROOMWRAP_TEST_DISPOSABLE` says that the machine can be thrown away, and
//! put back what they found.

#![cfg(windows)]

use std::fs;
use std::os::windows::fs::OpenOptionsExt;
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;
use std::process::Output;
use std::sync::Mutex;
use std::sync::MutexGuard;
use std::sync::PoisonError;
use std::thread::sleep;
use std::time::Duration;
use std::time::Instant;

const ROOMWRAP: &str = env!("CARGO_BIN_EXE_roomwrap");
const TASK: &str = "roomwrap realpath";
/// Held by whoever changes the permission or the task.
const LOCK: &str = r"C:\Windows\System32\roomwrap\realpath.lock";
const LOCK_DIR: &str = r"C:\Windows\System32\roomwrap";
const TASK_FILE: &str = r"C:\Windows\System32\Tasks\roomwrap realpath";
/// The device's entry for the capability: read its attributes, and wait on it.
const ENTRY: &str = "(A;;0x100080;;;S-1-15-3-1024-3926530552-1805857057-4201131974-2352482112-2310903605-3400573967-3534289078-572543436)";
const FILE_SHARE_READ: u32 = 1;
const FILE_SHARE_WRITE: u32 = 2;
/// The device's permission list as Windows makes it.
const NEW_DEVICE: &str = "D:(A;;FX;;;WD)(A;;FA;;;SY)(A;;FA;;;BA)(A;;FX;;;RC)";
/// A permission list .NET won't edit: it has a denial after what it denies.
const NOT_EDITABLE: &str = "D:(A;;FX;;;WD)(A;;FA;;;SY)(A;;FA;;;BA)(D;;FW;;;AN)";

fn show(what: &str, out: &Output) {
    eprintln!(
        "{what}\nstatus: {:?}\nstdout: {}\nstderr: {}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn output(cmd: &mut Command) -> Output {
    let out = cmd.output().unwrap();
    show(&format!("{cmd:?}"), &out);
    out
}

fn powershell(script: &str) -> String {
    let script = format!("$ErrorActionPreference = 'Stop'; {script}");
    let out = output(
        Command::new("powershell.exe")
            .args(["-NoProfile", "-Command", &script])
            // PowerShell 7's, which a pwsh CI step passes down, has modules this one can't load.
            .env_remove("PSModulePath"),
    );
    assert!(out.status.success());
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

/// `script` with `$tasks`, Task Scheduler's root folder.
fn scheduler(script: &str) -> String {
    powershell(&format!(
        "$service = New-Object -ComObject Schedule.Service; $service.Connect(); \
         $tasks = $service.GetFolder('\\'); {script}"
    ))
}

fn wait(what: &str, done: impl Fn() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < Duration::from_secs(90), "{what}");
        sleep(Duration::from_millis(500));
    }
}

/// A folder the sandbox may write, with a hidden one in it.
struct Work(PathBuf);

impl Work {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("roomwrap-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("secret")).unwrap();
        fs::write(dir.join("secret/key.txt"), "secret-content").unwrap();
        Self(dir)
    }

    fn roomwrap(&self) -> Command {
        let secret = self.0.join("secret");
        let mut cmd = Command::new(ROOMWRAP);
        cmd.args(["--profile", "rwt-realpath", "--bind"])
            .args([&self.0, &self.0])
            .arg("--tmpfs")
            .arg(&secret)
            .arg("--chdir")
            .arg(&self.0);
        cmd
    }
}

impl Drop for Work {
    fn drop(&mut self) {
        let _ = self.roomwrap().arg("--revoke").output();
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Resolves the current folder, and tries to get more of the mount manager
/// than its attributes: to read it, to write it (changing a drive letter
/// takes both) and to change its permissions.
#[test]
#[ignore = "helper for resolves"]
fn resolve_helper() {
    const FILE_READ_DATA: u32 = 1;
    const FILE_WRITE_DATA: u32 = 2;
    const WRITE_DAC: u32 = 0x4_0000;
    for access in [FILE_READ_DATA, FILE_WRITE_DATA, WRITE_DAC] {
        let opened = fs::OpenOptions::new()
            .access_mode(access)
            .open(r"\\.\MountPointManager");
        assert!(opened.is_err(), "opened with access {access:#x}");
    }
    assert!(open_for_attributes(LOCK).is_err(), "opened the lock");
    // Which it could, if only the file were closed to it.
    open_for_attributes(r"C:\Windows\System32\kernel32.dll").unwrap();
    fs::canonicalize(".").unwrap();
}

fn open_for_attributes(path: &str) -> std::io::Result<fs::File> {
    const FILE_READ_ATTRIBUTES: u32 = 0x80;
    fs::OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .open(path)
}

/// Whether a run with `options` resolves a path. It never gets more of the
/// mount manager than that takes.
fn resolves(work: &Work, options: &[&str]) -> bool {
    let exe = std::env::current_exe().unwrap();
    let dir = exe.parent().unwrap();
    let out = output(
        work.roomwrap()
            .args(options)
            .arg("--ro-bind")
            .args([dir, dir])
            .arg("--")
            .arg(&exe)
            .args(["resolve_helper", "--exact", "--ignored", "--nocapture"]),
    );
    let stderr = stderr(&out);
    assert!(!stderr.contains("opened"), "{stderr}");
    assert!(out.status.success() || stderr.contains("PermissionDenied"));
    out.status.success()
}

fn device_acl() -> String {
    powershell(
        r"[Security.AccessControl.FileSecurity]::new('\\.\MountPointManager', 'Access').GetSecurityDescriptorSddlForm('Access')",
    )
}

fn set_device_acl(sddl: &str) {
    powershell(&format!(
        r"$acl = [Security.AccessControl.FileSecurity]::new(); $acl.SetSecurityDescriptorSddlForm('{sddl}', 'Access'); [IO.File]::SetAccessControl('\\.\MountPointManager', $acl)"
    ));
}

fn task_exists() -> bool {
    output(Command::new("schtasks.exe").args(["/query", "/tn", TASK]))
        .status
        .success()
}

fn start_task() {
    let out = output(Command::new("schtasks.exe").args(["/run", "/tn", TASK]));
    assert!(out.status.success());
}

fn task_is_running() -> bool {
    scheduler(&format!("$tasks.GetTask('{TASK}').State")) == "4"
}

fn allow() -> Output {
    output(Command::new(ROOMWRAP).arg("--allow-realpath"))
}

fn disallow() -> Output {
    output(Command::new(ROOMWRAP).arg("--disallow-realpath"))
}

/// Takes the lock as another change under way would. The setup must have run
/// before, since it makes the folder.
fn hold_lock() -> fs::File {
    let start = Instant::now();
    loop {
        let file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .share_mode(0)
            .open(LOCK);
        match file {
            Ok(file) => return file,
            Err(e) => assert!(start.elapsed() < Duration::from_secs(10), "{e}"),
        }
        sleep(Duration::from_millis(50));
    }
}

/// The machine, without the setup, for one test at a time.
struct Machine {
    acl: String,
    _turn: MutexGuard<'static, ()>,
}

impl Machine {
    /// `None` where the machine can't be thrown away.
    fn take() -> Option<Self> {
        static TURN: Mutex<()> = Mutex::new(());
        if std::env::var_os("ROOMWRAP_TEST_DISPOSABLE").is_none_or(|set| set != "1") {
            eprintln!("skipping: changes the whole machine, see Development in README.md");
            return None;
        }
        let turn = TURN.lock().unwrap_or_else(PoisonError::into_inner);
        // Written once, because Windows spells a list that was written differently.
        set_device_acl(&device_acl());
        let acl = device_acl();
        assert!(
            !task_exists() && !acl.contains("S-1-15-3-1024-"),
            "--allow-realpath was already run here: {acl}"
        );
        Some(Self { acl, _turn: turn })
    }

    /// Asserts that nothing of the setup is left.
    fn assert_untouched(&self) {
        assert!(!task_exists(), "the task is there");
        assert_eq!(device_acl(), self.acl);
    }
}

impl Drop for Machine {
    fn drop(&mut self) {
        let _ = Command::new(ROOMWRAP).arg("--disallow-realpath").output();
        set_device_acl(&self.acl);
        let _ = fs::remove_dir_all(LOCK_DIR);
    }
}

#[test]
fn only_runs_that_ask_resolve_paths_and_only_after_the_setup() {
    let Some(machine) = Machine::take() else {
        return;
    };
    let work = Work::new("resolve");
    assert!(!resolves(&work, &["--realpath"]), "before the setup");

    // Twice, as an upgrade does.
    for _ in 0..2 {
        assert!(allow().status.success());
        let acl = device_acl();
        assert!(acl.contains(ENTRY), "{acl}");
        assert_eq!(acl.replace(ENTRY, ""), machine.acl);
    }
    assert!(resolves(&work, &["--realpath"]), "after the setup");
    assert!(resolves(&work, &["--realpath", "--unshare-net"]));
    assert!(!resolves(&work, &[]), "without --realpath");

    // Twice, as an uninstall run again does.
    for _ in 0..2 {
        assert!(disallow().status.success());
        machine.assert_untouched();
    }
    assert!(!resolves(&work, &["--realpath"]), "after undoing it");
}

#[test]
fn the_startup_task_gives_the_permission_again() {
    let Some(_machine) = Machine::take() else {
        return;
    };
    let work = Work::new("startup");
    assert!(allow().status.success());

    // A device as Windows makes it.
    set_device_acl(NEW_DEVICE);
    assert!(!resolves(&work, &["--realpath"]));
    start_task();
    wait("no permission from the task", || {
        resolves(&work, &["--realpath"])
    });
    wait("the task did not end", || !task_is_running());
    let result = || scheduler(&format!("$tasks.GetTask('{TASK}').LastTaskResult"));
    assert_eq!(result(), "0");

    // When it can't, it tries again by itself.
    set_device_acl(NOT_EDITABLE);
    start_task();
    wait("the task did not start", task_is_running);
    sleep(Duration::from_secs(3));
    assert!(!device_acl().contains(ENTRY));
    set_device_acl(NEW_DEVICE);
    wait("it did not try again", || device_acl().contains(ENTRY));
    wait("the task did not end", || !task_is_running());
    assert_eq!(result(), "0");

    // After a while it gives up, and says so.
    set_device_acl(NOT_EDITABLE);
    start_task();
    wait("the task did not start", task_is_running);
    wait("the task did not give up", || !task_is_running());
    assert_ne!(result(), "0");
    assert!(!device_acl().contains(ENTRY));
}

/// The startup task adds nothing once its task is gone, or is someone else's.
#[test]
fn the_startup_task_gives_no_permission_without_its_own_task() {
    let Some(machine) = Machine::take() else {
        return;
    };
    for other in [false, true] {
        assert!(allow().status.success());
        set_device_acl(&machine.acl);
        let lock = hold_lock();
        start_task();
        wait("the task did not start", task_is_running);
        // Deleted while it waits, without the lock. Its program goes on.
        let program = scheduler(&format!(
            "$tasks.GetTask('{TASK}').GetInstances(0).Item(1).EnginePID"
        ));
        let alive = || {
            powershell(&format!(
                "@(Get-Process -Id {program} -ErrorAction Ignore).Count"
            )) == "1"
        };
        scheduler(&format!("$tasks.DeleteTask('{TASK}', 0)"));
        assert!(alive());
        if other {
            let out = output(Command::new("schtasks.exe").args([
                "/create", "/tn", TASK, "/sc", "once", "/st", "00:00", "/tr", "cmd.exe",
            ]));
            assert!(out.status.success());
        }
        drop(lock);
        wait("the task's program did not end", || !alive());
        assert_eq!(device_acl(), machine.acl, "another's task: {other}");
        assert!(disallow().status.success());
        machine.assert_untouched();
    }
}

/// A program that could open the lock could hold up every change. That a
/// sandbox can't, not even for its attributes, is in `resolve_helper`.
#[test]
fn only_administrators_can_open_the_lock() {
    let Some(_machine) = Machine::take() else {
        return;
    };
    assert!(allow().status.success());
    for (path, acl) in [
        (LOCK_DIR, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"),
        (LOCK, "D:(A;ID;FA;;;SY)(A;ID;FA;;;BA)"),
    ] {
        let sddl = powershell(&format!("(Get-Acl '{path}').Sddl")).replace("AI", "");
        assert!(sddl.starts_with("O:BA") && sddl.ends_with(acl), "{sddl}");
    }
    let work = Work::new("lock");
    assert!(resolves(&work, &["--realpath"]));
}

/// Its maker could change what SYSTEM runs, if the task stayed theirs.
#[test]
fn a_task_someone_made_under_its_name_is_replaced() {
    let Some(_machine) = Machine::take() else {
        return;
    };
    let out = output(Command::new("schtasks.exe").args([
        "/create", "/tn", TASK, "/sc", "once", "/st", "00:00", "/tr", "cmd.exe",
    ]));
    assert!(out.status.success());
    let file = TASK_FILE;
    let grant = output(Command::new("icacls.exe").args([file, "/grant", "*S-1-1-0:F"]));
    assert!(grant.status.success());
    let owned = output(Command::new("icacls.exe").args([file, "/setowner", "*S-1-5-19"]));
    assert!(owned.status.success());

    assert!(allow().status.success());
    assert_task_is_only_administrators();
    let sddl = scheduler(&format!(
        "$tasks.GetTask('{TASK}').GetSecurityDescriptor(3); (Get-Acl '{file}').Sddl"
    ));
    for line in sddl.lines() {
        assert!(
            line.starts_with("O:BA") || line.starts_with("O:SY"),
            "{sddl}"
        );
    }
    assert!(!sddl.contains(";;;WD)"), "{sddl}");
}

/// The task runs as SYSTEM, so only SYSTEM and administrators may change it.
fn assert_task_is_only_administrators() {
    let acl = output(Command::new("icacls.exe").arg(TASK_FILE));
    let acl = String::from_utf8_lossy(&acl.stdout).into_owned();
    let others = acl.matches(":(").count() - acl.matches(":(R)").count();
    assert_eq!((others, acl.matches(":(F)").count()), (2, 2), "{acl}");
}

#[test]
fn the_startup_task_is_only_administrators_to_change() {
    let Some(_machine) = Machine::take() else {
        return;
    };
    assert!(allow().status.success());
    assert_task_is_only_administrators();

    let xml = scheduler(&format!("$tasks.GetTask('{TASK}').Xml"));
    for part in [
        "<BootTrigger>",
        "<Delay>PT15S</Delay>",
        "<UserId>S-1-5-18</UserId>",
        "<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>",
        "<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>",
        "<ExecutionTimeLimit>PT5M</ExecutionTimeLimit>",
    ] {
        assert!(xml.contains(part), "no {part} in {xml}");
    }
    let program = r"<command>c:\windows\system32\windowspowershell\v1.0\powershell.exe</command>";
    assert!(xml.to_lowercase().contains(program), "{xml}");
}

/// Whichever of the two gets the lock first, nothing is left.
#[test]
fn undoing_it_while_the_startup_task_runs_leaves_nothing() {
    let Some(machine) = Machine::take() else {
        return;
    };
    assert!(allow().status.success());
    let lock = hold_lock();
    start_task();
    wait("the task did not start", task_is_running);
    let mut undo = Command::new(ROOMWRAP)
        .arg("--disallow-realpath")
        .spawn()
        .unwrap();
    sleep(Duration::from_secs(5));
    assert!(undo.try_wait().unwrap().is_none(), "it did not wait");
    assert!(task_is_running(), "the task did not wait");
    drop(lock);
    assert!(undo.wait().unwrap().success());
    // For the task, which can still be running.
    sleep(Duration::from_secs(5));
    machine.assert_untouched();
}

#[test]
fn a_change_that_never_ends_stops_the_next_one_before_it_starts() {
    let Some(machine) = Machine::take() else {
        return;
    };
    assert!(disallow().status.success());
    let lock = hold_lock();
    let out = allow();
    assert_eq!(out.status.code(), Some(125));
    assert!(stderr(&out).contains("realpath.lock"));
    machine.assert_untouched();
    drop(lock);
    // And it works again once that one is gone.
    assert!(allow().status.success());
}

#[test]
fn a_task_that_cannot_be_registered_leaves_no_permission() {
    let Some(machine) = Machine::take() else {
        return;
    };
    // A folder has its name.
    scheduler(&format!("[void]$tasks.CreateFolder('{TASK}')"));
    let out = allow();
    let acl = device_acl();
    scheduler(&format!("$tasks.DeleteFolder('{TASK}', 0)"));
    assert_eq!(out.status.code(), Some(125));
    assert!(!stderr(&out).contains("may still"));
    assert_eq!(acl, machine.acl);
    machine.assert_untouched();
}

#[test]
fn a_permission_that_cannot_be_given_leaves_no_task() {
    let Some(_machine) = Machine::take() else {
        return;
    };
    set_device_acl(NOT_EDITABLE);
    let out = allow();
    assert_eq!(out.status.code(), Some(125));
    assert!(stderr(&out).contains("canonical"));
    assert!(!stderr(&out).contains("may still"));
    assert!(!task_exists());
    assert!(!device_acl().contains(ENTRY));
}

/// Runs `script` as SYSTEM.
fn as_system(script: &str) {
    const HELPER: &str = "roomwrap test helper";
    let work = Work::new("system");
    let (file, done) = (work.0.join("run.ps1"), work.0.join("done"));
    let script = format!(
        "$ErrorActionPreference = 'Stop'; $result = 'done'; try {{ \
         $service = New-Object -ComObject Schedule.Service; $service.Connect(); \
         $tasks = $service.GetFolder('\\'); {script} }} catch {{ $result = \"$_\" }}; \
         [IO.File]::WriteAllText('{0}.new', $result); [IO.File]::Move('{0}.new', '{0}')",
        done.display()
    );
    fs::write(&file, &script).unwrap();
    let run = format!(
        "powershell.exe -NoProfile -ExecutionPolicy Bypass -File {}",
        file.display()
    );
    let schtasks = |args: &[&str]| {
        let out = output(Command::new("schtasks.exe").args(args));
        assert!(out.status.success());
    };
    schtasks(&[
        "/create", "/f", "/tn", HELPER, "/ru", "SYSTEM", "/sc", "once", "/st", "00:00", "/tr", &run,
    ]);
    schtasks(&["/run", "/tn", HELPER]);
    wait("the helper did not end", || done.exists());
    schtasks(&["/delete", "/f", "/tn", HELPER]);
    assert_eq!(fs::read_to_string(&done).unwrap(), "done", "{script}");
}

/// Anyone who can make a task under this name can close it to administrators.
#[test]
fn a_task_closed_to_administrators_can_be_undone_and_replaced() {
    let Some(machine) = Machine::take() else {
        return;
    };
    for change in [disallow, allow] {
        assert!(allow().status.success());
        as_system(&format!(
            "$tasks.GetTask('{TASK}').SetSecurityDescriptor('O:SYG:SYD:P(A;;FA;;;SY)(A;;FR;;;BA)', 0)"
        ));
        assert!(change().status.success());
        let replaced = task_exists();
        assert_eq!(replaced, device_acl().contains(ENTRY));
        if replaced {
            assert_task_is_only_administrators();
        }
        assert!(disallow().status.success());
        machine.assert_untouched();
    }
}

/// The task and the permission are undone one by one: when the first fails,
/// the second is still undone, and the failure is told.
#[test]
fn a_task_that_cannot_be_removed_still_loses_the_permission() {
    let Some(machine) = Machine::take() else {
        return;
    };
    for change in [disallow, allow] {
        assert!(allow().status.success());
        // Its file is in use.
        let file = fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(TASK_FILE)
            .unwrap();
        let out = change();
        let acl = device_acl();
        drop(file);
        assert_eq!(out.status.code(), Some(125));
        assert!(stderr(&out).contains("The task 'roomwrap realpath' may still be there"));
        assert_eq!(acl, machine.acl);
        assert!(disallow().status.success());
        machine.assert_untouched();
    }
}

/// And the other way around.
#[test]
fn a_permission_that_cannot_be_removed_still_loses_the_task() {
    let Some(_machine) = Machine::take() else {
        return;
    };
    assert!(allow().status.success());
    set_device_acl(&format!("{NOT_EDITABLE}{ENTRY}"));
    let out = disallow();
    assert_eq!(out.status.code(), Some(125));
    assert!(stderr(&out).contains("Runs may still resolve paths"));
    assert!(!task_exists());
    assert!(device_acl().contains(ENTRY));
}

/// When the setup fails and undoing it does too, both failures are told.
#[test]
fn a_setup_that_cannot_be_undone_says_what_may_be_left() {
    let Some(machine) = Machine::take() else {
        return;
    };
    let mut seen = false;
    // The task's file has to be in use from when it is made until it is
    // deleted, which is soon after.
    for _ in 0..10 {
        set_device_acl(NOT_EDITABLE);
        let mut setup = Command::new(ROOMWRAP)
            .arg("--allow-realpath")
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut file = None;
        while file.is_none() && setup.try_wait().unwrap().is_none() {
            file = fs::OpenOptions::new()
                .read(true)
                .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
                .open(TASK_FILE)
                .ok();
        }
        let out = setup.wait_with_output().unwrap();
        show("--allow-realpath", &out);
        drop(file);
        assert_eq!(out.status.code(), Some(125));
        let error = stderr(&out);
        assert!(error.contains("canonical"));
        seen = error.contains("The task 'roomwrap realpath' may still be there");
        set_device_acl(&machine.acl);
        assert!(disallow().status.success());
        machine.assert_untouched();
        if seen {
            break;
        }
    }
    assert!(seen, "undoing the setup never failed");
}

/// What a setup or an undoing that is killed can leave: only the task, or
/// only the permission. Both changes work from there.
#[test]
fn a_change_killed_halfway_can_be_done_again() {
    let Some(machine) = Machine::take() else {
        return;
    };
    for permission in [false, true] {
        for change in [allow, disallow] {
            assert!(allow().status.success());
            if permission {
                scheduler(&format!("$tasks.DeleteTask('{TASK}', 0)"));
            } else {
                set_device_acl(&machine.acl);
            }
            assert!(change().status.success());
            assert_eq!(task_exists(), device_acl().contains(ENTRY));
            assert!(disallow().status.success());
            machine.assert_untouched();
        }
    }
}

/// Killed while it holds the lock, it holds nobody up.
#[test]
fn a_killed_change_lets_go_of_the_lock() {
    let Some(machine) = Machine::take() else {
        return;
    };
    const ERROR_SHARING_VIOLATION: i32 = 32;
    assert!(disallow().status.success());
    let mut setup = Command::new(ROOMWRAP)
        .arg("--allow-realpath")
        .spawn()
        .unwrap();
    while fs::File::open(LOCK).err().and_then(|e| e.raw_os_error()) != Some(ERROR_SHARING_VIOLATION)
    {
        assert!(setup.try_wait().unwrap().is_none(), "it ended first");
    }
    let killed =
        output(Command::new("taskkill.exe").args(["/t", "/f", "/pid", &setup.id().to_string()]));
    assert!(killed.status.success());
    setup.wait().unwrap();
    let start = Instant::now();
    assert!(disallow().status.success());
    assert!(start.elapsed() < Duration::from_secs(30));
    machine.assert_untouched();
}

/// A program in the sandbox is no administrator, even when roomwrap's caller
/// is one.
#[test]
fn it_takes_an_administrator() {
    let Some(machine) = Machine::take() else {
        return;
    };
    let work = Work::new("administrator");
    let dir = Path::new(ROOMWRAP).parent().unwrap();
    for flag in ["--allow-realpath", "--disallow-realpath"] {
        let out = output(
            work.roomwrap()
                .arg("--ro-bind")
                .args([dir, dir])
                .args(["--", ROOMWRAP, flag]),
        );
        assert_eq!(out.status.code(), Some(125));
        assert!(stderr(&out).contains("needs an administrator"));
        machine.assert_untouched();
    }
}

/// Nor is an administrator's program that wasn't started as one.
#[test]
fn it_takes_an_elevated_administrator() {
    let Some(machine) = Machine::take() else {
        return;
    };
    let work = Work::new("elevated");
    let (script, log) = (work.0.join("run.cmd"), work.0.join("log"));
    let lines = format!(
        "@\"{ROOMWRAP}\" --allow-realpath > \"{0}.new\" 2>&1\r\n@echo exit %errorlevel% >> \"{0}.new\"\r\n@move \"{0}.new\" \"{0}\"\r\n",
        log.display()
    );
    fs::write(&script, lines).unwrap();
    let out = output(
        Command::new("runas.exe")
            .arg("/trustlevel:0x20000")
            .arg(format!("cmd.exe /d /c {}", script.display())),
    );
    assert!(out.status.success());
    wait("it did not end", || log.exists());
    let log = fs::read_to_string(&log).unwrap();
    assert!(log.contains("needs an administrator"), "{log}");
    assert!(log.contains("exit 125"), "{log}");
    machine.assert_untouched();
}

/// .NET loads into every program the profiler that variables, or the user's
/// part of the registry, name, and tells the event log when it can't.
#[test]
fn the_callers_profiler_does_not_reach_the_elevated_step() {
    const PROFILER: &str = "{9D1B5B1C-6A8F-4F0E-9F1C-3A1D7A1F0B11}";
    const KEY: &str = r"HKCU\Software\Microsoft\.NETFramework";
    let Some(_machine) = Machine::take() else {
        return;
    };
    let work = Work::new("profiler");
    let library = work.0.join("profiler.dll");
    fs::write(&library, "not a library").unwrap();
    let library = library.display().to_string();
    let values = [
        ("COR_ENABLE_PROFILING", "REG_DWORD", "1"),
        ("COR_PROFILER", "REG_SZ", PROFILER),
        ("COR_PROFILER_PATH", "REG_SZ", &library),
    ];
    let with_variables = |cmd: &mut Command| {
        cmd.envs(values.iter().map(|(name, _, data)| (name, data)));
        assert!(output(cmd).status.success());
    };
    let reg = |args: &[&str]| assert!(output(Command::new("reg.exe").args(args)).status.success());
    let with_registry = |cmd: &mut Command| {
        for (name, kind, data) in values {
            reg(&["add", KEY, "/v", name, "/t", kind, "/d", data, "/f"]);
        }
        let out = output(cmd);
        for (name, _, _) in values {
            reg(&["delete", KEY, "/v", name, "/f"]);
        }
        assert!(out.status.success());
    };
    let told = || {
        sleep(Duration::from_secs(2));
        let events = powershell(
            "Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='.NET Runtime'} \
             -MaxEvents 20 -ErrorAction SilentlyContinue | ForEach-Object Message; exit 0",
        );
        let name = &PROFILER[1..PROFILER.len() - 1];
        events.to_uppercase().matches(name).count()
    };
    with_variables(Command::new(ROOMWRAP).arg("--allow-realpath"));
    with_registry(Command::new(ROOMWRAP).arg("--allow-realpath"));
    assert_eq!(told(), 0);
    // Where they do reach it, or the line above says nothing.
    let mut other = Command::new("powershell.exe");
    other.args(["-NoProfile", "-Command", "exit 0"]);
    with_registry(&mut other);
    assert_eq!(told(), 1);
    with_variables(&mut other);
    assert_eq!(told(), 2);
}

/// Nor from the class a user can register in place of Task Scheduler.
#[test]
fn the_callers_classes_do_not_reach_the_elevated_step() {
    let Some(_machine) = Machine::take() else {
        return;
    };
    const CLASS: &str = "{0f87369f-a4e5-4cfc-bd3e-73e6154572dd}";
    let work = Work::new("classes");
    let (library, ran) = (work.0.join("planted.dll"), work.0.join("ran"));
    let key = format!(r"HKCU\Software\Classes\CLSID\{CLASS}");
    let server = format!(r"{key}\InprocServer32");
    let reg = |args: &[&str]| assert!(output(Command::new("reg.exe").args(args)).status.success());
    powershell(&format!(
        "Add-Type -OutputAssembly '{}' -TypeDefinition '[System.Runtime.InteropServices.ComVisible(true)] \
         public class Planted {{ public Planted() {{ System.IO.File.WriteAllText(@\"{}\", \"\"); }} }}'",
        library.display(),
        ran.display()
    ));
    let code_base = format!("file:///{}", library.display());
    for (name, data) in [
        (
            "Assembly",
            "planted, Version=0.0.0.0, Culture=neutral, PublicKeyToken=null",
        ),
        ("Class", "Planted"),
        ("CodeBase", &code_base),
        ("RuntimeVersion", "v4.0.30319"),
        ("ThreadingModel", "Both"),
    ] {
        reg(&["add", &server, "/v", name, "/d", data, "/f"]);
    }
    reg(&["add", &server, "/ve", "/d", "mscoree.dll", "/f"]);
    let out = allow();
    let reached = ran.exists();
    // .NET's own way to make the class, or the line above says nothing.
    let control = output(Command::new("powershell.exe").args([
        "-NoProfile",
        "-Command",
        &format!("[void][Activator]::CreateInstance([Type]::GetTypeFromCLSID('{CLASS}'))"),
    ]));
    reg(&["delete", &key, "/f"]);
    assert!(out.status.success());
    assert!(!reached);
    assert!(ran.exists(), "{control:?}");
}

/// The capability is a public name, so someone can have given it a file: a
/// hidden path stays hidden from a run that holds it.
#[test]
fn a_hidden_path_stays_hidden_with_realpath() {
    let work = Work::new("hidden");
    let secret = work.0.join("secret");
    let sid = &ENTRY["(A;;0x100080;;;".len()..ENTRY.len() - 1];
    let read = |options: &[&str]| {
        output(work.roomwrap().args(options).args([
            "--",
            "cmd.exe",
            "/d",
            "/c",
            r"type secret\key.txt",
        ]))
    };
    let grant = format!("*{sid}:(OI)(CI)(RX)");
    let granted = output(
        Command::new("icacls.exe")
            .arg(&secret)
            .args(["/grant", &grant]),
    );
    assert!(granted.status.success());
    for options in [&["--realpath"][..], &[]] {
        let out = read(options);
        assert!(stderr(&out).contains("Access is denied"));
        assert!(!String::from_utf8_lossy(&out.stdout).contains("secret-content"));
    }
    assert_eq!(
        fs::read_to_string(secret.join("key.txt")).unwrap(),
        "secret-content"
    );
}

/// Everything but resolving paths works the same with `--realpath`, whether
/// or not the setup was done.
#[test]
fn realpath_runs_the_command_like_any_other() {
    let work = Work::new("runs");
    let out = output(work.roomwrap().args([
        "--realpath",
        "--",
        "cmd.exe",
        "/d",
        "/c",
        "echo hello> made.txt & exit 7",
    ]));
    assert_eq!(out.status.code(), Some(7));
    assert!(work.0.join("made.txt").exists());
    let out = output(
        work.roomwrap()
            .args(["--realpath", "--", "no-such-program"]),
    );
    assert_eq!(out.status.code(), Some(125));
}
