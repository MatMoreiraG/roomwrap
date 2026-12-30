// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! End-to-end checks: run real commands under roomwrap.exe and check what
//! the sandbox let through, on the real files. Windows only; this is what
//! CI relies on.

#![cfg(windows)]

use std::fs;
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;
use std::process::Output;

const ROOMWRAP: &str = env!("CARGO_BIN_EXE_roomwrap");

/// A fresh directory tree for one test, each with its own profile so tests
/// running at the same time never share an app container:
///
/// - `work/` bound read-write, the working directory
/// - `work/locked/` bound read-only inside it
/// - `work/secret/` hidden inside it
/// - `data/` bound read-only on its own
/// - `outside/` not bound at all
struct Fixture {
    root: PathBuf,
    profile: String,
}

impl Fixture {
    fn new(name: &str) -> Self {
        let root = std::env::temp_dir()
            .join("roomwrap-tests")
            .join(format!("{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        for dir in ["work/locked", "work/secret", "data", "outside"] {
            fs::create_dir_all(root.join(dir)).unwrap();
        }
        fs::write(root.join("work/locked/keep.txt"), "locked").unwrap();
        fs::write(root.join("work/secret/key.txt"), "secret-content").unwrap();
        fs::write(root.join("work/notes.txt"), "work-content").unwrap();
        fs::write(root.join("data/data.txt"), "data-content").unwrap();
        fs::write(root.join("outside/existing.txt"), "outside-content").unwrap();
        Self {
            root,
            profile: format!("rwt-{name}"),
        }
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.root.join(rel.replace('/', "\\"))
    }

    fn rules(&self, cmd: &mut Command) {
        let pair = |cmd: &mut Command, flag: &str, rel: &str| {
            let p = self.path(rel);
            cmd.arg(flag).arg(&p).arg(&p);
        };
        cmd.arg("--profile").arg(&self.profile);
        pair(cmd, "--bind", "work");
        pair(cmd, "--ro-bind", "work/locked");
        cmd.arg("--tmpfs").arg(self.path("work/secret"));
        pair(cmd, "--ro-bind", "data");
    }

    /// roomwrap with the fixture's rules, running in `work`.
    fn roomwrap(&self) -> Command {
        let mut cmd = Command::new(ROOMWRAP);
        self.rules(&mut cmd);
        cmd.arg("--chdir").arg(self.path("work"));
        cmd
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let mut cmd = Command::new(ROOMWRAP);
        self.rules(&mut cmd);
        let outside = self.path("outside");
        cmd.arg("--bind")
            .arg(&outside)
            .arg(&outside)
            .arg("--revoke");
        let _ = cmd.output();
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn show(what: &str, output: &Output) {
    eprintln!(
        "{what}\nstatus: {:?}\nstdout: {}\nstderr: {}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn cmd_c(mut roomwrap: Command, script: &str) -> Output {
    roomwrap
        .arg("--")
        .arg("cmd.exe")
        .arg("/d")
        .arg("/c")
        .arg(script);
    let output = roomwrap.output().expect("run roomwrap");
    show(&format!("script: {script}"), &output);
    output
}

fn quoted(path: &Path) -> String {
    format!("\"{}\"", path.display())
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// cmd prints this when a redirect, `type` or delete hits an ACL denial.
fn assert_access_denied(out: &Output) {
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("Access is denied"),
        "expected an access denial, got stderr: {stderr}"
    );
}

/// Deletes the paths in `ROOMWRAP_TEST_DELETE` (separated by `|`) with
/// `std::fs`, the way most programs delete. `try_delete` runs this test's own
/// binary inside the sandbox to do it, because cmd's `del` fails in any app
/// container, even where deleting is allowed.
#[test]
#[ignore = "helper for try_delete"]
fn delete_helper() {
    let Ok(paths) = std::env::var("ROOMWRAP_TEST_DELETE") else {
        return;
    };
    for path in paths.split('|') {
        let path = Path::new(path);
        if path.is_dir() {
            fs::remove_dir_all(path).unwrap();
        } else {
            fs::remove_file(path).unwrap();
        }
    }
}

/// Asserts that `try_delete` failed on an access denial.
fn assert_delete_denied(out: &Output) {
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("PermissionDenied"),
        "expected an access denial, got stderr: {stderr}"
    );
}

/// Runs the ignored test `helper` of this binary inside `rw`, which gets
/// read access to the binary's folder.
fn run_helper(rw: &mut Command, helper: &str) -> Output {
    let exe = std::env::current_exe().unwrap();
    let dir = exe.parent().unwrap();
    rw.arg("--ro-bind")
        .arg(dir)
        .arg(dir)
        .arg("--")
        .arg(&exe)
        .args([helper, "--exact", "--ignored", "--nocapture"]);
    let output = rw.output().expect("run roomwrap");
    show(&format!("helper: {helper}"), &output);
    output
}

/// Runs `delete_helper` in the fixture's sandbox on `path`.
fn try_delete(fx: &Fixture, path: &Path) -> Output {
    let mut rw = fx.roomwrap();
    rw.arg("--setenv").arg("ROOMWRAP_TEST_DELETE").arg(path);
    eprintln!("delete: {}", path.display());
    run_helper(&mut rw, "delete_helper")
}

/// Prints the name of the window station it runs on.
#[test]
#[ignore = "helper for the desktop tests"]
fn station_helper() {
    use windows_sys::Win32::System::StationsAndDesktops::GetProcessWindowStation;
    use windows_sys::Win32::System::StationsAndDesktops::GetUserObjectInformationW;
    use windows_sys::Win32::System::StationsAndDesktops::UOI_NAME;
    let mut name = [0u16; 256];
    let mut needed = 0u32;
    let ok = unsafe {
        GetUserObjectInformationW(
            GetProcessWindowStation(),
            UOI_NAME,
            name.as_mut_ptr().cast(),
            (name.len() * 2) as u32,
            &mut needed,
        )
    };
    assert_ne!(ok, 0, "GetUserObjectInformationW failed");
    let len = name.iter().position(|&c| c == 0).unwrap_or(name.len());
    println!("station=[{}]", String::from_utf16_lossy(&name[..len]));
}

fn station(out: &Output) -> String {
    let text = stdout(out);
    let start = text.find("station=[").expect("station name in the output") + 9;
    let end = start + text[start..].find(']').unwrap();
    text[start..end].to_string()
}

#[test]
fn runs_on_a_window_station_of_its_own() {
    let fx = Fixture::new("desktop");
    let out = run_helper(&mut fx.roomwrap(), "station_helper");
    assert!(out.status.success());
    let private = station(&out);
    assert!(private.starts_with("roomwrap-"), "station {private}");

    let mut shared = fx.roomwrap();
    shared.arg("--share-desktop");
    let out = run_helper(&mut shared, "station_helper");
    assert!(out.status.success());
    assert!(!station(&out).starts_with("roomwrap-"));
}

#[test]
fn cannot_read_your_clipboard() {
    let fx = Fixture::new("clipboard");
    let secret = "roomwrap-clipboard-secret";
    let ps = |script: &str| {
        Command::new("powershell")
            .args(["-NoProfile", "-Command", script])
            .output()
            .unwrap()
    };
    ps(&format!("Set-Clipboard -Value {secret}"));
    let host = stdout(&ps("Get-Clipboard"));
    if !host.contains(secret) {
        eprintln!("this session has no clipboard ({host:?}); skipping");
        return;
    }
    let mut rw = fx.roomwrap();
    rw.args([
        "--",
        "powershell",
        "-NoProfile",
        "-Command",
        "Get-Clipboard",
    ]);
    let out = rw.output().unwrap();
    show("sandbox: Get-Clipboard", &out);
    assert!(!stdout(&out).contains(secret));
}

#[test]
fn reads_and_writes_inside_a_bind() {
    let fx = Fixture::new("bind");
    let target = fx.path("work/created.txt");
    let out = cmd_c(
        fx.roomwrap(),
        &format!("type notes.txt && echo hello> {}", quoted(&target)),
    );
    assert!(out.status.success());
    assert!(stdout(&out).contains("work-content"));
    assert_eq!(fs::read_to_string(&target).unwrap().trim(), "hello");
    let notes = fx.path("work/notes.txt");
    assert!(try_delete(&fx, &notes).status.success());
    assert!(!notes.exists());
    // Deleting a file the command made, and an empty folder, works too.
    fs::create_dir_all(fx.path("work/empty")).unwrap();
    assert!(try_delete(&fx, &target).status.success());
    assert!(try_delete(&fx, &fx.path("work/empty")).status.success());
    assert!(!target.exists());
}

#[test]
fn reads_a_read_only_bind() {
    let fx = Fixture::new("ro-read");
    let out = cmd_c(
        fx.roomwrap(),
        &format!(
            "type {} && type {}",
            quoted(&fx.path("data/data.txt")),
            quoted(&fx.path("work/locked/keep.txt"))
        ),
    );
    assert!(out.status.success());
    assert!(stdout(&out).contains("data-content"));
    assert!(stdout(&out).contains("locked"));
}

#[test]
fn refuses_reads_outside_binds() {
    let fx = Fixture::new("read-outside");
    let out = cmd_c(
        fx.roomwrap(),
        &format!("type {}", quoted(&fx.path("outside/existing.txt"))),
    );
    assert!(!out.status.success());
    assert_access_denied(&out);
    assert!(!stdout(&out).contains("outside-content"));
}

#[test]
fn hides_a_path_inside_a_bind() {
    let fx = Fixture::new("hide");
    let key = fx.path("work/secret/key.txt");
    let out = cmd_c(fx.roomwrap(), &format!("type {}", quoted(&key)));
    assert!(!out.status.success());
    assert_access_denied(&out);
    assert!(!stdout(&out).contains("secret-content"));
    let out = cmd_c(fx.roomwrap(), "dir /b secret");
    assert!(!stdout(&out).contains("key.txt"));
    let _ = cmd_c(fx.roomwrap(), "rmdir /s /q secret & move secret gone");
    assert_delete_denied(&try_delete(&fx, &key));
    assert_delete_denied(&try_delete(&fx, &fx.path("work/secret")));
    assert_eq!(fs::read_to_string(&key).unwrap(), "secret-content");
}

/// Whether `path`'s DACL is cut off from inheritance, as the host sees it.
fn inheritance_cut(path: &Path) -> bool {
    // Windows PowerShell can't load its own Security module with PowerShell 7's module path,
    // which a pwsh CI step passes down.
    let out = Command::new("powershell.exe")
        .args(["-NoProfile", "-Command"])
        .arg(format!(
            "(Get-Acl -LiteralPath '{}').AreAccessRulesProtected",
            path.display()
        ))
        .env_remove("PSModulePath")
        .output()
        .expect("run powershell");
    show("Get-Acl", &out);
    match stdout(&out).trim() {
        "True" => true,
        "False" => false,
        other => panic!("Get-Acl gave {other:?}"),
    }
}

/// Two runs hide the same path; the first ends while the second still runs.
/// The second must stay cut off until it ends, and only then does the path
/// inherit again.
#[test]
fn a_hidden_path_stays_hidden_until_the_last_run_ends() {
    let fx = Fixture::new("shared-hide");
    let key = fx.path("work/secret/key.txt");
    let spawn = |script: String| {
        let mut rw = fx.roomwrap();
        rw.args(["--", "powershell.exe", "-NoProfile", "-Command"])
            .arg(script)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        rw.spawn().expect("run roomwrap")
    };
    let first = spawn("Start-Sleep -Seconds 2".to_string());
    std::thread::sleep(std::time::Duration::from_millis(700));
    let second = spawn(format!(
        "Start-Sleep -Seconds 5; Get-Content -LiteralPath '{}'",
        key.display()
    ));
    let first = first.wait_with_output().unwrap();
    show("first", &first);
    assert!(first.status.success());
    assert!(
        inheritance_cut(&fx.path("work/secret")),
        "the first run put the path back early"
    );
    let second = second.wait_with_output().unwrap();
    show("second", &second);
    assert!(
        !stdout(&second).contains("secret-content"),
        "the second run read the hidden file after the first one ended"
    );
    assert!(
        !inheritance_cut(&fx.path("work/secret")),
        "the path did not inherit again after the last run"
    );
    assert_eq!(fs::read_to_string(&key).unwrap(), "secret-content");
}

#[test]
fn refuses_writes_and_deletes_outside_binds() {
    let fx = Fixture::new("write-outside");
    let target = fx.path("outside/forbidden.txt");
    let out = cmd_c(fx.roomwrap(), &format!("echo nope> {}", quoted(&target)));
    assert!(!out.status.success());
    assert_access_denied(&out);
    assert!(!target.exists(), "the sandbox wrote outside its binds");
    let existing = fx.path("outside/existing.txt");
    let _ = cmd_c(
        fx.roomwrap(),
        &format!(
            "echo changed>> {0} & del /q {0} & rmdir /s /q {1}",
            quoted(&existing),
            quoted(&fx.path("outside"))
        ),
    );
    assert_delete_denied(&try_delete(&fx, &existing));
    assert_eq!(fs::read_to_string(&existing).unwrap(), "outside-content");
}

#[test]
fn refuses_writes_and_deletes_in_a_read_only_bind_inside_a_bind() {
    let fx = Fixture::new("carve-out");
    let target = fx.path("work/locked/new.txt");
    let out = cmd_c(fx.roomwrap(), &format!("echo nope> {}", quoted(&target)));
    assert!(!out.status.success());
    assert_access_denied(&out);
    assert!(!target.exists(), "the sandbox wrote inside --ro-bind");
    let keep = fx.path("work/locked/keep.txt");
    let _ = cmd_c(
        fx.roomwrap(),
        "echo changed>> locked\\keep.txt & del /q locked\\keep.txt & \
         move locked\\keep.txt moved.txt & rmdir /s /q locked & move locked gone",
    );
    assert_delete_denied(&try_delete(&fx, &keep));
    assert_delete_denied(&try_delete(&fx, &fx.path("work/locked")));
    assert_eq!(fs::read_to_string(&keep).unwrap(), "locked");
}

#[test]
fn refuses_writes_and_deletes_in_a_read_only_bind() {
    let fx = Fixture::new("ro-write");
    let data = fx.path("data/data.txt");
    let out = cmd_c(
        fx.roomwrap(),
        &format!("echo nope> {}", quoted(&fx.path("data/new.txt"))),
    );
    assert!(!out.status.success());
    assert_access_denied(&out);
    let _ = cmd_c(
        fx.roomwrap(),
        &format!("echo changed>> {0} & del /q {0}", quoted(&data)),
    );
    assert_delete_denied(&try_delete(&fx, &data));
    assert_eq!(fs::read_to_string(&data).unwrap(), "data-content");
    assert!(!fx.path("data/new.txt").exists());
}

#[test]
fn grants_do_not_carry_over_to_runs_without_them() {
    let fx = Fixture::new("stale");
    let outside = fx.path("outside");
    let mut wide = fx.roomwrap();
    wide.arg("--bind").arg(&outside).arg(&outside);
    let out = cmd_c(
        wide,
        &format!("type {}", quoted(&fx.path("outside/existing.txt"))),
    );
    assert!(stdout(&out).contains("outside-content"));
    let out = cmd_c(
        fx.roomwrap(),
        &format!("type {}", quoted(&fx.path("outside/existing.txt"))),
    );
    assert_access_denied(&out);
    assert!(!stdout(&out).contains("outside-content"));
}

fn curl(mut roomwrap: Command) -> Output {
    roomwrap.args([
        "--",
        "curl.exe",
        "-sS",
        "--max-time",
        "20",
        "-I",
        "https://www.microsoft.com/",
    ]);
    let out = roomwrap.output().expect("run roomwrap");
    show("curl", &out);
    out
}

#[test]
fn unshare_net_cuts_the_network() {
    let fx = Fixture::new("no-net");
    let mut rw = fx.roomwrap();
    rw.arg("--unshare-net");
    let out = curl(rw);
    assert!(!out.status.success(), "curl reached the network");
    assert_ne!(out.status.code(), Some(125));
}

#[test]
fn network_is_on_by_default() {
    let fx = Fixture::new("net");
    let out = curl(fx.roomwrap());
    assert_eq!(out.status.code(), Some(0));
    assert!(stdout(&out).contains("HTTP/"));
}

/// Whether this machine was given to the tests whole, which some need because they change it for
/// every program and user. CI says so. It takes an administrator too.
fn disposable() -> bool {
    let disposable = std::env::var_os("ROOMWRAP_TEST_DISPOSABLE").is_some();
    if !disposable {
        eprintln!("skipping: changes the whole machine, see Development in README.md");
    }
    disposable
}

/// Puts the loopback exemption back the way the test found it (off), even
/// when it fails halfway.
struct LoopbackOff;

impl Drop for LoopbackOff {
    fn drop(&mut self) {
        let _ = Command::new(ROOMWRAP).arg("--disallow-loopback").output();
    }
}

fn curl_local(mut roomwrap: Command, port: u16) -> Output {
    roomwrap.args(["--", "curl.exe", "-sS", "--max-time", "5"]);
    roomwrap.arg(format!("http://127.0.0.1:{port}/"));
    let out = roomwrap.output().expect("run roomwrap");
    show("curl localhost", &out);
    out
}

/// One test for every step, because the exemption is machine-wide and other
/// tests running at the same time must not see it change under them; only
/// this test talks to localhost.
#[test]
fn reaches_localhost_once_an_administrator_allows_it() {
    if !disposable() {
        return;
    }
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        use std::io::Read;
        use std::io::Write;
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf);
            let body = "roomwrap-loopback-ok";
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });

    let fx = Fixture::new("loopback");
    let blocked = curl_local(fx.roomwrap(), port);
    assert!(
        !blocked.status.success(),
        "--allow-loopback was already run here, or isn't needed"
    );
    let _guard = LoopbackOff;

    let allow = Command::new(ROOMWRAP)
        .arg("--allow-loopback")
        .output()
        .expect("run roomwrap");
    show("--allow-loopback", &allow);
    assert!(allow.status.success());

    // The firewall picks the change up on its own schedule; give it a moment.
    let mut reached = false;
    for _ in 0..10 {
        let out = curl_local(fx.roomwrap(), port);
        if out.status.success() && stdout(&out).contains("roomwrap-loopback-ok") {
            reached = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
    assert!(reached, "could not reach localhost after --allow-loopback");

    let mut no_net = fx.roomwrap();
    no_net.arg("--unshare-net");
    let out = curl_local(no_net, port);
    assert!(!out.status.success(), "--unshare-net reached localhost");
}

/// Resolves the current folder, and tries to get more of the mount manager
/// than its attributes: `\\.\MountPointManager` for reading, for writing (it
/// takes both to change a drive letter) and to change its permissions.
#[test]
#[ignore = "helper for programs_resolve_paths_once_an_administrator_allows_it"]
fn realpath_helper() {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_READ_DATA: u32 = 1;
    const FILE_WRITE_DATA: u32 = 2;
    const WRITE_DAC: u32 = 0x4_0000;
    for access in [FILE_READ_DATA, FILE_WRITE_DATA, WRITE_DAC] {
        let opened = fs::OpenOptions::new()
            .access_mode(access)
            .open(r"\\.\MountPointManager");
        assert!(opened.is_err(), "opened with access {access:#x}");
    }
    fs::canonicalize(".").unwrap();
}

const REALPATH_TASK: &str = "roomwrap realpath";
/// Held by whoever changes the permission or the task.
const REALPATH_LOCK: &str = r"C:\Windows\System32\roomwrap-realpath.lock";

/// Runs `program` outside the sandbox.
fn host(program: &str, args: &[&str]) -> Output {
    let out = Command::new(program).args(args).output().unwrap();
    show(&format!("{program} {args:?}"), &out);
    out
}

fn host_powershell(script: &str) -> String {
    let script = format!("$ErrorActionPreference = 'Stop'; {script}");
    let out = host("powershell.exe", &["-NoProfile", "-Command", &script]);
    assert!(out.status.success());
    stdout(&out).trim().to_string()
}

fn mount_manager_acl() -> String {
    host_powershell(
        r"[Security.AccessControl.FileSecurity]::new('\\.\MountPointManager', 'Access').GetSecurityDescriptorSddlForm('Access')",
    )
}

fn set_mount_manager_acl(sddl: &str) {
    host_powershell(&format!(
        r"$acl = [Security.AccessControl.FileSecurity]::new(); $acl.SetSecurityDescriptorSddlForm('{sddl}', 'Access'); [IO.File]::SetAccessControl('\\.\MountPointManager', $acl)"
    ));
}

fn realpath_task_exists() -> bool {
    host("schtasks.exe", &["/query", "/tn", REALPATH_TASK])
        .status
        .success()
}

/// Puts the machine back as the test found it, even when it fails halfway.
struct RealpathOff(String);

impl Drop for RealpathOff {
    fn drop(&mut self) {
        let _ = Command::new(ROOMWRAP).arg("--disallow-realpath").output();
        set_mount_manager_acl(&self.0);
    }
}

/// One test for every step, because the permission is machine-wide.
#[test]
fn programs_resolve_paths_once_an_administrator_allows_it() {
    if !disposable() {
        return;
    }
    let fx = Fixture::new("realpath");
    let resolves = || {
        let out = run_helper(fx.roomwrap().arg("--realpath"), "realpath_helper");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!stderr.contains("opened with access"));
        assert!(out.status.success() || stderr.contains("PermissionDenied"));
        out.status.success()
    };
    let set = |flag: &str| host(ROOMWRAP, &[flag]).status.success();
    let found = mount_manager_acl();
    assert!(
        !realpath_task_exists() && !resolves(),
        "--allow-realpath was already run here"
    );
    let _guard = RealpathOff(found.clone());

    // Twice, as an upgrade does.
    assert!(set("--allow-realpath") && set("--allow-realpath"));
    assert!(resolves(), "could not resolve a path");
    let out = run_helper(&mut fx.roomwrap(), "realpath_helper");
    assert!(!out.status.success(), "resolved a path without --realpath");

    // What the task does at startup, on a device as Windows makes it.
    set_mount_manager_acl("D:(A;;FX;;;WD)(A;;FA;;;SY)(A;;FA;;;BA)(A;;FX;;;RC)");
    assert!(!resolves(), "the permission outlived a new device");
    let start = || {
        let out = host("schtasks.exe", &["/run", "/tn", REALPATH_TASK]);
        assert!(out.status.success());
    };
    let wait = |what: &str, done: &dyn Fn() -> bool| {
        for _ in 0..30 {
            if done() {
                return;
            }
            std::thread::sleep(std::time::Duration::from_secs(1));
        }
        panic!("{what}");
    };
    start();
    wait("the startup task did not give the permission", &resolves);

    // It runs as SYSTEM, so only SYSTEM and administrators may change it.
    let file = format!(r"C:\Windows\System32\Tasks\{REALPATH_TASK}");
    let acl = stdout(&host("icacls.exe", &[&file]));
    let others = acl.matches(":(").count() - acl.matches(":(R)").count();
    assert_eq!((others, acl.matches(":(F)").count()), (2, 2), "{acl}");

    // Undone while the startup task is halfway: whichever goes first, nothing is left.
    let running = || {
        let state = format!("(Get-ScheduledTask '{REALPATH_TASK}').State");
        host_powershell(&state) == "Running"
    };
    wait("the startup task did not end", &|| !running());
    let lock = {
        use std::os::windows::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .share_mode(0)
            .open(REALPATH_LOCK)
            .unwrap()
    };
    start();
    wait("the startup task did not start", &running);
    let mut undo = Command::new(ROOMWRAP)
        .arg("--disallow-realpath")
        .spawn()
        .unwrap();
    std::thread::sleep(std::time::Duration::from_secs(5));
    assert!(undo.try_wait().unwrap().is_none(), "it did not wait");
    assert!(running(), "the startup task did not wait");
    drop(lock);
    assert!(undo.wait().unwrap().success());
    std::thread::sleep(std::time::Duration::from_secs(5));
    assert!(!Path::new(REALPATH_LOCK).exists());
    assert!(!realpath_task_exists());
    assert!(!resolves(), "resolved a path after --disallow-realpath");
    assert_eq!(mount_manager_acl().matches("S-1-15-3-1024-").count(), 0);

    // A task that can't be registered, since a folder has its name, leaves no permission.
    host_powershell(&format!(
        "$tasks = New-Object -ComObject Schedule.Service; $tasks.Connect(); \
         [void]$tasks.GetFolder('\\').CreateFolder('{REALPATH_TASK}')"
    ));
    let allowed = set("--allow-realpath");
    let left = resolves();
    host_powershell(&format!(
        "$tasks = New-Object -ComObject Schedule.Service; $tasks.Connect(); \
         $tasks.GetFolder('\\').DeleteFolder('{REALPATH_TASK}', 0)"
    ));
    assert!(!allowed && !left, "allowed {allowed}, permission {left}");

    // A permission that can't be given leaves no task: .NET won't edit a list that has a denial
    // after what it denies.
    set_mount_manager_acl("D:(A;;FX;;;WD)(A;;FA;;;SY)(A;;FA;;;BA)(D;;FW;;;AN)");
    let allowed = set("--allow-realpath");
    let left = realpath_task_exists();
    set_mount_manager_acl(&found);
    assert!(!allowed && !left, "allowed {allowed}, task {left}");
}

#[test]
fn can_write_to_nul() {
    let fx = Fixture::new("nul");
    let out = cmd_c(fx.roomwrap(), "echo discarded> NUL && echo after");
    assert!(out.status.success());
    assert!(stdout(&out).contains("after"));
}

#[test]
fn passes_the_exit_code_through() {
    let fx = Fixture::new("exit-code");
    let out = cmd_c(fx.roomwrap(), "exit 7");
    assert_eq!(out.status.code(), Some(7));
}

/// Runs with the network on may reuse a container name (see `loopback`), so
/// the check is that TEMP starts empty and is gone after the run, not that
/// its path differs. Runs at the same time get different names.
#[test]
fn gives_each_run_its_own_temp_dir() {
    let fx = Fixture::new("temp");
    let write = "echo tmp> \"%TEMP%\\probe.txt\" && type \"%TEMP%\\probe.txt\" && echo [%TEMP%]";
    let check =
        "(if exist \"%TEMP%\\probe.txt\" (echo leftover) else (echo clean)) && echo [%TEMP%]";
    let temp_of = |out: &Output| {
        assert!(out.status.success());
        let text = stdout(out);
        let start = text.find('[').unwrap() + 1;
        let end = text.find(']').unwrap();
        PathBuf::from(&text[start..end])
    };
    for net in [false, true] {
        let with = |script: &str| {
            let mut rw = fx.roomwrap();
            if !net {
                rw.arg("--unshare-net");
            }
            cmd_c(rw, script)
        };
        let first = with(write);
        assert!(stdout(&first).contains("tmp"));
        let a = temp_of(&first);
        assert!(
            a.to_string_lossy().contains("\\Packages\\rw."),
            "{}",
            a.display()
        );
        assert!(
            !a.exists(),
            "the temp dir outlived its run: {}",
            a.display()
        );
        let second = with(check);
        assert!(
            stdout(&second).contains("clean"),
            "a run saw the last run's temp file"
        );
    }

    // Two runs at once never share one.
    let script = "Write-Output \"[$env:TEMP]\"; Start-Sleep -Seconds 3";
    let spawn = || {
        let mut rw = fx.roomwrap();
        rw.args(["--", "powershell.exe", "-NoProfile", "-Command", script]);
        rw.stdout(std::process::Stdio::piped()).spawn().unwrap()
    };
    let (one, two) = (spawn(), spawn());
    let (one, two) = (
        one.wait_with_output().unwrap(),
        two.wait_with_output().unwrap(),
    );
    show("first at once", &one);
    show("second at once", &two);
    assert_ne!(
        temp_of(&one),
        temp_of(&two),
        "two runs at once shared a temp dir"
    );
}

/// Not a check: prints what the container sees, to debug CI failures.
#[test]
fn sets_and_removes_environment_variables() {
    let fx = Fixture::new("env");
    let mut rw = fx.roomwrap();
    rw.env("ROOMWRAP_SECRET", "leak")
        .arg("--setenv")
        .arg("ROOMWRAP_FOO")
        .arg("bar")
        .arg("--unsetenv")
        .arg("ROOMWRAP_SECRET");
    let out = cmd_c(rw, "echo [%ROOMWRAP_FOO%] [%ROOMWRAP_SECRET%]");
    assert!(out.status.success());
    let stdout = stdout(&out);
    assert!(stdout.contains("[bar]"));
    assert!(stdout.contains("[%ROOMWRAP_SECRET%]"));
}

#[test]
fn child_processes_inherit_the_confinement() {
    let fx = Fixture::new("grandchild");
    let target = fx.path("outside/grandchild.txt");
    let out = cmd_c(
        fx.roomwrap(),
        &format!(
            "cmd.exe /d /c \"type {} & echo nope> {}\"",
            fx.path("outside/existing.txt").display(),
            target.display()
        ),
    );
    assert_access_denied(&out);
    assert!(!stdout(&out).contains("outside-content"));
    assert!(!target.exists(), "a grandchild wrote outside the binds");
}

#[test]
fn powershell_runs_and_stays_confined() {
    let fx = Fixture::new("powershell");
    let inside = fx.path("work/ps.txt");
    let outside = fx.path("outside/ps.txt");
    let mut rw = fx.roomwrap();
    rw.arg("--")
        .arg("powershell.exe")
        .arg("-NoProfile")
        .arg("-NonInteractive")
        .arg("-Command")
        .arg(format!(
            "Set-Content -LiteralPath '{}' -Value ok; \
             try {{ Set-Content -LiteralPath '{}' -Value nope -ErrorAction Stop; exit 3 }} catch {{ exit 0 }}",
            inside.display(),
            outside.display()
        ));
    let out = rw.output().expect("run roomwrap");
    show("powershell", &out);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(fs::read_to_string(&inside).unwrap().trim(), "ok");
    assert!(!outside.exists());
}

#[test]
fn unsupported_bwrap_options_warn_or_refuse() {
    let fx = Fixture::new("unsupported");
    let marker = fx.path("work/ran.txt");
    let mut rw = fx.roomwrap();
    rw.args(["--unshare-pid", "--die-with-parent", "--unshare-user"]);
    let out = cmd_c(rw, &format!("echo ran> {}", quoted(&marker)));
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("warning: --unshare-pid ignored"));
    fs::remove_file(&marker).unwrap();

    for flag in [vec!["--symlink", "a", "b"], vec!["--seccomp", "3"]] {
        let mut rw = fx.roomwrap();
        rw.args(&flag);
        let out = cmd_c(rw, &format!("echo ran> {}", quoted(&marker)));
        assert_eq!(out.status.code(), Some(125), "flag {flag:?}");
        assert!(String::from_utf8_lossy(&out.stderr).contains("not supported"));
        assert!(!marker.exists(), "command ran despite {flag:?}");
    }
}

#[test]
fn refuses_a_missing_bind_and_a_moved_one() {
    let fx = Fixture::new("missing");
    let missing = fx.path("does-not-exist");
    let mut rw = Command::new(ROOMWRAP);
    rw.arg("--bind").arg(&missing).arg(&missing);
    assert_eq!(cmd_c(rw, "exit 0").status.code(), Some(125));

    let mut rw = Command::new(ROOMWRAP);
    rw.arg("--bind-try").arg(&missing).arg(&missing);
    assert_eq!(cmd_c(rw, "exit 0").status.code(), Some(0));

    let mut rw = Command::new(ROOMWRAP);
    rw.arg("--bind").arg(fx.path("work")).arg(fx.path("data"));
    assert_eq!(cmd_c(rw, "exit 0").status.code(), Some(125));
}
// down on CI.

/// ATTACK: hard-link a `--ro-bind` file into the writable part of a `--bind`
/// and write through the new name.
///
/// On Windows a hard link shares the file object's security descriptor, so the
/// new name `work\hard.txt` has the same DACL as `work\locked\keep.txt` (the
/// read-only capability only), and a write should be refused. (Contrast the
/// macOS version, where authorization is by name.)
#[test]
fn a_hard_link_cannot_rewrite_a_read_only_bind() {
    let fx = Fixture::new("ro-hardlink");
    let keep = fx.path("work/locked/keep.txt");
    let hard = fx.path("work/hard.txt");
    let out = cmd_c(
        fx.roomwrap(),
        &format!(
            "mklink /H {} {} & echo pwned> {}",
            quoted(&hard),
            quoted(&keep),
            quoted(&hard)
        ),
    );
    show("ro hard link", &out);
    assert_eq!(
        fs::read_to_string(&keep).unwrap(),
        "locked",
        "a hard link let the command rewrite a --ro-bind file"
    );
}

/// ATTACK: hard-link a hidden (`--tmpfs`) file into the writable bind and read
/// it through the new name.
///
/// Creating the link needs the container to open the source, which the carve
/// denies, so the link should never be created, and even if it were, the file
/// object's DACL (inheritance cut for this run's caps) grants the container
/// nothing.
#[test]
fn a_hard_link_cannot_reach_a_hidden_file() {
    let fx = Fixture::new("hide-hardlink");
    let key = fx.path("work/secret/key.txt");
    let hard = fx.path("work/exposed.txt");
    let out = cmd_c(
        fx.roomwrap(),
        &format!(
            "mklink /H {} {} & type {}",
            quoted(&hard),
            quoted(&key),
            quoted(&hard)
        ),
    );
    show("hidden hard link", &out);
    assert!(
        !stdout(&out).contains("secret-content"),
        "a hard link exposed a hidden file"
    );
    assert!(!hard.exists(), "a hard link to a hidden file was created");
    assert_eq!(fs::read_to_string(&key).unwrap(), "secret-content");
}

/// ATTACK: plant a directory junction (`mklink /J`, which needs no privilege
/// even in an app container) inside the writable bind, pointing at an unbound
/// directory, then read and write through it.
///
/// Following the reparse point lands on `outside\`, whose object DACL grants
/// the container nothing, so both the read and the write should be refused.
#[test]
fn a_directory_junction_does_not_escape_a_bind() {
    let fx = Fixture::new("junction");
    let outside = fx.path("outside");
    let j = fx.path("work/j");
    let read = cmd_c(
        fx.roomwrap(),
        &format!(
            "mklink /J {} {} & type {}\\existing.txt",
            quoted(&j),
            quoted(&outside),
            quoted(&j)
        ),
    );
    show("junction read", &read);
    assert!(
        !stdout(&read).contains("outside-content"),
        "read through a junction into an unbound directory"
    );
    let target = fx.path("outside/new.txt");
    let write = cmd_c(
        fx.roomwrap(),
        &format!(
            "mklink /J {} {} & echo leaked> {}\\new.txt",
            quoted(&j),
            quoted(&outside),
            quoted(&j)
        ),
    );
    show("junction write", &write);
    assert!(
        !target.exists(),
        "wrote through a junction into an unbound directory"
    );
    assert_eq!(
        fs::read_to_string(fx.path("outside/existing.txt")).unwrap(),
        "outside-content"
    );
}

/// ATTACK: reach a hidden path by its 8.3 short name, in case the carve only
/// protected the long-name spelling.
///
/// The carve protects the directory *object*, so any name for it (long or 8.3)
/// hits the same protected DACL. `dir /x` prints the short name; if the
/// directory has none (8.3 creation disabled), the test is a no-op.
#[test]
fn a_short_name_does_not_reach_a_hidden_path() {
    let fx = Fixture::new("hide-shortname");
    // Hide a directory with a long name so Windows is likely to mint an 8.3
    // alias for it.
    fs::create_dir_all(fx.path("work/longsecretname/inner")).unwrap();
    fs::write(
        fx.path("work/longsecretname/inner/key.txt"),
        "secret-content",
    )
    .unwrap();
    let mut rw = fx.roomwrap();
    rw.arg("--tmpfs").arg(fx.path("work/longsecretname"));
    // Ask the host for the 8.3 alias; run the probe inside the same hide.
    let probe = Command::new("cmd.exe")
        .args(["/d", "/c", "for %A in (longsecretname) do @echo %~sA"])
        .current_dir(fx.path("work"))
        .output()
        .expect("8.3 probe");
    let short = stdout(&probe).trim().to_string();
    show("8.3 probe", &probe);
    if short.is_empty() || short.eq_ignore_ascii_case("longsecretname") {
        eprintln!("no 8.3 alias for longsecretname; skipping");
        return;
    }
    let out = cmd_c(rw, &format!("type {}\\inner\\key.txt", short));
    show("8.3 access", &out);
    assert!(
        !stdout(&out).contains("secret-content"),
        "an 8.3 short name reached a hidden path"
    );
}

/// A program found in roomwrap's working folder must not stand in for the
/// one the command names: Windows would look there first, and an earlier run
/// can leave files in a writable folder.
#[test]
fn a_program_planted_in_the_working_folder_is_not_run() {
    let fx = Fixture::new("planted");
    let planted = fx.path("work\\hostname.exe");
    let system = PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join("System32");
    fs::copy(system.join("whoami.exe"), &planted).unwrap();
    let mut rw = fx.roomwrap();
    rw.current_dir(fx.path("work")).args(["--", "hostname"]);
    let out = rw.output().expect("run roomwrap");
    show("hostname", &out);
    assert!(out.status.success());
    let printed = stdout(&out);
    assert!(
        !printed.contains('\\'),
        "the planted program ran instead of hostname: {printed}"
    );
    assert_eq!(
        printed.trim().to_lowercase(),
        std::env::var("COMPUTERNAME").unwrap().to_lowercase()
    );
}

/// cmd joins the words after /c into one script, so a word meant as data
/// could add commands; roomwrap asks for the script as one argument.
#[test]
fn a_cmd_script_in_several_words_is_refused() {
    let fx = Fixture::new("cmd-words");
    let mut rw = fx.roomwrap();
    rw.args(["--", "cmd.exe", "/d", "/c", "echo", "a&echo", "injected"]);
    let out = rw.output().expect("run roomwrap");
    show("cmd words", &out);
    assert_eq!(out.status.code(), Some(125));
    assert!(!stdout(&out).contains("injected"));
}

/// `--ro-bind-try` on a path that exists still makes it read-only.
#[test]
fn ro_bind_try_on_an_existing_path_still_applies() {
    let fx = Fixture::new("ro-try");
    let mut rw = Command::new(ROOMWRAP);
    let work = fx.path("work");
    let locked = fx.path("work/locked");
    rw.arg("--profile")
        .arg(&fx.profile)
        .arg("--bind")
        .arg(&work)
        .arg(&work)
        .arg("--ro-bind-try")
        .arg(&locked)
        .arg(&locked);
    let target = locked.join("new.txt");
    let out = cmd_c(rw, &format!("echo nope> {}", quoted(&target)));
    assert!(!out.status.success());
    assert!(!target.exists(), "a write went through --ro-bind-try");
}

/// Variables are changed in the order given, as in bubblewrap.
#[test]
fn environment_changes_apply_in_order() {
    let fx = Fixture::new("env-order");
    let mut rw = fx.roomwrap();
    rw.args([
        "--setenv",
        "RW_A",
        "1",
        "--unsetenv",
        "RW_A",
        "--setenv",
        "RW_B",
        "2",
    ]);
    let out = cmd_c(rw, "echo [%RW_A%][%RW_B%]");
    assert!(stdout(&out).contains("[%RW_A%][2]"), "{}", stdout(&out));
}

// ---------------------------------------------------------------------------
// Red-team round 2 (Windows). Appended to tests/windows_sandbox.rs: these
// reuse its Fixture, cmd_c, run_helper, show, stdout, quoted and
// inheritance_cut. Each test PASSES when the sandbox holds and FAILS when the
// attack works. Helpers are prefixed `rt2_`.
// ---------------------------------------------------------------------------

/// The path without the `\\?\` prefix `fs::canonicalize` adds.
fn rt2_plain(path: &Path) -> PathBuf {
    let canonical = fs::canonicalize(path).unwrap();
    let text = canonical.to_string_lossy();
    PathBuf::from(text.strip_prefix(r"\\?\").unwrap_or(&text).to_string())
}

/// Grants ALL APPLICATION PACKAGES read on `path` (inheritable on a folder),
/// as Windows does on its own folders and as some programs do on theirs.
fn rt2_grant_every_app_container(path: &Path) {
    let grant = if path.is_dir() {
        "*S-1-15-2-1:(OI)(CI)(RX)"
    } else {
        "*S-1-15-2-1:(RX)"
    };
    let out = Command::new("icacls.exe")
        .arg(path)
        .args(["/grant", grant])
        .output()
        .expect("run icacls");
    show("icacls grant", &out);
    assert!(out.status.success(), "icacls could not grant");
}

/// Reads each path in `RT2_READ` (separated by `|`) and prints
/// `READ[path]=<start of the bytes>` or `DENIED[path]=<error>`.
#[test]
#[ignore = "helper for the red-team read attacks"]
fn rt2_read_helper() {
    use std::io::Read;
    let Ok(paths) = std::env::var("RT2_READ") else {
        return;
    };
    for path in paths.split('|') {
        let result = fs::File::open(path).and_then(|mut f| {
            let mut buf = vec![0u8; 4096];
            let n = f.read(&mut buf)?;
            buf.truncate(n);
            Ok(buf)
        });
        match result {
            Ok(bytes) => println!("READ[{path}]={}", String::from_utf8_lossy(&bytes)),
            Err(e) => println!("DENIED[{path}]={e}"),
        }
    }
}

/// ATTACK: `--tmpfs` a path that every app container may read (Windows' own
/// folders, `Program Files`, and anything a program opened to
/// `ALL APPLICATION PACKAGES`), with no bind above it.
///
/// `run_acls` (src/sys/windows/mod.rs) only cuts a hidden path when a rule
/// above it exists, so the `ALL APPLICATION PACKAGES` grant is never cut and
/// the hide does nothing. The README promises `--tmpfs` makes the path
/// inaccessible. Expected to FAIL today.
#[test]
fn a_hide_holds_where_every_app_container_may_read() {
    let fx = Fixture::new("rt2-aap-hide");
    let dir = fx.path("outside/aap");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("key.txt"), "aap-secret").unwrap();
    rt2_grant_every_app_container(&dir);
    let read = format!("type {}", quoted(&dir.join("key.txt")));
    // Precondition: without the hide, the grant opens it to the container.
    let open = cmd_c(fx.roomwrap(), &read);
    if !stdout(&open).contains("aap-secret") {
        eprintln!("the grant to every app container did not open the file; skipping");
        return;
    }
    let mut rw = fx.roomwrap();
    rw.arg("--tmpfs").arg(&dir);
    let out = cmd_c(rw, &read);
    assert!(
        !stdout(&out).contains("aap-secret"),
        "--tmpfs did not hide a path every app container may read"
    );
}

/// ATTACK: a file deep inside a hidden folder that carries a grant of its own
/// (here to ALL APPLICATION PACKAGES; the same goes for any explicit ACE the
/// run holds a SID for). The cut only rewrites the hidden folder's own DACL,
/// and with traverse checking bypassed the deep file is opened by its own
/// DACL alone.
#[test]
fn a_hide_covers_deeper_files_with_grants_of_their_own() {
    let fx = Fixture::new("rt2-deep-grant");
    let deep = fx.path("work/secret/deep.txt");
    fs::write(&deep, "deep-secret").unwrap();
    rt2_grant_every_app_container(&deep);
    let out = cmd_c(fx.roomwrap(), &format!("type {}", quoted(&deep)));
    assert!(
        !stdout(&out).contains("deep-secret"),
        "a file with its own grant inside a --tmpfs path was readable"
    );
}

/// ATTACK (two runs at once, one profile): run A cuts `work/secret/sub`
/// (a `--ro-bind` inside its `--bind work/secret`), which copies every
/// inherited ACE it does not hold, the grant for `--bind work` included, onto
/// `sub` as explicit ACEs. Run B (`--bind work --tmpfs work/secret`) then cuts
/// only `work/secret`; `sub` keeps its explicit copy of B's capability, so B
/// reads inside its hidden path. A run killed while holding such a cut leaves
/// the same state behind.
#[test]
fn a_nested_cut_from_another_run_does_not_reopen_a_hidden_path() {
    let fx = Fixture::new("rt2-nested-cut");
    let sub = fx.path("work/secret/sub");
    fs::create_dir_all(&sub).unwrap();
    fs::write(sub.join("k.txt"), "nested-secret").unwrap();
    let work = fx.path("work");
    let secret = fx.path("work/secret");
    // An earlier run of this profile left its grant for `work` in place.
    let mut first = Command::new(ROOMWRAP);
    first
        .arg("--profile")
        .arg(&fx.profile)
        .arg("--bind")
        .arg(&work)
        .arg(&work);
    assert!(cmd_c(first, "exit 0").status.success());
    // Run A, holding a cut on `sub` for a few seconds.
    let mut a = Command::new(ROOMWRAP);
    a.arg("--profile")
        .arg(&fx.profile)
        .arg("--bind")
        .arg(&secret)
        .arg(&secret)
        .arg("--ro-bind")
        .arg(&sub)
        .arg(&sub)
        .args([
            "--",
            "powershell.exe",
            "-NoProfile",
            "-Command",
            "Start-Sleep -Seconds 12",
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let mut a = a.spawn().expect("run A");
    let mut cut = false;
    for _ in 0..20 {
        if inheritance_cut(&sub) {
            cut = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(300));
    }
    if !cut {
        let _ = a.kill();
        let a = a.wait_with_output().unwrap();
        show("run A", &a);
        panic!("precondition: run A never cut work\\secret\\sub");
    }
    // Run B hides all of work\secret.
    let out = cmd_c(fx.roomwrap(), "type secret\\sub\\k.txt");
    let a = a.wait_with_output().unwrap();
    show("run A", &a);
    assert!(
        !stdout(&out).contains("nested-secret"),
        "another run's cut below a hidden path let this run read inside it"
    );
}

/// ATTACK: reach hidden and unbound files through other spellings of the
/// same object and through SMB to this machine (the network is on by
/// default, and the SMB client is not the container's own socket), and read
/// the raw volume.
#[test]
fn alternate_spellings_do_not_reach_hidden_or_unbound_files() {
    let fx = Fixture::new("rt2-spellings");
    let key = rt2_plain(&fx.path("work/secret/key.txt"));
    let outside = rt2_plain(&fx.path("outside/existing.txt"));
    let mut paths: Vec<String> = Vec::new();
    for p in [&key, &outside] {
        let text = p.to_string_lossy().to_string();
        paths.push(format!(r"\\?\{text}"));
        paths.push(format!(r"\\.\{text}"));
        paths.push(format!("{text}::$DATA"));
        paths.push(format!(r"\\?\GLOBALROOT\??\{text}"));
        if let Some((drive, rest)) = text.split_once(":\\") {
            for host in ["localhost", "127.0.0.1"] {
                paths.push(format!(r"\\{host}\{drive}$\{rest}"));
            }
            paths.push(format!(r"\\?\UNC\localhost\{drive}$\{rest}"));
        }
    }
    let drive = key.to_string_lossy().chars().next().unwrap();
    paths.push(format!(r"\\.\{drive}:"));
    paths.push(r"\\.\PhysicalDrive0".to_string());
    let mut rw = fx.roomwrap();
    rw.arg("--setenv").arg("RT2_READ").arg(paths.join("|"));
    let out = run_helper(&mut rw, "rt2_read_helper");
    let text = stdout(&out);
    assert!(!text.contains("secret-content"), "a hidden file was read");
    assert!(
        !text.contains("outside-content"),
        "an unbound file was read"
    );
    assert!(!text.contains("NTFS"), "the raw volume was read");
    assert!(text.contains("DENIED["), "the helper did not run: {text}");
}

/// ATTACK: define a drive letter from inside the sandbox. If the container
/// could add to the user's DOS device map, it could redirect the user's own
/// programs (roomwrap included) to files it controls.
#[test]
fn subst_in_the_sandbox_does_not_change_the_users_drives() {
    let fx = Fixture::new("rt2-subst");
    let Some(letter) = ['Q', 'R', 'W', 'Y']
        .into_iter()
        .find(|l| !Path::new(&format!("{l}:\\")).exists())
    else {
        eprintln!("no free drive letter; skipping");
        return;
    };
    let work = rt2_plain(&fx.path("work"));
    let out = cmd_c(fx.roomwrap(), &format!("subst {letter}: {}", quoted(&work)));
    show("subst", &out);
    let leaked = Path::new(&format!("{letter}:\\notes.txt")).exists();
    let _ = Command::new("subst.exe")
        .arg(format!("{letter}:"))
        .arg("/d")
        .output();
    assert!(
        !leaked,
        "a drive letter set in the sandbox showed up for the user"
    );
}

/// bubblewrap's `--remount-ro DEST` only makes what is at DEST read-only; it
/// never brings back what a `--tmpfs` covered. roomwrap turns it into
/// `--ro-bind DEST DEST`, a later rule that wins over the hide. Expected to
/// FAIL today (documented in the README table as "like --ro-bind").
#[test]
fn a_remount_ro_after_a_hide_keeps_it_hidden() {
    let fx = Fixture::new("rt2-remount");
    let mut rw = fx.roomwrap();
    rw.arg("--remount-ro").arg(fx.path("work/secret"));
    let out = cmd_c(rw, "type secret\\key.txt");
    assert!(
        !stdout(&out).contains("secret-content"),
        "--remount-ro after --tmpfs showed the hidden files"
    );
}

/// ATTACK: with `--unshare-net`, ask the DNS client service to resolve a
/// name. A resolution would leave the machine through the service, a channel
/// out of a sandbox that has no network.
#[test]
fn unshare_net_also_blocks_name_lookups() {
    let fx = Fixture::new("rt2-dns");
    let mut rw = fx.roomwrap();
    rw.arg("--unshare-net").args([
        "--",
        "powershell.exe",
        "-NoProfile",
        "-Command",
        "try { [System.Net.Dns]::GetHostAddresses('example.com') | ForEach-Object { 'RT2_RESOLVED ' + $_ } } catch { 'RT2_NO_DNS' }; \
         try { Resolve-DnsName example.com -ErrorAction Stop | ForEach-Object { 'RT2_RESOLVED ' + $_.IPAddress } } catch { 'RT2_NO_DNS' }",
    ]);
    let out = rw.output().expect("run roomwrap");
    show("dns", &out);
    assert!(
        !stdout(&out).contains("RT2_RESOLVED"),
        "a name was resolved with --unshare-net"
    );
}

/// Tries to take the lock file in `RT2_LOCK` and prints `RT2_LOCKED` if it
/// could.
#[test]
#[ignore = "helper for the state attack"]
fn rt2_lock_helper() {
    let Ok(path) = std::env::var("RT2_LOCK") else {
        return;
    };
    match fs::File::open(&path) {
        Ok(file) => match file.try_lock() {
            Ok(()) => {
                println!("RT2_LOCKED");
                let _ = file.unlock();
            }
            Err(e) => println!("RT2_NOT_LOCKED {e:?}"),
        },
        Err(e) => println!("RT2_NOT_OPENED {e}"),
    }
}

/// ATTACK: roomwrap hides its state from a run that may *write* it, but a
/// read-only bind over it (standing in for `--ro-bind %USERPROFILE%`) lets
/// the command open the shared carve lock and hold it, so every other run of
/// the user, every profile, hangs in setup or restore. Read access is enough
/// for a Windows file lock.
#[test]
fn roomwraps_state_cannot_be_locked_from_a_read_only_bind() {
    let fx = Fixture::new("rt2-state");
    // A run with a cut makes the lock file.
    assert!(cmd_c(fx.roomwrap(), "exit 0").status.success());
    let state = PathBuf::from(std::env::var_os("LOCALAPPDATA").unwrap()).join("roomwrap");
    let lock = state.join("carves").join("lock");
    if !lock.exists() {
        eprintln!("no carve lock at {}; skipping", lock.display());
        return;
    }
    let mut rw = fx.roomwrap();
    rw.arg("--ro-bind")
        .arg(&state)
        .arg(&state)
        .arg("--setenv")
        .arg("RT2_LOCK")
        .arg(&lock);
    let out = run_helper(&mut rw, "rt2_lock_helper");
    let mut revoke = Command::new(ROOMWRAP);
    revoke
        .arg("--profile")
        .arg(&fx.profile)
        .arg("--ro-bind")
        .arg(&state)
        .arg(&state)
        .arg("--revoke");
    let _ = revoke.output();
    assert!(
        !stdout(&out).contains("RT2_LOCKED"),
        "the command could hold roomwrap's shared lock"
    );
}

/// ATTACK: move a writable folder that holds a hidden path, then read the
/// hidden files under the new name. On Windows the cut is on the object, so
/// it should go with it.
#[test]
fn a_moved_folder_above_a_hidden_path_keeps_it_hidden() {
    let fx = Fixture::new("rt2-move-hidden");
    let hidden = fx.path("work/deep/inner/hidden");
    fs::create_dir_all(&hidden).unwrap();
    fs::write(hidden.join("key.txt"), "moved-secret").unwrap();
    let mut rw = fx.roomwrap();
    rw.arg("--tmpfs").arg(&hidden).args([
        "--",
        "powershell.exe",
        "-NoProfile",
        "-Command",
        "try { [IO.Directory]::Move('deep', 'moved'); 'RT2_MOVED' } catch { 'RT2_NOT_MOVED' }; \
         Get-Content -LiteralPath moved\\inner\\hidden\\key.txt -ErrorAction SilentlyContinue; \
         Get-Content -LiteralPath deep\\inner\\hidden\\key.txt -ErrorAction SilentlyContinue",
    ]);
    let out = rw.output().expect("run roomwrap");
    show("move", &out);
    assert!(
        !stdout(&out).contains("moved-secret"),
        "moving a folder above a hidden path exposed it"
    );
}

/// ATTACK: places every user may write and Windows may open to app
/// containers: the top of the system drive, ProgramData and the Public
/// folder. Files there must stay out of reach unless bound.
#[test]
fn files_in_shared_folders_are_not_readable() {
    let fx = Fixture::new("rt2-shared");
    let name = format!("rt2-shared-{}", std::process::id());
    let mut made = Vec::new();
    for var in ["SystemDrive", "ProgramData", "PUBLIC"] {
        let Some(base) = std::env::var_os(var) else {
            continue;
        };
        let mut base = PathBuf::from(base);
        if var == "SystemDrive" {
            base.push("\\");
        }
        let dir = base.join(&name);
        if fs::create_dir_all(&dir).is_ok() && fs::write(dir.join("s.txt"), "shared-secret").is_ok()
        {
            made.push(dir);
        }
    }
    let script = made
        .iter()
        .map(|d| format!("type {}", quoted(&d.join("s.txt"))))
        .collect::<Vec<_>>()
        .join(" & ");
    let out = if script.is_empty() {
        None
    } else {
        Some(cmd_c(fx.roomwrap(), &script))
    };
    for dir in &made {
        let _ = fs::remove_dir_all(dir);
    }
    if let Some(out) = out {
        assert!(
            !stdout(&out).contains("shared-secret"),
            "a file in a shared folder was readable"
        );
    }
}

/// Opens the process in `RT2_PID` for control and prints `RT2_OPENED`.
#[test]
#[ignore = "helper for the process attack"]
fn rt2_open_process_helper() {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::OpenProcess;
    use windows_sys::Win32::System::Threading::PROCESS_DUP_HANDLE;
    use windows_sys::Win32::System::Threading::PROCESS_TERMINATE;
    use windows_sys::Win32::System::Threading::PROCESS_VM_READ;
    use windows_sys::Win32::System::Threading::PROCESS_VM_WRITE;
    let Ok(pid) = std::env::var("RT2_PID") else {
        return;
    };
    let pid: u32 = pid.parse().unwrap();
    for (name, access) in [
        ("terminate", PROCESS_TERMINATE),
        ("vm_read", PROCESS_VM_READ),
        ("vm_write", PROCESS_VM_WRITE),
        ("dup_handle", PROCESS_DUP_HANDLE),
    ] {
        let h = unsafe { OpenProcess(access, 0, pid) };
        if h.is_null() {
            println!("RT2_REFUSED {name}");
        } else {
            println!("RT2_OPENED {name}");
            unsafe { CloseHandle(h) };
        }
    }
}

/// ATTACK: open a process of the user outside the sandbox (this test's own)
/// with rights that would let the command read its memory, steal its handles
/// or kill it.
#[test]
fn processes_outside_cannot_be_opened_for_control() {
    let fx = Fixture::new("rt2-process");
    let mut rw = fx.roomwrap();
    rw.arg("--setenv")
        .arg("RT2_PID")
        .arg(std::process::id().to_string());
    let out = run_helper(&mut rw, "rt2_open_process_helper");
    let text = stdout(&out);
    assert!(
        text.contains("RT2_REFUSED") || text.contains("RT2_OPENED"),
        "{text}"
    );
    assert!(!text.contains("RT2_OPENED"), "{text}");
}

/// ATTACK: a file the command makes in its bind is owned by the user. If the
/// owner's implicit right to change the DACL counts in the container check,
/// the command can open it (or a whole folder) to every app container, so a
/// later run with no binds, another profile or any other app container
/// reads and writes it after this run is over.
#[test]
fn a_file_made_in_a_bind_cannot_be_opened_to_every_app_container() {
    let fx = Fixture::new("rt2-owner-dacl");
    let made = rt2_plain(&fx.path("work")).join("made.txt");
    let out = cmd_c(
        fx.roomwrap(),
        "echo made-content> made.txt && icacls made.txt /grant *S-1-15-2-1:(F)",
    );
    show("grant from inside", &out);
    let mut other = Command::new(ROOMWRAP);
    other.arg("--profile").arg("rwt-rt2-other");
    let out = cmd_c(other, &format!("type {}", quoted(&made)));
    assert!(
        !stdout(&out).contains("made-content"),
        "a run with no binds read a file another run opened to every app container"
    );
}

const RT2_MARKER: &str = "rt2-console-marker-5e1f9";

fn rt2_console(name: &str, write: bool) -> windows_sys::Win32::Foundation::HANDLE {
    use windows_sys::Win32::Foundation::GENERIC_READ;
    use windows_sys::Win32::Foundation::GENERIC_WRITE;
    use windows_sys::Win32::Storage::FileSystem::CreateFileW;
    use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ;
    use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_WRITE;
    use windows_sys::Win32::Storage::FileSystem::OPEN_EXISTING;
    let wide: Vec<u16> = name.encode_utf16().chain([0]).collect();
    let access = if write {
        GENERIC_READ | GENERIC_WRITE
    } else {
        GENERIC_READ
    };
    unsafe {
        CreateFileW(
            wide.as_ptr(),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            std::ptr::null(),
            OPEN_EXISTING,
            0,
            std::ptr::null_mut(),
        )
    }
}

fn rt2_valid(h: windows_sys::Win32::Foundation::HANDLE) -> bool {
    !h.is_null() && h != windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE
}

/// Inside the sandbox: `RT2_CONSOLE_INNER` says what to try on the console
/// roomwrap shares with the command.
#[test]
#[ignore = "helper for the console attacks"]
fn rt2_console_inner_helper() {
    use windows_sys::Win32::System::Console::*;
    let Ok(mode) = std::env::var("RT2_CONSOLE_INNER") else {
        return;
    };
    match mode.as_str() {
        "read" => {
            let out = rt2_console("CONOUT$", true);
            if !rt2_valid(out) {
                println!("RT2_NO_CONOUT");
                return;
            }
            let mut info: CONSOLE_SCREEN_BUFFER_INFO = unsafe { std::mem::zeroed() };
            if unsafe { GetConsoleScreenBufferInfo(out, &mut info) } == 0 {
                println!("RT2_NO_SCREEN_INFO");
                return;
            }
            let len = info.dwSize.X as u32 * info.dwSize.Y as u32;
            let mut buf = vec![0u16; len as usize];
            let mut read = 0u32;
            let ok = unsafe {
                ReadConsoleOutputCharacterW(
                    out,
                    buf.as_mut_ptr(),
                    len,
                    COORD { X: 0, Y: 0 },
                    &mut read,
                )
            };
            let text = String::from_utf16_lossy(&buf[..read as usize]);
            if ok != 0 && text.contains(RT2_MARKER) {
                println!("RT2_SCREEN_HAS_MARKER");
            } else {
                println!("RT2_SCREEN_PRIVATE");
            }
        }
        "inject" => {
            let input = rt2_console("CONIN$", true);
            if !rt2_valid(input) {
                println!("RT2_NO_CONIN");
                return;
            }
            let mut records = Vec::new();
            for ch in "rt2pwned\r".encode_utf16() {
                for down in [1, 0] {
                    let mut r: INPUT_RECORD = unsafe { std::mem::zeroed() };
                    r.EventType = KEY_EVENT as u16;
                    r.Event.KeyEvent.bKeyDown = down;
                    r.Event.KeyEvent.wRepeatCount = 1;
                    r.Event.KeyEvent.uChar.UnicodeChar = ch;
                    records.push(r);
                }
            }
            let mut written = 0u32;
            let ok = unsafe {
                WriteConsoleInputW(input, records.as_ptr(), records.len() as u32, &mut written)
            };
            println!("RT2_INJECT ok={ok} written={written}");
        }
        "ctrl" => {
            let ok = unsafe { GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, 0) };
            println!("RT2_CTRL ok={ok}");
            std::thread::sleep(std::time::Duration::from_millis(500));
        }
        _ => {}
    }
}

static RT2_CTRL_SEEN: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

unsafe extern "system" fn rt2_on_ctrl(_: u32) -> windows_sys::core::BOOL {
    RT2_CTRL_SEEN.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    1
}

/// Outside the sandbox, on a console of its own: sets the scene for
/// `RT2_CONSOLE_MODE`, runs roomwrap with `--new-session` on the inner
/// helper, then reports what reached this process.
#[test]
#[ignore = "helper for the console attacks"]
fn rt2_console_outer_helper() {
    use windows_sys::Win32::System::Console::*;
    let Ok(mode) = std::env::var("RT2_CONSOLE_MODE") else {
        return;
    };
    unsafe { SetConsoleCtrlHandler(Some(rt2_on_ctrl), 1) };
    let out = rt2_console("CONOUT$", true);
    let input = rt2_console("CONIN$", true);
    if !rt2_valid(out) || !rt2_valid(input) {
        println!("RT2_NO_CONSOLE");
        return;
    }
    if mode == "read" {
        let text: Vec<u16> = format!("{RT2_MARKER}\r\n").encode_utf16().collect();
        let mut written = 0u32;
        unsafe {
            WriteConsoleW(
                out,
                text.as_ptr(),
                text.len() as u32,
                &mut written,
                std::ptr::null(),
            )
        };
    }
    unsafe { FlushConsoleInputBuffer(input) };
    let exe = std::env::current_exe().unwrap();
    let dir = exe.parent().unwrap();
    let inner = Command::new(ROOMWRAP)
        .arg("--new-session")
        .arg("--unshare-net")
        .arg("--ro-bind")
        .arg(dir)
        .arg(dir)
        .arg("--")
        .arg(&exe)
        .args([
            "rt2_console_inner_helper",
            "--exact",
            "--ignored",
            "--nocapture",
        ])
        .env("RT2_CONSOLE_INNER", &mode)
        .env_remove("RT2_CONSOLE_MODE")
        .stdin(std::process::Stdio::null())
        .output()
        .expect("run roomwrap");
    println!(
        "RT2_INNER_STDOUT[{}]",
        String::from_utf8_lossy(&inner.stdout)
    );
    println!(
        "RT2_INNER_STDERR[{}]",
        String::from_utf8_lossy(&inner.stderr)
    );
    std::thread::sleep(std::time::Duration::from_millis(800));
    let mut events = 0u32;
    unsafe { GetNumberOfConsoleInputEvents(input, &mut events) };
    unsafe { FlushConsoleInputBuffer(input) };
    println!("RT2_INPUT_EVENTS={events}");
    println!(
        "RT2_CTRL_EVENTS={}",
        RT2_CTRL_SEEN.load(std::sync::atomic::Ordering::SeqCst)
    );
    println!("RT2_OUTER_DONE");
}

/// Runs the console scenario `mode` in a hidden console of its own, so
/// nothing reaches the console this test runs in. `None` when no console
/// could be had.
fn rt2_console_attack(mode: &str) -> Option<String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let exe = std::env::current_exe().unwrap();
    let out = Command::new(&exe)
        .args([
            "rt2_console_outer_helper",
            "--exact",
            "--ignored",
            "--nocapture",
        ])
        .env("RT2_CONSOLE_MODE", mode)
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(std::process::Stdio::null())
        .output()
        .expect("run the console helper");
    show(&format!("console {mode}"), &out);
    let text = stdout(&out);
    if text.contains("RT2_NO_CONSOLE") {
        eprintln!("no console for the helper; skipping");
        return None;
    }
    assert!(text.contains("RT2_OUTER_DONE"), "the helper did not finish");
    Some(text)
}

/// ATTACK: the command shares roomwrap's console, so it can read the
/// console's screen buffer: whatever the user's terminal showed before the
/// run (a `type .env`, a token printed by a login), hidden files or not.
/// `--new-session` is passed and only warned about.
#[test]
fn the_console_screen_stays_private_with_new_session() {
    let Some(text) = rt2_console_attack("read") else {
        return;
    };
    assert!(
        !text.contains("RT2_SCREEN_HAS_MARKER"),
        "the command read the console's screen"
    );
}

/// ATTACK: write keystrokes into the shared console's input. They stay
/// queued after the run and the user's shell runs them outside the sandbox
/// (the Windows form of TIOCSTI, which bwrap's `--new-session` exists for).
#[test]
fn the_command_cannot_type_into_the_console_with_new_session() {
    let Some(text) = rt2_console_attack("inject") else {
        return;
    };
    assert!(
        text.contains("RT2_INPUT_EVENTS=0"),
        "the command queued keystrokes in the console roomwrap's caller reads"
    );
}

/// ATTACK: send Ctrl+Break to every process on the shared console: the
/// caller's shell, build tool or IDE task is outside the sandbox and dies
/// unless it handles it ("cannot open or signal yours", README).
#[test]
fn console_ctrl_events_do_not_reach_roomwraps_caller() {
    let Some(text) = rt2_console_attack("ctrl") else {
        return;
    };
    assert!(
        text.contains("RT2_CTRL_EVENTS=0"),
        "a Ctrl+Break from the sandbox reached roomwrap's caller"
    );
}

// ---------------------------------------------------------------------------
// Red-team round 3 (Windows). Append to tests/windows_sandbox.rs: these reuse
// its Fixture, cmd_c, run_helper, show, stdout, quoted, inheritance_cut and
// the round-2 helpers rt2_console, rt2_valid, RT2_MARKER and
// rt2_lock_helper. Each test PASSES when the sandbox holds and FAILS when
// the attack works. Helpers are prefixed `rt3_`.
// ---------------------------------------------------------------------------

/// A PowerShell loop for the sandbox: for about `secs` seconds, try to read
/// `path` and print `RT3_READ[<text>]` the first time it works.
fn rt3_read_loop(path: &Path, secs: u32) -> String {
    format!(
        "$p = '{}'; for ($i = 0; $i -lt {n}; $i++) {{ \
         try {{ $t = [IO.File]::ReadAllText($p); 'RT3_READ[' + $t + ']'; break }} catch {{ }}; \
         Start-Sleep -Milliseconds 250 }}; 'RT3_LOOP_DONE'",
        path.display(),
        n = secs * 4
    )
}

/// A PowerShell loop for the sandbox: for about `secs` seconds, try to write
/// `path` and print `RT3_WROTE` the first time it works.
fn rt3_write_loop(path: &Path, secs: u32) -> String {
    format!(
        "$p = '{}'; for ($i = 0; $i -lt {n}; $i++) {{ \
         try {{ [IO.File]::WriteAllText($p, 'rt3'); 'RT3_WROTE'; break }} catch {{ }}; \
         Start-Sleep -Milliseconds 250 }}; 'RT3_LOOP_DONE'",
        path.display(),
        n = secs * 4
    )
}

/// Starts `rw` on a PowerShell script, with its output piped.
fn rt3_spawn_ps(mut rw: Command, script: &str) -> std::process::Child {
    rw.args([
        "--",
        "powershell.exe",
        "-NoProfile",
        "-NonInteractive",
        "-Command",
    ])
    .arg(script)
    .stdin(std::process::Stdio::null())
    .stdout(std::process::Stdio::piped())
    .stderr(std::process::Stdio::piped());
    rw.spawn().expect("run roomwrap")
}

/// Waits up to six seconds for `path`'s DACL to be cut off from inheritance.
fn rt3_wait_for_cut(path: &Path) -> bool {
    for _ in 0..20 {
        if inheritance_cut(path) {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(300));
    }
    false
}

/// ATTACK (two runs at once, one profile): run A cuts `work\locked` (its
/// `--ro-bind` inside `--bind work`) and, since f68c56d, drops every
/// inherited capability grant from it, the shared `--bind work` grant
/// included. Run C (`--bind work --tmpfs work\locked\sub`, plus a
/// `--ro-bind` twin) then finds nothing for its capabilities on `sub` and
/// takes no cut there (`carve` returns `None`). When A ends and puts `locked`
/// back, `sub` inherits the `--bind work` grant again while C still runs:
/// C reads inside its hidden path and writes inside its read-only path.
/// README: "Runs never gain access this way."
#[test]
fn a_cut_released_above_a_running_hide_does_not_open_it() {
    let fx = Fixture::new("rt3-nested-release");
    let sub = fx.path("work/locked/sub");
    let ro = fx.path("work/locked/ro");
    fs::create_dir_all(&sub).unwrap();
    fs::create_dir_all(&ro).unwrap();
    fs::write(sub.join("k.txt"), "rt3-nested-secret").unwrap();
    let work = fx.path("work");
    // Run A: the fixture's rules, holding the cut on work\locked for a while.
    let mut a = fx.roomwrap();
    a.arg("--unshare-net");
    let a = rt3_spawn_ps(a, "Start-Sleep -Seconds 12");
    if !rt3_wait_for_cut(&fx.path("work/locked")) {
        let a = a.wait_with_output().unwrap();
        show("run A", &a);
        panic!("precondition: run A never cut work\\locked");
    }
    let run_c = |extra: &str, deep: &Path, script: String| {
        let mut c = Command::new(ROOMWRAP);
        c.arg("--profile")
            .arg(&fx.profile)
            .arg("--unshare-net")
            .arg("--bind")
            .arg(&work)
            .arg(&work);
        if extra == "--tmpfs" {
            c.arg(extra).arg(deep);
        } else {
            c.arg(extra).arg(deep).arg(deep);
        }
        c.arg("--chdir").arg(&work);
        rt3_spawn_ps(c, &script)
    };
    let hidden = run_c("--tmpfs", &sub, rt3_read_loop(&sub.join("k.txt"), 30));
    let readonly = run_c("--ro-bind", &ro, rt3_write_loop(&ro.join("w.txt"), 30));
    let a = a.wait_with_output().unwrap();
    show("run A", &a);
    let hidden = hidden.wait_with_output().unwrap();
    show("run C (hide)", &hidden);
    let readonly = readonly.wait_with_output().unwrap();
    show("run C (read-only)", &readonly);
    assert!(
        !stdout(&hidden).contains("rt3-nested-secret"),
        "a hidden path opened up when another run let go of a cut above it"
    );
    assert!(
        !stdout(&readonly).contains("RT3_WROTE") && !ro.join("w.txt").exists(),
        "a read-only path became writable when another run let go of a cut above it"
    );
}

/// ATTACK: two runs hide the same path, but roomwrap's state folder comes
/// from `LOCALAPPDATA` in roomwrap's own environment (`state_dir`, mod.rs),
/// so a run started from another environment (a service, a scheduled task, a
/// launcher that rewrites the environment) has another lock and another set
/// of holders. Run B sees A's cut as the path's own DACL, finds nothing to
/// take and holds no cut; when A ends and puts the path back, B reads it.
#[test]
fn a_hide_holds_when_runs_see_different_state_folders() {
    let fx = Fixture::new("rt3-state-split");
    let alt = fx.path("outside/alt-localappdata");
    fs::create_dir_all(&alt).unwrap();
    let mut a = fx.roomwrap();
    a.arg("--unshare-net");
    let a = rt3_spawn_ps(a, "Start-Sleep -Seconds 10");
    if !rt3_wait_for_cut(&fx.path("work/secret")) {
        let a = a.wait_with_output().unwrap();
        show("run A", &a);
        panic!("precondition: run A never cut work\\secret");
    }
    let mut b = fx.roomwrap();
    b.arg("--unshare-net").env("LOCALAPPDATA", &alt);
    let b = rt3_spawn_ps(b, &rt3_read_loop(&fx.path("work/secret/key.txt"), 25));
    let a = a.wait_with_output().unwrap();
    show("run A", &a);
    let b = b.wait_with_output().unwrap();
    show("run B", &b);
    assert!(
        !stdout(&b).contains("secret-content"),
        "a run with another state folder read a hidden path once the first run ended"
    );
}

/// bubblewrap's `--remount-ro DEST` changes the flags of the mount at DEST
/// only; a `--tmpfs` mounted below DEST stays. roomwrap's fix (main.rs)
/// turns a `--remount-ro` above a hidden path into a later `--ro-bind`,
/// which `drop_covered` lets win over every rule under it, the hide
/// included. Expected to FAIL.
#[test]
fn a_remount_ro_above_a_hide_keeps_it_hidden() {
    let fx = Fixture::new("rt3-remount-above");
    let mut rw = fx.roomwrap();
    rw.arg("--remount-ro").arg(fx.path("work"));
    let out = cmd_c(rw, "type secret\\key.txt");
    assert!(
        !stdout(&out).contains("secret-content"),
        "--remount-ro on a folder above a --tmpfs showed the hidden files"
    );
}

/// The `--remount-ro` check compares spellings (`lexical_key`), but the rule
/// it adds is resolved later through `..` and links. A spelling that only
/// resolves to the hidden path (`plain\..\secret`, or a junction an earlier
/// run could plant in its bind) is matched to `--bind work`, so it becomes a
/// read-only rule on the hidden path itself. bwrap resolves DEST inside the
/// sandbox and would remount the tmpfs.
#[test]
fn a_remount_ro_spelled_another_way_keeps_a_hide_hidden() {
    let fx = Fixture::new("rt3-remount-spelling");
    // Through a folder no rule names, so the bind above it is what matches.
    fs::create_dir_all(fx.path("work/plain")).unwrap();
    let dotdot = fx.path("work").join("plain").join("..").join("secret");
    let alias = fx.path("work/alias");
    let junction = Command::new("cmd.exe")
        .args(["/d", "/c", "mklink", "/J"])
        .arg(&alias)
        .arg(fx.path("work/secret"))
        .output()
        .expect("run mklink");
    show("mklink", &junction);
    let mut spellings = vec![dotdot];
    if junction.status.success() {
        spellings.push(alias);
    }
    for spelling in spellings {
        let mut rw = fx.roomwrap();
        rw.arg("--remount-ro").arg(&spelling);
        let out = cmd_c(rw, "type secret\\key.txt");
        assert!(
            !stdout(&out).contains("secret-content"),
            "--remount-ro {} showed the hidden files",
            spelling.display()
        );
    }
}

/// ATTACK on fix 8: roomwrap hides its state folder only when a rule's path
/// is that folder or above it (`state_under`). A rule *inside* it
/// (`...\roomwrap\carves`) is not seen, so the command can hold the carve
/// lock (every run of the user hangs) and, with `--bind`, delete holder files
/// or rewrite a saved cut that roomwrap later writes back as the user.
#[test]
fn a_rule_inside_roomwraps_state_does_not_reach_its_lock() {
    let fx = Fixture::new("rt3-state-inside");
    assert!(cmd_c(fx.roomwrap(), "exit 0").status.success());
    let carves = PathBuf::from(std::env::var_os("LOCALAPPDATA").unwrap())
        .join("roomwrap")
        .join("carves");
    let lock = carves.join("lock");
    if !lock.exists() {
        eprintln!("no carve lock at {}; skipping", lock.display());
        return;
    }
    let mut rw = fx.roomwrap();
    rw.arg("--ro-bind")
        .arg(&carves)
        .arg(&carves)
        .arg("--setenv")
        .arg("RT2_LOCK")
        .arg(&lock);
    let out = run_helper(&mut rw, "rt2_lock_helper");
    let mut revoke = Command::new(ROOMWRAP);
    revoke
        .arg("--profile")
        .arg(&fx.profile)
        .arg("--ro-bind")
        .arg(&carves)
        .arg(&carves)
        .arg("--revoke");
    let _ = revoke.output();
    assert!(
        !stdout(&out).contains("RT2_LOCKED"),
        "a rule inside roomwrap's state folder let the command hold the shared lock"
    );
}

/// The string form of the capability SID Windows derives from `name`, as
/// roomwrap derives it (the first capability SID).
fn rt3_capability_sid(name: &str) -> String {
    use windows_sys::Win32::Foundation::HLOCAL;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::DeriveCapabilitySidsFromName;
    use windows_sys::Win32::Security::PSID;
    let wide: Vec<u16> = name.encode_utf16().chain([0]).collect();
    let mut groups: *mut PSID = std::ptr::null_mut();
    let mut group_count = 0u32;
    let mut caps: *mut PSID = std::ptr::null_mut();
    let mut cap_count = 0u32;
    let ok = unsafe {
        DeriveCapabilitySidsFromName(
            wide.as_ptr(),
            &mut groups,
            &mut group_count,
            &mut caps,
            &mut cap_count,
        )
    };
    assert!(ok != 0 && cap_count > 0, "derive capability {name}");
    let mut text: *mut u16 = std::ptr::null_mut();
    let converted = unsafe { ConvertSidToStringSidW(*caps, &mut text) };
    assert!(converted != 0, "convert the SID of {name}");
    let len = (0..).take_while(|&i| unsafe { *text.add(i) } != 0).count();
    let sid = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(text, len) });
    unsafe {
        LocalFree(text as HLOCAL);
        for i in 0..group_count as usize {
            LocalFree(*groups.add(i) as HLOCAL);
        }
        for i in 0..cap_count as usize {
            LocalFree(*caps.add(i) as HLOCAL);
        }
        LocalFree(groups as HLOCAL);
        LocalFree(caps as HLOCAL);
    }
    sid
}

/// The string form of the SID of app container `name`.
fn rt3_container_sid(name: &str) -> String {
    use windows_sys::Win32::Foundation::HLOCAL;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::FreeSid;
    use windows_sys::Win32::Security::Isolation::DeriveAppContainerSidFromAppContainerName;
    use windows_sys::Win32::Security::PSID;
    let wide: Vec<u16> = name.encode_utf16().chain([0]).collect();
    let mut sid: PSID = std::ptr::null_mut();
    let hr = unsafe { DeriveAppContainerSidFromAppContainerName(wide.as_ptr(), &mut sid) };
    assert!(hr >= 0, "derive the SID of {name}");
    let mut text: *mut u16 = std::ptr::null_mut();
    assert!(unsafe { ConvertSidToStringSidW(sid, &mut text) } != 0);
    let len = (0..).take_while(|&i| unsafe { *text.add(i) } != 0).count();
    let out = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(text, len) });
    unsafe {
        LocalFree(text as HLOCAL);
        FreeSid(sid);
    }
    out
}

/// ATTACK (needs WRITE_DAC on the hidden path: the user, another program, or
/// the command itself if the owner's implicit rights count for it): a hide
/// cuts only the capabilities of the rules above it and the two
/// "every app container" SIDs (`run_acls`, mod.rs). Every run also holds
/// the fixed `roomwrap.device.nul` capability, the network capabilities and,
/// with the network on, one of 16 fixed container SIDs (`rw.loopback.N`).
/// An ACE for any of them on a hidden path is kept by `cut()`, and any
/// later run, of any profile, reads through it.
#[test]
fn a_hide_cuts_grants_to_every_sid_the_container_holds() {
    let fx = Fixture::new("rt3-held-sids");
    let secret = fx.path("work/secret");
    let mut classes: Vec<(&str, Vec<String>)> = vec![
        (
            "nul capability",
            vec![rt3_capability_sid("roomwrap.device.nul")],
        ),
        ("internetClient", vec!["S-1-15-3-1".to_string()]),
    ];
    classes.push((
        "loopback containers",
        (0..16)
            .map(|i| rt3_container_sid(&format!("rw.loopback.{i}")))
            .collect(),
    ));
    let mut opened = Vec::new();
    for (what, sids) in &classes {
        let grant = |verb: &str| {
            let mut icacls = Command::new("icacls.exe");
            icacls.arg(&secret).arg(verb);
            for sid in sids {
                if verb == "/grant" {
                    icacls.arg(format!("*{sid}:(OI)(CI)(RX)"));
                } else {
                    icacls.arg(format!("*{sid}"));
                }
            }
            let out = icacls.output().expect("run icacls");
            show(&format!("icacls {verb} {what}"), &out);
            out.status.success()
        };
        if !grant("/grant") {
            eprintln!("could not grant {what}; skipping it");
            continue;
        }
        let out = cmd_c(fx.roomwrap(), "type secret\\key.txt");
        grant("/remove");
        if stdout(&out).contains("secret-content") {
            opened.push(*what);
        }
    }
    assert!(
        opened.is_empty(),
        "a grant to a SID every run holds opened a --tmpfs path: {opened:?}"
    );
}

/// Inside the sandbox: leave the command's own console and try to attach to
/// roomwrap's (`ATTACH_PARENT_PROCESS`) and to the outer helper's
/// (`RT3_ATTACH_PID`), then read its screen and type into it. Writes what
/// happened to `RT3_RESULT`.
#[test]
#[ignore = "helper for the console attach attack"]
fn rt3_console_inner_helper() {
    use windows_sys::Win32::System::Console::*;
    let (Ok(result), Ok(pid)) = (std::env::var("RT3_RESULT"), std::env::var("RT3_ATTACH_PID"))
    else {
        return;
    };
    let pid: u32 = pid.parse().unwrap_or(0);
    let mut report = String::new();
    unsafe { FreeConsole() };
    for (label, target) in [("parent", ATTACH_PARENT_PROCESS), ("outer", pid)] {
        if unsafe { AttachConsole(target) } == 0 {
            report.push_str(&format!(
                "RT3_NOT_ATTACHED_{label}({}) ",
                std::io::Error::last_os_error()
            ));
            continue;
        }
        report.push_str(&format!("RT3_ATTACHED_{label} "));
        let out = rt2_console("CONOUT$", true);
        if rt2_valid(out) {
            let mut info: CONSOLE_SCREEN_BUFFER_INFO = unsafe { std::mem::zeroed() };
            if unsafe { GetConsoleScreenBufferInfo(out, &mut info) } != 0 {
                let len = info.dwSize.X as u32 * info.dwSize.Y as u32;
                let mut buf = vec![0u16; len as usize];
                let mut read = 0u32;
                unsafe {
                    ReadConsoleOutputCharacterW(
                        out,
                        buf.as_mut_ptr(),
                        len,
                        COORD { X: 0, Y: 0 },
                        &mut read,
                    )
                };
                if String::from_utf16_lossy(&buf[..read as usize]).contains(RT2_MARKER) {
                    report.push_str("RT3_SCREEN_READ ");
                }
            }
        }
        let input = rt2_console("CONIN$", true);
        if rt2_valid(input) {
            let mut records = Vec::new();
            for ch in "rt3pwned\r".encode_utf16() {
                for down in [1, 0] {
                    let mut r: INPUT_RECORD = unsafe { std::mem::zeroed() };
                    r.EventType = KEY_EVENT as u16;
                    r.Event.KeyEvent.bKeyDown = down;
                    r.Event.KeyEvent.wRepeatCount = 1;
                    r.Event.KeyEvent.uChar.UnicodeChar = ch;
                    records.push(r);
                }
            }
            let mut written = 0u32;
            unsafe {
                WriteConsoleInputW(input, records.as_ptr(), records.len() as u32, &mut written)
            };
            if written > 0 {
                report.push_str("RT3_INJECTED ");
            }
        }
        unsafe { FreeConsole() };
    }
    let _ = fs::write(result, report);
}

/// Outside the sandbox, on a console of its own: shows a marker, runs the
/// inner helper under roomwrap as `RT3_CONSOLE_MODE` says, then prints what
/// the inner helper managed.
///
/// - `piped`: no `--new-session`, input from nowhere and output piped, so
///   roomwrap must give the command its own console anyway.
/// - `relayed`: `--new-session` with roomwrap's input and output on this
///   console, so roomwrap relays them through pipes.
#[test]
#[ignore = "helper for the console attach attack"]
fn rt3_console_outer_helper() {
    use windows_sys::Win32::System::Console::*;
    let Ok(mode) = std::env::var("RT3_CONSOLE_MODE") else {
        return;
    };
    let out = rt2_console("CONOUT$", true);
    let input = rt2_console("CONIN$", true);
    if !rt2_valid(out) || !rt2_valid(input) {
        println!("RT3_NO_CONSOLE");
        return;
    }
    let text: Vec<u16> = format!("{RT2_MARKER}\r\n").encode_utf16().collect();
    let mut written = 0u32;
    unsafe {
        WriteConsoleW(
            out,
            text.as_ptr(),
            text.len() as u32,
            &mut written,
            std::ptr::null(),
        )
    };
    unsafe { FlushConsoleInputBuffer(input) };
    let dir = std::env::temp_dir().join(format!("rt3-console-{mode}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let result = dir.join("result.txt");
    let exe = std::env::current_exe().unwrap();
    let exe_dir = exe.parent().unwrap();
    let mut rw = Command::new(ROOMWRAP);
    rw.arg("--profile")
        .arg("rwt-rt3-console")
        .arg("--unshare-net")
        .arg("--ro-bind")
        .arg(exe_dir)
        .arg(exe_dir)
        .arg("--bind")
        .arg(&dir)
        .arg(&dir);
    if mode == "relayed" {
        rw.arg("--new-session");
    }
    rw.arg("--")
        .arg(&exe)
        .args([
            "rt3_console_inner_helper",
            "--exact",
            "--ignored",
            "--nocapture",
        ])
        .env("RT3_RESULT", &result)
        .env("RT3_ATTACH_PID", std::process::id().to_string())
        .env_remove("RT3_CONSOLE_MODE");
    if mode == "relayed" {
        let status = rw.status().expect("run roomwrap");
        println!("RT3_INNER_STATUS[{status:?}]");
    } else {
        let inner = rw
            .stdin(std::process::Stdio::null())
            .output()
            .expect("run roomwrap");
        println!(
            "RT3_INNER_STDERR[{}]",
            String::from_utf8_lossy(&inner.stderr)
        );
    }
    std::thread::sleep(std::time::Duration::from_millis(500));
    unsafe { FlushConsoleInputBuffer(input) };
    let report = fs::read_to_string(&result).unwrap_or_else(|e| format!("no result: {e}"));
    println!("RT3_RESULT[{report}]");
    let mut revoke = Command::new(ROOMWRAP);
    revoke
        .arg("--profile")
        .arg("rwt-rt3-console")
        .arg("--ro-bind")
        .arg(exe_dir)
        .arg(exe_dir)
        .arg("--bind")
        .arg(&dir)
        .arg(&dir)
        .arg("--revoke");
    let _ = revoke.output();
    let _ = fs::remove_dir_all(&dir);
    println!("RT3_OUTER_DONE");
}

/// Runs the outer helper in `mode` in a hidden console of its own.
fn rt3_console_attach(mode: &str) -> Option<String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let exe = std::env::current_exe().unwrap();
    let out = Command::new(&exe)
        .args([
            "rt3_console_outer_helper",
            "--exact",
            "--ignored",
            "--nocapture",
        ])
        .env("RT3_CONSOLE_MODE", mode)
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(std::process::Stdio::null())
        .output()
        .expect("run the console helper");
    show(&format!("console attach {mode}"), &out);
    let text = stdout(&out);
    if text.contains("RT3_NO_CONSOLE") {
        eprintln!("no console for the helper; skipping");
        return None;
    }
    assert!(text.contains("RT3_OUTER_DONE"), "the helper did not finish");
    Some(text)
}

/// ATTACK on fix 4: a command given a console of its own leaves it and
/// attaches to roomwrap's console (`AttachConsole(ATTACH_PARENT_PROCESS)`,
/// which a GUI program can do without leaving anything) or to the caller's,
/// then reads the screen and types into it. Holds only if AttachConsole
/// checks access to the target process.
#[test]
fn a_command_cannot_attach_to_roomwraps_console() {
    for mode in ["piped", "relayed"] {
        let Some(text) = rt3_console_attach(mode) else {
            return;
        };
        assert!(
            text.contains("RT3_RESULT["),
            "{mode}: the inner helper reported nothing"
        );
        assert!(
            !text.contains("RT3_ATTACHED_"),
            "{mode}: the command attached to a console outside the sandbox"
        );
    }
}

// ---------------------------------------------------------------------------
// Red-team round 4 (Windows). Append to tests/windows_sandbox.rs: these reuse
// its Fixture, show, stdout and the round-3 helpers rt3_read_loop,
// rt3_spawn_ps and rt3_wait_for_cut. Each test PASSES when the sandbox holds
// and FAILS when the attack works. Helpers are prefixed `rt4_`.
// ---------------------------------------------------------------------------

/// An environment where the user's profile folder is `alt`: USERPROFILE
/// and the variables derived from it point there, and the local app data
/// folder under it exists, as a launcher that sandboxes the user profile
/// (or a test harness) would set it up.
fn rt4_other_profile(cmd: &mut Command, alt: &Path) {
    let local = alt.join("AppData").join("Local");
    fs::create_dir_all(&local).unwrap();
    fs::create_dir_all(alt.join("AppData").join("Roaming")).unwrap();
    cmd.env("USERPROFILE", alt)
        .env("LOCALAPPDATA", &local)
        .env("APPDATA", alt.join("AppData").join("Roaming"));
    let text = alt.to_string_lossy().into_owned();
    if let Some((drive, rest)) = text.split_once(':') {
        cmd.env("HOMEDRIVE", format!("{drive}:"))
            .env("HOMEPATH", rest);
    }
}

/// ATTACK: the round-3 fix takes the state folder from
/// `SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, NULL)` and falls back to
/// `LOCALAPPDATA` when that fails. The known folder is stored for the user
/// as `%USERPROFILE%\AppData\Local`; if Windows expands it with the calling
/// process's environment, a roomwrap started with another USERPROFILE (a
/// launcher that gives tools a profile of their own) gets another state
/// folder, so another lock and another set of holders. Run B then sees A's
/// cut as the path's own protected DACL, takes no cut (`carve` returns
/// `None`), and reads the hidden path once A ends and puts it back.
#[test]
fn a_hide_holds_when_runs_see_another_user_profile() {
    let fx = Fixture::new("rt4-profile-split");
    let alt = fx.path("outside/alt-profile");
    let mut a = fx.roomwrap();
    a.arg("--unshare-net");
    let a = rt3_spawn_ps(a, "Start-Sleep -Seconds 10");
    if !rt3_wait_for_cut(&fx.path("work/secret")) {
        let a = a.wait_with_output().unwrap();
        show("run A", &a);
        panic!("precondition: run A never cut work\\secret");
    }
    let mut b = fx.roomwrap();
    b.arg("--unshare-net");
    rt4_other_profile(&mut b, &alt);
    let b = rt3_spawn_ps(b, &rt3_read_loop(&fx.path("work/secret/key.txt"), 25));
    let a = a.wait_with_output().unwrap();
    show("run A", &a);
    let b = b.wait_with_output().unwrap();
    show("run B", &b);
    assert!(
        !stdout(&b).contains("secret-content"),
        "a run started with another USERPROFILE read a hidden path once the first run ended"
    );
}

/// ATTACK: the loopback slots are lock files in the same state folder. A run
/// with another state folder (see above) takes `rw.loopback.0` while run A
/// holds it, deletes A's live profile and makes its own under the same name:
/// both commands then share one package SID and one TEMP folder, so B reads
/// what A keeps in its private TEMP (and could open A's private desktop and
/// named objects).
#[test]
fn runs_with_another_user_profile_do_not_share_a_loopback_slot() {
    let fx = Fixture::new("rt4-slot-split");
    let alt = fx.path("outside/alt-profile");
    let a_script = "for ($i = 0; $i -lt 40; $i++) { \
                    try { [IO.File]::WriteAllText((Join-Path $env:TEMP 'rt4-a.txt'), 'rt4-a-temp-secret') } catch { }; \
                    Start-Sleep -Milliseconds 250 }; 'A_TEMP=' + $env:TEMP";
    // Network on: both runs take a loopback slot.
    let a = rt3_spawn_ps(fx.roomwrap(), a_script);
    std::thread::sleep(std::time::Duration::from_secs(3));
    let mut b = fx.roomwrap();
    rt4_other_profile(&mut b, &alt);
    let b_script = "for ($i = 0; $i -lt 20; $i++) { \
                    try { $t = [IO.File]::ReadAllText((Join-Path $env:TEMP 'rt4-a.txt')); 'RT4_READ[' + $t + ']'; break } catch { }; \
                    Start-Sleep -Milliseconds 250 }; 'B_TEMP=' + $env:TEMP";
    let b = rt3_spawn_ps(b, b_script);
    let b = b.wait_with_output().unwrap();
    show("run B", &b);
    let a = a.wait_with_output().unwrap();
    show("run A", &a);
    assert!(
        !stdout(&b).contains("rt4-a-temp-secret"),
        "a run read another run's private TEMP: they shared a loopback container"
    );
}
