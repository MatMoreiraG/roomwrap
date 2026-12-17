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
fn run_helper(mut rw: Command, helper: &str) -> Output {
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
    run_helper(rw, "delete_helper")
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
    let out = run_helper(fx.roomwrap(), "station_helper");
    assert!(out.status.success());
    let private = station(&out);
    assert!(private.starts_with("roomwrap-"), "station {private}");

    let mut shared = fx.roomwrap();
    shared.arg("--share-desktop");
    let out = run_helper(shared, "station_helper");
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

/// Puts the loopback exemption back the way CI found it (off), even when the
/// test fails halfway.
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
    let off = Command::new(ROOMWRAP)
        .arg("--disallow-loopback")
        .output()
        .expect("run roomwrap");
    show("--disallow-loopback", &off);
    if !off.status.success() {
        // Not elevated: CI runs elevated, so only a local run gets here.
        assert!(String::from_utf8_lossy(&off.stderr).contains("administrator"));
        eprintln!("skipping: not running as an administrator");
        return;
    }
    let _guard = LoopbackOff;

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
        "reached localhost before --allow-loopback"
    );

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
