// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! End-to-end checks on macOS: run real commands under roomwrap and check
//! what the sandbox let through, on the real files. This is what CI relies
//! on for the Seatbelt backend.

#![cfg(target_os = "macos")]

use std::fs;
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;
use std::process::Output;

const ROOMWRAP: &str = env!("CARGO_BIN_EXE_roomwrap");

/// A fresh directory tree for one test, under the temp folder as the test
/// sees it (`/var/...`, which is a link to `/private/var/...`):
///
/// - `work/` bound read-write, the working directory
/// - `work/locked/` bound read-only inside it
/// - `work/secret/` hidden inside it
/// - `data/` bound read-only on its own
/// - `outside/` not bound at all
struct Fixture {
    root: PathBuf,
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
        Self { root }
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.root.join(rel)
    }

    /// roomwrap with the fixture's rules, running in `work`.
    fn roomwrap(&self) -> Command {
        let mut cmd = Command::new(ROOMWRAP);
        let pair = |cmd: &mut Command, flag: &str, rel: &str| {
            let p = self.path(rel);
            cmd.arg(flag).arg(&p).arg(&p);
        };
        pair(&mut cmd, "--bind", "work");
        pair(&mut cmd, "--ro-bind", "work/locked");
        cmd.arg("--tmpfs").arg(self.path("work/secret"));
        pair(&mut cmd, "--ro-bind", "data");
        cmd.arg("--chdir").arg(self.path("work"));
        cmd
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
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

fn sh(mut roomwrap: Command, script: &str) -> Output {
    roomwrap.arg("--").arg("/bin/sh").arg("-c").arg(script);
    let output = roomwrap.output().expect("run roomwrap");
    show(&format!("script: {script}"), &output);
    output
}

fn quoted(path: &Path) -> String {
    format!("'{}'", path.display())
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn assert_denied(out: &Output) {
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "expected a failure");
    assert!(
        stderr.contains("Operation not permitted"),
        "expected a sandbox denial, got stderr: {stderr}"
    );
}

#[test]
fn reads_and_writes_inside_a_bind() {
    let fx = Fixture::new("rw");
    let out = sh(
        fx.roomwrap(),
        "cat notes.txt && echo made > new.txt && mkdir sub && echo x > sub/x && rm sub/x && rmdir sub",
    );
    assert!(out.status.success());
    assert_eq!(stdout(&out), "work-content");
    assert_eq!(
        fs::read_to_string(fx.path("work/new.txt")).unwrap(),
        "made\n"
    );
    assert!(!fx.path("work/sub").exists());
}

#[test]
fn reads_a_read_only_bind() {
    let fx = Fixture::new("ro");
    let data = fx.path("data/data.txt");
    let out = sh(fx.roomwrap(), &format!("cat {}", quoted(&data)));
    assert!(out.status.success());
    assert_eq!(stdout(&out), "data-content");
    let out = sh(fx.roomwrap(), &format!("echo changed > {}", quoted(&data)));
    assert_denied(&out);
    let out = sh(fx.roomwrap(), &format!("rm -f {}", quoted(&data)));
    assert_denied(&out);
    assert_eq!(fs::read_to_string(&data).unwrap(), "data-content");
}

#[test]
fn refuses_reads_outside_binds() {
    let fx = Fixture::new("outside-read");
    let out = sh(
        fx.roomwrap(),
        &format!("cat {}", quoted(&fx.path("outside/existing.txt"))),
    );
    assert_denied(&out);
    let out = sh(
        fx.roomwrap(),
        &format!("ls {}", quoted(&fx.path("outside"))),
    );
    assert_denied(&out);
}

#[test]
fn refuses_writes_and_deletes_outside_binds() {
    let fx = Fixture::new("outside-write");
    let existing = fx.path("outside/existing.txt");
    let out = sh(
        fx.roomwrap(),
        &format!("echo nope > {}", quoted(&fx.path("outside/new.txt"))),
    );
    assert_denied(&out);
    let out = sh(fx.roomwrap(), &format!("rm -f {}", quoted(&existing)));
    assert_denied(&out);
    assert!(!fx.path("outside/new.txt").exists());
    assert_eq!(fs::read_to_string(&existing).unwrap(), "outside-content");
}

#[test]
fn hides_a_path_inside_a_bind() {
    let fx = Fixture::new("hide");
    let out = sh(fx.roomwrap(), "cat secret/key.txt");
    assert_denied(&out);
    assert!(!stdout(&out).contains("secret-content"));
    let out = sh(fx.roomwrap(), "ls secret");
    assert_denied(&out);
    let out = sh(fx.roomwrap(), "echo x > secret/new.txt");
    assert_denied(&out);
    assert!(!fx.path("work/secret/new.txt").exists());
}

#[test]
fn refuses_writes_and_deletes_in_a_read_only_bind_inside_a_bind() {
    let fx = Fixture::new("ro-in-rw");
    let out = sh(fx.roomwrap(), "cat locked/keep.txt");
    assert!(out.status.success());
    assert_eq!(stdout(&out), "locked");
    for script in [
        "echo x > locked/new.txt",
        "echo x >> locked/keep.txt",
        "rm -f locked/keep.txt",
        "mv locked/keep.txt moved.txt",
    ] {
        let out = sh(fx.roomwrap(), script);
        assert_denied(&out);
    }
    assert_eq!(
        fs::read_to_string(fx.path("work/locked/keep.txt")).unwrap(),
        "locked"
    );
}

#[test]
fn your_home_is_not_readable_unless_bound() {
    let home = std::env::var("HOME").expect("HOME");
    let out = sh(Command::new(ROOMWRAP), &format!("ls '{home}'"));
    assert_denied(&out);
}

#[test]
fn common_programs_start() {
    let fx = Fixture::new("programs");
    // git stops on a config file it may not read, so HOME points at a bound folder, as it does
    // when roomwrap runs with the home bound.
    let mut rw = fx.roomwrap();
    rw.arg("--setenv").arg("HOME").arg(fx.path("work"));
    let out = sh(
        rw,
        "git --version && /usr/bin/env true && date > /dev/null && ls /usr/bin > /dev/null && echo ok",
    );
    assert!(out.status.success());
    assert!(stdout(&out).ends_with("ok\n"));
}

fn curl(mut roomwrap: Command, url: &str) -> Output {
    roomwrap
        .arg("--")
        .arg("/usr/bin/curl")
        .args(["-sS", "-o", "/dev/null", "-w", "%{http_code}", "-m", "20"])
        .arg(url);
    let out = roomwrap.output().expect("run roomwrap");
    show(&format!("curl {url}"), &out);
    out
}

#[test]
fn unshare_net_cuts_the_network() {
    let mut rw = Command::new(ROOMWRAP);
    rw.arg("--unshare-net");
    let out = curl(rw, "https://example.com");
    assert!(!out.status.success());
}

#[test]
fn network_is_on_by_default() {
    let out = curl(Command::new(ROOMWRAP), "https://example.com");
    assert!(out.status.success());
    assert_eq!(stdout(&out), "200");
}

#[test]
fn reaches_localhost_unless_the_network_is_cut() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        use std::io::Read;
        use std::io::Write;
        // One connection: the run with the network on. The run without it
        // never gets here.
        let (mut stream, _) = listener.accept().unwrap();
        let mut buf = [0u8; 1024];
        let _ = stream.read(&mut buf);
        let _ = stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
    });
    let url = format!("http://127.0.0.1:{port}/");
    let mut cut = Command::new(ROOMWRAP);
    cut.arg("--unshare-net");
    let out = curl(cut, &url);
    assert!(!out.status.success());
    let out = curl(Command::new(ROOMWRAP), &url);
    assert!(out.status.success());
    assert_eq!(stdout(&out), "200");
    server.join().unwrap();
}

#[test]
fn passes_the_exit_code_through() {
    let out = sh(Command::new(ROOMWRAP), "exit 7");
    assert_eq!(out.status.code(), Some(7));
}

#[test]
fn gives_each_run_its_own_temp_dir() {
    let script = "test -z \"$(ls -A \"$TMPDIR\")\" && echo tmp > \"$TMPDIR/probe.txt\" \
                  && test \"$TMP\" = \"$TMPDIR\" && test \"$TEMP\" = \"$TMPDIR\" \
                  && sleep 1 && echo \"$TMPDIR\"";
    let spawn = || {
        let mut rw = Command::new(ROOMWRAP);
        rw.args(["--", "/bin/sh", "-c", script])
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        rw.spawn().expect("run roomwrap")
    };
    let (a, b) = (spawn(), spawn());
    let (a, b) = (a.wait_with_output().unwrap(), b.wait_with_output().unwrap());
    show("first", &a);
    show("second", &b);
    assert!(a.status.success() && b.status.success());
    let (a, b) = (stdout(&a), stdout(&b));
    assert_ne!(a.trim(), b.trim());
    for dir in [a.trim(), b.trim()] {
        assert!(!Path::new(dir).exists(), "{dir} is still there");
    }
}

#[test]
fn sets_and_removes_environment_variables() {
    let mut rw = Command::new(ROOMWRAP);
    rw.args(["--setenv", "ROOMWRAP_A", "b", "--unsetenv", "HOME"]);
    rw.env("HOME", "/nowhere");
    let out = sh(rw, "echo \"$ROOMWRAP_A:${HOME-unset}\"");
    assert_eq!(stdout(&out), "b:unset\n");
}

#[test]
fn child_processes_inherit_the_confinement() {
    let fx = Fixture::new("child");
    let script = format!(
        "/bin/sh -c \"cat {}\"",
        quoted(&fx.path("outside/existing.txt"))
    );
    let out = sh(fx.roomwrap(), &script);
    assert_denied(&out);
}

#[test]
fn kills_what_the_command_leaves_running() {
    let out = sh(
        Command::new(ROOMWRAP),
        "sleep 60 > /dev/null 2>&1 & echo $!",
    );
    assert!(out.status.success());
    let pid: i32 = stdout(&out).trim().parse().unwrap();
    std::thread::sleep(std::time::Duration::from_millis(300));
    let alive = Command::new("/bin/kill")
        .args(["-0", &pid.to_string()])
        .output()
        .unwrap();
    assert!(!alive.status.success(), "sleep {pid} is still running");
}

#[test]
fn unsupported_bwrap_options_warn_or_refuse() {
    let mut rw = Command::new(ROOMWRAP);
    rw.args(["--unshare-pid"]);
    let out = sh(rw, "true");
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("--unshare-pid ignored"));
    let mut rw = Command::new(ROOMWRAP);
    rw.args(["--symlink", "a", "b"]);
    let out = sh(rw, "true");
    assert_eq!(out.status.code(), Some(125));
}

#[test]
fn refuses_a_missing_bind_and_a_moved_one() {
    let fx = Fixture::new("refuse");
    let missing = fx.path("missing");
    let mut rw = Command::new(ROOMWRAP);
    rw.arg("--bind").arg(&missing).arg(&missing);
    let out = sh(rw, "true");
    assert_eq!(out.status.code(), Some(125));
    let mut rw = Command::new(ROOMWRAP);
    rw.arg("--bind").arg(fx.path("work")).arg(fx.path("data"));
    let out = sh(rw, "true");
    assert_eq!(out.status.code(), Some(125));
}
