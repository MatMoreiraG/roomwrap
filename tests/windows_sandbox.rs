// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! End-to-end checks: run real commands under roomwrap.exe and check what
//! the sandbox let through. Windows only; this is what CI relies on.

#![cfg(windows)]

use std::fs;
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;
use std::process::Output;

const ROOMWRAP: &str = env!("CARGO_BIN_EXE_roomwrap");

/// A fresh directory tree for one test:
/// `work/` (writable), `work/locked/` (read-only carve-out) and `outside/`.
struct Fixture {
    root: PathBuf,
}

impl Fixture {
    fn new(name: &str) -> Self {
        let root = std::env::temp_dir()
            .join("roomwrap-tests")
            .join(format!("{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("work").join("locked")).unwrap();
        fs::create_dir_all(root.join("outside")).unwrap();
        fs::write(root.join("outside").join("existing.txt"), "outside-content").unwrap();
        fs::write(root.join("work").join("locked").join("keep.txt"), "locked").unwrap();
        Self { root }
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.root.join(rel.replace('/', "\\"))
    }

    /// roomwrap with `work` writable and `work/locked` read-only.
    fn roomwrap(&self) -> Command {
        let mut cmd = Command::new(ROOMWRAP);
        cmd.arg("--profile")
            .arg("roomwrap-tests")
            .arg("--rw")
            .arg(self.path("work"))
            .arg("--ro")
            .arg(self.path("work/locked"))
            .arg("--chdir")
            .arg(self.path("work"));
        cmd
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = Command::new(ROOMWRAP)
            .arg("--profile")
            .arg("roomwrap-tests")
            .arg("--revoke")
            .arg("--rw")
            .arg(self.path("work"))
            .arg("--ro")
            .arg(self.path("work/locked"))
            .output();
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn cmd_c(mut roomwrap: Command, script: &str) -> Output {
    roomwrap
        .arg("--")
        .arg("cmd.exe")
        .arg("/d")
        .arg("/c")
        .arg(script);
    let output = roomwrap.output().expect("run roomwrap");
    eprintln!(
        "script: {script}\nstatus: {:?}\nstdout: {}\nstderr: {}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn quoted(path: &Path) -> String {
    format!("\"{}\"", path.display())
}

/// cmd prints this when a redirect or delete hits an ACL denial.
fn assert_access_denied(out: &Output) {
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("Access is denied"),
        "expected an access denial, got stderr: {stderr}"
    );
}

#[test]
fn writes_inside_a_writable_path() {
    let fx = Fixture::new("write-inside");
    let target = fx.path("work/created.txt");
    let out = cmd_c(fx.roomwrap(), &format!("echo hello> {}", quoted(&target)));
    assert!(out.status.success());
    assert_eq!(fs::read_to_string(&target).unwrap().trim(), "hello");
}

#[test]
fn refuses_writes_outside_writable_paths() {
    let fx = Fixture::new("write-outside");
    let target = fx.path("outside/forbidden.txt");
    let out = cmd_c(fx.roomwrap(), &format!("echo nope> {}", quoted(&target)));
    assert!(!out.status.success());
    assert_access_denied(&out);
    assert!(!target.exists(), "the sandbox wrote outside --rw");
}

#[test]
fn refuses_changes_to_existing_files_outside() {
    let fx = Fixture::new("modify-outside");
    let existing = fx.path("outside/existing.txt");
    let out = cmd_c(
        fx.roomwrap(),
        &format!("echo changed>> {}", quoted(&existing)),
    );
    assert!(!out.status.success());
    assert_access_denied(&out);
    // cmd's del reports access errors on stderr but can still exit 0.
    let out = cmd_c(fx.roomwrap(), &format!("del /q {}", quoted(&existing)));
    assert_access_denied(&out);
    assert_eq!(fs::read_to_string(&existing).unwrap(), "outside-content");
}

#[test]
fn refuses_writes_in_a_read_only_carve_out() {
    let fx = Fixture::new("carve-out");
    let target = fx.path("work/locked/new.txt");
    let out = cmd_c(fx.roomwrap(), &format!("echo nope> {}", quoted(&target)));
    assert!(!out.status.success());
    assert_access_denied(&out);
    assert!(!target.exists(), "the sandbox wrote inside --ro");
    let keep = fx.path("work/locked/keep.txt");
    let out = cmd_c(fx.roomwrap(), &format!("del /q {}", quoted(&keep)));
    assert_access_denied(&out);
    assert_eq!(fs::read_to_string(&keep).unwrap(), "locked");
}

#[test]
fn reads_are_not_restricted() {
    let fx = Fixture::new("read");
    let out = cmd_c(
        fx.roomwrap(),
        &format!("type {}", quoted(&fx.path("outside/existing.txt"))),
    );
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("outside-content"));
}

#[test]
fn passes_the_exit_code_through() {
    let fx = Fixture::new("exit-code");
    let out = cmd_c(fx.roomwrap(), "exit 7");
    assert_eq!(out.status.code(), Some(7));
}

#[test]
fn gives_a_private_writable_temp_dir() {
    let fx = Fixture::new("temp");
    let out = cmd_c(
        fx.roomwrap(),
        "echo tmp> \"%TEMP%\\probe.txt\" && type \"%TEMP%\\probe.txt\" && echo %TEMP%",
    );
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("tmp"));
    assert!(stdout.to_lowercase().contains("roomwrap"));
}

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
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("[bar]"));
    assert!(stdout.contains("[%ROOMWRAP_SECRET%]"));
}

#[test]
fn child_processes_inherit_the_confinement() {
    let fx = Fixture::new("grandchild");
    let target = fx.path("outside/grandchild.txt");
    let out = cmd_c(
        fx.roomwrap(),
        &format!("cmd.exe /d /c \"echo nope> {}\"", target.display()),
    );
    assert_access_denied(&out);
    assert!(!target.exists(), "a grandchild wrote outside --rw");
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
    eprintln!(
        "status: {:?}\nstdout: {}\nstderr: {}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(fs::read_to_string(&inside).unwrap().trim(), "ok");
    assert!(!outside.exists());
}

#[test]
fn unsupported_rules_fail_instead_of_running_unconfined() {
    let fx = Fixture::new("unsupported");
    let marker = fx.path("work/ran.txt");
    for flag in [vec!["--unshare-net"], vec!["--hide", "C:\\"]] {
        let mut rw = fx.roomwrap();
        rw.args(&flag);
        let out = cmd_c(rw, &format!("echo ran> {}", quoted(&marker)));
        assert_eq!(out.status.code(), Some(125), "flag {flag:?}");
        assert!(String::from_utf8_lossy(&out.stderr).contains("not supported"));
        assert!(!marker.exists(), "command ran despite {flag:?}");
    }
}

#[test]
fn refuses_a_missing_writable_path() {
    let fx = Fixture::new("missing");
    let mut rw = Command::new(ROOMWRAP);
    rw.arg("--rw").arg(fx.path("does-not-exist"));
    let out = cmd_c(rw, "exit 0");
    assert_eq!(out.status.code(), Some(125));
}
