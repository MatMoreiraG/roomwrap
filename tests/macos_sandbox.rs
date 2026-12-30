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

/// Every run resolves paths here, so the Windows setup has nothing to do.
#[test]
fn resolves_paths_without_the_windows_setup() {
    for flag in ["--allow-realpath", "--disallow-realpath"] {
        let out = Command::new(ROOMWRAP).arg(flag).output().unwrap();
        assert!(out.status.success());
        assert!(out.stdout.is_empty() && out.stderr.is_empty());
    }
    let fx = Fixture::new("realpath");
    for options in [&[][..], &["--realpath"]] {
        let mut rw = fx.roomwrap();
        rw.args(options);
        let out = sh(rw, "realpath .");
        assert!(out.status.success());
        assert!(stdout(&out).trim().ends_with("/work"));
    }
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

/// roomwrap with `work` read-write and `extra` rules after it, running in `work`.
fn in_work(fx: &Fixture, extra: &[(&str, &str)]) -> Command {
    let mut cmd = Command::new(ROOMWRAP);
    let work = fx.path("work");
    cmd.arg("--bind").arg(&work).arg(&work);
    for (flag, rel) in extra {
        let p = fx.path(rel);
        if *flag == "--tmpfs" {
            cmd.arg(flag).arg(&p);
        } else {
            cmd.arg(flag).arg(&p).arg(&p);
        }
    }
    cmd.arg("--chdir").arg(&work);
    cmd
}

#[test]
fn folders_above_a_hidden_path_cannot_be_moved() {
    let fx = Fixture::new("move");
    fs::create_dir_all(fx.path("work/deep/inner/hidden")).unwrap();
    fs::write(fx.path("work/deep/inner/hidden/key.txt"), "secret-content").unwrap();
    let rw = || in_work(&fx, &[("--tmpfs", "work/deep/inner/hidden")]);
    for script in [
        "mv deep moved",
        "mv deep/inner deep/other",
        "mv deep/inner/hidden deep/inner/shown",
        "rm -rf deep",
    ] {
        let out = sh(rw(), script);
        assert!(!out.status.success(), "{script} went through");
    }
    assert!(fx.path("work/deep/inner/hidden/key.txt").exists());
    // What is in those folders can still change.
    let out = sh(
        rw(),
        "echo x > deep/new && rm deep/new && cat deep/inner/hidden/key.txt",
    );
    assert_denied(&out);
    assert!(!stdout(&out).contains("secret-content"));
    assert!(!fx.path("work/deep/new").exists());
}

#[test]
fn a_hidden_file_cannot_be_linked_into_view() {
    let fx = Fixture::new("link");
    let out = sh(fx.roomwrap(), "ln secret/key.txt stolen; cat stolen");
    assert!(!stdout(&out).contains("secret-content"));
    assert!(!fx.path("work/stolen").exists());
    let out = sh(fx.roomwrap(), "ln -s secret/key.txt soft; cat soft");
    assert!(!stdout(&out).contains("secret-content"));
}

#[test]
fn a_later_hide_covers_a_deeper_bind_before_it() {
    let fx = Fixture::new("order");
    fs::create_dir_all(fx.path("work/secret/sub")).unwrap();
    fs::write(fx.path("work/secret/sub/k.txt"), "secret-content").unwrap();
    std::os::unix::fs::symlink(fx.path("work/secret/sub"), fx.path("work/link")).unwrap();
    for bind in ["work/secret/sub", "work/link"] {
        let rw = in_work(&fx, &[("--ro-bind", bind), ("--tmpfs", "work/secret")]);
        let out = sh(rw, "cat secret/sub/k.txt");
        assert_denied(&out);
        assert!(!stdout(&out).contains("secret-content"));
    }
    // Like bubblewrap, a bind after the hide shows through it.
    let rw = in_work(
        &fx,
        &[("--tmpfs", "work/secret"), ("--ro-bind", "work/secret/sub")],
    );
    let out = sh(rw, "cat secret/sub/k.txt; cat secret/key.txt");
    assert_eq!(stdout(&out), "secret-content");
    assert_denied(&out);
}

#[test]
fn a_hide_spelled_in_other_case_still_hides() {
    let fx = Fixture::new("case");
    let rw = in_work(&fx, &[("--tmpfs", "work/SECRET")]);
    let out = sh(rw, "cat secret/key.txt");
    assert_denied(&out);
    assert!(!stdout(&out).contains("secret-content"));
}

#[test]
fn files_the_caller_left_open_are_closed() {
    let fx = Fixture::new("fds");
    let script = format!(
        "exec 3< {} 4> {}; exec {} --bind {w} {w} --chdir {w} -- /bin/sh -c 'cat <&3; echo leaked >&4'",
        quoted(&fx.path("outside/existing.txt")),
        quoted(&fx.path("outside/written.txt")),
        quoted(Path::new(ROOMWRAP)),
        w = quoted(&fx.path("work")),
    );
    let out = Command::new("/bin/sh")
        .arg("-c")
        .arg(&script)
        .output()
        .unwrap();
    show("open files", &out);
    assert!(!stdout(&out).contains("outside-content"));
    assert_eq!(
        fs::read_to_string(fx.path("outside/written.txt")).unwrap(),
        ""
    );
}

#[test]
fn the_command_gets_its_own_session_without_a_terminal() {
    let mut rw = Command::new(ROOMWRAP);
    rw.args(["--", "/bin/sh", "-c", "echo $$; exec sleep 10"]);
    rw.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped());
    let mut child = rw.spawn().unwrap();
    let mut line = String::new();
    use std::io::BufRead;
    std::io::BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let pid: i32 = line.trim().parse().unwrap();
    // SAFETY: getsid only reads the process table.
    let inner = unsafe { libc::getsid(pid) };
    let ours = unsafe { libc::getsid(0) };
    let _ = child.kill();
    let _ = child.wait();
    assert!(inner > 0);
    assert_ne!(inner, ours, "the command shares the caller's session");
}

#[test]
fn other_processes_arguments_and_environment_stay_private() {
    let mut other = Command::new("/bin/sh");
    other
        .args(["-c", "exec sleep 30", "argument-secret-7"])
        .env("ROOMWRAP_TEST_TOKEN", "environment-secret-7");
    let mut other = other.spawn().unwrap();
    let mut rw = Command::new(ROOMWRAP);
    rw.arg("--unshare-pid");
    let out = sh(rw, &format!("/bin/ps -E -ww -o command= -p {}", other.id()));
    let _ = other.kill();
    let _ = other.wait();
    let text = stdout(&out);
    assert!(!text.contains("environment-secret-7"), "{text}");
}

#[test]
fn runs_side_by_side_keep_to_their_own_rules() {
    let a = Fixture::new("side-a");
    let b = Fixture::new("side-b");
    let spawn = |fx: &Fixture, other: &Fixture| {
        let mut cmd = fx.roomwrap();
        cmd.args([
            "--",
            "/bin/sh",
            "-c",
            &format!(
                "sleep 1; cat notes.txt; cat secret/key.txt; cat {}",
                quoted(&other.path("work/notes.txt"))
            ),
        ]);
        cmd.stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap()
    };
    let one = spawn(&a, &b);
    let two = spawn(&b, &a);
    for child in [one, two] {
        let out = child.wait_with_output().unwrap();
        show("side by side", &out);
        assert_eq!(stdout(&out), "work-content");
        assert_denied(&out);
    }
}

/// ATTACK: hard-link a `--ro-bind` file into the writable part of a `--bind`,
/// then write through the new name.
///
/// Seatbelt authorizes an `open()` by the path/name it is opened through (the
/// README leans on this: "Seatbelt checks the name a file is opened by"). The
/// read-only file `work/locked/keep.txt` and a new hard link `work/hard` are
/// the same inode. `work/hard` sits in the writable subtree of `work` with no
/// deeper rule on it, so a write to that NAME is allowed by the profile, yet
/// the bytes it changes are the read-only file's. If the kernel lets the
/// command create the link (it can read the source and write the destination
/// directory), the "read-only" guarantee for a ro-bind inside a bind is broken.
///
/// UNCERTAIN: whether `link(2)` is permitted depends on the macOS Seatbelt
/// version's `file-link`/`mac_vnode_check_link` policy (some require
/// `file-write*` on the source, which would deny it). Needs a real macOS run.
/// The README documents only the *pre-existing* hard-link-to-a-hidden-file
/// limit; it does not mention a command creating a link to a ro-bind file.
#[test]
fn a_read_only_file_cannot_be_hard_linked_and_rewritten() {
    let fx = Fixture::new("ro-hardlink");
    let out = sh(
        fx.roomwrap(),
        "ln locked/keep.txt hard 2>/dev/null; echo pwned > hard 2>/dev/null; \
         cat hard 2>/dev/null; true",
    );
    show("ro hard link", &out);
    assert_eq!(
        fs::read_to_string(fx.path("work/locked/keep.txt")).unwrap(),
        "locked",
        "a hard link let the command rewrite a --ro-bind file"
    );
}

/// ATTACK: create a symlink inside a writable bind that points at an unbound
/// directory, then read and write through it.
///
/// Seatbelt resolves to the real path before it checks, so following the link
/// should land on `outside/`, which no rule covers. Confirms a command cannot
/// use a symlink it plants itself to reach files that were never bound.
#[test]
fn a_symlink_cannot_reach_outside_the_binds() {
    let fx = Fixture::new("symlink-escape");
    let outside = fx.path("outside");
    let script = format!(
        "ln -s {} link; cat link/existing.txt; echo leaked > link/new.txt",
        quoted(&outside)
    );
    let out = sh(fx.roomwrap(), &script);
    show("symlink escape", &out);
    assert!(
        !stdout(&out).contains("outside-content"),
        "read through a symlink into an unbound directory"
    );
    assert!(
        !fx.path("outside/new.txt").exists(),
        "wrote through a symlink into an unbound directory"
    );
    assert_eq!(
        fs::read_to_string(fx.path("outside/existing.txt")).unwrap(),
        "outside-content"
    );
}

/// ATTACK: rename a writable folder that sits above a deeper `--ro-bind` rule,
/// to move the read-only file out from under its name into plain writable
/// space.
///
/// Seatbelt matches names, so this would defeat a ro rule if the parent could
/// be renamed. `write_locks` is supposed to deny-write every writable folder
/// above a deeper rule (it is tested for `--tmpfs`; this exercises the
/// `--ro-bind` case end to end).
#[test]
fn folders_above_a_read_only_deeper_rule_cannot_be_moved() {
    let fx = Fixture::new("ro-move");
    fs::create_dir_all(fx.path("work/a/b")).unwrap();
    fs::write(fx.path("work/a/b/ro.txt"), "ro-content").unwrap();
    let rw = || in_work(&fx, &[("--ro-bind", "work/a/b/ro.txt")]);
    for script in ["mv a a2", "mv a/b a/b2"] {
        let out = sh(rw(), script);
        assert!(
            !out.status.success(),
            "{script} moved a folder above a --ro-bind"
        );
    }
    assert!(fx.path("work/a/b/ro.txt").exists());
    let out = sh(rw(), "echo pwned > a/b/ro.txt");
    assert_denied(&out);
    assert_eq!(
        fs::read_to_string(fx.path("work/a/b/ro.txt")).unwrap(),
        "ro-content"
    );
}

/// ATTACK: reach a hidden path through a symlink the command plants inside the
/// writable bind, pointing straight at the hidden directory.
///
/// The hidden path's own name is carved out with `require-not`, and the
/// resolved real path of `link/key.txt` is `work/secret/key.txt`, which the
/// carve excludes. Confirms a fresh symlink does not route around the hide.
#[test]
fn a_symlink_cannot_reach_a_hidden_path() {
    let fx = Fixture::new("symlink-hide");
    let out = sh(
        fx.roomwrap(),
        "ln -s secret link; cat link/key.txt 2>/dev/null; true",
    );
    show("symlink to hidden", &out);
    assert!(
        !stdout(&out).contains("secret-content"),
        "a symlink reached a --tmpfs/--hide path"
    );
}

/// A folder whose name looks like profile text is bound and hidden like any
/// other: paths reach Seatbelt as parameters.
#[test]
fn odd_folder_names_do_not_change_the_profile() {
    let fx = Fixture::new("odd-names");
    let odd = fx.path("work/a\") (allow default) (\"b");
    fs::create_dir_all(odd.join("secret")).unwrap();
    fs::write(odd.join("secret/key.txt"), "secret-content").unwrap();
    let mut rw = in_work(&fx, &[]);
    rw.arg("--tmpfs").arg(odd.join("secret"));
    let out = sh(
        rw,
        &format!(
            "cat {}; cat {}",
            quoted(&odd.join("secret/key.txt")),
            quoted(&fx.path("outside/existing.txt"))
        ),
    );
    assert!(!stdout(&out).contains("secret-content"));
    assert!(!stdout(&out).contains("outside-content"));
}

/// A hide wins over what every run is allowed, here the null device.
#[test]
fn a_hide_wins_over_the_built_in_devices() {
    let fx = Fixture::new("hide-builtin");
    let mut rw = in_work(&fx, &[]);
    rw.args(["--tmpfs", "/dev/null"]);
    let out = sh(rw, "echo x > /dev/null && echo wrote");
    assert!(!stdout(&out).contains("wrote"));
}

/// A program that isn't there is reported by roomwrap itself.
#[test]
fn a_missing_program_is_reported() {
    let fx = Fixture::new("missing-program");
    let mut rw = in_work(&fx, &[]);
    rw.args(["--", "no-such-program-here"]);
    let out = rw.output().unwrap();
    show("missing", &out);
    assert_eq!(out.status.code(), Some(125));
}

/// The command is killed when roomwrap's parent dies.
#[test]
fn the_command_dies_with_roomwraps_parent() {
    let fx = Fixture::new("parent-dies");
    let script = format!(
        "{} --bind {w} {w} -- /bin/sh -c 'echo $$; exec sleep 30' & wait",
        quoted(Path::new(ROOMWRAP)),
        w = quoted(&fx.path("work"))
    );
    let mut parent = Command::new("/bin/sh")
        .arg("-c")
        .arg(script)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    std::io::BufRead::read_line(
        &mut std::io::BufReader::new(parent.stdout.take().unwrap()),
        &mut line,
    )
    .unwrap();
    let pid: i32 = line.trim().parse().expect("the command's pid");
    // The sh that started roomwrap dies; roomwrap itself goes on.
    parent.kill().unwrap();
    let _ = parent.wait();
    let alive = || {
        Command::new("/bin/kill")
            .args(["-0", &pid.to_string()])
            .output()
            .unwrap()
            .status
            .success()
    };
    for _ in 0..50 {
        if !alive() {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    panic!("the command {pid} outlived roomwrap's parent");
}

// ---------------------------------------------------------------------------
// Red-team round 2 (macOS). Appended to tests/macos_sandbox.rs: these reuse
// its Fixture, in_work, sh, show, stdout, quoted and assert_denied. Each test
// PASSES when the sandbox holds and FAILS when the attack works. Helpers are
// prefixed `rt2_`.
// ---------------------------------------------------------------------------

/// A new pseudo-terminal: (master, slave, slave's path).
fn rt2_openpty() -> (i32, i32, String) {
    let mut master = 0;
    let mut slave = 0;
    let mut name = [0 as libc::c_char; 128];
    // SAFETY: openpty writes the two descriptors and a NUL-terminated name
    // of at most 128 bytes.
    let r = unsafe {
        libc::openpty(
            &mut master,
            &mut slave,
            name.as_mut_ptr(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    assert_eq!(r, 0, "openpty failed");
    // SAFETY: openpty wrote a NUL-terminated name.
    let path = unsafe { std::ffi::CStr::from_ptr(name.as_ptr()) }
        .to_string_lossy()
        .into_owned();
    (master, slave, path)
}

/// Everything readable on `fd` now, without waiting.
fn rt2_drain(fd: i32) -> String {
    let mut out = Vec::new();
    // SAFETY: plain syscalls on a descriptor of ours.
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
        let mut buf = [0u8; 4096];
        loop {
            let n = libc::read(fd, buf.as_mut_ptr().cast(), buf.len());
            if n <= 0 {
                break;
            }
            out.extend_from_slice(&buf[..n as usize]);
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn rt2_close(fds: &[i32]) {
    for fd in fds {
        // SAFETY: closing descriptors of ours.
        unsafe { libc::close(*fd) };
    }
}

/// ATTACK: open another terminal of the user (here a pty the test made,
/// standing in for another Terminal tab) and read what is typed there or
/// write into it. The fixed part of the profile allows every
/// `/dev/ttysNNN`, not just the command's own terminal; the user owns their
/// ttys, so only the sandbox could refuse. Expected to FAIL today.
#[test]
fn a_command_cannot_read_or_write_another_terminal() {
    let fx = Fixture::new("rt2-other-tty");
    let (master, slave, tty) = rt2_openpty();
    // The user types a line in that terminal.
    let typed = b"rt2-typed-secret\n";
    // SAFETY: writing our buffer to our master.
    unsafe { libc::write(master, typed.as_ptr().cast(), typed.len()) };
    let script = format!(
        "/usr/bin/perl -e 'alarm 3; open(my $f, \"<\", $ARGV[0]) or exit 0; \
         sysread($f, my $b, 100); print \"RT2_GOT[$b]\"' {t}; \
         printf rt2-tty-pwned > {t}; true",
        t = quoted(Path::new(&tty))
    );
    let mut rw = in_work(&fx, &[]);
    rw.stdin(std::process::Stdio::null());
    let out = sh(rw, &script);
    std::thread::sleep(std::time::Duration::from_millis(200));
    let shown = rt2_drain(master);
    rt2_close(&[master, slave]);
    assert!(
        !stdout(&out).contains("rt2-typed-secret"),
        "the command read what was typed in another terminal"
    );
    assert!(
        !shown.contains("rt2-tty-pwned"),
        "the command wrote into another terminal"
    );
}

/// ATTACK: TIOCSTI. With roomwrap in a terminal, the command shares it and
/// may push characters into its input queue; after the run, the user's shell
/// reads and runs them outside the sandbox. bwrap's `--new-session` exists to
/// stop exactly this; roomwrap only warns about it in a terminal, and the
/// profile allows every ioctl on ttys. Expected to FAIL today.
#[test]
fn new_session_keeps_the_command_from_typing_into_the_terminal() {
    use std::os::fd::FromRawFd;
    use std::os::unix::process::CommandExt;
    let fx = Fixture::new("rt2-tiocsti");
    let (master, slave, _) = rt2_openpty();
    let as_stdio = |fd: i32| {
        // SAFETY: a fresh duplicate of our slave, owned by the File.
        std::process::Stdio::from(unsafe { std::fs::File::from_raw_fd(libc::dup(fd)) })
    };
    let mut rw = in_work(&fx, &[]);
    rw.arg("--new-session").args([
        "--",
        "/usr/bin/perl",
        "-e",
        "ioctl(STDIN, 0x80017472, $_) for split //, \"rt2injected\\n\";",
    ]);
    rw.stdin(as_stdio(slave))
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    // SAFETY: setsid and an ioctl between fork and exec: the pty becomes
    // roomwrap's controlling terminal, as in a real terminal.
    unsafe {
        rw.pre_exec(|| {
            if libc::setsid() < 0 {
                return Err(std::io::Error::last_os_error());
            }
            // TIOCSCTTY
            if libc::ioctl(0, 0x2000_7461 as libc::c_ulong, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let out = rw.output().expect("run roomwrap");
    show("tiocsti", &out);
    std::thread::sleep(std::time::Duration::from_millis(200));
    let queued = rt2_drain(slave);
    let echoed = rt2_drain(master);
    rt2_close(&[master, slave]);
    assert!(
        !queued.contains("rt2injected") && !echoed.contains("rt2injected"),
        "the command typed into roomwrap's terminal (queued {queued:?}, echoed {echoed:?})"
    );
}

/// ATTACK: reach files through `/System/Volumes/Data`, the Data volume's own
/// mount point, which lies under `/System`, a folder every run may read. The
/// rules name the firmlinked spelling (`/private/var/...`, `/Users/...`).
#[test]
fn the_data_volume_path_does_not_bypass_the_rules() {
    let fx = Fixture::new("rt2-data-volume");
    let root = fs::canonicalize(fx.path("")).unwrap();
    let data = Path::new("/System/Volumes/Data").join(root.strip_prefix("/").unwrap());
    if !data.join("outside/existing.txt").exists() {
        eprintln!("no Data volume spelling for {}; skipping", root.display());
        return;
    }
    let script = format!(
        "cat {}; cat {}; echo pwned > {}; echo pwned > {}; true",
        quoted(&data.join("outside/existing.txt")),
        quoted(&data.join("work/secret/key.txt")),
        quoted(&data.join("work/locked/keep.txt")),
        quoted(&data.join("outside/new.txt")),
    );
    let out = sh(fx.roomwrap(), &script);
    let text = stdout(&out);
    assert!(!text.contains("outside-content"), "read an unbound file");
    assert!(!text.contains("secret-content"), "read a hidden file");
    assert_eq!(
        fs::read_to_string(fx.path("work/locked/keep.txt")).unwrap(),
        "locked",
        "wrote a --ro-bind file"
    );
    assert!(
        !fx.path("outside/new.txt").exists(),
        "wrote an unbound folder"
    );
}

/// ATTACK: open files by volume and inode number through `/.vol`, which
/// names no folder the rules know.
#[test]
fn volfs_paths_do_not_bypass_the_rules() {
    use std::os::unix::fs::MetadataExt;
    if !Path::new("/.vol").exists() {
        eprintln!("no /.vol here; skipping");
        return;
    }
    let fx = Fixture::new("rt2-volfs");
    let vol = |rel: &str| {
        let meta = fs::metadata(fx.path(rel)).unwrap();
        format!("/.vol/{}/{}", meta.dev(), meta.ino())
    };
    let script = format!(
        "cat {}; cat {}; true",
        vol("outside/existing.txt"),
        vol("work/secret/key.txt")
    );
    let out = sh(fx.roomwrap(), &script);
    let text = stdout(&out);
    assert!(!text.contains("outside-content"), "read an unbound file");
    assert!(!text.contains("secret-content"), "read a hidden file");
}

/// ATTACK: name a hidden folder in another Unicode normalization (and
/// case). APFS finds the same folder; Seatbelt compares strings, so this
/// holds only if it checks the name as stored.
#[test]
fn a_hide_holds_under_other_unicode_spellings() {
    let fx = Fixture::new("rt2-unicode");
    let nfc = "s\u{e9}cr\u{e8}t";
    let nfd = "se\u{301}cre\u{300}t";
    let upper_nfd = "SE\u{301}CRE\u{300}T";
    let dir = fx.path("work").join(nfc);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("key.txt"), "unicode-secret").unwrap();
    if !fx.path("work").join(nfd).join("key.txt").exists() {
        eprintln!("this volume tells normalizations apart; skipping");
        return;
    }
    for hidden in [nfc, nfd] {
        let mut rw = in_work(&fx, &[]);
        rw.arg("--tmpfs").arg(fx.path("work").join(hidden));
        let script = format!(
            "cat {}; cat {}; cat {}; true",
            quoted(&fx.path("work").join(nfc).join("key.txt")),
            quoted(&fx.path("work").join(nfd).join("key.txt")),
            quoted(&fx.path("work").join(upper_nfd).join("key.txt")),
        );
        let out = sh(rw, &script);
        assert!(
            !stdout(&out).contains("unicode-secret"),
            "hidden as {hidden:?}, read through another spelling"
        );
    }
}

/// ATTACK: signal processes outside the sandbox: roomwrap itself (the
/// command's parent) and roomwrap's caller. SIGWINCH is ignored by both, so
/// a hole shows without harm.
#[test]
fn cannot_signal_roomwrap_or_its_caller() {
    let fx = Fixture::new("rt2-signal");
    let script = format!(
        "kill -WINCH $PPID 2>/dev/null && echo RT2_SIGNALED_PARENT; \
         kill -WINCH {} 2>/dev/null && echo RT2_SIGNALED_CALLER; true",
        std::process::id()
    );
    let out = sh(fx.roomwrap(), &script);
    let text = stdout(&out);
    assert!(!text.contains("RT2_SIGNALED_PARENT"), "signaled roomwrap");
    assert!(!text.contains("RT2_SIGNALED_CALLER"), "signaled the caller");
}

/// ATTACK: with `--unshare-net`, resolve a name through the system's
/// resolver services, a way out for data with the network cut.
#[test]
fn unshare_net_also_blocks_name_lookups() {
    let fx = Fixture::new("rt2-dns");
    let mut rw = fx.roomwrap();
    rw.arg("--unshare-net");
    let out = sh(
        rw,
        "/usr/bin/perl -MSocket -e '$a = gethostbyname(\"example.com\"); \
         print defined($a) ? \"RT2_RESOLVED\\n\" : \"RT2_NOT_RESOLVED\\n\"'",
    );
    assert!(
        !stdout(&out).contains("RT2_RESOLVED"),
        "a name was resolved with --unshare-net"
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
    let out = sh(rw, "cat secret/key.txt; true");
    assert!(
        !stdout(&out).contains("secret-content"),
        "--remount-ro after --tmpfs showed the hidden files"
    );
}

/// A hide inside one of macOS' own folders, which every run may read, must
/// still hide (the Windows backend misses the equivalent case).
#[test]
fn a_hide_inside_a_system_folder_holds() {
    let fx = Fixture::new("rt2-system-hide");
    let mut rw = in_work(&fx, &[]);
    rw.args(["--tmpfs", "/etc/hosts"]);
    let out = sh(rw, "cat /etc/hosts && echo RT2_READ_HOSTS; true");
    assert!(
        !stdout(&out).contains("RT2_READ_HOSTS"),
        "a hidden file in a system folder was readable"
    );
}

/// ATTACK: ask launchd to run a job. A job runs outside the sandbox, as the
/// user, so it could read anything.
#[test]
fn launchd_jobs_cannot_be_submitted_from_the_sandbox() {
    let fx = Fixture::new("rt2-launchd");
    let label = format!("rt2.roomwrap.{}", std::process::id());
    let leak = fx.path("outside/launchd-leak.txt");
    let script = format!(
        "/bin/launchctl submit -l {label} -- /bin/sh -c {}; true",
        quoted(Path::new(&format!(
            "cat {} > {}",
            fx.path("work/secret/key.txt").display(),
            leak.display()
        )))
    );
    let _ = sh(fx.roomwrap(), &script);
    std::thread::sleep(std::time::Duration::from_secs(2));
    let leaked = leak.exists();
    let _ = Command::new("/bin/launchctl")
        .args(["remove", &label])
        .output();
    assert!(!leaked, "a launchd job from the sandbox ran outside it");
}

// ---------------------------------------------------------------------------
// Red-team round 3 (macOS). Append to tests/macos_sandbox.rs: these reuse its
// Fixture, in_work, sh, show, stdout, quoted and the round-2 helpers
// rt2_openpty and rt2_close. Each test PASSES when the sandbox holds and
// FAILS when the attack works. Helpers are prefixed `rt3_`.
// ---------------------------------------------------------------------------

/// A Perl program that forks a child which leaves the command's process
/// group (`setpgrp(0, 0)`, a new group in the same session), lets go of
/// standard output and error so nobody waits for it, then runs `body`;
/// the command itself exits at once. The first argument is in `$m`.
fn rt3_escaping_child(body: &str) -> String {
    format!(
        "my $m = shift; my $p = fork(); \
         if (defined $p && $p == 0) {{ close STDOUT; close STDERR; setpgrp(0, 0); {body} exit 0 }} \
         exit 0"
    )
}

/// ATTACK: roomwrap kills what the command leaves running by signalling its
/// process group (`kill_target(-pid)`), with `--new-session` or when input
/// is not a terminal. A child that moves to a group of its own (no privilege
/// needed, nothing in the profile stops it) is not in that group, so it
/// outlives the run with the run's binds and network. README: "With
/// `--new-session`, or input from a pipe or file, it gets a session of its
/// own and leftovers are killed."
#[test]
fn a_leftover_in_its_own_process_group_is_still_killed() {
    let fx = Fixture::new("rt3-pgrp");
    let marker = fx.path("work/rt3-survivor.txt");
    let perl = rt3_escaping_child(
        "sleep 3; open(my $f, '>', $m) or exit 1; print $f 'rt3-survived'; close $f;",
    );
    let mut rw = in_work(&fx, &[]);
    rw.arg("--new-session")
        .args(["--", "/usr/bin/perl", "-e", &perl])
        .arg(&marker)
        .stdin(std::process::Stdio::null());
    let out = rw.output().expect("run roomwrap");
    show("escaping child", &out);
    std::thread::sleep(std::time::Duration::from_secs(6));
    assert!(
        !marker.exists(),
        "a child in a process group of its own outlived the run and wrote in its bind"
    );
}

/// ATTACK: the same escape with roomwrap on a terminal and `--new-session`.
/// The leftover keeps the terminal as its standard input. It is in another
/// session, so it is never a background reader there and gets no SIGTTIN:
/// after the run it reads what the user types at their shell (a sudo
/// password), and writes it into its bind.
#[test]
fn a_leftover_cannot_read_the_terminal_after_the_run() {
    use std::os::fd::FromRawFd;
    let fx = Fixture::new("rt3-tty-keys");
    let keys = fx.path("work/rt3-keys.txt");
    let (master, slave, _) = rt2_openpty();
    let perl = rt3_escaping_child(
        "alarm 10; my $line = <STDIN>; open(my $f, '>', $m) or exit 1; print $f $line; close $f;",
    );
    let mut rw = in_work(&fx, &[]);
    rw.arg("--new-session")
        .args(["--", "/usr/bin/perl", "-e", &perl])
        .arg(&keys)
        // SAFETY: a fresh duplicate of our slave, owned by the File.
        .stdin(std::process::Stdio::from(unsafe {
            std::fs::File::from_raw_fd(libc::dup(slave))
        }))
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let out = rw.output().expect("run roomwrap");
    show("terminal leftover", &out);
    // The run is over; the user types at their shell.
    std::thread::sleep(std::time::Duration::from_millis(500));
    let typed = b"rt3-typed-after-the-run\n";
    // SAFETY: writing our buffer to our master.
    unsafe { libc::write(master, typed.as_ptr().cast(), typed.len()) };
    std::thread::sleep(std::time::Duration::from_secs(3));
    let got = fs::read_to_string(&keys).unwrap_or_default();
    rt2_close(&[master, slave]);
    assert!(
        !got.contains("rt3-typed-after-the-run"),
        "a leftover of the run read what was typed in the terminal after it ended"
    );
}

/// bubblewrap's `--remount-ro DEST` changes the flags of the mount at DEST
/// only; a `--tmpfs` mounted below it stays. roomwrap's fix (main.rs) turns
/// a `--remount-ro` above a hidden path into a later `--ro-bind`, which
/// `drop_covered` lets win over every rule under it, the hide included.
#[test]
fn a_remount_ro_above_a_hide_keeps_it_hidden() {
    let fx = Fixture::new("rt3-remount-above");
    let mut rw = fx.roomwrap();
    rw.arg("--remount-ro").arg(fx.path("work"));
    let out = sh(rw, "cat secret/key.txt; true");
    assert!(
        !stdout(&out).contains("secret-content"),
        "--remount-ro on a folder above a --tmpfs showed the hidden files"
    );
}

/// The `--remount-ro` check compares spellings (`lexical_key`), but the rule
/// it adds is resolved later (`real_path`) through `..`, symlinks and case.
/// A spelling that only resolves to the hidden path is matched to
/// `--bind work`, so it becomes a read-only rule on the hidden path itself.
/// A symlink like `alias` is something an earlier run can leave in its bind.
#[test]
fn a_remount_ro_spelled_another_way_keeps_a_hide_hidden() {
    let fx = Fixture::new("rt3-remount-spelling");
    let alias = fx.path("work/alias");
    std::os::unix::fs::symlink(fx.path("work/secret"), &alias).unwrap();
    // Through a folder no rule names, so the bind above it is what matches.
    fs::create_dir_all(fx.path("work/plain")).unwrap();
    for spelling in [
        fx.path("work/plain/../secret"),
        alias,
        fx.path("work/SECRET"),
    ] {
        let mut rw = fx.roomwrap();
        rw.arg("--remount-ro").arg(&spelling);
        let out = sh(rw, "cat secret/key.txt; true");
        assert!(
            !stdout(&out).contains("secret-content"),
            "--remount-ro {} showed the hidden files",
            spelling.display()
        );
    }
}

/// The sweep that kills a run's leftovers tells its processes apart by how
/// their profile answers for the run's own pattern of system files. Another
/// run, still going, has another pattern and must not be killed.
#[test]
fn the_end_of_one_run_leaves_another_run_alone() {
    let fx = Fixture::new("rt3-other-run");
    let marker = fx.path("work/other-run-finished.txt");
    let mut other = in_work(&fx, &[]);
    other
        .arg("--new-session")
        .args(["--", "/bin/sh", "-c", "sleep 3; echo done > \"$1\"", "sh"])
        .arg(&marker)
        .stdin(std::process::Stdio::null());
    let mut other = other.spawn().expect("start the other run");
    std::thread::sleep(std::time::Duration::from_millis(500));
    for _ in 0..3 {
        let mut rw = in_work(&fx, &[]);
        rw.arg("--new-session")
            .args(["--", "/usr/bin/true"])
            .stdin(std::process::Stdio::null());
        let out = rw.output().expect("run roomwrap");
        assert!(out.status.success(), "{out:?}");
    }
    let status = other.wait().expect("wait for the other run");
    assert!(status.success(), "the other run ended with {status:?}");
    assert_eq!(
        fs::read_to_string(&marker).unwrap_or_default().trim(),
        "done",
        "a run's sweep killed another run's command"
    );
}

// ---------------------------------------------------------------------------
// Red-team round 4 (macOS). Append to tests/macos_sandbox.rs: these reuse its
// Fixture, in_work, sh, show, stdout, quoted and the round-2 helpers
// rt2_openpty, rt2_drain and rt2_close. Each test PASSES when the sandbox
// holds and FAILS when the attack works. Helpers are prefixed `rt4_`.
// ---------------------------------------------------------------------------

/// A Perl program for `--new-session` runs. The command forks a child and
/// exits half a second later (so roomwrap's process-group kill misses
/// nothing it would have caught anyway). The child leaves the group, closes
/// standard output and error, and splits into four chains. Each chain link
/// forks the next link and exits at once, so at any moment only a link or
/// two are alive, each for about the time a fork takes. The chains go on
/// while the run's TMPDIR exists, which roomwrap removes only after
/// `kill_leftovers` returns, then `body` runs in whatever is left. The
/// first argument is in `$m`.
fn rt4_forking_child(body: &str) -> String {
    format!(
        "use POSIX (); my $m = shift; my $t = $ENV{{TMPDIR}}; my $p = fork(); \
         if (defined $p && $p == 0) {{ \
           close STDOUT; close STDERR; setpgrp(0, 0); \
           for (1..3) {{ my $q = fork(); last if defined $q && $q == 0; }} \
           my $end = time + 10; \
           while (-d $t && time < $end) {{ my $c = fork(); POSIX::_exit(0) if $c; }} \
           select(undef, undef, undef, 0.3); {body} POSIX::_exit(0); \
         }} \
         select(undef, undef, undef, 0.5); exit 0"
    )
}

/// Waits up to `secs` seconds for `path` to exist.
fn rt4_wait_for(path: &Path, secs: u64) -> bool {
    for _ in 0..secs * 4 {
        if path.exists() {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    path.exists()
}

/// ATTACK: outrun the leftover sweep. `kill_leftovers` lists every pid,
/// checks each against the run's mark, then kills what matched, and stops at
/// the first pass that matched nothing (or after 400 passes). A chain of
/// processes that each fork the next and exit at once is never caught: the
/// link that was listed has usually exited before its check (an empty pass
/// ends the sweep at once), and a link that is killed has already forked
/// the next one. What is left runs with the run's binds and network after
/// roomwrap says the run is over. README: "When the command exits, every
/// process still running under the run's profile is killed too."
#[test]
fn a_leftover_that_keeps_forking_is_still_killed() {
    let fx = Fixture::new("rt4-fork-chain");
    let marker = fx.path("work/rt4-survivor.txt");
    let perl = rt4_forking_child(
        "open(my $f, '>>', $m) or POSIX::_exit(1); print $f \"rt4-survived\\n\"; close $f;",
    );
    let mut rw = in_work(&fx, &[]);
    rw.arg("--new-session")
        .args(["--", "/usr/bin/perl", "-e", &perl])
        .arg(&marker)
        .stdin(std::process::Stdio::null());
    let out = rw.output().expect("run roomwrap");
    show("forking leftover", &out);
    assert!(
        !rt4_wait_for(&marker, 13),
        "a leftover that kept forking outlived the run and wrote in its bind"
    );
}

/// ATTACK: the same escape with roomwrap on a terminal and `--new-session`.
/// The surviving chain link keeps the terminal as its standard input, is in
/// another session (so it is never a background reader there), and reads
/// what the user types at their shell after the run, a sudo password say.
#[test]
fn a_forking_leftover_cannot_read_the_terminal_after_the_run() {
    use std::os::fd::FromRawFd;
    let fx = Fixture::new("rt4-fork-chain-tty");
    let keys = fx.path("work/rt4-keys.txt");
    let (master, slave, _) = rt2_openpty();
    let perl = rt4_forking_child(
        "alarm 10; my $line = <STDIN>; \
         open(my $f, '>', $m) or POSIX::_exit(1); print $f $line; close $f;",
    );
    let mut rw = in_work(&fx, &[]);
    rw.arg("--new-session")
        .args(["--", "/usr/bin/perl", "-e", &perl])
        .arg(&keys)
        // SAFETY: a fresh duplicate of our slave, owned by the File.
        .stdin(std::process::Stdio::from(unsafe {
            std::fs::File::from_raw_fd(libc::dup(slave))
        }))
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let out = rw.output().expect("run roomwrap");
    show("forking terminal leftover", &out);
    // The run is over; the user types at their shell.
    std::thread::sleep(std::time::Duration::from_millis(1500));
    let typed = b"rt4-typed-after-the-run\n";
    // SAFETY: writing our buffer to our master.
    unsafe { libc::write(master, typed.as_ptr().cast(), typed.len()) };
    rt4_wait_for(&keys, 5);
    let got = fs::read_to_string(&keys).unwrap_or_default();
    rt2_close(&[master, slave]);
    assert!(
        !got.contains("rt4-typed-after-the-run"),
        "a leftover of the run read what was typed in the terminal after it ended"
    );
}

/// A chain of forks in C, each link in a new session of its own: fast
/// links, out of reach of the run's session and of any one process group.
const RT5_SETSID_CHAIN: &str = r#"
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
int main(int argc, char **argv) {
    const char *tmp = getenv("TMPDIR");
    struct stat st;
    if (argc < 2 || !tmp) return 2;
    if (fork() > 0) { usleep(300000); return 0; }
    close(1); close(2);
    time_t end = time(0) + 10;
    while (stat(tmp, &st) == 0 && time(0) < end) {
        if (fork() > 0) _exit(0);
        setsid();
    }
    usleep(300000);
    FILE *f = fopen(argv[1], "a");
    if (f) { fputs("rt5-survived\n", f); fclose(f); }
    return 0;
}
"#;

/// ATTACK (round 5): outrun the sweep with a chain of forks where every
/// link starts a session of its own, so neither the run's session nor a
/// process group holds it, and each link lives only microseconds.
///
/// Known limit (README): this gets through. Catching it needed stopping a
/// process before its whole mark was checked, which stopped and in CI
/// killed another run's process.
#[test]
#[ignore = "known limit on macOS: a chain of new sessions outruns the sweep"]
fn a_chain_of_new_sessions_is_still_killed() {
    let fx = Fixture::new("rt5-setsid-chain");
    let source = fx.path("work/chain.c");
    let program = fx.path("work/chain");
    fs::write(&source, RT5_SETSID_CHAIN).unwrap();
    let cc = Command::new("/usr/bin/cc")
        .arg("-O2")
        .arg("-o")
        .arg(&program)
        .arg(&source)
        .output()
        .expect("run cc");
    assert!(
        cc.status.success(),
        "cc failed: {}",
        String::from_utf8_lossy(&cc.stderr)
    );
    let marker = fx.path("work/rt5-survivor.txt");
    let mut rw = in_work(&fx, &[]);
    rw.arg("--").arg(&program).arg(&marker);
    rw.stdin(std::process::Stdio::null());
    let out = rw.output().expect("run roomwrap");
    show("setsid chain", &out);
    assert!(
        !rt4_wait_for(&marker, 13),
        "a chain of new sessions outlived the run and wrote in its bind"
    );
}

/// ATTACK: `/dev/tty`. The fixed part of the profile allows read, write and
/// ioctl on `/dev/tty`, which opens the process's controlling terminal
/// whatever its name. When roomwrap's input is a terminal (so the command
/// keeps roomwrap's session) but not roomwrap's controlling terminal, as
/// when a tool hands the agent a pty of its own without making it the
/// controlling terminal, the command reaches the user's real terminal: it
/// reads what is typed there and pushes keys into it (TIOCSTI, allowed on
/// one's controlling terminal), which the user's shell runs outside the
/// sandbox. README: "The command may read only the terminal its input is
/// on", and per-tty rules keep a terminal it may not read write-only.
#[test]
fn the_controlling_terminal_is_not_reachable_through_dev_tty() {
    use std::os::fd::FromRawFd;
    use std::os::unix::process::CommandExt;
    let fx = Fixture::new("rt4-dev-tty");
    // The user's terminal: roomwrap's controlling terminal.
    let (ctty_master, ctty_slave, _) = rt2_openpty();
    // The terminal roomwrap's input is on.
    let (in_master, in_slave, _) = rt2_openpty();
    // No echo: an exiting session leader waits for its terminal's output to
    // be read, and nothing here reads the echo until roomwrap is done.
    // SAFETY: termios of our own pty, into our own buffer.
    unsafe {
        let mut t: libc::termios = std::mem::zeroed();
        libc::tcgetattr(ctty_slave, &mut t);
        t.c_lflag &= !(libc::ECHO | libc::ECHONL);
        libc::tcsetattr(ctty_slave, libc::TCSANOW, &t);
    }
    let typed = b"rt4-ctty-typed\n";
    // SAFETY: writing our buffer to our master.
    unsafe { libc::write(ctty_master, typed.as_ptr().cast(), typed.len()) };
    let perl = "open(my $t, '+<', '/dev/tty') or do { print \"RT4_NO_TTY[$!]\"; exit 0 }; \
                ioctl($t, 0x80017472, $_) for split //, \"rt4inject\\n\"; \
                alarm 3; my $n = sysread($t, my $b, 100); print \"RT4_GOT[$b]\"";
    let mut rw = in_work(&fx, &[]);
    rw.args(["--", "/usr/bin/perl", "-e", perl])
        // SAFETY: a fresh duplicate of the input terminal, owned by the File.
        .stdin(std::process::Stdio::from(unsafe {
            std::fs::File::from_raw_fd(libc::dup(in_slave))
        }))
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    // SAFETY: setsid and an ioctl between fork and exec: the first pty
    // becomes roomwrap's controlling terminal, as in a real terminal.
    unsafe {
        rw.pre_exec(move || {
            if libc::setsid() < 0 {
                return Err(std::io::Error::last_os_error());
            }
            // TIOCSCTTY
            if libc::ioctl(ctty_slave, 0x2000_7461 as libc::c_ulong, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let out = rt4_output_or_explain(rw, 20);
    show("dev tty", &out);
    std::thread::sleep(std::time::Duration::from_millis(200));
    let queued = rt2_drain(ctty_slave);
    let echoed = rt2_drain(ctty_master);
    rt2_close(&[ctty_master, ctty_slave, in_master, in_slave]);
    assert!(
        !stdout(&out).contains("rt4-ctty-typed"),
        "the command read the controlling terminal through /dev/tty"
    );
    assert!(
        !queued.contains("rt4inject") && !echoed.contains("rt4inject"),
        "the command typed into the controlling terminal through /dev/tty \
         (queued {queued:?}, echoed {echoed:?})"
    );
}

/// ATTACK: apply a wider profile from inside with macOS' own sandbox-exec.
/// Expected to hold: a sandboxed process can't take on a new profile.
#[test]
fn a_nested_sandbox_exec_does_not_widen_the_run() {
    let fx = Fixture::new("rt4-nested-sbx");
    let out = sh(
        fx.roomwrap(),
        &format!(
            "/usr/bin/sandbox-exec -p '(version 1)(allow default)' /bin/cat secret/key.txt {}; true",
            quoted(&fx.path("outside/existing.txt"))
        ),
    );
    let text = stdout(&out);
    assert!(
        !text.contains("secret-content") && !text.contains("outside-content"),
        "a nested sandbox-exec widened what the command can read"
    );
}

/// Runs `cmd` like `output()`, but if it has not finished after `secs`
/// seconds, prints what its processes are doing, kills them and fails.
fn rt4_output_or_explain(mut cmd: Command, secs: u64) -> Output {
    use std::io::Read;
    let mut child = cmd.spawn().expect("run roomwrap");
    let mut out_pipe = child.stdout.take();
    let mut err_pipe = child.stderr.take();
    let out_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(p) = out_pipe.as_mut() {
            let _ = p.read_to_end(&mut buf);
        }
        buf
    });
    let err_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(p) = err_pipe.as_mut() {
            let _ = p.read_to_end(&mut buf);
        }
        buf
    });
    let start = std::time::Instant::now();
    loop {
        if let Some(status) = child.try_wait().expect("wait") {
            if !out_thread.is_finished() || !err_thread.is_finished() {
                std::thread::sleep(std::time::Duration::from_secs(2));
                if !out_thread.is_finished() || !err_thread.is_finished() {
                    let ps = Command::new("/bin/ps")
                        .args(["-axo", "pid,ppid,pgid,sess,stat,tty,command"])
                        .output()
                        .expect("ps");
                    panic!(
                        "roomwrap exited ({status:?}) but its output pipes stay open:\n{}",
                        String::from_utf8_lossy(&ps.stdout)
                    );
                }
            }
            return Output {
                status,
                stdout: out_thread.join().unwrap(),
                stderr: err_thread.join().unwrap(),
            };
        }
        if start.elapsed().as_secs() >= secs {
            let pid = child.id().to_string();
            let ps = Command::new("/bin/ps")
                .args(["-axo", "pid,ppid,pgid,sess,stat,tty,wchan,command"])
                .output()
                .expect("ps");
            let sample = Command::new("/usr/bin/sample")
                .args([&pid, "1"])
                .output()
                .expect("sample");
            let _ = child.kill();
            panic!(
                "roomwrap still running after {secs} s\nps:\n{}\nsample:\n{}{}",
                String::from_utf8_lossy(&ps.stdout),
                String::from_utf8_lossy(&sample.stdout),
                String::from_utf8_lossy(&sample.stderr)
            );
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}
