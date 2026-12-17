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
