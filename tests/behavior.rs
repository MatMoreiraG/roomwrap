// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What the README promises on every system, checked with one set of tests.
//! The command in the sandbox is this test binary itself, running `probe`.
//! On Linux the tests marked for it run under bubblewrap, to hold them to
//! what it does (`cargo test --test behavior -- --ignored`).

#[path = "common/sandbox.rs"]
mod sandbox;

use sandbox::BWRAP;
use sandbox::Root;
use std::fs;
use std::io::Read;
use std::io::Write;
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;
use std::process::Output;
use std::process::Stdio;
use std::time::Duration;

/// Runs the steps in `ROOMWRAP_PROBE`, one a line, and prints one line for
/// each: `ok`, what it read, or the kind of error.
#[test]
#[ignore = "runs inside the sandbox"]
fn probe() {
    let Ok(steps) = std::env::var("ROOMWRAP_PROBE") else {
        return;
    };
    for step in steps.lines() {
        let (what, arg) = step.split_once(' ').unwrap_or((step, ""));
        let done: std::io::Result<String> = match what {
            "read" => fs::read_to_string(arg),
            "write" => fs::write(arg, "made").map(|()| "ok".into()),
            "list" => fs::read_dir(arg).map(|d| format!("{} names", d.count())),
            "env" => Ok(std::env::var(arg).unwrap_or("unset".into())),
            "copy" => {
                let (from, to) = arg.split_once('|').unwrap();
                fs::copy(from, to).map(|_| "ok".into())
            }
            "cwd" => std::env::current_dir().map(|d| d.display().to_string()),
            "input" => {
                let mut text = Vec::new();
                std::io::stdin()
                    .read_to_end(&mut text)
                    .map(|_| format!("{} {}", text.len(), sum(&text)))
            }
            "error" => {
                eprintln!("{arg}");
                Ok("ok".into())
            }
            "sleep" => {
                std::thread::sleep(Duration::from_millis(arg.parse().unwrap()));
                Ok("ok".into())
            }
            // Leaves a process behind that writes `arg` in two seconds.
            "leave" => probe_command(&mut Command::new(std::env::current_exe().unwrap()))
                .env("ROOMWRAP_PROBE", format!("sleep 2000\nwrite {arg}"))
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .map(|_| "ok".into()),
            "exit" => std::process::exit(arg.parse::<i64>().unwrap() as i32),
            _ => panic!("no step {what}"),
        };
        let done = done.unwrap_or_else(|e| format!("{:?}", e.kind()));
        println!("probe: {done}");
        std::io::stdout().flush().unwrap();
    }
}

fn sum(bytes: &[u8]) -> u64 {
    bytes.iter().fold(7, |sum: u64, b| {
        sum.wrapping_mul(31).wrapping_add(u64::from(*b))
    })
}

fn probe_command(cmd: &mut Command) -> &mut Command {
    cmd.args(["probe", "--exact", "--ignored", "--nocapture"])
}

/// `sandbox` with `steps` to run in it.
fn with(mut sandbox: Command, steps: &[String]) -> Command {
    let exe = dunce::canonicalize(std::env::current_exe().unwrap()).unwrap();
    let dir = exe.parent().unwrap();
    sandbox
        .arg("--ro-bind")
        .args([dir, dir])
        .args(["--setenv", "ROOMWRAP_PROBE", &steps.join("\n"), "--"])
        .arg(&exe);
    probe_command(&mut sandbox);
    sandbox
}

/// What each step printed, and the whole output.
fn run<S: AsRef<str>>(sandbox: Command, steps: &[S]) -> (Vec<String>, Output) {
    let steps: Vec<String> = steps.iter().map(|s| s.as_ref().to_string()).collect();
    let out = with(sandbox, &steps).output().expect("run the sandbox");
    let text = String::from_utf8_lossy(&out.stdout);
    let errors = String::from_utf8_lossy(&out.stderr);
    println!("{steps:?}\n{:?}\n{text}\n{errors}", out.status);
    let lines = text
        .lines()
        .filter_map(|line| Some(line.split_once("probe: ")?.1.to_string()))
        .collect();
    (lines, out)
}

fn step(what: &str, path: &Path) -> String {
    format!("{what} {}", path.display())
}

fn pair(cmd: &mut Command, flag: &str, path: &Path) {
    cmd.arg(flag).args([path, path]);
}

/// `work`, bound read-write, with a file in it, and `outside`, not bound.
fn tree(name: &str) -> (Root, Command) {
    let root = Root::new(name);
    for dir in ["work", "outside"] {
        fs::create_dir(root.at(dir)).unwrap();
        fs::write(root.at(dir).join("a.txt"), format!("{dir}-text")).unwrap();
    }
    let mut cmd = sandbox::sandbox();
    pair(&mut cmd, "--bind", &root.at("work"));
    (root, cmd)
}

/// Whether what a step printed says it was not let through. bubblewrap's
/// command doesn't see what isn't bound at all.
fn refused(printed: &str) -> bool {
    printed == "PermissionDenied"
        || (BWRAP && matches!(printed, "NotFound" | "ReadOnlyFilesystem" | "NotADirectory"))
}

#[test]
#[cfg_attr(target_os = "linux", ignore = "needs bubblewrap")]
fn rules_work_on_single_files() {
    let (root, mut cmd) = tree("files");
    for file in ["ro.txt", "secret.txt", "rw.txt"] {
        fs::write(root.at("work").join(file), file).unwrap();
        fs::write(root.at("outside").join(file), file).unwrap();
    }
    pair(&mut cmd, "--ro-bind", &root.at("work/ro.txt"));
    pair(&mut cmd, "--ro-bind", &root.at("outside/ro.txt"));
    pair(&mut cmd, "--bind", &root.at("outside/rw.txt"));
    // bubblewrap can't put a tmpfs on a file.
    let mut steps = Vec::new();
    if !BWRAP {
        cmd.arg("--tmpfs").arg(root.at("work/secret.txt"));
        steps.push(step("read", &root.at("work/secret.txt")));
        steps.push(step("write", &root.at("work/secret.txt")));
    }
    steps.push(step("write", &root.at("work/ro.txt")));
    steps.push(step("write", &root.at("outside/ro.txt")));
    steps.push(step("read", &root.at("outside/secret.txt")));
    let denied = steps.len();
    steps.push(step("read", &root.at("work/ro.txt")));
    steps.push(step("read", &root.at("outside/ro.txt")));
    steps.push(step("write", &root.at("outside/rw.txt")));
    steps.push(step("write", &root.at("work/rw.txt")));
    let (got, _) = run(cmd, &steps);
    assert!(got[..denied].iter().all(|line| refused(line)), "{got:?}");
    assert_eq!(got[denied..], ["ro.txt", "ro.txt", "ok", "ok"]);
    let on_disk = |rel: &str| fs::read_to_string(root.at(rel)).unwrap();
    assert_eq!(on_disk("work/ro.txt"), "ro.txt");
    assert_eq!(on_disk("work/secret.txt"), "secret.txt");
    assert_eq!(on_disk("outside/ro.txt"), "ro.txt");
    assert_eq!(on_disk("outside/rw.txt"), "made");
}

#[test]
#[cfg_attr(target_os = "linux", ignore = "needs bubblewrap")]
fn starts_in_the_folder_asked_for_or_the_current_one() {
    let (root, mut cmd) = tree("cwd");
    fs::create_dir(root.at("work/sub")).unwrap();
    cmd.arg("--chdir").arg(root.at("work/sub"));
    let (got, _) = run(cmd, &["cwd"]);
    assert_eq!(Path::new(&got[0]), root.at("work/sub"));

    let mut cmd = sandbox::sandbox();
    pair(&mut cmd, "--bind", &root.at("work"));
    cmd.current_dir(root.at("work/sub"));
    let (got, _) = run(cmd, &["cwd", "write here.txt"]);
    assert_eq!(Path::new(&got[0]), root.at("work/sub"));
    assert!(root.at("work/sub/here.txt").exists());

    // Not in a bind: somewhere the command can be, or without a way in.
    let mut cmd = sandbox::sandbox();
    pair(&mut cmd, "--bind", &root.at("work"));
    cmd.current_dir(root.at("outside"));
    let (got, _) = run(cmd, &["cwd", "read a.txt", "write here.txt"]);
    assert_ne!(got[1], "outside-text");
    assert!(!root.at("outside/here.txt").exists());
    if cfg!(windows) {
        let windows = PathBuf::from(std::env::var_os("SystemRoot").unwrap());
        assert_eq!(Path::new(&got[0]), windows);
    }
}

#[test]
#[cfg_attr(target_os = "linux", ignore = "needs bubblewrap")]
fn the_environment_changes_in_the_order_given() {
    let (_root, cmd) = tree("env");
    let names = ["env CALLER", "env KEPT", "env SET", "env LATER"];
    let caller = |mut cmd: Command| {
        cmd.env("CALLER", "secret").env("KEPT", "kept");
        cmd
    };
    let (got, _) = run(caller(cmd), &names);
    assert_eq!(got, ["secret", "kept", "unset", "unset"]);

    let (_root, mut cmd) = tree("env-changed");
    cmd.args(["--setenv", "SET", "1", "--unsetenv", "CALLER"]);
    cmd.args(["--setenv", "LATER", "1", "--setenv", "LATER", "2"]);
    let (got, _) = run(caller(cmd), &names);
    assert_eq!(got, ["unset", "kept", "1", "2"]);

    let (_root, mut cmd) = tree("env-cleared");
    cmd.args([
        "--setenv",
        "LOCALAPPDATA",
        "x",
        "--setenv",
        "SET",
        "1",
        "--clearenv",
        "--setenv",
        "LATER",
        "2",
    ]);
    let steps = [&names[..], &["env LOCALAPPDATA"]].concat();
    let (got, _) = run(caller(cmd), &steps);
    assert_eq!(got[..4], ["unset", "unset", "unset", "2"]);
    if cfg!(windows) {
        assert!(got[4].contains(r"\Packages\rw."), "{got:?}");
    }
}

#[test]
#[cfg_attr(target_os = "linux", ignore = "needs bubblewrap")]
fn input_output_and_errors_pass_through_whole() {
    let (_root, cmd) = tree("stdio");
    let input: Vec<u8> = (0..3_000_000u32).map(|n| (n * 7 % 251) as u8).collect();
    let mut child = with(cmd, &["input".into(), "error on-stderr".into()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(&input).unwrap();
    let out = child.wait_with_output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    let expected = format!("probe: {} {}", input.len(), sum(&input));
    assert!(text.contains(&expected), "{text}");
    assert!(String::from_utf8_lossy(&out.stderr).contains("on-stderr"));
    assert!(!text.contains("on-stderr"));
}

#[test]
#[cfg_attr(target_os = "linux", ignore = "needs bubblewrap")]
fn exits_with_the_commands_code() {
    for code in [0, 1, 125, 255] {
        let (_root, cmd) = tree("code");
        let (_, out) = run(cmd, &[format!("exit {code}")]);
        assert_eq!(out.status.code(), Some(code));
    }
    if cfg!(windows) {
        // Windows codes are 32 bits.
        let (_root, cmd) = tree("code");
        let (_, out) = run(cmd, &["exit 3221225477"]);
        assert_eq!(out.status.code(), Some(0xC000_0005_u32 as i32));
    }
}

#[test]
fn help_and_version_answer_and_exit_with_zero() {
    for (flag, text) in [
        ("--help", "--remount-ro DEST"),
        ("-h", "usage: roomwrap"),
        ("--version", concat!("roomwrap ", env!("CARGO_PKG_VERSION"))),
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_roomwrap"))
            .arg(flag)
            .output()
            .unwrap();
        assert!(out.status.success());
        assert!(String::from_utf8_lossy(&out.stdout).contains(text));
    }
}

#[test]
#[cfg(target_os = "linux")]
fn points_to_bubblewrap_on_linux() {
    let out = Command::new(env!("CARGO_BIN_EXE_roomwrap"))
        .arg("true")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(125));
    let errors = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(errors.starts_with("roomwrap: not supported: ") && errors.contains("bwrap"));
}

#[cfg(not(target_os = "linux"))]
mod roomwrap_only {
    use super::*;

    /// What roomwrap can't do as asked it refuses: it exits with 125, says
    /// why, and never starts the command.
    #[test]
    fn refuses_what_it_cannot_enforce_without_running_the_command() {
        let (root, _) = tree("refused");
        let made = root.at("work/made.txt");
        let work = root.at("work").display().to_string();
        let missing = root.at("missing").display().to_string();
        let top = root.0.ancestors().last().unwrap().display().to_string();
        let outside = root.at("outside").display().to_string();
        let mut cases: Vec<(Vec<&str>, &str)> = vec![
            (vec!["--ro-bind", &top, &top], "filesystem root"),
            (vec!["--tmpfs", &missing], "missing"),
            (vec!["--ro-bind", &missing, &missing], "missing"),
            (vec!["--remount-ro", &outside], "no rule gives this path"),
            (vec!["--remount-ro", &missing], "missing"),
            (vec!["--bind", &work, &outside], "must be the same path"),
            (vec!["--chdir", &missing], "missing"),
            (vec!["--dir", &missing], "--dir is not supported"),
            (vec!["--profile", "a b"], "invalid profile name"),
            (vec!["--setenv", "", "x"], "bad environment variable"),
            (vec!["--no-such-option"], "unknown option"),
        ];
        if cfg!(windows) {
            cases.push((vec!["--tmpfs", &work, "--chdir", &work], "hidden"));
            cases.push((
                vec!["--ro-bind", r"\\localhost\C$", r"\\localhost\C$"],
                "filesystem root",
            ));
        }
        for (options, why) in cases {
            let mut cmd = sandbox::sandbox();
            pair(&mut cmd, "--bind", &root.at("work"));
            cmd.args(&options);
            let (got, out) = run(cmd, &[step("write", &made)]);
            assert_eq!(out.status.code(), Some(125), "{options:?}");
            assert!(got.is_empty() && !made.exists(), "{options:?} ran");
            let errors = String::from_utf8_lossy(&out.stderr);
            assert!(
                errors.contains("roomwrap: ") && errors.contains(why),
                "{errors}"
            );
        }
        let mut cmd = sandbox::sandbox();
        cmd.arg("no-such-program-anywhere");
        let out = cmd.output().unwrap();
        assert_eq!(out.status.code(), Some(125));
        assert!(String::from_utf8_lossy(&out.stderr).contains("not found"));
    }

    #[test]
    fn ignores_with_a_warning_or_skips_what_it_may() {
        let (root, mut cmd) = tree("ignored");
        let missing = root.at("missing");
        cmd.args(["--unshare-user", "--unshare-pid"]);
        pair(&mut cmd, "--bind-try", &missing);
        pair(&mut cmd, "--ro-bind-try", &missing);
        pair(&mut cmd, "--ro-bind-try", &root.at("outside/a.txt"));
        let file = root.at("outside/a.txt");
        let (got, out) = run(cmd, &[step("read", &file), step("write", &file)]);
        assert!(out.status.success());
        assert_eq!(got, ["outside-text", "PermissionDenied"]);
        let errors = String::from_utf8_lossy(&out.stderr);
        assert!(errors.contains("warning: --unshare-pid ignored"));
        assert!(!errors.contains("--unshare-user"));
    }

    #[test]
    fn system_folders_can_be_read_and_not_changed() {
        let (_root, cmd) = tree("system");
        let (file, dir) = if cfg!(windows) {
            let windows = std::env::var("SystemRoot").unwrap();
            (
                format!(r"{windows}\win.ini"),
                format!(r"{windows}\System32"),
            )
        } else {
            ("/etc/hosts".into(), "/Library".into())
        };
        let new = Path::new(&dir).join("roomwrap-was-here.txt");
        let (got, _) = run(
            cmd,
            &[
                format!("read {file}"),
                format!("list {dir}"),
                step("write", &new),
            ],
        );
        assert_ne!(got[0], "PermissionDenied");
        assert!(got.iter().any(|line| line.ends_with(" names")), "{got:?}");
        assert_eq!(got.last().unwrap(), "PermissionDenied");
        assert!(!new.exists());
    }

    #[test]
    fn paths_may_be_relative_or_spelled_with_dots() {
        let (root, _) = tree("spelled");
        fs::create_dir(root.at("work/secret")).unwrap();
        fs::write(root.at("work/secret/key.txt"), "key").unwrap();
        let mut cmd = sandbox::sandbox();
        cmd.current_dir(&root.0)
            .args(["--bind", "work", "work/"])
            .args(["--tmpfs", "outside/../work/./secret"]);
        let steps = [
            step("write", &root.at("work/new.txt")),
            step("read", &root.at("work/secret/key.txt")),
        ];
        let (got, _) = run(cmd, &steps);
        assert_eq!(got, ["ok", "PermissionDenied"]);
    }

    #[test]
    fn nothing_the_command_leaves_behind_outlives_it() {
        let (root, cmd) = tree("leftover");
        let late = root.at("work/late.txt");
        let (got, out) = run(cmd, &[step("leave", &late)]);
        assert!(out.status.success());
        assert_eq!(got, ["ok"]);
        std::thread::sleep(Duration::from_secs(4));
        assert!(!late.exists());
        // The process left behind does write when nothing kills it.
        let (_root, cmd) = tree("leftover-waited");
        let late = _root.at("work/late.txt");
        run(cmd, &[step("leave", &late), "sleep 8000".into()]);
        assert!(late.exists(), "the check above proves nothing");
    }

    /// Killed outright, roomwrap can't stop the command itself. Windows does
    /// it; on macOS the command goes on, no less confined.
    #[test]
    fn a_killed_roomwrap_frees_nothing() {
        let (root, mut cmd) = tree("killed");
        fs::create_dir(root.at("work/secret")).unwrap();
        fs::write(root.at("work/secret/key.txt"), "key").unwrap();
        cmd.arg("--tmpfs").arg(root.at("work/secret"));
        let (started, late) = (root.at("work/started.txt"), root.at("work/late.txt"));
        let out = fs::File::create(root.at("out.txt")).unwrap();
        let steps = [
            step("write", &started),
            "sleep 3000".into(),
            step("read", &root.at("work/secret/key.txt")),
            step("read", &root.at("outside/a.txt")),
            step("write", &late),
        ];
        let mut child = with(cmd, &steps)
            .stdin(Stdio::null())
            .stdout(out)
            .spawn()
            .unwrap();
        for _ in 0..100 {
            if started.exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        assert!(started.exists());
        child.kill().unwrap();
        child.wait().unwrap();
        std::thread::sleep(Duration::from_secs(5));
        let printed = fs::read_to_string(root.at("out.txt")).unwrap();
        assert!(!printed.contains("key") && !printed.contains("outside-text"));
        assert_eq!(late.exists(), !cfg!(windows), "{printed}");
    }

    /// From Rust, on several threads of one process at once, each run with
    /// rules of its own.
    #[test]
    fn runs_on_threads_of_one_process_keep_to_their_own_rules() {
        let (root, _) = tree("threads");
        let exe = dunce::canonicalize(std::env::current_exe().unwrap()).unwrap();
        for i in 0..4 {
            let dir = root.at(&format!("work/{i}"));
            fs::create_dir(&dir).unwrap();
            fs::write(dir.join("own.txt"), "x").unwrap();
        }
        std::thread::scope(|scope| {
            for i in 0..4 {
                let (root, exe) = (&root, &exe);
                scope.spawn(move || {
                    // Its own folder too, which another run cuts off from
                    // what it inherits on Windows.
                    let mut policy = roomwrap::Policy::new()
                        .bind(root.at("work"))
                        .bind(root.at(&format!("work/{i}")))
                        .ro_bind(exe.parent().unwrap());
                    let mut steps = vec!["sleep 700".to_string()];
                    for j in (0..4).filter(|j| *j != i) {
                        let dir = root.at(&format!("work/{j}"));
                        // One hides the others, the next only locks them.
                        policy = if i % 2 == 0 {
                            policy.hide(&dir)
                        } else {
                            policy.ro_bind(&dir)
                        };
                        steps.push(step("write", &dir.join(format!("from-{i}.txt"))));
                        let copy = root.at(&format!("work/{i}/of-{j}.txt"));
                        let own = dir.join("own.txt");
                        steps.push(format!("copy {}|{}", own.display(), copy.display()));
                    }
                    steps.push(step("write", &root.at(&format!("work/{i}/from-{i}.txt"))));
                    let command = roomwrap::Command::new(exe.display().to_string())
                        .args(["probe", "--exact", "--ignored"])
                        .env("ROOMWRAP_PROBE", steps.join("\n"));
                    assert_eq!(roomwrap::run(&policy, &command), Ok(0));
                });
            }
        });
        for i in 0..4 {
            for j in 0..4 {
                let made = root.at(&format!("work/{i}/from-{j}.txt")).exists();
                assert_eq!(made, i == j, "{j} in {i}");
                let copied = root.at(&format!("work/{i}/of-{j}.txt")).exists();
                assert_eq!(copied, i != j && i % 2 == 1, "{i} read {j}");
            }
        }
    }
}

#[cfg(windows)]
mod windows_only {
    use super::*;

    /// Sixteen runs can have the container names that reach localhost. One
    /// more starts all the same, and no two share a container.
    #[test]
    fn more_runs_than_localhost_has_room_for_still_start() {
        let runs: Vec<_> = (0..17)
            .map(|i| {
                let (root, cmd) = tree(&format!("many-{i}"));
                let steps = ["env LOCALAPPDATA".into(), "sleep 5000".into()];
                let child = with(cmd, &steps).stdout(Stdio::piped()).spawn().unwrap();
                (root, child)
            })
            .collect();
        let mut folders = Vec::new();
        for (_root, child) in runs {
            let out = child.wait_with_output().unwrap();
            assert!(out.status.success());
            let text = String::from_utf8_lossy(&out.stdout).into_owned();
            let line = text.lines().find(|line| line.contains(r"\Packages\rw."));
            folders.push(line.unwrap().to_string());
        }
        println!("{folders:#?}");
        assert!(folders.iter().any(|name| !name.contains("rw.loopback.")));
        folders.sort();
        folders.dedup();
        assert_eq!(folders.len(), 17);
    }

    /// The entries icacls lists for `path`.
    fn permissions(path: &Path) -> Vec<String> {
        let name = path.file_name().unwrap().to_str().unwrap();
        let out = Command::new("icacls")
            .arg(name)
            .current_dir(path.parent().unwrap())
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout)
            .replacen(name, "", 1)
            .lines()
            .map(|line| line.trim().to_string())
            .collect()
    }

    /// Runs leave entries for their own capabilities and nothing else, and
    /// `--revoke` takes those off.
    #[test]
    fn revoke_leaves_the_permissions_as_they_were_before_the_first_run() {
        let (root, _) = tree("revoke");
        for dir in ["work/locked", "work/secret"] {
            fs::create_dir(root.at(dir)).unwrap();
        }
        // Not every folder marks what it passes on as inherited; reset does.
        let reset = Command::new("icacls")
            .arg(&root.0)
            .args(["/reset", "/t"])
            .output();
        assert!(reset.unwrap().status.success());
        let paths = [
            "work",
            "work/a.txt",
            "work/locked",
            "work/secret",
            "outside",
        ];
        let now = || paths.map(|path| permissions(&root.at(path)));
        let before = now();
        let rules = || {
            let mut cmd = sandbox::sandbox();
            pair(&mut cmd, "--bind", &root.at("work"));
            pair(&mut cmd, "--ro-bind", &root.at("work/locked"));
            cmd.arg("--tmpfs").arg(root.at("work/secret"));
            cmd.arg("--remount-ro").arg(root.at("work"));
            pair(&mut cmd, "--ro-bind", &root.at("outside"));
            cmd
        };
        assert!(run(rules(), &["cwd"]).1.status.success());
        let after = now();
        for (path, (before, after)) in paths.iter().zip(before.iter().zip(&after)) {
            assert_ne!(after, before, "{path} got no entry");
            let mut others = after.clone();
            others.retain(|entry| !entry.contains("S-1-15-3-1024-"));
            assert_eq!(others, *before, "{path}");
        }
        // A path that is gone by then is passed over.
        let mut revoke = rules();
        pair(&mut revoke, "--bind", &root.at("work/gone"));
        let out = revoke.arg("--revoke").output().unwrap();
        assert!(out.status.success(), "{out:?}");
        assert_eq!(now(), before);
    }
}

#[cfg(target_os = "macos")]
mod macos_only {
    use super::*;

    fn sh(mut cmd: Command, script: &str) -> Output {
        let out = cmd.args(["--", "/bin/sh", "-c", script]).output().unwrap();
        println!("{script}\n{out:?}");
        out
    }

    #[test]
    fn a_command_ended_by_a_signal_exits_with_128_and_its_number() {
        for signal in [6, 9, 15] {
            let (_root, cmd) = tree("signal");
            assert_eq!(
                sh(cmd, &format!("kill -{signal} $$")).status.code(),
                Some(128 + signal)
            );
        }
    }

    #[test]
    fn a_hidden_file_with_another_name_is_warned_about() {
        let (root, mut cmd) = tree("linked");
        fs::create_dir(root.at("work/secret")).unwrap();
        fs::write(root.at("work/secret/c.txt"), "c").unwrap();
        cmd.arg("--tmpfs").arg(root.at("work/secret"));
        let warned = |out: Output| String::from_utf8_lossy(&out.stderr).contains("hard link");
        assert!(!warned(sh(cmd, "true")));
        fs::hard_link(root.at("work/a.txt"), root.at("work/secret/b.txt")).unwrap();
        let mut cmd = sandbox::sandbox();
        cmd.arg("--tmpfs").arg(root.at("work/secret"));
        assert!(warned(sh(cmd, "true")));
    }

    #[test]
    fn the_temp_variables_point_at_the_runs_folder_unless_changed() {
        let temp = |options: &[&str]| {
            let (_root, mut cmd) = tree("temp-variables");
            cmd.args(options);
            run(cmd, &["env TMPDIR"]).0.remove(0)
        };
        assert!(temp(&[]).contains("/roomwrap."));
        assert!(temp(&["--clearenv"]).contains("/roomwrap."));
        assert_eq!(temp(&["--unsetenv", "TMPDIR"]), "unset");
        assert_eq!(temp(&["--setenv", "TMPDIR", "/elsewhere"]), "/elsewhere");
    }

    #[test]
    fn a_program_is_the_first_on_the_path_that_can_run() {
        use std::os::unix::fs::PermissionsExt;
        let (root, mut cmd) = tree("path");
        for dir in ["text", "folder/tool", "script"] {
            fs::create_dir_all(root.at("work").join(dir)).unwrap();
        }
        for dir in ["text", "script"] {
            fs::write(
                root.at("work").join(dir).join("tool"),
                "#!/bin/sh\necho ran",
            )
            .unwrap();
        }
        let script = root.at("work/script/tool");
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        let path = ["text", "folder", "script"].map(|dir| root.at("work").join(dir));
        let path = std::env::join_paths(path).unwrap();
        cmd.args(["--setenv", "PATH"])
            .arg(path)
            .args(["--", "tool"]);
        assert_eq!(cmd.output().unwrap().stdout, b"ran\n");
        let (root, mut cmd) = tree("path-given");
        cmd.arg("--").arg(root.at("work/a.txt"));
        let out = cmd.output().unwrap();
        assert_eq!(out.status.code(), Some(125));
        assert!(String::from_utf8_lossy(&out.stderr).contains("not runnable"));
    }

    #[test]
    #[ignore = "ignores SIGCHLD for the whole process"]
    fn run_with_sigchld_ignored() {
        // SAFETY: the signal has no handler to replace.
        unsafe { libc::signal(libc::SIGCHLD, libc::SIG_IGN) };
        let command = roomwrap::Command::new("/bin/echo").arg("ran");
        println!("{:?}", roomwrap::run(&roomwrap::Policy::new(), &command));
    }

    /// The kernel then gives the command's id away before roomwrap is done
    /// with it.
    #[test]
    fn refuses_to_run_in_a_process_that_ignores_sigchld() {
        let out = Command::new(std::env::current_exe().unwrap())
            .args(["macos_only::run_with_sigchld_ignored", "--exact"])
            .args(["--ignored", "--nocapture"])
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(text.contains("SIGCHLD is ignored"), "{text}");
        assert!(!text.contains("\nran"));
    }

    #[test]
    fn unix_sockets_and_the_pasteboard_are_out_of_reach() {
        let (root, cmd) = tree("sockets");
        // A short path: a socket's name has a small limit.
        let path = PathBuf::from(format!("/tmp/rw-{}.sock", std::process::id()));
        let _ = fs::remove_file(&path);
        let _listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let connect = format!(
            "/usr/bin/nc -U -w 1 {} < /dev/null && echo connected; true",
            path.display()
        );
        let free = Command::new("/bin/sh").args(["-c", &connect]).output();
        assert!(String::from_utf8_lossy(&free.unwrap().stdout).contains("connected"));
        let out = sh(cmd, &connect);
        let _ = fs::remove_file(&path);
        assert!(!String::from_utf8_lossy(&out.stdout).contains("connected"));

        let copy = |text: &[u8]| {
            let mut copy = Command::new("/usr/bin/pbcopy")
                .stdin(Stdio::piped())
                .spawn()
                .unwrap();
            copy.stdin.take().unwrap().write_all(text).unwrap();
            copy.wait().unwrap();
        };
        let yours = Command::new("/usr/bin/pbpaste").output().unwrap().stdout;
        copy(b"roomwrap-pasteboard-secret");
        let mut cmd = sandbox::sandbox();
        pair(&mut cmd, "--bind", &root.at("work"));
        let private = sh(cmd, "/usr/bin/pbpaste; true");
        let mut shared = sandbox::sandbox();
        shared.arg("--share-desktop");
        let seen = sh(shared, "/usr/bin/pbpaste; true");
        copy(&yours);
        let has = |out: Output| String::from_utf8_lossy(&out.stdout).contains("pasteboard-secret");
        assert!(!has(private) && has(seen));
    }

    /// The folder a bind is on stays put; what is in it is the command's.
    #[test]
    fn what_is_inside_a_bind_can_be_moved_and_deleted() {
        let (root, mut cmd) = tree("inside");
        fs::create_dir_all(root.at("work/dir/sub")).unwrap();
        cmd.arg("--chdir").arg(root.at("work"));
        let out = sh(cmd, "mv dir/sub moved && mv a.txt moved/b.txt && rm -r dir");
        assert!(out.status.success());
        assert!(root.at("work/moved/b.txt").exists() && !root.at("work/dir").exists());
    }
}
