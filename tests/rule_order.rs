// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Rules in every kind of order, run for real: what the command could read
//! and write in a few nested folders. On Linux the same runs go through
//! bubblewrap itself, which holds the expectations to what it does
//! (`cargo test --test rule_order -- --ignored`).
//!
//! `ROOMWRAP_ORDER_SAMPLES` sets how many random orders to run, and
//! `ROOMWRAP_ORDER_SEED` which ones.

#[path = "common/mounts.rs"]
mod mounts;

use mounts::Step;
use std::fs;
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;

const FOLDERS: [&str; 4] = ["w", "w/a", "w/a/b", "w/c"];

/// Options in the order given, and what the command may do in each of the
/// folders: `w` read and write, `r` read, `-` nothing.
const TABLE: &[(&str, &str)] = &[
    ("bind w, remount-ro w", "rrrr"),
    ("bind w/a, bind w, remount-ro w", "rrrr"),
    ("bind w/a/b, bind w/a, bind w, remount-ro w", "rrrr"),
    ("bind w/a, bind w, remount-ro w, bind w/a/b", "rrwr"),
    ("bind w, bind w/a, remount-ro w", "rwwr"),
    ("bind w, bind w/a, remount-ro w, remount-ro w/a", "rrrr"),
    ("bind w/a, tmpfs w, bind w, remount-ro w", "rrrr"),
    ("tmpfs w/a, bind w, remount-ro w", "rrrr"),
    ("ro-bind w/a, bind w", "wwww"),
    ("bind w, tmpfs w/a, bind w/a/b, remount-ro w", "r-wr"),
    ("bind w/a, bind w, tmpfs w/a, remount-ro w", "r--r"),
    ("bind w, remount-ro w, bind w", "wwww"),
    ("tmpfs w, ro-bind w/a, bind w/a/b", "-rw-"),
    ("ro-bind w/c", "---r"),
];

fn steps(options: &str) -> Vec<Step> {
    let step = |option: &str| {
        let (flag, folder) = option.split_once(' ').unwrap();
        let at = FOLDERS.iter().position(|f| *f == folder).unwrap();
        match flag {
            "bind" => Step::Bind(at),
            "ro-bind" => Step::RoBind(at),
            "tmpfs" => Step::Tmpfs(at),
            _ => Step::RemountRo(at),
        }
    };
    options.split(", ").map(step).collect()
}

fn sandbox() -> Command {
    if cfg!(target_os = "linux") {
        // Something to run, away from the folders, and nothing else.
        let mut cmd = Command::new("bwrap");
        for dir in ["/usr", "/bin", "/lib", "/lib64"] {
            cmd.args(["--ro-bind-try", dir, dir]);
        }
        cmd
    } else {
        Command::new(env!("CARGO_BIN_EXE_roomwrap"))
    }
}

/// A temp folder for this process, removed when dropped. Its path has no
/// space, for cmd.exe.
struct Root(PathBuf);

impl Root {
    fn new(name: &str) -> Self {
        Self(std::env::temp_dir().join(format!("roomwrap-{name}-{}", std::process::id())))
    }
}

impl Drop for Root {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// What a command run with `steps`, on the folders made under `root`, can do
/// in each of them. `None` when bubblewrap would have to make a folder
/// where it can't: in the tmpfs it puts up they are not there yet.
fn access(root: &Path, steps: &[Step]) -> Option<String> {
    let at = |folder: &str| folder.split('/').fold(root.to_path_buf(), |p, s| p.join(s));
    for (i, folder) in FOLDERS.iter().enumerate() {
        fs::create_dir_all(at(folder)).unwrap();
        fs::write(at(folder).join("read.txt"), format!("text-{i}")).unwrap();
    }
    let mut cmd = sandbox();
    for step in steps {
        let (flag, folder) = match *step {
            Step::Bind(i) => ("--bind", i),
            Step::RoBind(i) => ("--ro-bind", i),
            Step::Tmpfs(i) => ("--tmpfs", i),
            Step::RemountRo(i) => ("--remount-ro", i),
        };
        let folder = at(FOLDERS[folder]);
        cmd.arg(flag).arg(&folder);
        if flag.ends_with("bind") {
            cmd.arg(&folder);
        }
    }
    let script: Vec<String> = FOLDERS
        .iter()
        .map(|folder| {
            let (read, made) = (at(folder).join("read.txt"), at(folder).join("made.txt"));
            if cfg!(windows) {
                format!("type {} & echo x> {}", read.display(), made.display())
            } else {
                format!("cat '{}'; echo x > '{}'", read.display(), made.display())
            }
        })
        .collect();
    if cfg!(windows) {
        cmd.args([
            "--",
            "cmd.exe",
            "/d",
            "/c",
            &(script.join(" & ") + " & echo ran"),
        ]);
    } else {
        cmd.args(["--", "/bin/sh", "-c", &(script.join("; ") + "; echo ran")]);
    }
    let out = cmd.output().expect("run the sandbox");
    let text = String::from_utf8_lossy(&out.stdout);
    let errors = String::from_utf8_lossy(&out.stderr);
    if cfg!(target_os = "linux") && errors.starts_with("bwrap: Can't mkdir") {
        return None;
    }
    assert!(text.contains("ran"), "{steps:?} did not run: {errors}");
    let access = (0..FOLDERS.len())
        .map(|i| {
            let read = text.contains(&format!("text-{i}"));
            // What the command put in a tmpfs is not on the disk.
            let made = at(FOLDERS[i]).join("made.txt").exists();
            match (read, made) {
                (true, true) => 'w',
                (true, false) => 'r',
                (false, false) => '-',
                (false, true) => panic!("{steps:?}: wrote without reading\n{text}\n{errors}"),
            }
        })
        .collect();
    Some(access)
}

#[test]
#[cfg_attr(target_os = "linux", ignore = "needs bubblewrap")]
fn the_last_rule_over_a_path_wins_in_every_order() {
    let root = Root::new("order");
    let mut wrong = Vec::new();
    for (i, (options, expected)) in TABLE.iter().enumerate() {
        let steps = steps(options);
        let model = mounts::shown(&FOLDERS, &steps, &mut true).unwrap();
        assert_eq!(model.iter().collect::<String>(), *expected, "{options}");
        // A tree of its own for each row, so no grant is left from another.
        let got = access(&root.0.join(i.to_string()), &steps).unwrap();
        if got != *expected {
            wrong.push(format!("{options}: {got}, not {expected}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Random orders, all on one tree, so each run also meets what the runs
/// before it left there.
#[test]
#[cfg_attr(target_os = "linux", ignore = "needs bubblewrap")]
fn random_orders_give_what_the_mounts_would() {
    let number =
        |name: &str, default: u64| std::env::var(name).map_or(default, |n| n.parse().expect(name));
    let samples = number("ROOMWRAP_ORDER_SAMPLES", 40);
    let mut random = number("ROOMWRAP_ORDER_SEED", 1).wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    let mut next = move |below: usize| {
        random ^= random << 13;
        random ^= random >> 7;
        random ^= random << 17;
        (random >> 32) as usize % below
    };
    let root = Root::new("random");
    let mut wrong = Vec::new();
    let mut run = 0;
    while run < samples {
        let steps: Vec<Step> = (0..2 + next(5))
            .map(|_| Step::nth(next(4 * FOLDERS.len()), FOLDERS.len()))
            .collect();
        let mut exact = true;
        let Some(expected) = mounts::shown(&FOLDERS, &steps, &mut exact) else {
            continue;
        };
        if cfg!(target_os = "linux") && !exact {
            continue;
        }
        for folder in FOLDERS {
            let _ = fs::remove_file(root.0.join(folder).join("made.txt"));
        }
        let Some(got) = access(&root.0, &steps) else {
            continue;
        };
        run += 1;
        let expected: String = expected.iter().collect();
        if got != expected {
            wrong.push(format!("{steps:?}: {got}, not {expected}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
