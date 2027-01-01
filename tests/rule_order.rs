// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Rules in every kind of order, run for real on Windows and macOS: what the
//! command could read and write in three nested folders. On Linux the same
//! table runs under bubblewrap itself, which it must match
//! (`cargo test --test rule_order -- --ignored`).

use std::fs;
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;

/// Options in the order given, on `w`, `w/a` and `w/a/b`, and what the
/// command may do in each: `w` read and write, `r` read, `-` nothing.
const TABLE: &[(&str, &str)] = &[
    ("bind w, remount-ro w", "rrr"),
    ("bind w/a, bind w, remount-ro w", "rrr"),
    ("bind w/a/b, bind w/a, bind w, remount-ro w", "rrr"),
    ("bind w/a, bind w, remount-ro w, bind w/a/b", "rrw"),
    ("bind w, bind w/a, remount-ro w", "rww"),
    ("bind w, bind w/a, remount-ro w, remount-ro w/a", "rrr"),
    ("bind w/a, tmpfs w, bind w, remount-ro w", "rrr"),
    ("tmpfs w/a, bind w, remount-ro w", "rrr"),
    ("ro-bind w/a, bind w", "www"),
    ("bind w, tmpfs w/a, bind w/a/b, remount-ro w", "r-w"),
    ("bind w/a, bind w, tmpfs w/a, remount-ro w", "r--"),
    ("bind w, remount-ro w, bind w", "www"),
];

const FOLDERS: [&str; 3] = ["w", "w/a", "w/a/b"];

fn sandbox() -> Command {
    if cfg!(target_os = "linux") {
        let mut cmd = Command::new("bwrap");
        // Something to run; the table's rules go on top.
        cmd.args(["--ro-bind", "/", "/"]);
        cmd
    } else {
        Command::new(env!("CARGO_BIN_EXE_roomwrap"))
    }
}

fn at(root: &Path, rel: &str) -> PathBuf {
    rel.split('/').fold(root.to_path_buf(), |p, s| p.join(s))
}

/// What a command under `options` can do in each of the folders.
fn access(root: &Path, options: &str) -> String {
    for (i, folder) in FOLDERS.iter().enumerate() {
        fs::create_dir_all(at(root, folder)).unwrap();
        fs::write(at(root, folder).join("read.txt"), format!("text-{i}")).unwrap();
        let _ = fs::remove_file(at(root, folder).join("made.txt"));
    }
    let mut cmd = sandbox();
    for option in options.split(", ") {
        let (flag, rel) = option.split_once(' ').unwrap();
        cmd.arg(format!("--{flag}")).arg(at(root, rel));
        if flag.ends_with("bind") {
            cmd.arg(at(root, rel));
        }
    }
    let script: Vec<String> = FOLDERS
        .iter()
        .map(|folder| {
            let dir = at(root, folder);
            let (read, made) = (dir.join("read.txt"), dir.join("made.txt"));
            if cfg!(windows) {
                format!("type {} & echo x> {}", read.display(), made.display())
            } else {
                format!("cat '{}'; echo x > '{}'", read.display(), made.display())
            }
        })
        .collect();
    if cfg!(windows) {
        cmd.args(["--", "cmd.exe", "/d", "/c", &script.join(" & ")]);
    } else {
        cmd.args(["--", "/bin/sh", "-c", &(script.join("; ") + "; echo ran")]);
    }
    let out = cmd.output().expect("run the sandbox");
    let text = String::from_utf8_lossy(&out.stdout);
    let errors = String::from_utf8_lossy(&out.stderr);
    (0..FOLDERS.len())
        .map(|i| {
            let read = text.contains(&format!("text-{i}"));
            // What the command put in a tmpfs is not on the disk.
            let made = at(root, FOLDERS[i]).join("made.txt").exists();
            match (read, made) {
                (true, true) => 'w',
                (true, false) => 'r',
                (false, false) => '-',
                (false, true) => panic!("{options}: wrote without reading\n{text}\n{errors}"),
            }
        })
        .collect()
}

#[test]
#[cfg_attr(target_os = "linux", ignore = "needs bubblewrap")]
fn the_last_rule_over_a_path_wins_in_every_order() {
    // Without spaces, for cmd.exe.
    let root = std::env::temp_dir().join(format!("roomwrap-order-{}", std::process::id()));
    let mut wrong = Vec::new();
    for (i, (options, expected)) in TABLE.iter().enumerate() {
        // A tree of its own for each row, so no grant is left from another.
        let got = access(&root.join(i.to_string()), options);
        if got != *expected {
            wrong.push(format!("{options}: {got}, not {expected}"));
        }
    }
    let _ = fs::remove_dir_all(&root);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
