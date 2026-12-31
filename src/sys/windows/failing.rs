// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Whole runs that go wrong at every step in turn, on real files.

use super::super::fault::plan::Fault;
use super::super::fault::plan::failing;
use super::carve;
use super::object;
use crate::Command;
use crate::Network;
use crate::Policy;
use std::path::Path;
use std::path::PathBuf;
use windows_sys::Win32::Storage::FileSystem::READ_CONTROL;

/// The ACEs of a path, and whether it is protected.
type Access = (Vec<Vec<u8>>, bool);

fn access(path: &Path) -> Access {
    let file = object::open(path, READ_CONTROL, true).unwrap();
    let (dacl, protected) = unsafe { carve::read_dacl(&file) }.unwrap();
    (unsafe { carve::aces(dacl.acl) }.unwrap(), protected)
}

/// `work`, bound, with `locked` read-only and `secret` hidden in it.
struct Tree(PathBuf);

const PATHS: [&str; 6] = [
    "",
    "a.txt",
    "locked",
    r"locked\keep.txt",
    "secret",
    r"secret\key.txt",
];

impl Tree {
    fn new(name: &str) -> Self {
        let work = std::env::temp_dir().join(format!("roomwrap-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&work);
        for dir in ["locked", "secret"] {
            std::fs::create_dir_all(work.join(dir)).unwrap();
        }
        let work = dunce::canonicalize(work).unwrap();
        for file in ["a.txt", r"locked\keep.txt", r"secret\key.txt"] {
            std::fs::write(work.join(file), "roomwrap-secret").unwrap();
        }
        let tree = Self(work);
        // The grants of a first run stay, so they are not a change later.
        assert_eq!(tree.run(), Ok(0));
        tree
    }

    /// Try to read what is hidden and write what is read-only.
    fn run(&self) -> Result<u32, crate::Error> {
        let policy = Policy::new()
            .profile("failing")
            .network(Network::Deny)
            .bind(&self.0)
            .ro_bind(self.0.join("locked"))
            .hide(self.0.join("secret"));
        let script = r"(type secret\key.txt & echo x> locked\new.txt) > out.txt 2>&1 & exit 0";
        let command = Command::new("cmd.exe")
            .args(["/d", "/c", script])
            .current_dir(&self.0);
        super::run(&policy, &command)
    }

    fn access(&self) -> Vec<Access> {
        PATHS.map(|path| access(&self.0.join(path))).into()
    }

    /// The command got nowhere it should not.
    fn assert_confined(&self, when: &str) {
        let out = std::fs::read_to_string(self.0.join("out.txt")).unwrap_or_default();
        assert!(!out.contains("roomwrap-secret"), "{when}: read the secret");
        assert!(!self.0.join(r"locked\new.txt").exists(), "{when}: wrote");
    }

    /// What this process holds looks like the holds of one that died.
    fn bury(&self) {
        for path in ["locked", "secret"] {
            let file = object::open(&self.0.join(path), READ_CONTROL, true).unwrap();
            let dir = carve::state_dir(&object::id(&file).unwrap());
            for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
                if entry.file_name().to_string_lossy().starts_with("holder-") {
                    std::fs::remove_file(entry.path()).unwrap();
                }
            }
        }
    }

    fn states(&self) -> usize {
        ["locked", "secret"]
            .iter()
            .filter(|path| {
                let file = object::open(&self.0.join(path), READ_CONTROL, true).unwrap();
                carve::state_dir(&object::id(&file).unwrap()).exists()
            })
            .count()
    }
}

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Whether a path grants something to an app container or a capability that
/// it did not grant before.
fn opened(before: &Access, now: &Access) -> bool {
    now.0.iter().any(|ace| {
        let sid = ace.get(8..20).unwrap_or_default();
        sid.get(2..8) == Some(&[0, 0, 0, 0, 0, 15]) && !before.0.contains(ace)
    })
}

/// Whichever step of a run fails, or is the last before it is killed, the
/// command never gets further than its rules, no path is left more open than
/// it was, and the next run works and leaves everything as it was before.
#[test]
fn a_run_may_fail_at_any_step() {
    let tree = Tree::new("failing");
    let before = tree.access();
    for fault in [Fault::Once, Fault::FromThenOn] {
        let mut at = 1;
        loop {
            let (result, failed) = failing(at, fault, || tree.run());
            let Some(step) = failed else {
                assert_eq!(result, Ok(0));
                break;
            };
            let when = format!("step {at}, {step}, {fault:?}: {result:?}");
            println!("{when}");
            tree.assert_confined(&when);
            for (path, (before, now)) in PATHS.iter().zip(before.iter().zip(tree.access())) {
                assert!(!opened(before, &now), "{when}: {path} opened up");
            }
            tree.bury();
            assert_eq!(tree.run(), Ok(0), "after {when}");
            tree.assert_confined(&when);
            assert_eq!(tree.access(), before, "after {when}");
            assert_eq!(tree.states(), 0, "after {when}");
            at += 1;
        }
        assert!(at > 40, "only {at} steps");
    }
}

/// The same when the run that should put things right fails too.
#[test]
fn runs_may_fail_one_after_the_other() {
    let tree = Tree::new("failing-twice");
    let before = tree.access();
    let mut random = 0x2545_F491_4F6C_DD1Du64;
    let mut next = |below: u64| {
        random ^= random << 13;
        random ^= random >> 7;
        random ^= random << 17;
        random % below
    };
    for _ in 0..25 {
        let mut when = String::new();
        for _ in 0..2 + next(3) {
            let fault = [Fault::Once, Fault::FromThenOn][next(2) as usize];
            let (result, step) = failing(1 + next(60) as usize, fault, || tree.run());
            when += &format!("{step:?} {fault:?} {result:?}; ");
            tree.assert_confined(&when);
            for (before, now) in before.iter().zip(tree.access()) {
                assert!(!opened(before, &now), "{when}");
            }
            tree.bury();
        }
        assert_eq!(tree.run(), Ok(0), "after {when}");
        assert_eq!(tree.access(), before, "after {when}");
        assert_eq!(tree.states(), 0, "after {when}");
    }
}
