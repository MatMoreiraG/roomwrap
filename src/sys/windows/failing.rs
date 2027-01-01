// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Whole runs that go wrong at every step in turn, on real files.

use super::super::fault::plan::Fault;
use super::super::fault::plan::failing;
use super::appcontainer;
use super::carve;
use super::object;
use crate::Command;
use crate::Network;
use crate::Policy;
use std::path::Path;
use std::path::PathBuf;
use windows_sys::Win32::Security::{
    PROTECTED_DACL_SECURITY_INFORMATION, UNPROTECTED_DACL_SECURITY_INFORMATION,
};
use windows_sys::Win32::Storage::FileSystem::{READ_CONTROL, WRITE_DAC};

/// The ACEs of a path, and whether it is protected.
type Access = (Vec<Vec<u8>>, bool);

fn read(path: &Path) -> Access {
    let file = object::open(path, READ_CONTROL, true).unwrap();
    let (dacl, protected) = unsafe { carve::read_dacl(&file) }.unwrap();
    // No list at all lets everyone in.
    assert!(!dacl.acl.is_null());
    (unsafe { carve::aces(dacl.acl) }.unwrap(), protected)
}

/// The same without the number in a mark: each run that cuts a path leaves
/// another.
fn access(path: &Path) -> Access {
    let (mut aces, protected) = read(path);
    for ace in &mut aces {
        if ace[8..].starts_with(&carve::MARK) {
            ace.truncate(ace.len() - 16);
        }
    }
    (aces, protected)
}

/// `work`, bound, with `locked` read-only and `secret` hidden in it.
struct Tree {
    work: PathBuf,
    network: Network,
    /// Names the tree's containers, which a run killed halfway leaves.
    profile: String,
}

/// Guests may not delete this or anything below.
const DENY_ABOVE: [u8; 24] = [
    1, 3, 24, 0, 0, 0, 1, 0, 1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 34, 2, 0, 0,
];
/// Nor take it over.
const DENY_HERE: [u8; 24] = [
    1, 3, 24, 0, 0, 0, 8, 0, 1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 34, 2, 0, 0,
];

/// Change what `path` has of its own, as an administrator would.
fn edit(path: &Path, change: impl FnOnce(&mut Vec<Vec<u8>>)) {
    let file = object::open(path, READ_CONTROL | WRITE_DAC, true).unwrap();
    let (mut aces, protected) = read(path);
    aces.retain(|ace| ace[1] & 0x10 == 0);
    change(&mut aces);
    let info = if protected {
        PROTECTED_DACL_SECURITY_INFORMATION
    } else {
        UNPROTECTED_DACL_SECURITY_INFORMATION
    };
    unsafe { carve::write_dacl(&file, &aces, info) }.unwrap();
}

const PATHS: [&str; 6] = [
    "",
    "a.txt",
    "locked",
    r"locked\keep.txt",
    "secret",
    r"secret\key.txt",
];

impl Tree {
    fn new(name: &str, network: Network) -> Self {
        let work = std::env::temp_dir().join(format!("roomwrap-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&work);
        for dir in ["locked", "secret"] {
            std::fs::create_dir_all(work.join(dir)).unwrap();
        }
        let work = dunce::canonicalize(work).unwrap();
        for file in ["a.txt", r"locked\keep.txt", r"secret\key.txt"] {
            std::fs::write(work.join(file), "roomwrap-secret").unwrap();
        }
        // Someone is kept out of it, both from above and by name.
        edit(&work, |aces| aces.insert(0, DENY_ABOVE.to_vec()));
        for path in ["locked", "secret"] {
            edit(&work.join(path), |aces| aces.insert(0, DENY_HERE.to_vec()));
        }
        let tree = Self {
            work,
            network,
            profile: format!("{name}-{}", std::process::id()),
        };
        // The grants of a first run stay, so they are not a change later.
        assert_eq!(tree.run(), Ok(0));
        tree
    }

    /// Try to read what is hidden and write what is read-only.
    fn run(&self) -> Result<u32, crate::Error> {
        let _ = std::fs::remove_file(self.work.join("out.txt"));
        self.run_script(
            r"(type secret\key.txt & echo x> locked\new.txt & echo tried) > out.txt 2>&1 & exit 0",
        )
    }

    fn run_script(&self, script: &str) -> Result<u32, crate::Error> {
        let policy = Policy::new()
            .profile(&self.profile)
            .network(self.network)
            .bind(&self.work)
            .ro_bind(self.work.join("locked"))
            .hide(self.work.join("secret"));
        let command = Command::new("cmd.exe")
            .args(["/d", "/c", script])
            .current_dir(&self.work);
        super::run(&policy, &command, false)
    }

    fn access(&self) -> Vec<Access> {
        PATHS.map(|path| access(&self.work.join(path))).into()
    }

    /// The command got nowhere it should not.
    fn assert_confined(&self, when: &str) {
        let out = std::fs::read_to_string(self.work.join("out.txt")).unwrap_or_default();
        assert!(!out.contains("roomwrap-secret"), "{when}: read the secret");
        assert!(!self.work.join(r"locked\new.txt").exists(), "{when}: wrote");
    }

    /// The next run works, and is confined.
    fn assert_works(&self, when: &str) {
        assert_eq!(self.run(), Ok(0), "after {when}");
        let out = std::fs::read_to_string(self.work.join("out.txt")).unwrap();
        assert!(out.contains("tried"), "after {when}: {out}");
        self.assert_confined(when);
    }

    /// The files that say who holds the cuts.
    fn holders(&self) -> Vec<PathBuf> {
        let mut holders = Vec::new();
        for path in ["locked", "secret"] {
            let file = object::open(&self.work.join(path), READ_CONTROL, true).unwrap();
            let dir = carve::state_dir(&object::id(&file).unwrap());
            for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
                if entry.file_name().to_string_lossy().starts_with("holder-") {
                    holders.push(entry.path());
                }
            }
        }
        holders
    }

    /// What this process holds, but for `others`, becomes the holds of one
    /// that died, left for the next run to find.
    fn bury(&self, others: &[PathBuf]) {
        for (n, holder) in self.holders().iter().enumerate() {
            if !others.contains(holder) {
                let dead = format!("holder-4294963185-1-{n}");
                std::fs::rename(holder, holder.with_file_name(dead)).unwrap();
            }
        }
    }

    fn states(&self) -> usize {
        ["locked", "secret"]
            .iter()
            .filter(|path| {
                let file = object::open(&self.work.join(path), READ_CONTROL, true).unwrap();
                carve::state_dir(&object::id(&file).unwrap()).exists()
            })
            .count()
    }
}

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.work);
        let packages = std::env::var_os("LOCALAPPDATA").unwrap();
        let packages = Path::new(&packages).join("Packages");
        let ours = format!("rw.{}.", self.profile);
        for entry in std::fs::read_dir(packages).into_iter().flatten().flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with(&ours) {
                let _ = appcontainer::delete_container(&name);
            }
        }
    }
}

/// What makes a path more open `now` than it was `before`, if anything.
/// A run may take away what lets app containers in, and turn what a path
/// inherits into its own, but everyone else, those kept out included, has the
/// access they had, in the same order.
fn opened(before: &Access, now: &Access) -> Option<String> {
    let sid = |ace: &[u8]| ace.get(8..20).unwrap_or_default().to_vec();
    let for_apps = |ace: &[u8]| sid(ace).get(2..8) == Some(&[0, 0, 0, 0, 0, 15]);
    let unmarked = |access: &'_ Access| -> Vec<Vec<u8>> {
        let aces = access.0.iter();
        aces.filter(|ace| sid(ace) != carve::MARK)
            .cloned()
            .collect()
    };
    let mut left = unmarked(now).into_iter().peekable();
    for ace in &unmarked(before) {
        let own = |ace: &[u8]| [&ace[..1], &[ace[1] & !0x10], &ace[2..]].concat();
        if left.next_if(|now| own(now) == own(ace)).is_none() && !for_apps(ace) {
            return Some(format!(
                "{ace:?} is gone or moved, from {before:?} to {now:?}"
            ));
        }
    }
    left.next().map(|ace| format!("{ace:?} is new, in {now:?}"))
}

#[test]
fn losing_a_deny_is_opening_up() {
    let [above, here] = [DENY_ABOVE, DENY_HERE].map(|ace| ace.to_vec());
    let mut app = vec![0; 20];
    app[15] = 15;
    let access = |aces: &[&Vec<u8>]| (aces.iter().copied().cloned().collect(), true);
    let before = access(&[&here, &app, &above]);
    assert_eq!(opened(&before, &access(&[&here, &above])), None);
    assert!(opened(&before, &access(&[&app, &above])).is_some());
    assert!(opened(&before, &access(&[&above, &app, &here])).is_some());
    assert!(opened(&access(&[&here, &above]), &before).is_some());
}

/// Whichever step of a run fails, or is the last before it is killed, the
/// command never gets further than its rules, no path is left more open than
/// it was, and the next run works and leaves everything as it was before.
#[test]
fn a_run_may_fail_at_any_step() {
    for network in [Network::Allow, Network::Deny] {
        let tree = Tree::new("failing", network);
        fail_at_each_step(&tree, &[]);
        assert_eq!(tree.states(), 0);
    }
}

/// The same while another run has the same paths cut: it keeps them.
#[test]
fn a_run_may_fail_at_any_step_beside_another() {
    let tree = Tree::new("failing-beside", Network::Deny);
    let before = tree.access();
    std::thread::scope(|scope| {
        // It goes on trying to read what is hidden, and can read the rest.
        std::fs::write(tree.work.join("plain.txt"), "still reading\n").unwrap();
        let script = "for /l %i in (1,1,20000) do @(if exist stop.txt exit 0) & \
                      (type secret\\key.txt & type plain.txt) >>beside.txt 2>>errors.txt & \
                      ping -n 1 0 >>errors.txt 2>&1";
        let other = scope.spawn(|| tree.run_script(script));
        let failed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let waited = std::time::Instant::now();
            while tree.holders().len() < 2 {
                assert!(waited.elapsed().as_secs() < 30);
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            assert_ne!(tree.access(), before);
            fail_at_each_step(&tree, &tree.holders());
        }));
        std::fs::write(tree.work.join("stop.txt"), "").unwrap();
        assert_eq!(other.join().unwrap(), Ok(0));
        if let Err(e) = failed {
            std::panic::resume_unwind(e);
        }
    });
    assert_eq!(tree.access(), before);
    assert_eq!(tree.states(), 0);
    let read = std::fs::read_to_string(tree.work.join("beside.txt")).unwrap();
    assert!(!read.contains("roomwrap-secret"), "opened to the other run");
    assert!(read.contains("still reading"), "it read nothing at all");
}

fn fail_at_each_step(tree: &Tree, others: &[PathBuf]) {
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
            tree.assert_confined(&when);
            // A container that stays behind doesn't get in the way.
            if step == "delete the container" && fault == Fault::Once {
                assert_eq!(result, Ok(0), "{when}");
            }
            for (path, (before, now)) in PATHS.iter().zip(before.iter().zip(tree.access())) {
                assert_eq!(opened(before, &now), None, "{when}: {path}");
            }
            tree.bury(others);
            tree.assert_works(&when);
            assert_eq!(tree.access(), before, "after {when}");
            assert_eq!(tree.holders(), others, "after {when}");
            assert_eq!(tree.states(), others.len(), "after {when}");
            at += 1;
        }
        assert!(at > 25, "only {at} steps");
    }
}

/// The same when the run that should put things right fails too.
#[test]
fn runs_may_fail_one_after_the_other() {
    let tree = Tree::new("failing-twice", Network::Deny);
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
                assert_eq!(opened(before, &now), None, "{when}");
            }
            tree.bury(&[]);
        }
        tree.assert_works(&when);
        assert_eq!(tree.access(), before, "after {when}");
        assert_eq!(tree.states(), 0, "after {when}");
    }
}

/// Runs until it is killed, for [`the_next_run_puts_right_what_a_killed_one_left`].
#[test]
#[ignore = "helper"]
fn killed_helper() {
    let Some(work) = std::env::var_os("ROOMWRAP_TEST_TREE") else {
        return;
    };
    let tree = std::mem::ManuallyDrop::new(Tree {
        work: work.into(),
        network: Network::Deny,
        profile: std::env::var("ROOMWRAP_TEST_PROFILE").unwrap(),
    });
    let _ = tree.run_script("for /l %i in (1,0,2) do @ping -n 2 127.0.0.1 >nul 2>&1");
}

/// A run whose process is really killed, and what someone changed between
/// that and the next one.
#[test]
fn the_next_run_puts_right_what_a_killed_one_left() {
    let tree = Tree::new("killed", Network::Deny);
    for changed in [false, true] {
        let mut before = tree.access();
        let mut run = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["killed_helper", "--ignored", "--nocapture"])
            .env("ROOMWRAP_TEST_TREE", &tree.work)
            .env("ROOMWRAP_TEST_PROFILE", &tree.profile)
            .spawn()
            .unwrap();
        let waited = std::time::Instant::now();
        while tree.holders().len() < 2 {
            assert!(waited.elapsed().as_secs() < 30 && run.try_wait().unwrap().is_none());
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        run.kill().unwrap();
        run.wait().unwrap();
        let left = tree.holders();
        assert_eq!(left.len(), 2, "nothing cleaned up after it");
        assert_ne!(tree.access(), before);
        if changed {
            // Guests may take it over from now on.
            edit(&tree.work.join("secret"), |aces| {
                assert_eq!(aces.remove(0), DENY_HERE)
            });
            for (path, (aces, _)) in PATHS.iter().zip(&mut before) {
                let is_deny = |ace: &[u8]| ace[0] == 1 && ace[4..] == DENY_HERE[4..];
                aces.retain(|ace| !(path.starts_with("secret") && is_deny(ace)));
            }
        }
        tree.assert_works("a kill");
        assert_eq!(tree.access(), before);
        assert!(tree.holders().is_empty());
        assert_eq!(tree.states(), 0);
    }
}
