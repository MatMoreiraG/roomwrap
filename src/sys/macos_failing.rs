// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Whole runs that go wrong at every step in turn, on real files.

use crate::Command;
use crate::Policy;
use crate::sys::fault::plan::Fault;
use crate::sys::fault::plan::failing;
use std::path::PathBuf;
use std::time::Duration;

/// The temp folders of runs of this process that are still there.
fn temp_folders() -> Vec<PathBuf> {
    let ours = format!("roomwrap.{}.", std::process::id());
    std::fs::read_dir(std::env::temp_dir())
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            let name = path.file_name().unwrap().to_string_lossy();
            name.starts_with(&ours)
        })
        .collect()
}

/// Whichever step of a run fails, the command never gets further than its
/// rules and never outlives the run, and the next run works.
#[test]
fn a_run_may_fail_at_any_step() {
    let work = std::env::temp_dir().join(format!("roomwrap-failing-{}", std::process::id()));
    for dir in ["locked", "secret"] {
        std::fs::create_dir_all(work.join(dir)).unwrap();
    }
    std::fs::write(work.join("secret/key.txt"), "roomwrap-secret").unwrap();
    let policy = Policy::new()
        .bind(&work)
        .ro_bind(work.join("locked"))
        .hide(work.join("secret"));
    let script = "exec > out.txt 2>&1; cat secret/key.txt; echo x > locked/new.txt; \
                  sleep 0.5; echo late > late.txt";
    let command = Command::new("/bin/sh")
        .args(["-c", script])
        .current_dir(&work);
    let run = || {
        let _ = std::fs::remove_file(work.join("late.txt"));
        crate::sys::run(&policy, &command, false)
    };
    assert_eq!(run(), Ok(0));
    assert_eq!(temp_folders(), Vec::<PathBuf>::new());
    for fault in [Fault::Once, Fault::FromThenOn] {
        let mut at = 1;
        loop {
            let (result, failed) = failing(at, fault, run);
            let Some(step) = failed else {
                assert_eq!(result, Ok(0));
                break;
            };
            let when = format!("step {at}, {step}, {fault:?}: {result:?}");
            println!("{when}");
            let done = work.join("late.txt").exists();
            std::thread::sleep(Duration::from_secs(1));
            assert_eq!(work.join("late.txt").exists(), done, "{when}: still ran");
            let out = std::fs::read_to_string(work.join("out.txt")).unwrap_or_default();
            assert!(!out.contains("roomwrap-secret"), "{when}");
            assert!(!work.join("locked/new.txt").exists(), "{when}");
            // Only a run that can't remove its temp folder leaves it.
            let left = temp_folders();
            let may_leave = step == "remove the temp folder" || fault == Fault::FromThenOn;
            assert!(left.is_empty() || may_leave, "{when}: {left:?}");
            for path in left {
                std::fs::remove_dir_all(path).unwrap();
            }
            assert_eq!(run(), Ok(0), "after {when}");
            assert!(work.join("late.txt").exists());
            at += 1;
        }
        assert!(at > 6, "only {at} steps");
    }
    std::fs::remove_dir_all(&work).unwrap();
}
