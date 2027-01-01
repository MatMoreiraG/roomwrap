// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What bubblewrap's mounts give, worked out folder by folder rather than
//! rule by rule: each folder shows the mount put over it last, and a remount
//! changes only the folders that still show the mount at its path.

use std::path::Path;

/// One option on the folder `at` (an index into the folders).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    Bind(usize),
    RoBind(usize),
    Tmpfs(usize),
    RemountRo(usize),
}

impl Step {
    /// The `n`th of the steps there are over `folders` folders.
    pub fn nth(n: usize, folders: usize) -> Self {
        let at = n / 4 % folders;
        match n % 4 {
            0 => Step::Bind(at),
            1 => Step::RoBind(at),
            2 => Step::Tmpfs(at),
            _ => Step::RemountRo(at),
        }
    }
}

/// What the command can do in a folder: `w` read and write, `r` read, `-`
/// nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Shown {
    /// The step that mounted what the folder shows.
    mount: usize,
    access: char,
}

/// What the folders show after `steps`, or `None` when a remount names a
/// folder nothing gives. `exact` turns false when a remount names a folder
/// inside a mount rather than one mounted there: bubblewrap refuses that,
/// roomwrap makes the folder read-only.
pub fn shown(folders: &[&str], steps: &[Step], exact: &mut bool) -> Option<Vec<char>> {
    let mut now: Vec<Option<Shown>> = vec![None; folders.len()];
    let mut roots = Vec::new();
    for (mount, step) in steps.iter().enumerate() {
        let (at, access) = match *step {
            Step::Bind(at) => (at, Some('w')),
            Step::RoBind(at) => (at, Some('r')),
            Step::Tmpfs(at) => (at, Some('-')),
            Step::RemountRo(at) => (at, None),
        };
        roots.push(at);
        let top = now[at];
        if access.is_none() {
            *exact &= roots[top?.mount] == at;
        }
        for (shown, folder) in now.iter_mut().zip(folders) {
            if !Path::new(folder).starts_with(folders[at]) {
                continue;
            }
            match access {
                Some(access) => *shown = Some(Shown { mount, access }),
                None => {
                    if let (Some(shown), Some(top)) = (shown, top)
                        && shown.mount == top.mount
                        && shown.access == 'w'
                    {
                        shown.access = 'r';
                    }
                }
            }
        }
    }
    Some(now.iter().map(|s| s.map_or('-', |s| s.access)).collect())
}
