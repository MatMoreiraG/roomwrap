// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The sandbox under test: roomwrap on Windows and macOS, and on Linux
//! bubblewrap itself, which holds the expectations to what it does.

use std::path::Path;
use std::path::PathBuf;
use std::process::Command;

pub const BWRAP: bool = cfg!(target_os = "linux");

/// A sandbox with nothing of the user's in it yet.
pub fn sandbox() -> Command {
    if !BWRAP {
        return Command::new(env!("CARGO_BIN_EXE_roomwrap"));
    }
    // Something to run, as Windows and macOS always leave readable.
    let mut cmd = Command::new("bwrap");
    for dir in ["/usr", "/bin", "/lib", "/lib64"] {
        cmd.args(["--ro-bind-try", dir, dir]);
    }
    cmd
}

/// A temp folder of this process, removed when dropped. Its path has no
/// space, for cmd.exe, and is spelled as on disk.
pub struct Root(pub PathBuf);

impl Root {
    pub fn new(name: &str) -> Self {
        let root = std::env::temp_dir().join(format!("roomwrap-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        Self(dunce::canonicalize(root).unwrap())
    }

    /// The path of `rel`, written with `/`.
    pub fn at(&self, rel: &str) -> PathBuf {
        at(&self.0, rel)
    }
}

impl Drop for Root {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub fn at(root: &Path, rel: &str) -> PathBuf {
    rel.split('/').fold(root.to_path_buf(), |p, s| p.join(s))
}
