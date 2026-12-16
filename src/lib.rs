// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! roomwrap runs a command confined on Windows, in the spirit of
//! [bubblewrap](https://github.com/containers/bubblewrap) on Linux.
//!
//! The command gets a restricted token: it can still read what the current
//! user can read, but it can only write inside the paths the [`Policy`]
//! marks writable (minus read-only carve-outs), and its whole process tree is
//! killed when the run ends.
//!
//! ```no_run
//! use roomwrap::{Command, Policy};
//!
//! let policy = Policy::new()
//!     .writable(r"C:\work\repo")
//!     .read_only(r"C:\work\repo\.git");
//! let code = roomwrap::run(&policy, &Command::new("cargo").arg("test"))?;
//! # Ok::<(), roomwrap::Error>(())
//! ```
//!
//! On other platforms the API compiles but [`run`] returns
//! [`Error::Unsupported`]; use bubblewrap there.

// Off Windows only the API surface is compiled; the backend helpers go unused.
#![cfg_attr(not(windows), allow(dead_code))]

mod error;
mod policy;
mod sys;

pub use error::Error;
pub use policy::Command;
pub use policy::DEFAULT_PROFILE;
pub use policy::Network;
pub use policy::Policy;

/// Exit status of a sandboxed run, as Windows reports it.
pub type ExitCode = u32;

/// Run `command` confined by `policy` and wait for it to finish.
///
/// The command shares this process's console and standard handles. When it
/// exits, any processes it left behind are killed. Returns its exit code.
pub fn run(policy: &Policy, command: &Command) -> Result<ExitCode, Error> {
    policy.validate()?;
    if command.argv.is_empty() || command.argv[0].is_empty() {
        return Err(Error::InvalidPolicy("no command given".to_string()));
    }
    sys::run(policy, command)
}

/// Remove the ACL entries that runs with `policy` add to its writable and
/// read-only paths. Runs leave them in place on purpose so the next run with
/// the same rules starts fast; they only ever grant something to processes
/// started by roomwrap with the same profile and paths.
pub fn revoke(policy: &Policy) -> Result<(), Error> {
    policy.validate()?;
    sys::revoke(policy)
}
