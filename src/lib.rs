// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! roomwrap runs a command confined on Windows and macOS, in the spirit of
//! [bubblewrap](https://github.com/containers/bubblewrap) on Linux.
//!
//! On Windows the command runs in an app container; on macOS, under a
//! Seatbelt profile made for the run. What follows describes Windows; the
//! README says where macOS differs.
//!
//! On Windows, the command runs in an app container. Like a fresh bubblewrap
//! sandbox it starts with access to none of the user's files: it can read
//! and write only what the [`Policy`] binds, it can be kept off the network,
//! its windows go to a desktop of its own, away from the user's windows and
//! clipboard, and its whole process tree is killed when the run ends. Nothing needs
//! administrator rights.
//!
//! ```no_run
//! use roomwrap::{Command, Policy};
//!
//! let policy = Policy::new()
//!     .bind(r"C:\work\repo")
//!     .ro_bind(r"C:\work\repo\.git")
//!     .hide(r"C:\work\repo\.env");
//! let code = roomwrap::run(&policy, &Command::new("cargo").arg("test"))?;
//! # Ok::<(), roomwrap::Error>(())
//! ```
//!
//! On Linux the API compiles but [`run`] returns [`Error::Unsupported`]; use
//! bubblewrap there.

// Off Windows the Windows-only helpers go unused.
#![cfg_attr(not(windows), allow(dead_code))]

mod error;
mod policy;
mod sys;

pub use error::Error;
pub use policy::Access;
pub use policy::Command;
pub use policy::DEFAULT_PROFILE;
pub use policy::Desktop;
pub use policy::MAX_PROFILE_LEN;
pub use policy::Network;
pub use policy::Policy;
pub use policy::Rule;

/// Exit status of a sandboxed run, as Windows reports it.
pub type ExitCode = u32;

/// Run `command` confined by `policy` and wait for it to finish.
///
/// The command shares this process's console and standard handles. When it
/// exits, any processes it left behind are killed. Returns its exit code.
pub fn run(policy: &Policy, command: &Command) -> Result<ExitCode, Error> {
    policy.validate()?;
    command.validate()?;
    sys::run(policy, command, false)
}

/// [`run`], for a command that has to resolve paths on Windows (`realpath`,
/// Rust's `canonicalize`), once an administrator has run [`allow_realpath`].
/// It can then also list the disks, with their letters, the paths they are
/// mounted at and their unique IDs. On macOS it is the same as [`run`].
pub fn run_with_realpath(policy: &Policy, command: &Command) -> Result<ExitCode, Error> {
    policy.validate()?;
    command.validate()?;
    sys::run(policy, command, true)
}

/// Remove the ACL entries that runs with `policy` add to its paths, and the
/// profile's app container. Runs leave the entries in place on purpose so
/// the next run with the same rules starts fast; they only ever apply to a
/// roomwrap container that holds the matching capability, which only a run
/// with the same profile, path and kind of rule gets.
pub fn revoke(policy: &Policy) -> Result<(), Error> {
    policy.validate()?;
    sys::revoke(policy)
}

/// Let runs with the network on reach `localhost`, as a bubblewrap sandbox
/// sharing the network can. Windows blocks loopback for app containers
/// unless an administrator exempts them, so this needs an elevated process;
/// do it once, at install time. It lasts until [`disallow_loopback`].
pub fn allow_loopback() -> Result<(), Error> {
    sys::allow_loopback()
}

/// Undo [`allow_loopback`], for example when uninstalling. Needs an
/// elevated process.
pub fn disallow_loopback() -> Result<(), Error> {
    sys::disallow_loopback()
}

/// Let [`run_with_realpath`] do what it says, which Windows refuses app
/// containers. This needs an elevated process; do it once, at install
/// time. It adds a scheduled task that does it again each time Windows
/// starts, and lasts until [`disallow_realpath`]. When a step fails, neither
/// the permission nor the task stays. The error says so if undoing them
/// failed too.
pub fn allow_realpath() -> Result<(), Error> {
    sys::set_realpath(true)
}

/// Undo [`allow_realpath`], for example when uninstalling. Needs an
/// elevated process.
pub fn disallow_realpath() -> Result<(), Error> {
    sys::set_realpath(false)
}
