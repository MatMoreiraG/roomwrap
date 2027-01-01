// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#[cfg(any(windows, target_os = "macos"))]
mod fault;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(any(target_os = "macos", test))]
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
mod seatbelt;
#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub(crate) use windows::allow_loopback;
#[cfg(windows)]
pub(crate) use windows::disallow_loopback;
#[cfg(windows)]
pub(crate) use windows::revoke;
#[cfg(windows)]
pub(crate) use windows::run;
#[cfg(windows)]
pub(crate) use windows::set_realpath;

#[cfg(target_os = "macos")]
pub(crate) use macos::allow_loopback;
#[cfg(target_os = "macos")]
pub(crate) use macos::disallow_loopback;
#[cfg(target_os = "macos")]
pub(crate) use macos::revoke;
#[cfg(target_os = "macos")]
pub(crate) use macos::run;
#[cfg(target_os = "macos")]
pub(crate) use macos::set_realpath;

#[cfg(not(any(windows, target_os = "macos")))]
mod unsupported {
    use crate::Command;
    use crate::Error;
    use crate::ExitCode;
    use crate::Policy;

    const MESSAGE: &str =
        "roomwrap only confines commands on Windows and macOS; use bubblewrap (bwrap) on Linux";

    pub(crate) fn run(
        _policy: &Policy,
        _command: &Command,
        _realpath: bool,
    ) -> Result<ExitCode, Error> {
        Err(Error::Unsupported(MESSAGE.to_string()))
    }

    pub(crate) fn revoke(_policy: &Policy) -> Result<(), Error> {
        Err(Error::Unsupported(MESSAGE.to_string()))
    }

    pub(crate) fn allow_loopback() -> Result<(), Error> {
        Err(Error::Unsupported(MESSAGE.to_string()))
    }

    pub(crate) fn disallow_loopback() -> Result<(), Error> {
        Err(Error::Unsupported(MESSAGE.to_string()))
    }

    pub(crate) fn set_realpath(_allow: bool) -> Result<(), Error> {
        Err(Error::Unsupported(MESSAGE.to_string()))
    }
}
#[cfg(not(any(windows, target_os = "macos")))]
pub(crate) use unsupported::allow_loopback;
#[cfg(not(any(windows, target_os = "macos")))]
pub(crate) use unsupported::disallow_loopback;
#[cfg(not(any(windows, target_os = "macos")))]
pub(crate) use unsupported::revoke;
#[cfg(not(any(windows, target_os = "macos")))]
pub(crate) use unsupported::run;
#[cfg(not(any(windows, target_os = "macos")))]
pub(crate) use unsupported::set_realpath;
