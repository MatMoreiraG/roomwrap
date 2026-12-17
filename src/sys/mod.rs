// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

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

#[cfg(not(windows))]
mod unsupported {
    use crate::Command;
    use crate::Error;
    use crate::ExitCode;
    use crate::Policy;

    const MESSAGE: &str =
        "roomwrap only confines commands on Windows; use bubblewrap (bwrap) on Linux";

    pub(crate) fn run(_policy: &Policy, _command: &Command) -> Result<ExitCode, Error> {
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
}
#[cfg(not(windows))]
pub(crate) use unsupported::allow_loopback;
#[cfg(not(windows))]
pub(crate) use unsupported::disallow_loopback;
#[cfg(not(windows))]
pub(crate) use unsupported::revoke;
#[cfg(not(windows))]
pub(crate) use unsupported::run;
