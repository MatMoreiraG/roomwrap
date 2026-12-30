// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `realpath` for the programs in a container.
//!
//! To name a file by its drive letter, `GetFinalPathNameByHandle` asks the
//! mount manager, a device that Windows opens to every program except app
//! containers. Every container holds a capability of its own for it (named
//! `roomwrap.device.mountmgr`, so its SID is public), and `realpath.ps1` lets that capability read
//! the device's attributes, which is all the question takes, and no more than every ordinary
//! process already has. It needs an administrator once.

use std::process::Command;
use std::process::Stdio;

use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;

use crate::Error;

/// The capability the device is opened to.
pub(crate) const CAPABILITY: &str = "roomwrap.device.mountmgr";

const SCRIPT: &str = include_str!("realpath.ps1");

/// What the script exits with when it is not run as an administrator.
const NOT_ADMINISTRATOR: i32 = 5;

/// Open the device (or, with `allow` false, close it again), now and at
/// every start of Windows. Needs an administrator.
pub(crate) fn set(allow: bool) -> Result<(), Error> {
    let mut dir = [0u16; 260];
    // From Windows, not the environment, since this runs elevated.
    let len = unsafe { GetSystemDirectoryW(dir.as_mut_ptr(), dir.len() as u32) } as usize;
    let dir = String::from_utf16_lossy(dir.get(..len).unwrap_or_default());
    let out = Command::new(format!(r"{dir}\WindowsPowerShell\v1.0\powershell.exe"))
        .args(["-NoProfile", "-NonInteractive", "-Command"])
        .arg(format!("$allow = ${allow}\n{SCRIPT}"))
        .stdin(Stdio::null())
        .output()
        .map_err(|e| Error::Setup(format!("start Windows PowerShell: {e}")))?;
    match out.status.code() {
        Some(0) => Ok(()),
        Some(NOT_ADMINISTRATOR) => Err(Error::Setup(
            "changing who can resolve paths needs an administrator: run this from an elevated prompt"
                .to_string(),
        )),
        _ => Err(Error::Setup(format!(
            "change who can resolve paths: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ))),
    }
}
