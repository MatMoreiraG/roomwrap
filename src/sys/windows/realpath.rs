// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `realpath` for the programs in a container.
//!
//! To name a file by its drive letter, `GetFinalPathNameByHandle` asks the
//! mount manager, a device that Windows opens to every program except app
//! containers. `realpath.ps1`, run once by an administrator, lets one
//! capability read the device's attributes, which is all the question takes,
//! and only the containers of runs that ask for it (`run_with_realpath`) hold
//! that capability.
//!
//! The capability is not a secret: Windows derives its SID from the name, and
//! any program outside a sandbox can start an app container of its own with
//! it. That program can already ask the device itself, so it gains nothing,
//! but the entry is not roomwrap's alone. What it opens is every query the
//! device answers without read or write access: the letters of the disks, the
//! paths they are mounted at, and their unique IDs, which for a USB disk are
//! its maker, model and serial number.

use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;
use std::process::Stdio;

use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;

use crate::Error;

/// The capability the device is opened to.
pub(crate) const CAPABILITY: &str = "roomwrap.device.mountmgr";

const SCRIPT: &str = include_str!("realpath.ps1");

/// What the script exits with when it is not run as an administrator.
const NOT_ADMINISTRATOR: i32 = 5;

/// The folder `GetSystemDirectoryW` wrote to `buffer`, given what it returned:
/// 0 when it failed, and the size it needs when the buffer is too small.
fn system_dir(buffer: &[u16], returned: usize) -> Option<PathBuf> {
    if returned == 0 || returned >= buffer.len() {
        return None;
    }
    let dir = PathBuf::from(OsString::from_wide(&buffer[..returned]));
    dir.is_absolute().then_some(dir)
}

/// Open the device (or, with `allow` false, close it again), now and at
/// every start of Windows. When a step of opening it fails, the others are
/// undone. Needs an administrator.
pub(crate) fn set(allow: bool) -> Result<(), Error> {
    run_script(&windows_system_dir()?, allow)
}

/// From Windows, not the environment, which is the user's.
fn windows_system_dir() -> Result<PathBuf, Error> {
    let mut buffer = [0u16; 260];
    let returned = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) };
    system_dir(&buffer, returned as usize)
        .ok_or_else(|| Error::Setup("Windows did not give its system folder".to_string()))
}

/// Run the script with the PowerShell in `system`, Windows' system folder.
/// Never one an ordinary user can write to.
///
/// It runs elevated, so it gets neither the environment nor the current
/// folder, which are the user's. .NET would also load a profiler that the
/// user's part of the registry names, unless a variable says not to.
fn run_script(system: &Path, allow: bool) -> Result<(), Error> {
    let out = Command::new(system.join(r"WindowsPowerShell\v1.0\powershell.exe"))
        .args(["-NoProfile", "-NonInteractive", "-Command"])
        .arg(format!("$allow = ${allow}\n{SCRIPT}"))
        .env_clear()
        .envs(system.parent().map(|root| ("SystemRoot", root)))
        .env("COR_ENABLE_PROFILING", "0")
        .current_dir(system)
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::windows::appcontainer::Sid;
    use windows_sys::Win32::Security::EqualSid;

    #[test]
    fn the_script_opens_the_device_to_the_capability_runs_hold() {
        let start = SCRIPT.find("S-1-15-3-1024-").unwrap();
        let sid = SCRIPT[start..].split('\'').next().unwrap();
        let (named, given) = (Sid::capability(CAPABILITY), Sid::from_string(sid));
        let (named, given) = (named.unwrap(), given.unwrap());
        assert_ne!(unsafe { EqualSid(named.as_ptr(), given.as_ptr()) }, 0);
    }

    /// Below a file of Windows', where nobody can put one.
    #[test]
    fn a_powershell_that_is_not_there_is_an_error() {
        let file = windows_system_dir().unwrap().join("kernel32.dll");
        assert!(file.is_file());
        let error = run_script(&file, true).unwrap_err();
        assert!(error.to_string().contains("start Windows PowerShell"));
    }

    /// The tests can run as an administrator, and other programs can write to
    /// their TEMP. So does this one, which is why it takes a machine that can
    /// be thrown away.
    #[test]
    fn the_test_above_runs_nothing_from_temp() {
        if std::env::var_os("ROOMWRAP_TEST_DISPOSABLE").is_none_or(|set| set != "1") {
            eprintln!("skipping: see Development in README.md");
            return;
        }
        let temp = std::env::temp_dir().join(format!("roomwrap-planted-{}", std::process::id()));
        let folder = temp.join(r"WindowsPowerShell\v1.0");
        std::fs::create_dir_all(&folder).unwrap();
        let harmless = windows_system_dir().unwrap().join("whoami.exe");
        std::fs::copy(harmless, folder.join("powershell.exe")).unwrap();
        let out = Command::new(std::env::current_exe().unwrap())
            .arg("a_powershell_that_is_not_there_is_an_error")
            .envs([("TEMP", &temp), ("TMP", &temp)])
            .output()
            .unwrap();
        std::fs::remove_dir_all(&temp).unwrap();
        let told = String::from_utf8_lossy(&out.stdout);
        assert!(told.contains("1 passed"), "{told}");
    }

    #[test]
    fn a_system_folder_windows_did_not_give_is_refused() {
        let mut buffer = [0u16; 260];
        let text: Vec<u16> = r"C:\Windows\system32".encode_utf16().collect();
        buffer[..text.len()].copy_from_slice(&text);
        assert_eq!(
            system_dir(&buffer, text.len()),
            Some(PathBuf::from(r"C:\Windows\system32"))
        );
        // Failed, too small (the size it needs), and too small by the final zero.
        for returned in [0, 300, 260] {
            assert_eq!(system_dir(&buffer, returned), None);
        }
        // Without its drive it would mean the current one.
        assert_eq!(system_dir(&buffer[2..], text.len() - 2), None);
    }
}
