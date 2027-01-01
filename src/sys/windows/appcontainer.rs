// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! App container profiles and the SIDs a container is started with.

use std::ffi::c_void;

use windows_sys::Win32::Foundation::GetLastError;
use windows_sys::Win32::Foundation::HLOCAL;
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW;
use windows_sys::Win32::Security::DeriveCapabilitySidsFromName;
use windows_sys::Win32::Security::FreeSid;
use windows_sys::Win32::Security::Isolation::CreateAppContainerProfile;
use windows_sys::Win32::Security::Isolation::DeleteAppContainerProfile;
use windows_sys::Win32::Security::Isolation::DeriveAppContainerSidFromAppContainerName;
use windows_sys::Win32::Security::PSID;

use super::super::fault::step;
use super::winutil::format_last_error;
use super::winutil::to_wide;
use crate::Error;

/// `HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS)`.
const HR_ALREADY_EXISTS: i32 = 0x8007_00B7_u32 as i32;
/// `HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND)`.
const HR_NOT_FOUND: i32 = 0x8007_0002_u32 as i32;

/// Well-known capability SIDs that open the network to an app container.
pub(crate) const NETWORK_CAPABILITIES: [&str; 3] = [
    "S-1-15-3-1", // internetClient
    "S-1-15-3-2", // internetClientServer
    "S-1-15-3-3", // privateNetworkClientServer
];

enum Free {
    Local,
    Sid,
}

/// A SID allocated by Windows, freed the way it was allocated.
pub(crate) struct Sid {
    ptr: PSID,
    free: Free,
}

impl Sid {
    pub(crate) fn as_ptr(&self) -> *mut c_void {
        self.ptr
    }

    /// Parse a SID string such as `S-1-15-3-1`.
    pub(crate) fn from_string(sid: &str) -> Result<Self, Error> {
        let wide = to_wide(sid);
        let mut ptr: PSID = std::ptr::null_mut();
        if unsafe { ConvertStringSidToSidW(wide.as_ptr(), &mut ptr) } == 0 {
            return Err(Error::Setup(format!("parse SID {sid}: {}", last_error())));
        }
        Ok(Self {
            ptr,
            free: Free::Local,
        })
    }

    /// The capability SID Windows derives from a capability name.
    pub(crate) fn capability(name: &str) -> Result<Self, Error> {
        let wide = to_wide(name);
        let mut groups: *mut PSID = std::ptr::null_mut();
        let mut group_count: u32 = 0;
        let mut caps: *mut PSID = std::ptr::null_mut();
        let mut cap_count: u32 = 0;
        let ok = unsafe {
            DeriveCapabilitySidsFromName(
                wide.as_ptr(),
                &mut groups,
                &mut group_count,
                &mut caps,
                &mut cap_count,
            )
        };
        if ok == 0 {
            return Err(Error::Setup(format!(
                "derive capability {name}: {}",
                last_error()
            )));
        }
        // Keep the first capability SID; free everything else.
        let mut kept: PSID = std::ptr::null_mut();
        unsafe {
            for i in 0..group_count as usize {
                LocalFree(*groups.add(i) as HLOCAL);
            }
            if !groups.is_null() {
                LocalFree(groups as HLOCAL);
            }
            for i in 0..cap_count as usize {
                let sid = *caps.add(i);
                if i == 0 {
                    kept = sid;
                } else {
                    LocalFree(sid as HLOCAL);
                }
            }
            if !caps.is_null() {
                LocalFree(caps as HLOCAL);
            }
        }
        if kept.is_null() {
            return Err(Error::Setup(format!(
                "derive capability {name}: Windows returned no capability SID"
            )));
        }
        Ok(Self {
            ptr: kept,
            free: Free::Local,
        })
    }

    /// The SID Windows gives the app container `name`, whether or not its
    /// profile exists.
    pub(crate) fn container_sid(name: &str) -> Result<Self, Error> {
        let wide = to_wide(name);
        let mut ptr: PSID = std::ptr::null_mut();
        let hr = unsafe { DeriveAppContainerSidFromAppContainerName(wide.as_ptr(), &mut ptr) };
        if hr < 0 {
            return Err(Error::Setup(format!(
                "app container {name}: {}",
                hresult(hr)
            )));
        }
        Ok(Self {
            ptr,
            free: Free::Sid,
        })
    }

    /// Create the profile of a new app container `name` and return its SID.
    /// A profile already there is someone else's: `Ok(None)`.
    pub(crate) fn new_container(name: &str) -> Result<Option<Self>, Error> {
        step("make the container").map_err(|e| Error::Setup(e.to_string()))?;
        let wide = to_wide(name);
        let description = to_wide("roomwrap sandbox");
        let mut ptr: PSID = std::ptr::null_mut();
        let hr = unsafe {
            CreateAppContainerProfile(
                wide.as_ptr(),
                wide.as_ptr(),
                description.as_ptr(),
                std::ptr::null(),
                0,
                &mut ptr,
            )
        };
        if hr == HR_ALREADY_EXISTS {
            return Ok(None);
        } else if hr < 0 {
            return Err(Error::Setup(format!(
                "create app container {name}: {}",
                hresult(hr)
            )));
        }
        Ok(Some(Self {
            ptr,
            free: Free::Sid,
        }))
    }
}

impl Drop for Sid {
    fn drop(&mut self) {
        if self.ptr.is_null() {
            return;
        }
        unsafe {
            match self.free {
                Free::Local => {
                    LocalFree(self.ptr as HLOCAL);
                }
                Free::Sid => {
                    FreeSid(self.ptr);
                }
            }
        }
    }
}

/// Remove the app container profile `name` and its storage. A profile that
/// does not exist is not an error.
pub(crate) fn delete_container(name: &str) -> Result<(), Error> {
    step("delete the container").map_err(|e| Error::Setup(e.to_string()))?;
    let wide = to_wide(name);
    let hr = unsafe { DeleteAppContainerProfile(wide.as_ptr()) };
    if hr < 0 && hr != HR_NOT_FOUND {
        return Err(Error::Setup(format!(
            "delete app container {name}: {}",
            hresult(hr)
        )));
    }
    Ok(())
}

fn last_error() -> String {
    let code = unsafe { GetLastError() } as i32;
    format!("{} (error {code})", format_last_error(code))
}

fn hresult(hr: i32) -> String {
    // Win32 errors wrapped in an HRESULT carry the code in the low 16 bits.
    if (hr as u32) & 0xFFFF_0000 == 0x8007_0000 {
        let code = (hr as u32 & 0xFFFF) as i32;
        format!("{} (error {code})", format_last_error(code))
    } else {
        format!("HRESULT 0x{:08X}", hr as u32)
    }
}
