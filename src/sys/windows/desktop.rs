// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! A window station and desktop of the run's own.
//!
//! Windows, hooks, the clipboard and the atom table belong to a window
//! station, and window messages don't cross desktops. A command started on
//! a window station made for the run can't see or message the user's
//! windows, read or set their clipboard, or put a window in front of them.
//! Only the user, SYSTEM and the run's container get access to it, and it
//! goes away when its last handle closes.

use std::ffi::c_void;

use windows_sys::Win32::Foundation::CloseHandle;
use windows_sys::Win32::Foundation::GetLastError;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::Foundation::HLOCAL;
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
use windows_sys::Win32::Security::Authorization::SDDL_REVISION_1;
use windows_sys::Win32::Security::GetTokenInformation;
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Security::TOKEN_QUERY;
use windows_sys::Win32::Security::TOKEN_USER;
use windows_sys::Win32::Security::TokenUser;
use windows_sys::Win32::System::StationsAndDesktops::CloseDesktop;
use windows_sys::Win32::System::StationsAndDesktops::CloseWindowStation;
use windows_sys::Win32::System::StationsAndDesktops::CreateDesktopW;
use windows_sys::Win32::System::StationsAndDesktops::CreateWindowStationW;
use windows_sys::Win32::System::StationsAndDesktops::GetProcessWindowStation;
use windows_sys::Win32::System::StationsAndDesktops::HDESK;
use windows_sys::Win32::System::StationsAndDesktops::HWINSTA;
use windows_sys::Win32::System::StationsAndDesktops::SetProcessWindowStation;
use windows_sys::Win32::System::Threading::GetCurrentProcess;
use windows_sys::Win32::System::Threading::OpenProcessToken;

use super::super::fault::step;
use super::winutil::format_last_error;
use super::winutil::to_wide;
use crate::Error;

const GENERIC_ALL: u32 = 0x1000_0000;
/// Fail instead of opening a window station that already has the name.
const CWF_CREATE_ONLY: u32 = 1;
/// `WINSTA_ALL_ACCESS`.
const WINSTA_ALL_ACCESS: u32 = 0x37F;

fn last_error(what: &str) -> Error {
    let code = unsafe { GetLastError() } as i32;
    Error::Setup(format!(
        "{what}: {} (error {code})",
        format_last_error(code)
    ))
}

/// The string form of a SID.
fn sid_string(sid: *mut c_void) -> Result<String, Error> {
    let mut out: *mut u16 = std::ptr::null_mut();
    if unsafe { ConvertSidToStringSidW(sid, &mut out) } == 0 {
        return Err(last_error("ConvertSidToStringSidW"));
    }
    let len = (0..).take_while(|&i| unsafe { *out.add(i) } != 0).count();
    let s = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(out, len) });
    unsafe { LocalFree(out as HLOCAL) };
    Ok(s)
}

/// The SID of the user roomwrap runs as, as a string.
fn user_sid() -> Result<String, Error> {
    let mut token: HANDLE = std::ptr::null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(last_error("OpenProcessToken"));
    }
    struct Token(HANDLE);
    impl Drop for Token {
        fn drop(&mut self) {
            unsafe { CloseHandle(self.0) };
        }
    }
    let token = Token(token);
    let mut len = 0u32;
    unsafe { GetTokenInformation(token.0, TokenUser, std::ptr::null_mut(), 0, &mut len) };
    // TOKEN_USER holds pointers, so keep the buffer pointer aligned.
    let mut buffer = vec![0u64; (len as usize).div_ceil(8)];
    if unsafe {
        GetTokenInformation(
            token.0,
            TokenUser,
            buffer.as_mut_ptr() as *mut c_void,
            len,
            &mut len,
        )
    } == 0
    {
        return Err(last_error("GetTokenInformation"));
    }
    let user = unsafe { &*(buffer.as_ptr() as *const TOKEN_USER) };
    sid_string(user.User.Sid)
}

/// A security descriptor that gives the user, SYSTEM and the container
/// full access, and the low integrity label the container runs at.
struct Descriptor(*mut c_void);

impl Descriptor {
    fn new(container: *mut c_void) -> Result<Self, Error> {
        let sddl = format!(
            "D:P(A;;GA;;;SY)(A;;GA;;;{})(A;;GA;;;{})S:(ML;;NW;;;LW)",
            user_sid()?,
            sid_string(container)?
        );
        let wide = to_wide(&sddl);
        let mut sd: *mut c_void = std::ptr::null_mut();
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                std::ptr::null_mut(),
            )
        } == 0
        {
            return Err(last_error("security descriptor for the private desktop"));
        }
        Ok(Self(sd))
    }
}

impl Drop for Descriptor {
    fn drop(&mut self) {
        unsafe { LocalFree(self.0 as HLOCAL) };
    }
}

/// The run's window station and desktop, closed when dropped.
pub(crate) struct PrivateDesktop {
    station: HWINSTA,
    desktop: HDESK,
    /// `station\desktop`, NUL-terminated, for `STARTUPINFO.lpDesktop`.
    name: Vec<u16>,
}

impl PrivateDesktop {
    /// Make a window station and desktop that only the user, SYSTEM and
    /// `container` can use.
    pub(crate) fn create(run_id: &str, container: *mut c_void) -> Result<Self, Error> {
        step("make the desktop").map_err(|e| Error::Setup(e.to_string()))?;
        let descriptor = Descriptor::new(container)?;
        let attributes = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor.0,
            bInheritHandle: 0,
        };
        let station_name = format!("roomwrap-{run_id}");
        let station = unsafe {
            CreateWindowStationW(
                to_wide(&station_name).as_ptr(),
                CWF_CREATE_ONLY,
                WINSTA_ALL_ACCESS,
                &attributes,
            )
        };
        if station.is_null() {
            return Err(last_error("CreateWindowStationW"));
        }
        // A desktop is made on the calling process's window station, so
        // switch to the new one for the call and back right after. The
        // station is the whole process's: runs on other threads wait.
        static SWITCH: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _switch = SWITCH.lock().unwrap_or_else(|e| e.into_inner());
        let ours = unsafe { GetProcessWindowStation() };
        if ours.is_null() {
            let err = last_error("GetProcessWindowStation");
            unsafe { CloseWindowStation(station) };
            return Err(err);
        }
        if unsafe { SetProcessWindowStation(station) } == 0 {
            let err = last_error("SetProcessWindowStation");
            unsafe { CloseWindowStation(station) };
            return Err(err);
        }
        let desktop = unsafe {
            CreateDesktopW(
                to_wide("Default").as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                0,
                GENERIC_ALL,
                &attributes,
            )
        };
        let desktop_err = desktop.is_null().then(|| last_error("CreateDesktopW"));
        let back_err = (unsafe { SetProcessWindowStation(ours) } == 0)
            .then(|| last_error("SetProcessWindowStation"));
        if let Some(err) = desktop_err.or(back_err) {
            unsafe {
                if !desktop.is_null() {
                    CloseDesktop(desktop);
                }
                CloseWindowStation(station);
            }
            return Err(err);
        }
        Ok(Self {
            station,
            desktop,
            name: to_wide(format!("{station_name}\\Default")),
        })
    }

    /// The name to start the command on.
    pub(crate) fn name(&mut self) -> *mut u16 {
        self.name.as_mut_ptr()
    }
}

impl Drop for PrivateDesktop {
    fn drop(&mut self) {
        unsafe {
            CloseDesktop(self.desktop);
            CloseWindowStation(self.station);
        }
    }
}
