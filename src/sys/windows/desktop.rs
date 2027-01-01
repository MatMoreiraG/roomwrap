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
//!
//! Only an administrator may name a window station. Anyone else gets the one
//! Windows keeps for programs of their logon that are not on the screen. Runs
//! share it, each on a desktop of its own, and a run only adds its container to
//! it meanwhile. One that is killed leaves that there until the logon ends.

use std::ffi::c_void;

use windows_sys::Win32::Foundation::CloseHandle;
use windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED;
use windows_sys::Win32::Foundation::GetLastError;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::Foundation::HLOCAL;
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
use windows_sys::Win32::Security::Authorization::SDDL_REVISION_1;
use windows_sys::Win32::Security::Authorization::SE_WINDOW_OBJECT;
use windows_sys::Win32::Security::GetTokenInformation;
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Security::TOKEN_QUERY;
use windows_sys::Win32::Security::TOKEN_USER;
use windows_sys::Win32::Security::TokenUser;
use windows_sys::Win32::Storage::FileSystem::{READ_CONTROL, WRITE_DAC};
use windows_sys::Win32::System::StationsAndDesktops::CloseDesktop;
use windows_sys::Win32::System::StationsAndDesktops::CloseWindowStation;
use windows_sys::Win32::System::StationsAndDesktops::CreateDesktopW;
use windows_sys::Win32::System::StationsAndDesktops::CreateWindowStationW;
use windows_sys::Win32::System::StationsAndDesktops::GetProcessWindowStation;
use windows_sys::Win32::System::StationsAndDesktops::GetUserObjectInformationW;
use windows_sys::Win32::System::StationsAndDesktops::HDESK;
use windows_sys::Win32::System::StationsAndDesktops::HWINSTA;
use windows_sys::Win32::System::StationsAndDesktops::SetProcessWindowStation;
use windows_sys::Win32::System::StationsAndDesktops::UOI_NAME;
use windows_sys::Win32::System::Threading::GetCurrentProcess;
use windows_sys::Win32::System::Threading::OpenProcessToken;

use super::super::fault::step;
use super::acl;
use super::carve::Lock;
use super::winutil::format_last_error;
use super::winutil::to_wide;
use crate::Error;

const GENERIC_ALL: u32 = 0x1000_0000;
/// Fail instead of opening a window station that already has the name.
const CWF_CREATE_ONLY: u32 = 1;
/// `WINSTA_ALL_ACCESS`.
const WINSTA_ALL_ACCESS: u32 = 0x37F;
/// What a program needs of a window station to start on it: to read what it
/// is, list its desktops and use its atoms. Not to use its clipboard, make
/// desktops on it or end the session.
const STATION_USE: u32 = READ_CONTROL | 0x1 | 0x2 | 0x20 | 0x100 | 0x200;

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

/// A security descriptor that gives the user, SYSTEM and the container, if
/// any, full access. With a container it also has the low integrity label
/// containers run at.
struct Descriptor(*mut c_void);

impl Descriptor {
    fn new(container: Option<*mut c_void>) -> Result<Self, Error> {
        let mut sddl = format!("D:P(A;;GA;;;SY)(A;;GA;;;{})", user_sid()?);
        if let Some(sid) = container {
            sddl += &format!("(A;;GA;;;{})S:(ML;;NW;;;LW)", sid_string(sid)?);
        }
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

    fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0,
            bInheritHandle: 0,
        }
    }
}

impl Drop for Descriptor {
    fn drop(&mut self) {
        unsafe { LocalFree(self.0 as HLOCAL) };
    }
}

/// A window station, closed when dropped.
struct Station {
    handle: HWINSTA,
    /// The container to take off it then, if other runs may stay on it.
    guest: Option<*mut c_void>,
}

impl Station {
    /// The one of this logon for programs that are not on the screen, opened
    /// to `container`. Another run, or another program, may be on it, so
    /// nothing else about it changes, its integrity label included.
    fn of_logon(container: *mut c_void) -> Result<Self, Error> {
        let descriptor = Descriptor::new(None)?;
        let handle = unsafe {
            CreateWindowStationW(
                std::ptr::null(),
                0,
                WINSTA_ALL_ACCESS | READ_CONTROL | WRITE_DAC,
                &descriptor.attributes(),
            )
        };
        if handle.is_null() {
            return Err(last_error("CreateWindowStationW"));
        }
        let station = Self {
            handle,
            guest: Some(container),
        };
        station.allow(container, STATION_USE)?;
        Ok(station)
    }

    /// Give `container` this access to it, and no other.
    fn allow(&self, container: *mut c_void, access: u32) -> Result<(), Error> {
        // The DACL is read, changed and written back.
        let _lock = Lock::take().map_err(|e| Error::Setup(format!("lock: {e:#}")))?;
        unsafe { acl::allow_on_handle(self.handle, SE_WINDOW_OBJECT, container, access, true) }
            .map_err(|e| Error::Setup(format!("the window station: {e:#}")))
    }
}

impl Drop for Station {
    fn drop(&mut self) {
        if let Some(container) = self.guest {
            // The container is gone in a moment, and with it the use of this.
            if let Err(e) = self.allow(container, 0) {
                eprintln!("roomwrap: warning: it stays listed on the window station: {e}");
            }
        }
        unsafe { CloseWindowStation(self.handle) };
    }
}

/// The name of a window station.
fn station_name(station: HWINSTA) -> Result<String, Error> {
    let mut name = [0u16; 256];
    let mut len = 0u32;
    let size = std::mem::size_of_val(&name) as u32;
    if unsafe {
        GetUserObjectInformationW(station, UOI_NAME, name.as_mut_ptr().cast(), size, &mut len)
    } == 0
    {
        return Err(last_error("GetUserObjectInformationW"));
    }
    let len = name.iter().position(|&c| c == 0).unwrap_or(name.len());
    Ok(String::from_utf16_lossy(&name[..len]))
}

/// The run's window station and desktop, closed when dropped.
pub(crate) struct PrivateDesktop {
    _station: Station,
    desktop: HDESK,
    /// `station\desktop`, NUL-terminated, for `STARTUPINFO.lpDesktop`.
    name: Vec<u16>,
}

impl PrivateDesktop {
    /// Make a window station and desktop that only the user, SYSTEM and
    /// `container` can use.
    pub(crate) fn create(run_id: &str, container: *mut c_void) -> Result<Self, Error> {
        step("make the desktop").map_err(|e| Error::Setup(e.to_string()))?;
        let descriptor = Descriptor::new(Some(container))?;
        let attributes = descriptor.attributes();
        let run_name = format!("roomwrap-{run_id}");
        let handle = unsafe {
            CreateWindowStationW(
                to_wide(&run_name).as_ptr(),
                CWF_CREATE_ONLY,
                WINSTA_ALL_ACCESS,
                &attributes,
            )
        };
        let station = if !handle.is_null() {
            Station {
                handle,
                guest: None,
            }
        } else if unsafe { GetLastError() } == ERROR_ACCESS_DENIED {
            Station::of_logon(container)?
        } else {
            return Err(last_error("CreateWindowStationW"));
        };
        let name = station_name(station.handle)?;
        // A desktop is made on the calling process's window station, so
        // switch to the new one for the call and back right after. The
        // station is the whole process's: runs on other threads wait.
        static SWITCH: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _switch = SWITCH.lock().unwrap_or_else(|e| e.into_inner());
        let ours = unsafe { GetProcessWindowStation() };
        if ours.is_null() {
            return Err(last_error("GetProcessWindowStation"));
        }
        if unsafe { SetProcessWindowStation(station.handle) } == 0 {
            return Err(last_error("SetProcessWindowStation"));
        }
        let desktop = unsafe {
            CreateDesktopW(
                to_wide(&run_name).as_ptr(),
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
            if !desktop.is_null() {
                unsafe { CloseDesktop(desktop) };
            }
            return Err(err);
        }
        Ok(Self {
            _station: station,
            desktop,
            name: to_wide(format!("{name}\\{run_name}")),
        })
    }

    /// The name to start the command on.
    pub(crate) fn name(&mut self) -> *mut u16 {
        self.name.as_mut_ptr()
    }
}

impl Drop for PrivateDesktop {
    fn drop(&mut self) {
        unsafe { CloseDesktop(self.desktop) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::windows::appcontainer::Sid;
    use windows_sys::Win32::Security::Authorization::ConvertSecurityDescriptorToStringSecurityDescriptorW;
    use windows_sys::Win32::Security::Authorization::GetSecurityInfo;
    use windows_sys::Win32::Security::{DACL_SECURITY_INFORMATION, LABEL_SECURITY_INFORMATION};

    /// The DACL and integrity label of a window station, in words.
    fn security(station: HWINSTA) -> String {
        let what = DACL_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION;
        let mut sd: *mut c_void = std::ptr::null_mut();
        let mut out: *mut u16 = std::ptr::null_mut();
        let mut len = 0;
        unsafe {
            let code = GetSecurityInfo(
                station,
                SE_WINDOW_OBJECT,
                what,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut sd,
            );
            assert_eq!(code, 0);
            let revision = SDDL_REVISION_1;
            let done = ConvertSecurityDescriptorToStringSecurityDescriptorW(
                sd, revision, what, &mut out, &mut len,
            );
            assert_ne!(done, 0);
            let text = std::slice::from_raw_parts(out, len as usize);
            let text = String::from_utf16_lossy(text);
            LocalFree(out as HLOCAL);
            LocalFree(sd as HLOCAL);
            // Other tests have their containers on it at the same time.
            let text = text.trim_end_matches('\0').replace(')', ")\n");
            let text = text.replace('(', "\n(");
            text.lines()
                .filter(|ace| !ace.contains(";;;S-1-15-2-"))
                .collect()
        }
    }

    /// The logon's station is there for other programs too: a run only adds
    /// its container to it, and takes it off again.
    #[test]
    fn the_logons_window_station_is_left_as_it_was() {
        // As another program has it.
        let theirs = Station {
            handle: unsafe {
                let access = WINSTA_ALL_ACCESS | READ_CONTROL | WRITE_DAC;
                CreateWindowStationW(std::ptr::null(), 0, access, std::ptr::null())
            },
            guest: None,
        };
        assert!(!theirs.handle.is_null());
        let label = |text: &str| text.split_once("S:").map(|(_, label)| label.to_string());
        let before = security(theirs.handle);
        let guest = Sid::capability("roomwrap.test.station").unwrap();
        let ours = Station::of_logon(guest.as_ptr()).unwrap();
        let during = security(theirs.handle);
        assert_ne!(during, before);
        assert_eq!(label(&during), label(&before));
        drop(ours);
        assert_eq!(security(theirs.handle), before);
    }
}
