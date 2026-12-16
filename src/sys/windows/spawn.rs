// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Start the command in its app container, inside a job object that kills
//! the whole process tree when the run ends, and wait for it.

use std::ffi::c_void;
use std::path::Path;

use windows_sys::Win32::Foundation::CloseHandle;
use windows_sys::Win32::Foundation::GetLastError;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::Foundation::HANDLE_FLAG_INHERIT;
use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
use windows_sys::Win32::Foundation::SetHandleInformation;
use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
use windows_sys::Win32::System::Console::CTRL_BREAK_EVENT;
use windows_sys::Win32::System::Console::CTRL_C_EVENT;
use windows_sys::Win32::System::Console::GetStdHandle;
use windows_sys::Win32::System::Console::STD_ERROR_HANDLE;
use windows_sys::Win32::System::Console::STD_INPUT_HANDLE;
use windows_sys::Win32::System::Console::STD_OUTPUT_HANDLE;
use windows_sys::Win32::System::Console::SetConsoleCtrlHandler;
use windows_sys::Win32::System::JobObjects::CreateJobObjectW;
use windows_sys::Win32::System::JobObjects::JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
use windows_sys::Win32::System::JobObjects::JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
use windows_sys::Win32::System::JobObjects::JOBOBJECT_EXTENDED_LIMIT_INFORMATION;
use windows_sys::Win32::System::JobObjects::JobObjectExtendedLimitInformation;
use windows_sys::Win32::System::JobObjects::SetInformationJobObject;
use windows_sys::Win32::System::Threading::CREATE_UNICODE_ENVIRONMENT;
use windows_sys::Win32::System::Threading::CreateProcessW;
use windows_sys::Win32::System::Threading::EXTENDED_STARTUPINFO_PRESENT;
use windows_sys::Win32::System::Threading::GetExitCodeProcess;
use windows_sys::Win32::System::Threading::INFINITE;
use windows_sys::Win32::System::Threading::PROCESS_INFORMATION;
use windows_sys::Win32::System::Threading::STARTF_USESTDHANDLES;
use windows_sys::Win32::System::Threading::STARTUPINFOEXW;
use windows_sys::Win32::System::Threading::WaitForSingleObject;
use windows_sys::core::BOOL;

use super::proc_thread_attr::ProcThreadAttributeList;
use super::winutil::argv_to_command_line;
use super::winutil::format_last_error;
use super::winutil::to_wide;
use crate::Error;

/// Closes a kernel handle when dropped.
struct OwnedHandle(HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

fn last_error() -> String {
    let code = unsafe { GetLastError() } as i32;
    format!("{} (error {code})", format_last_error(code))
}

/// A job that kills every process in it once its last handle closes, so
/// nothing the command started outlives the run.
fn create_kill_on_close_job() -> Result<OwnedHandle, Error> {
    let job = OwnedHandle(unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) });
    if job.0.is_null() {
        return Err(Error::Setup(format!("CreateJobObjectW: {}", last_error())));
    }
    let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
    limits.BasicLimitInformation.LimitFlags =
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
    let ok = unsafe {
        SetInformationJobObject(
            job.0,
            JobObjectExtendedLimitInformation,
            &limits as *const _ as *const c_void,
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    };
    if ok == 0 {
        return Err(Error::Setup(format!(
            "SetInformationJobObject: {}",
            last_error()
        )));
    }
    Ok(job)
}

/// UTF-16 environment block, sorted case-insensitively as Windows expects.
fn environment_block(env: &[(String, String)]) -> Vec<u16> {
    let mut entries: Vec<&(String, String)> = env.iter().collect();
    entries.sort_by(|a, b| {
        a.0.to_uppercase()
            .cmp(&b.0.to_uppercase())
            .then(a.0.cmp(&b.0))
    });
    let mut block = Vec::new();
    for (key, value) in entries {
        let mut entry = to_wide(format!("{key}={value}"));
        entry.pop();
        block.extend_from_slice(&entry);
        block.push(0);
    }
    if block.is_empty() {
        block.push(0);
    }
    block.push(0);
    block
}

/// While the command runs, Ctrl+C and Ctrl+Break reach it through the shared
/// console; roomwrap ignores them and waits for the command to exit.
unsafe extern "system" fn ignore_interrupts(ctrl_type: u32) -> BOOL {
    BOOL::from(ctrl_type == CTRL_C_EVENT || ctrl_type == CTRL_BREAK_EVENT)
}

/// The standard handles to pass on, made inheritable. Missing or invalid
/// ones are left out.
fn inheritable_std_handles() -> [HANDLE; 3] {
    [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE].map(|which| {
        let handle = unsafe { GetStdHandle(which) };
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return std::ptr::null_mut();
        }
        if unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) } == 0 {
            return std::ptr::null_mut();
        }
        handle
    })
}

/// Run `argv` in the app container `container` with `capabilities` and
/// return its exit code. `desktop`, when given, is the NUL-terminated
/// `station\desktop` to start it on.
///
/// # Safety
/// `container` and every capability must be valid SIDs for the whole call.
pub(crate) unsafe fn run_in_container(
    container: *mut c_void,
    capabilities: &[*mut c_void],
    argv: &[String],
    cwd: &Path,
    env: &[(String, String)],
    desktop: Option<*mut u16>,
) -> Result<u32, Error> {
    let job = create_kill_on_close_job()?;

    let std_handles = inheritable_std_handles();
    let mut inherited: Vec<HANDLE> = Vec::new();
    for handle in std_handles {
        if !handle.is_null() && !inherited.contains(&handle) {
            inherited.push(handle);
        }
    }

    let attr_count = if inherited.is_empty() { 2 } else { 3 };
    let mut attrs = ProcThreadAttributeList::new(attr_count)
        .map_err(|e| Error::Setup(format!("process attribute list: {e}")))?;
    unsafe { attrs.set_security_capabilities(container, capabilities) }
        .map_err(|e| Error::Setup(format!("app container attribute: {e}")))?;
    attrs
        .set_job(job.0)
        .map_err(|e| Error::Setup(format!("process job attribute: {e}")))?;
    let inherit_handles = !inherited.is_empty();
    if inherit_handles {
        attrs
            .set_handle_list(inherited)
            .map_err(|e| Error::Setup(format!("process handle list: {e}")))?;
    }

    let mut si: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
    si.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
    if inherit_handles {
        si.StartupInfo.dwFlags |= STARTF_USESTDHANDLES;
        si.StartupInfo.hStdInput = std_handles[0];
        si.StartupInfo.hStdOutput = std_handles[1];
        si.StartupInfo.hStdError = std_handles[2];
    }
    si.lpAttributeList = attrs.as_mut_ptr();
    if let Some(desktop) = desktop {
        si.StartupInfo.lpDesktop = desktop;
    }

    let command_line = argv_to_command_line(argv);
    let mut command_line_w = to_wide(&command_line);
    let env_block = environment_block(env);
    let cwd_w = to_wide(cwd);
    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };

    unsafe {
        SetConsoleCtrlHandler(Some(ignore_interrupts), 1);
    }
    let ok = unsafe {
        CreateProcessW(
            std::ptr::null(),
            command_line_w.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            BOOL::from(inherit_handles),
            CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT,
            env_block.as_ptr() as *const c_void,
            cwd_w.as_ptr(),
            &si.StartupInfo,
            &mut pi,
        )
    };
    if ok == 0 {
        let err = last_error();
        unsafe {
            SetConsoleCtrlHandler(Some(ignore_interrupts), 0);
        }
        return Err(Error::Spawn(format!("{}: {err}", argv[0])));
    }
    let process = OwnedHandle(pi.hProcess);
    drop(OwnedHandle(pi.hThread));

    let waited = unsafe { WaitForSingleObject(process.0, INFINITE) };
    let mut code: u32 = 0;
    let got_code = unsafe { GetExitCodeProcess(process.0, &mut code) };
    unsafe {
        SetConsoleCtrlHandler(Some(ignore_interrupts), 0);
    }
    if waited != WAIT_OBJECT_0 || got_code == 0 {
        return Err(Error::Spawn(format!(
            "waiting for {}: {}",
            argv[0],
            last_error()
        )));
    }
    // Dropping `job` kills anything the command left running.
    drop(job);
    Ok(code)
}

#[cfg(test)]
mod tests {
    use super::environment_block;

    #[test]
    fn environment_block_is_sorted_and_double_terminated() {
        let env = vec![
            ("b".to_string(), "2".to_string()),
            ("A".to_string(), "1".to_string()),
        ];
        let block = environment_block(&env);
        let text = String::from_utf16(&block).unwrap();
        assert_eq!(text, "A=1\0b=2\0\0");
        assert_eq!(String::from_utf16(&environment_block(&[])).unwrap(), "\0\0");
    }
}
