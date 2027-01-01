// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Start the command in its app container, inside a job object that kills
//! the whole process tree when the run ends, and wait for it.

use std::ffi::OsString;
use std::ffi::c_void;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::path::PathBuf;

use windows_sys::Win32::Foundation::CloseHandle;
use windows_sys::Win32::Foundation::GetHandleInformation;
use windows_sys::Win32::Foundation::GetLastError;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::Foundation::HANDLE_FLAG_INHERIT;
use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
use windows_sys::Win32::Foundation::SetHandleInformation;
use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
use windows_sys::Win32::Storage::FileSystem::FILE_TYPE_CHAR;
use windows_sys::Win32::Storage::FileSystem::GetFileType;
use windows_sys::Win32::System::Console::CTRL_BREAK_EVENT;
use windows_sys::Win32::System::Console::CTRL_C_EVENT;
use windows_sys::Win32::System::Console::GetConsoleMode;
use windows_sys::Win32::System::Console::GetStdHandle;
use windows_sys::Win32::System::Console::STD_ERROR_HANDLE;
use windows_sys::Win32::System::Console::STD_INPUT_HANDLE;
use windows_sys::Win32::System::Console::STD_OUTPUT_HANDLE;
use windows_sys::Win32::System::Console::SetConsoleCtrlHandler;
use windows_sys::Win32::System::IO::CancelSynchronousIo;
use windows_sys::Win32::System::JobObjects::CreateJobObjectW;
use windows_sys::Win32::System::JobObjects::JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
use windows_sys::Win32::System::JobObjects::JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
use windows_sys::Win32::System::JobObjects::JOB_OBJECT_UILIMIT_DESKTOP;
use windows_sys::Win32::System::JobObjects::JOB_OBJECT_UILIMIT_DISPLAYSETTINGS;
use windows_sys::Win32::System::JobObjects::JOB_OBJECT_UILIMIT_EXITWINDOWS;
use windows_sys::Win32::System::JobObjects::JOB_OBJECT_UILIMIT_GLOBALATOMS;
use windows_sys::Win32::System::JobObjects::JOB_OBJECT_UILIMIT_HANDLES;
use windows_sys::Win32::System::JobObjects::JOB_OBJECT_UILIMIT_READCLIPBOARD;
use windows_sys::Win32::System::JobObjects::JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS;
use windows_sys::Win32::System::JobObjects::JOB_OBJECT_UILIMIT_WRITECLIPBOARD;
use windows_sys::Win32::System::JobObjects::JOBOBJECT_BASIC_UI_RESTRICTIONS;
use windows_sys::Win32::System::JobObjects::JOBOBJECT_EXTENDED_LIMIT_INFORMATION;
use windows_sys::Win32::System::JobObjects::JobObjectBasicUIRestrictions;
use windows_sys::Win32::System::JobObjects::JobObjectExtendedLimitInformation;
use windows_sys::Win32::System::JobObjects::SetInformationJobObject;
use windows_sys::Win32::System::JobObjects::TerminateJobObject;
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;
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

use super::super::fault::step;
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
/// nothing the command started outlives the run. With `off_screen`
/// they also get no clipboard and only their own atoms and windows.
fn create_job(off_screen: bool) -> Result<OwnedHandle, Error> {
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
    if off_screen {
        let limits = JOBOBJECT_BASIC_UI_RESTRICTIONS {
            UIRestrictionsClass: JOB_OBJECT_UILIMIT_DESKTOP
                | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS
                | JOB_OBJECT_UILIMIT_EXITWINDOWS
                | JOB_OBJECT_UILIMIT_GLOBALATOMS
                | JOB_OBJECT_UILIMIT_HANDLES
                | JOB_OBJECT_UILIMIT_READCLIPBOARD
                | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS
                | JOB_OBJECT_UILIMIT_WRITECLIPBOARD,
        };
        let ok = unsafe {
            SetInformationJobObject(
                job.0,
                JobObjectBasicUIRestrictions,
                &limits as *const _ as *const c_void,
                std::mem::size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>() as u32,
            )
        };
        if ok == 0 {
            return Err(Error::Setup(format!(
                "SetInformationJobObject: {}",
                last_error()
            )));
        }
    }
    Ok(job)
}

/// UTF-16 environment block, sorted case-insensitively as Windows expects.
fn environment_block(env: &[(OsString, OsString)]) -> Vec<u16> {
    let upper = |k: &OsString| k.to_string_lossy().to_uppercase();
    let mut entries: Vec<&(OsString, OsString)> = env.iter().collect();
    entries.sort_by(|a, b| upper(&a.0).cmp(&upper(&b.0)).then(a.0.cmp(&b.0)));
    let mut block = Vec::new();
    for (key, value) in entries {
        block.extend(key.encode_wide());
        block.push(u16::from(b'='));
        block.extend(value.encode_wide());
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
/// A command on a console of its own gets no Ctrl+C from the terminal, so
/// roomwrap stops it instead, as bubblewrap's command goes when bwrap is
/// interrupted.
unsafe extern "system" fn ignore_interrupts(ctrl_type: u32) -> BOOL {
    let interrupt = ctrl_type == CTRL_C_EVENT || ctrl_type == CTRL_BREAK_EVENT;
    if interrupt {
        let jobs = OWN_CONSOLE_JOBS.lock().unwrap_or_else(|e| e.into_inner());
        for job in jobs.iter() {
            // STATUS_CONTROL_C_EXIT, what a console program interrupted by
            // Ctrl+C exits with.
            unsafe { TerminateJobObject(*job as HANDLE, 0xC000_013A) };
        }
    }
    BOOL::from(interrupt)
}

/// The jobs of the commands running on a console of their own.
static OWN_CONSOLE_JOBS: std::sync::Mutex<Vec<usize>> = std::sync::Mutex::new(Vec::new());

/// Listed in `OWN_CONSOLE_JOBS` until dropped.
struct Interruptible(usize);

impl Interruptible {
    fn new(job: HANDLE) -> Self {
        let job = job as usize;
        OWN_CONSOLE_JOBS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(job);
        Self(job)
    }
}

impl Drop for Interruptible {
    fn drop(&mut self) {
        let mut jobs = OWN_CONSOLE_JOBS.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(i) = jobs.iter().position(|j| *j == self.0) {
            jobs.remove(i);
        }
    }
}

/// The standard handles to pass on, made inheritable for the call that
/// starts the command; dropping this puts back how they were, so no other
/// child of this process inherits them. Missing or invalid ones are left out.
struct StdHandles {
    handles: [HANDLE; 3],
    before: Vec<(HANDLE, u32)>,
    /// They are the whole process's, so runs on other threads wait.
    _turn: std::sync::MutexGuard<'static, ()>,
}

impl StdHandles {
    fn turn() -> std::sync::MutexGuard<'static, ()> {
        static TURN: std::sync::Mutex<()> = std::sync::Mutex::new(());
        TURN.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn take() -> Self {
        let _turn = Self::turn();
        let mut before = Vec::new();
        let handles = [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE].map(|which| {
            let handle = unsafe { GetStdHandle(which) };
            if handle.is_null() || handle == INVALID_HANDLE_VALUE {
                return std::ptr::null_mut();
            }
            let mut flags = 0u32;
            if unsafe { GetHandleInformation(handle, &mut flags) } == 0 {
                return std::ptr::null_mut();
            }
            if unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) }
                == 0
            {
                return std::ptr::null_mut();
            }
            if !before.iter().any(|(h, _)| *h == handle) {
                before.push((handle, flags & HANDLE_FLAG_INHERIT));
            }
            handle
        });
        Self {
            handles,
            before,
            _turn,
        }
    }
}

impl Drop for StdHandles {
    fn drop(&mut self) {
        for (handle, flags) in &self.before {
            unsafe { SetHandleInformation(*handle, HANDLE_FLAG_INHERIT, *flags) };
        }
    }
}

fn is_console(handle: HANDLE) -> bool {
    let mut mode = 0u32;
    !handle.is_null() && unsafe { GetConsoleMode(handle, &mut mode) } != 0
}

/// A console handle, or one that may be: a console output handle opened for
/// writing only fails `GetConsoleMode`, but is a character device too.
fn may_be_console(handle: HANDLE) -> bool {
    is_console(handle)
        || (!handle.is_null()
            && handle != INVALID_HANDLE_VALUE
            && unsafe { GetFileType(handle) } == FILE_TYPE_CHAR)
}

/// Pipes standing in for console handles, and the threads that copy
/// between them and roomwrap's own standard handles.
#[derive(Default)]
struct Relays {
    /// The command's ends, closed in roomwrap once the command has them.
    child_ends: Vec<OwnedHandle>,
    output: Vec<std::thread::JoinHandle<()>>,
    input: Option<std::thread::JoinHandle<()>>,
}

impl Relays {
    /// A pipe standing in for `handle`, roomwrap's standard handle `which`
    /// (0 input, 1 output, 2 error); returns the command's end. Bytes pass
    /// as they are, with no change of encoding, as if the command had the
    /// handle itself.
    fn add(&mut self, which: usize, handle: HANDLE) -> std::io::Result<HANDLE> {
        use std::io::Read;
        use std::io::Write;
        use std::os::windows::io::FromRawHandle;

        let (mut read, mut write): (HANDLE, HANDLE) = (std::ptr::null_mut(), std::ptr::null_mut());
        if unsafe { CreatePipe(&mut read, &mut write, std::ptr::null(), 0) } == 0 {
            return Err(std::io::Error::last_os_error());
        }
        let (ours, theirs) = if which == 0 {
            (write, read)
        } else {
            (read, write)
        };
        self.child_ends.push(OwnedHandle(theirs));
        if unsafe { SetHandleInformation(theirs, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) } == 0 {
            unsafe { CloseHandle(ours) };
            return Err(std::io::Error::last_os_error());
        }
        let pipe = unsafe { std::fs::File::from_raw_handle(ours as _) };
        // roomwrap's own handle, borrowed: never closed here.
        let std =
            std::mem::ManuallyDrop::new(unsafe { std::fs::File::from_raw_handle(handle as _) });
        let copy = |mut from: &std::fs::File, mut to: &std::fs::File| {
            let mut buf = [0u8; 8192];
            while let Ok(n) = from.read(&mut buf) {
                if n == 0 || to.write_all(&buf[..n]).is_err() {
                    break;
                }
            }
        };
        let thread = std::thread::spawn(move || {
            if which == 0 {
                copy(&std, &pipe);
            } else {
                copy(&pipe, &std);
            }
        });
        if which == 0 {
            self.input = Some(thread);
        } else {
            self.output.push(thread);
        }
        Ok(theirs)
    }

    /// The command has its ends: close roomwrap's copies, so the output
    /// pipes end when the command's side closes.
    fn started(&mut self) {
        self.child_ends.clear();
    }

    /// Wait for what the command wrote to be passed on, and stop reading
    /// roomwrap's input, so nothing typed after the run is taken.
    fn finish(self) {
        for thread in self.output {
            let _ = thread.join();
        }
        if let Some(input) = self.input {
            use std::os::windows::io::AsRawHandle;
            for _ in 0..100 {
                if input.is_finished() {
                    let _ = input.join();
                    return;
                }
                unsafe { CancelSynchronousIo(input.as_raw_handle() as HANDLE) };
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            // Still waiting on a read that can't be cancelled: left behind,
            // it ends with roomwrap.
        }
    }
}

/// The variable `name` of `env`, the way Windows looks names up.
fn env_var(env: &[(OsString, OsString)], name: &str) -> Option<String> {
    env.iter()
        .rev()
        .find(|(k, _)| crate::policy::same_var(k, name.as_ref()))
        .map(|(_, v)| v.to_string_lossy().into_owned())
}

/// The program `argv[0]` names. A bare name is looked up in the command's
/// `PATH` (roomwrap's own when the command has none) and then Windows' own
/// folders, never in the working folder or roomwrap's folder, where Windows
/// would look first and where a file planted by an earlier run could stand
/// in for the program. A path is taken from the working folder.
fn resolve_program(
    program: &str,
    cwd: &Path,
    env: &[(OsString, OsString)],
) -> Result<PathBuf, String> {
    let given = Path::new(program);
    let exts: Vec<String> = if given.extension().is_some() {
        vec![String::new()]
    } else {
        env_var(env, "PATHEXT")
            .or_else(|| std::env::var("PATHEXT").ok())
            .unwrap_or_else(|| ".COM;.EXE;.BAT;.CMD".to_string())
            .split(';')
            .filter(|e| !e.is_empty())
            .map(str::to_string)
            .collect()
    };
    let dirs: Vec<PathBuf> = if program.contains(['\\', '/', ':']) {
        vec![cwd.to_path_buf()]
    } else {
        let path = env_var(env, "PATH")
            .or_else(|| std::env::var("PATH").ok())
            .unwrap_or_default();
        let windows = super::system_root();
        path.split(';')
            .filter(|d| !d.trim().is_empty())
            .map(|d| PathBuf::from(d.trim().trim_matches('"')))
            .filter(|d| d.is_absolute())
            .chain([windows.join("System32"), windows])
            .collect()
    };
    for dir in dirs {
        for ext in &exts {
            let candidate = dir.join(format!("{program}{ext}"));
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
    }
    Err(format!("{program}: not found"))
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
    env: &[(OsString, OsString)],
    desktop: Option<*mut u16>,
    new_session: bool,
) -> Result<u32, Error> {
    step("make the job").map_err(|e| Error::Setup(e.to_string()))?;
    let job = create_job(desktop.is_some())?;

    let std = StdHandles::take();
    let mut std_handles = std.handles;
    // A command attached to roomwrap's console could read what the console
    // showed, type into it, and send Ctrl+Break to every process on it. It
    // gets a hidden console of its own whenever none of its standard
    // handles is a console, and with --new-session always: then any console
    // handle is swapped for a pipe that roomwrap relays.
    let consoles = std_handles.map(is_console);
    let own_console = new_session || !consoles.iter().any(|c| *c);
    let mut relays = Relays::default();
    if new_session {
        for (i, handle) in std_handles.iter_mut().enumerate() {
            if may_be_console(*handle) {
                *handle = relays
                    .add(i, *handle)
                    .map_err(|e| Error::Setup(format!("relay: {e}")))?;
            }
        }
    }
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

    step("start the command").map_err(|e| Error::Spawn(e.to_string()))?;
    let program = resolve_program(&argv[0], cwd, env).map_err(Error::Spawn)?;
    let mut argv = argv.to_vec();
    argv[0] = program.to_string_lossy().into_owned();
    let command_line = argv_to_command_line(&argv).map_err(Error::Spawn)?;
    let mut command_line_w = to_wide(&command_line);
    // Name the program outright where Windows allows it; a script goes by
    // its full path on the command line.
    let is_binary = program
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("exe") || e.eq_ignore_ascii_case("com"));
    let program_w = to_wide(&program);
    // Windows starts nothing in a container without LOCALAPPDATA, and points
    // it at the container's own folder whatever it says.
    let mut env = env.to_vec();
    if env_var(&env, "LOCALAPPDATA").is_none() {
        env.push(("LOCALAPPDATA".into(), super::system_root().into()));
    }
    let env_block = environment_block(&env);
    let cwd_w = to_wide(cwd);
    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };

    unsafe {
        SetConsoleCtrlHandler(Some(ignore_interrupts), 1);
    }
    let ok = unsafe {
        CreateProcessW(
            if is_binary {
                program_w.as_ptr()
            } else {
                std::ptr::null()
            },
            command_line_w.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            BOOL::from(inherit_handles),
            CREATE_UNICODE_ENVIRONMENT
                | EXTENDED_STARTUPINFO_PRESENT
                | if own_console { CREATE_NO_WINDOW } else { 0 },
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
    drop(std);
    relays.started();
    let interruptible = own_console.then(|| Interruptible::new(job.0));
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
    // Dropping `job` kills anything the command left running, which also
    // closes what is left of the output pipes.
    drop(interruptible);
    drop(job);
    relays.finish();
    Ok(code)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs on several threads each have them inheritable while they need
    /// them, and leave them as they were.
    #[test]
    fn standard_handles_are_inheritable_only_while_a_run_starts() {
        let out = unsafe { GetStdHandle(STD_OUTPUT_HANDLE) };
        let get = || {
            let mut flags = 0u32;
            assert_ne!(unsafe { GetHandleInformation(out, &mut flags) }, 0);
            flags & HANDLE_FLAG_INHERIT
        };
        let set = |flags| {
            let _turn = StdHandles::turn();
            let before = get();
            assert_ne!(
                unsafe { SetHandleInformation(out, HANDLE_FLAG_INHERIT, flags) },
                0
            );
            before
        };
        let before = set(0);
        let address = out as usize;
        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(move || {
                    for _ in 0..200 {
                        let std = StdHandles::take();
                        std::thread::yield_now();
                        let mut flags = 0u32;
                        unsafe { GetHandleInformation(address as HANDLE, &mut flags) };
                        assert_ne!(flags & HANDLE_FLAG_INHERIT, 0);
                        drop(std);
                    }
                });
            }
        });
        assert_eq!(set(before), 0);
    }

    #[test]
    fn environment_block_is_sorted_and_double_terminated() {
        let env = vec![("b".into(), "2".into()), ("A".into(), "1".into())];
        let block = environment_block(&env);
        let text = String::from_utf16(&block).unwrap();
        assert_eq!(text, "A=1\0b=2\0\0");
        assert_eq!(String::from_utf16(&environment_block(&[])).unwrap(), "\0\0");
    }
}
