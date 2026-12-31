// SPDX-License-Identifier: Apache-2.0
//
// Derived from OpenAI Codex, codex-rs/windows-sandbox-rs/src/winutil.rs at commit
// 03236f1db794b3780121c3ac5701f697858fb5c5 (Apache License 2.0, see
// LICENSES/Apache-2.0.txt and NOTICE).
//
// Modified by the roomwrap authors: kept the wide-string, argument quoting
// and error formatting helpers, dropped the local account helpers, and folded
// in the cmd.exe script rule from codex-rs/windows-sandbox-rs/src/cmd_script.rs,
// extended to accept switches before /c and /k.

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use windows_sys::Win32::Foundation::HLOCAL;
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::System::Diagnostics::Debug::FORMAT_MESSAGE_ALLOCATE_BUFFER;
use windows_sys::Win32::System::Diagnostics::Debug::FORMAT_MESSAGE_FROM_SYSTEM;
use windows_sys::Win32::System::Diagnostics::Debug::FORMAT_MESSAGE_IGNORE_INSERTS;
use windows_sys::Win32::System::Diagnostics::Debug::FormatMessageW;

pub fn to_wide<S: AsRef<OsStr>>(s: S) -> Vec<u16> {
    let mut v: Vec<u16> = s.as_ref().encode_wide().collect();
    v.push(0);
    v
}

/// Quote a single Windows command-line argument following the rules used by
/// CommandLineToArgvW/CRT so that spaces, quotes, and backslashes are preserved.
/// Reference behavior matches Rust std::process::Command on Windows.
pub fn quote_windows_arg(arg: &str) -> String {
    let needs_quotes = arg.is_empty()
        || arg
            .chars()
            .any(|c| matches!(c, ' ' | '\t' | '\n' | '\r' | '"'));
    if !needs_quotes {
        return arg.to_string();
    }

    let mut quoted = String::with_capacity(arg.len() + 2);
    quoted.push('"');
    let mut backslashes = 0;
    for ch in arg.chars() {
        match ch {
            '\\' => {
                backslashes += 1;
            }
            '"' => {
                quoted.push_str(&"\\".repeat(backslashes * 2 + 1));
                quoted.push('"');
                backslashes = 0;
            }
            _ => {
                if backslashes > 0 {
                    quoted.push_str(&"\\".repeat(backslashes));
                    backslashes = 0;
                }
                quoted.push(ch);
            }
        }
    }
    if backslashes > 0 {
        quoted.push_str(&"\\".repeat(backslashes * 2));
    }
    quoted.push('"');
    quoted
}

/// Build the command line for `cmd.exe [/switches] /c SCRIPT...`.
///
/// cmd does not parse CRT quoting: escaping the script like a normal argument
/// would put literal backslashes before its quotes. With /s, cmd strips
/// exactly the outer pair of quotes and runs the rest as written.
///
/// A script split over several arguments is refused: cmd has no quoting that
/// keeps each one a single word, so an argument could turn into more script.
fn cmd_script_command_line(argv: &[String]) -> Option<Result<String, String>> {
    let (program, rest) = argv.split_first()?;
    let name = program.rsplit(['/', '\\']).next()?;
    if !(name.eq_ignore_ascii_case("cmd.exe") || name.eq_ignore_ascii_case("cmd"))
        || program.contains(['"', '\0'])
    {
        return None;
    }
    let run_at = rest
        .iter()
        .position(|arg| arg.eq_ignore_ascii_case("/c") || arg.eq_ignore_ascii_case("/k"))?;
    let (switches, script) = rest.split_at(run_at);
    let (run_switch, script) = script.split_first()?;
    if switches.iter().any(|s| {
        !s.starts_with('/') || s.contains([' ', '\t', '"', '\0']) || s.eq_ignore_ascii_case("/s")
    }) {
        return None;
    }
    let script = match script {
        [] => return None,
        [only] => only.clone(),
        _ => {
            return Some(Err(format!(
                "{program} {run_switch}: give the script as one argument"
            )));
        }
    };
    if script.contains('\0') {
        return None;
    }
    let mut line = format!("\"{program}\"");
    for switch in switches {
        line.push(' ');
        line.push_str(switch);
    }
    line.push_str(&format!(" /s {run_switch} \"{script}\""));
    Some(Ok(line))
}

/// Build a Windows command line for CreateProcess-style APIs.
pub fn argv_to_command_line(argv: &[String]) -> Result<String, String> {
    if let Some(command_line) = cmd_script_command_line(argv) {
        return command_line;
    }
    Ok(argv
        .iter()
        .map(|arg| quote_windows_arg(arg))
        .collect::<Vec<_>>()
        .join(" "))
}

// Produce a readable description for a Win32 error code.
pub fn format_last_error(err: i32) -> String {
    unsafe {
        let mut buf_ptr: *mut u16 = std::ptr::null_mut();
        let flags = FORMAT_MESSAGE_ALLOCATE_BUFFER
            | FORMAT_MESSAGE_FROM_SYSTEM
            | FORMAT_MESSAGE_IGNORE_INSERTS;
        let len = FormatMessageW(
            flags,
            std::ptr::null(),
            err as u32,
            0,
            // FORMAT_MESSAGE_ALLOCATE_BUFFER expects a pointer to receive the allocated buffer.
            // Cast &mut *mut u16 to *mut u16 as required by windows-sys.
            (&mut buf_ptr as *mut *mut u16) as *mut u16,
            0,
            std::ptr::null_mut(),
        );
        if len == 0 || buf_ptr.is_null() {
            return format!("Win32 error {err}");
        }
        let slice = std::slice::from_raw_parts(buf_ptr, len as usize);
        let mut s = String::from_utf16_lossy(slice);
        s = s.trim().to_string();
        let _ = LocalFree(buf_ptr as HLOCAL);
        s
    }
}

/// The user's profile folder, as Windows has it for the account roomwrap
/// runs as: looked up by the process's token, never read from the
/// environment, which the caller sets as it likes.
pub fn profile_dir() -> Option<std::path::PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::Security::TOKEN_QUERY;
    use windows_sys::Win32::System::Threading::GetCurrentProcess;
    use windows_sys::Win32::System::Threading::OpenProcessToken;
    use windows_sys::Win32::UI::Shell::GetUserProfileDirectoryW;

    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: our own process's token, closed below.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return None;
    }
    let mut buf = vec![0u16; 1024];
    let mut len = buf.len() as u32;
    // SAFETY: Windows writes at most `len` wide characters, NUL included.
    let ok = unsafe { GetUserProfileDirectoryW(token, buf.as_mut_ptr(), &mut len) } != 0;
    // SAFETY: the token opened above.
    unsafe { CloseHandle(token) };
    if !ok {
        return None;
    }
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    (end > 0).then(|| std::path::PathBuf::from(std::ffi::OsString::from_wide(&buf[..end])))
}

#[cfg(test)]
mod tests {
    use super::argv_to_command_line;

    fn line(argv: &[&str]) -> String {
        argv_to_command_line(&argv.iter().map(|s| s.to_string()).collect::<Vec<_>>()).unwrap()
    }

    #[test]
    fn a_cmd_script_in_several_arguments_is_refused() {
        let argv: Vec<String> = ["cmd.exe", "/c", "echo", "a\" & calc"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert!(argv_to_command_line(&argv).is_err());
    }

    #[test]
    fn cmd_scripts_are_passed_verbatim() {
        assert_eq!(
            line(&["cmd.exe", "/c", r#"echo hi> "C:\a b\x.txt""#]),
            r#""cmd.exe" /s /c "echo hi> "C:\a b\x.txt"""#
        );
        assert_eq!(
            line(&["cmd", "/d", "/C", "exit 7"]),
            r#""cmd" /d /s /C "exit 7""#
        );
    }

    #[test]
    fn other_programs_use_crt_quoting() {
        assert_eq!(
            line(&["pwsh.exe", "-Command", "Write-Output \"hi there\""]),
            r#"pwsh.exe -Command "Write-Output \"hi there\"""#
        );
        assert_eq!(line(&["cmd.exe", "/s", "/c", "x"]), "cmd.exe /s /c x");
        assert_eq!(line(&["cmd.exe", "/c"]), "cmd.exe /c");
        assert_eq!(line(&["other.exe", "/c", "a b"]), r#"other.exe /c "a b""#);
    }

    /// What a program gets back from its command line is what it was given.
    #[test]
    fn windows_takes_a_command_line_apart_as_it_was() {
        use windows_sys::Win32::UI::Shell::CommandLineToArgvW;
        let mut random = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = |below: usize| {
            random ^= random << 13;
            random ^= random >> 7;
            random ^= random << 17;
            random as usize % below
        };
        for _ in 0..5000 {
            let mut argv = vec!["program.exe".to_string()];
            for _ in 0..next(4) {
                let chars = ['\\', '\\', '"', ' ', '\t', 'a', 'é'];
                argv.push((0..next(7)).map(|_| chars[next(chars.len())]).collect());
            }
            let line = argv_to_command_line(&argv).unwrap();
            let mut count = 0;
            let got: Vec<String> = unsafe {
                let args = CommandLineToArgvW(super::to_wide(&line).as_ptr(), &mut count);
                let got = std::slice::from_raw_parts(args, count as usize)
                    .iter()
                    .map(|arg| {
                        let len = (0..).take_while(|&i| *arg.add(i) != 0).count();
                        String::from_utf16_lossy(std::slice::from_raw_parts(*arg, len))
                    })
                    .collect();
                super::LocalFree(args as super::HLOCAL);
                got
            };
            assert_eq!(got, argv, "{line}");
        }
    }

    #[test]
    fn an_error_says_what_windows_calls_it() {
        // Access denied, in whatever language Windows has.
        let text = super::format_last_error(5);
        let known = std::io::Error::from_raw_os_error(5).to_string();
        assert!(!text.is_empty() && known.starts_with(&text), "{text}");
        assert_eq!(super::format_last_error(-1), "Win32 error -1");
    }
}
