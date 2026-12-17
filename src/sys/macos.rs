// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Seatbelt backend for macOS.
//!
//! The command starts under a Seatbelt profile made for the run (see
//! `seatbelt`), applied in the child between fork and exec, the way
//! `sandbox-exec -p` does. Like a fresh bubblewrap sandbox it can read only
//! macOS' own folders and what the rules give it. Every run gets its own
//! temp folder, deleted after the run, in TMPDIR, TMP and TEMP.
//!
//! When roomwrap's standard input is not a terminal, the command runs in a
//! process group of its own, and the whole group is killed when the command
//! exits, when roomwrap is told to stop, or when roomwrap's parent dies.

use std::ffi::CString;
use std::ffi::c_char;
use std::io;
use std::os::unix::process::CommandExt;
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::path::PathBuf;
use std::sync::atomic::AtomicI32;
use std::sync::atomic::Ordering;

use crate::Access;
use crate::Command;
use crate::Error;
use crate::ExitCode;
use crate::Policy;
use crate::sys::seatbelt;

unsafe extern "C" {
    // libsandbox, part of libSystem. The same calls `sandbox-exec -p` makes.
    fn sandbox_init_with_parameters(
        profile: *const c_char,
        flags: u64,
        parameters: *const *const c_char,
        errorbuf: *mut *mut c_char,
    ) -> libc::c_int;
    fn sandbox_free_error(errorbuf: *mut c_char);
}

/// Canonicalize the rules' paths, refusing missing paths and the root. For
/// the same path the last rule wins.
fn resolve_rules(policy: &Policy) -> Result<Vec<(PathBuf, Access)>, Error> {
    let mut out: Vec<(PathBuf, Access)> = Vec::new();
    for rule in &policy.rules {
        let canonical = std::fs::canonicalize(&rule.path)
            .map_err(|e| Error::InvalidPolicy(format!("{}: {e}", rule.path.display())))?;
        if canonical.parent().is_none() {
            return Err(Error::InvalidPolicy(format!(
                "{}: refusing a filesystem root",
                rule.path.display()
            )));
        }
        push_rule(&mut out, canonical, rule.access);
    }
    Ok(out)
}

fn push_rule(rules: &mut Vec<(PathBuf, Access)>, path: PathBuf, access: Access) {
    rules.retain(|(seen, _)| *seen != path);
    rules.push((path, access));
}

/// A temp folder for one run, removed when dropped.
struct RunTemp(PathBuf);

impl RunTemp {
    fn create() -> Result<Self, Error> {
        use std::os::unix::fs::DirBuilderExt;
        let base = std::fs::canonicalize(std::env::temp_dir())
            .map_err(|e| Error::Setup(format!("temp folder: {e}")))?;
        let pid = std::process::id();
        for attempt in 0..100u32 {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.subsec_nanos())
                .unwrap_or(0);
            let dir = base.join(format!("roomwrap.{pid}.{nanos:08x}{attempt:02x}"));
            match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
                Ok(()) => return Ok(Self(dir)),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(Error::Setup(format!("{}: {e}", dir.display()))),
            }
        }
        Err(Error::Setup(
            "could not create a temp folder for the run".into(),
        ))
    }
}

impl Drop for RunTemp {
    fn drop(&mut self) {
        if let Err(e) = std::fs::remove_dir_all(&self.0)
            && e.kind() != io::ErrorKind::NotFound
        {
            eprintln!(
                "roomwrap: warning: could not remove the run's temp folder {}: {e}",
                self.0.display()
            );
        }
    }
}

/// The command's process group when it has one of its own, else its pid as
/// a negative number; 0 before it starts. Read by the signal handlers.
static TARGET: AtomicI32 = AtomicI32::new(0);
/// Whether `TARGET` names a process group.
static OWN_GROUP: AtomicI32 = AtomicI32::new(0);

fn kill_target(signal: libc::c_int) {
    let target = TARGET.load(Ordering::SeqCst);
    if target == 0 {
        return;
    }
    // SAFETY: plain syscalls on a pid we started.
    unsafe {
        if OWN_GROUP.load(Ordering::SeqCst) != 0 {
            libc::killpg(target, signal);
        } else {
            libc::kill(target, signal);
        }
    }
}

extern "C" fn forward(signal: libc::c_int) {
    kill_target(signal);
}

/// Pass the signals that ask roomwrap to stop on to the command. In the
/// terminal's own process group, Ctrl-C and Ctrl-\ already reach the
/// command; roomwrap ignores them so it lives to clean up after it.
fn handle_signals(own_group: bool) {
    // SAFETY: installing handlers that only make async-signal-safe calls.
    unsafe {
        for signal in [libc::SIGTERM, libc::SIGHUP] {
            libc::signal(signal, forward as *const () as libc::sighandler_t);
        }
        for signal in [libc::SIGINT, libc::SIGQUIT] {
            let handler = if own_group {
                forward as *const () as libc::sighandler_t
            } else {
                libc::SIG_IGN
            };
            libc::signal(signal, handler);
        }
    }
}

/// Kill the command when roomwrap's parent dies, as bubblewrap's
/// `--die-with-parent` does.
fn watch_parent(temp: PathBuf) {
    // SAFETY: getppid has no preconditions.
    let parent = unsafe { libc::getppid() };
    if parent <= 1 {
        return;
    }
    std::thread::spawn(move || {
        // SAFETY: a kqueue watching one pid for its exit; all values are
        // plain data.
        unsafe {
            let queue = libc::kqueue();
            if queue < 0 {
                return;
            }
            let mut change: libc::kevent = std::mem::zeroed();
            change.ident = parent as usize;
            change.filter = libc::EVFILT_PROC;
            change.flags = libc::EV_ADD | libc::EV_ONESHOT;
            change.fflags = libc::NOTE_EXIT;
            let mut event: libc::kevent = std::mem::zeroed();
            let n = libc::kevent(queue, &change, 1, &mut event, 1, std::ptr::null());
            // The parent may have died before the watch started.
            if n > 0 || libc::getppid() != parent {
                kill_target(libc::SIGKILL);
                let _ = std::fs::remove_dir_all(&temp);
                libc::_exit(125);
            }
        }
    });
}

fn cstring(text: &str, what: &str) -> Result<CString, Error> {
    CString::new(text).map_err(|_| Error::InvalidPolicy(format!("{what} contains a NUL byte")))
}

pub(crate) fn run(policy: &Policy, command: &Command) -> Result<ExitCode, Error> {
    let mut rules: Vec<(PathBuf, Access)> = Vec::new();
    for dir in seatbelt::SYSTEM_READ_ONLY {
        if let Ok(path) = std::fs::canonicalize(dir) {
            push_rule(&mut rules, path, Access::ReadOnly);
        }
    }
    let temp = RunTemp::create()?;
    push_rule(&mut rules, temp.0.clone(), Access::ReadWrite);
    for (path, access) in resolve_rules(policy)? {
        push_rule(&mut rules, path, access);
    }
    let profile = seatbelt::profile(&rules, policy.network, policy.desktop);

    // Everything the child needs is built here, before the fork.
    let profile_text = cstring(&profile.text, "the profile")?;
    let mut param_strings: Vec<CString> = Vec::new();
    for (key, value) in &profile.params {
        param_strings.push(cstring(key, "a parameter name")?);
        param_strings.push(cstring(value, value)?);
    }
    let mut param_ptrs: Vec<*const c_char> = param_strings.iter().map(|s| s.as_ptr()).collect();
    param_ptrs.push(std::ptr::null());

    let temp_dir = temp.0.to_string_lossy().into_owned();
    let mut base: Vec<(String, String)> = std::env::vars().collect();
    for key in ["TMPDIR", "TMP", "TEMP"] {
        base.retain(|(k, _)| k != key);
        base.push((key.to_string(), temp_dir.clone()));
    }
    let mut env = command.environment(base);
    for key in ["TMPDIR", "TMP", "TEMP"] {
        if !env.iter().any(|(k, _)| k == key) && !command.unset_env.iter().any(|k| k == key) {
            env.push((key.to_string(), temp_dir.clone()));
        }
    }

    // SAFETY: isatty has no preconditions.
    let own_group = unsafe { libc::isatty(libc::STDIN_FILENO) } == 0;
    let mut child = std::process::Command::new(&command.argv[0]);
    child.args(&command.argv[1..]).env_clear().envs(env);
    if let Some(dir) = &command.cwd {
        child.current_dir(dir);
    }
    // Addresses as integers, since the closure must be Send.
    let profile_ptr = profile_text.as_ptr() as usize;
    let params_ptr = param_ptrs.as_ptr() as usize;
    // SAFETY: the closure runs in the forked child before exec and only
    // makes the calls `sandbox-exec` makes there; the pointers stay valid
    // because the strings outlive the spawn.
    unsafe {
        child.pre_exec(move || {
            for signal in [libc::SIGINT, libc::SIGQUIT, libc::SIGTERM, libc::SIGHUP] {
                libc::signal(signal, libc::SIG_DFL);
            }
            if own_group && libc::setpgid(0, 0) != 0 {
                return Err(io::Error::last_os_error());
            }
            let mut error: *mut c_char = std::ptr::null_mut();
            if sandbox_init_with_parameters(
                profile_ptr as *const c_char,
                0,
                params_ptr as *const *const c_char,
                &mut error,
            ) != 0
            {
                if !error.is_null() {
                    let prefix = b"roomwrap: the sandbox profile was refused: ";
                    libc::write(libc::STDERR_FILENO, prefix.as_ptr().cast(), prefix.len());
                    libc::write(libc::STDERR_FILENO, error.cast(), libc::strlen(error));
                    libc::write(libc::STDERR_FILENO, b"\n".as_ptr().cast(), 1);
                    sandbox_free_error(error);
                }
                return Err(io::Error::other("sandbox_init failed"));
            }
            Ok(())
        });
    }

    let mut process = child
        .spawn()
        .map_err(|e| Error::Spawn(format!("{}: {e}", Path::new(&command.argv[0]).display())))?;
    let pid = process.id() as i32;
    OWN_GROUP.store(own_group as i32, Ordering::SeqCst);
    TARGET.store(pid, Ordering::SeqCst);
    handle_signals(own_group);
    watch_parent(temp.0.clone());
    drop(param_ptrs);
    drop(profile_text);
    drop(param_strings);

    let status = process
        .wait()
        .map_err(|e| Error::Spawn(format!("waiting for the command: {e}")))?;
    if own_group {
        // Whatever the command left running goes with it.
        kill_target(libc::SIGKILL);
    }
    TARGET.store(0, Ordering::SeqCst);
    drop(temp);
    let code = match (status.code(), status.signal()) {
        (Some(code), _) => code as u32,
        (None, Some(signal)) => 128 + signal as u32,
        (None, None) => 1,
    };
    Ok(code)
}

/// Runs leave nothing behind on macOS, so there is nothing to remove.
pub(crate) fn revoke(policy: &Policy) -> Result<(), Error> {
    resolve_rules(policy).map(|_| ())
}

/// macOS does not block loopback for a sandbox with the network on, so
/// there is nothing to allow.
pub(crate) fn allow_loopback() -> Result<(), Error> {
    Ok(())
}

pub(crate) fn disallow_loopback() -> Result<(), Error> {
    Ok(())
}
