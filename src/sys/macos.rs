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
//! session of its own, with no terminal to type into, and the whole process
//! group is killed when the command exits, when roomwrap is told to stop, or
//! when roomwrap's parent dies. Only standard input, output and error are
//! passed on; every other open file is closed for the command.

use std::ffi::CString;
use std::ffi::OsString;
use std::ffi::c_char;
use std::io;
use std::os::unix::ffi::OsStringExt;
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

/// The path the kernel gives `path`'s file: no symlinks, `/private/tmp` for
/// `/tmp`, and each name spelled as on disk, whatever case it was given in.
/// Seatbelt compares this spelling, so a rule must use it too.
fn real_path(path: &Path) -> io::Result<PathBuf> {
    use std::os::unix::ffi::OsStrExt;
    let canonical = std::fs::canonicalize(path)?;
    let c = CString::new(canonical.as_os_str().as_bytes())
        .map_err(|_| io::Error::other("the path contains a NUL byte"))?;
    // SAFETY: an event-only open (no read access needed), F_GETPATH into a
    // buffer of MAXPATHLEN bytes, and a close.
    unsafe {
        let fd = libc::open(c.as_ptr(), libc::O_EVTONLY | libc::O_CLOEXEC);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut buf = vec![0u8; libc::PATH_MAX as usize];
        let ok = libc::fcntl(fd, libc::F_GETPATH, buf.as_mut_ptr());
        libc::close(fd);
        if ok < 0 {
            return Err(io::Error::last_os_error());
        }
        let len = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        buf.truncate(len);
        Ok(PathBuf::from(std::ffi::OsString::from_vec(buf)))
    }
}

/// Seatbelt takes paths as text, so a name that is not UTF-8 could not be
/// matched: refuse it rather than leave it uncovered.
fn utf8(path: PathBuf, given: &Path) -> Result<PathBuf, Error> {
    if path.to_str().is_none() {
        return Err(Error::InvalidPolicy(format!(
            "{}: paths must be UTF-8 on macOS",
            given.display()
        )));
    }
    Ok(path)
}

/// Resolve the rules' paths, refusing missing paths and the root. A rule on
/// the same path as a later one, or under it, is dropped, as in bubblewrap.
fn resolve_rules(policy: &Policy) -> Result<Vec<(PathBuf, Access)>, Error> {
    let mut out: Vec<(PathBuf, Access)> = Vec::new();
    for rule in &policy.rules {
        let real = real_path(&rule.path)
            .map_err(|e| Error::InvalidPolicy(format!("{}: {e}", rule.path.display())))?;
        if real.parent().is_none() {
            return Err(Error::InvalidPolicy(format!(
                "{}: refusing a filesystem root",
                rule.path.display()
            )));
        }
        out.push((utf8(real, &rule.path)?, rule.access));
    }
    Ok(out)
}

fn covers(root: &Path, path: &Path) -> bool {
    path.starts_with(root)
}

/// Files under hidden paths that have another name somewhere else. Seatbelt
/// checks names, so another name in a folder the command may read still
/// reads the file. Looks at a bounded number of entries.
fn linked_elsewhere(rules: &[(PathBuf, Access)]) -> Vec<PathBuf> {
    use std::os::unix::fs::MetadataExt;
    const LIMIT: usize = 20_000;
    let mut found = Vec::new();
    let mut seen = 0usize;
    let mut stack: Vec<PathBuf> = rules
        .iter()
        .filter(|(_, access)| *access == Access::Hidden)
        .map(|(path, _)| path.clone())
        .collect();
    while let Some(path) = stack.pop() {
        seen += 1;
        if seen > LIMIT {
            break;
        }
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.is_dir() {
            if let Ok(entries) = std::fs::read_dir(&path) {
                stack.extend(entries.flatten().map(|e| e.path()));
            }
        } else if meta.is_file() && meta.nlink() > 1 {
            found.push(path);
        }
    }
    found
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
    // std's remove_dir_all never follows a symlink, the folder itself
    // included, and the profile keeps the command from replacing the folder.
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

/// The commands running now, for the signal handlers: a pid, negative for
/// a process group of its own. 0 is a free slot.
static TARGETS: [AtomicI32; 64] = [const { AtomicI32::new(0) }; 64];

fn kill_target(target: i32, signal: libc::c_int) {
    // SAFETY: plain syscalls on a pid or group we started.
    unsafe {
        if target < 0 {
            libc::killpg(-target, signal);
        } else if target > 0 {
            libc::kill(target, signal);
        }
    }
}

/// Pass a signal that asks roomwrap to stop on to every running command.
/// Ctrl-C and Ctrl-\ already reach a command in the terminal's own process
/// group, so those go only to commands in a group of their own.
extern "C" fn forward(signal: libc::c_int) {
    let keyboard = signal == libc::SIGINT || signal == libc::SIGQUIT;
    for slot in &TARGETS {
        let target = slot.load(Ordering::SeqCst);
        if target < 0 || (target > 0 && !keyboard) {
            kill_target(target, signal);
        }
    }
}

const FORWARDED: [libc::c_int; 4] = [libc::SIGTERM, libc::SIGHUP, libc::SIGINT, libc::SIGQUIT];

/// How many runs have the handlers in place, and what was there before.
static HANDLERS: std::sync::Mutex<(usize, Vec<libc::sigaction>)> =
    std::sync::Mutex::new((0, Vec::new()));

/// One running command, known to the signal handlers until dropped; the
/// handlers that were in place before the first run come back after the
/// last.
struct Registered(usize);

impl Registered {
    fn new(target: i32) -> Self {
        let mut handlers = HANDLERS.lock().unwrap_or_else(|e| e.into_inner());
        if handlers.0 == 0 {
            handlers.1.clear();
            for signal in FORWARDED {
                // SAFETY: installing a handler that only makes
                // async-signal-safe calls, and keeping the old one.
                unsafe {
                    let mut new: libc::sigaction = std::mem::zeroed();
                    new.sa_sigaction = forward as *const () as libc::sighandler_t;
                    new.sa_flags = libc::SA_RESTART;
                    let mut old: libc::sigaction = std::mem::zeroed();
                    libc::sigaction(signal, &new, &mut old);
                    handlers.1.push(old);
                }
            }
        }
        handlers.0 += 1;
        let slot = TARGETS
            .iter()
            .position(|slot| {
                slot.compare_exchange(0, target, Ordering::SeqCst, Ordering::SeqCst)
                    .is_ok()
            })
            .unwrap_or(usize::MAX);
        Self(slot)
    }
}

impl Drop for Registered {
    fn drop(&mut self) {
        if let Some(slot) = TARGETS.get(self.0) {
            slot.store(0, Ordering::SeqCst);
        }
        let mut handlers = HANDLERS.lock().unwrap_or_else(|e| e.into_inner());
        handlers.0 -= 1;
        if handlers.0 == 0 {
            for (signal, old) in FORWARDED.iter().zip(handlers.1.drain(..)) {
                // SAFETY: putting back the handler that was there.
                unsafe { libc::sigaction(*signal, &old, std::ptr::null_mut()) };
            }
        }
    }
}

/// Kills the command when roomwrap's parent dies, as bubblewrap's
/// `--die-with-parent` does, until dropped at the end of the run.
struct ParentWatch {
    wake: libc::c_int,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl ParentWatch {
    fn start(target: i32) -> Option<Self> {
        // SAFETY: getppid has no preconditions.
        let parent = unsafe { libc::getppid() };
        if parent <= 1 {
            return None;
        }
        let mut pipe = [0; 2];
        // SAFETY: a pipe to wake the watch with.
        if unsafe { libc::pipe(pipe.as_mut_ptr()) } != 0 {
            return None;
        }
        for fd in pipe {
            // SAFETY: fd is one of ours.
            unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
        }
        let [read, write] = pipe;
        let thread = std::thread::spawn(move || {
            // SAFETY: a kqueue watching the parent's exit and the wake pipe;
            // all values are plain data.
            unsafe {
                let queue = libc::kqueue();
                if queue >= 0 {
                    let mut changes: [libc::kevent; 2] = std::mem::zeroed();
                    changes[0].ident = parent as usize;
                    changes[0].filter = libc::EVFILT_PROC;
                    changes[0].flags = libc::EV_ADD | libc::EV_ONESHOT;
                    changes[0].fflags = libc::NOTE_EXIT;
                    changes[1].ident = read as usize;
                    changes[1].filter = libc::EVFILT_READ;
                    changes[1].flags = libc::EV_ADD;
                    let mut event: libc::kevent = std::mem::zeroed();
                    let n =
                        libc::kevent(queue, changes.as_ptr(), 2, &mut event, 1, std::ptr::null());
                    let parent_gone = (n > 0 && event.filter == libc::EVFILT_PROC)
                        // The parent may have died before the watch started.
                        || libc::getppid() != parent;
                    if parent_gone {
                        kill_target(target, libc::SIGKILL);
                    }
                    libc::close(queue);
                }
                libc::close(read);
            }
        });
        Some(Self {
            wake: write,
            thread: Some(thread),
        })
    }
}

impl Drop for ParentWatch {
    fn drop(&mut self) {
        // SAFETY: writing a byte to, then closing, our own pipe.
        unsafe {
            libc::write(self.wake, b"x".as_ptr().cast(), 1);
            libc::close(self.wake);
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// In the child, between fork and exec: mark every open file but standard
/// input, output and error to close on exec, so the command gets nothing
/// roomwrap's caller left open. `buf` holds `bytes` bytes, made before the
/// fork.
unsafe fn close_inherited(buf: *mut libc::proc_fdinfo, bytes: libc::c_int) {
    // SAFETY: syscalls only, into memory made before the fork.
    unsafe {
        let got = libc::proc_pidinfo(libc::getpid(), libc::PROC_PIDLISTFDS, 0, buf.cast(), bytes);
        let size = std::mem::size_of::<libc::proc_fdinfo>() as libc::c_int;
        if got > 0 && got < bytes {
            for i in 0..(got / size) as usize {
                let fd = (*buf.add(i)).proc_fd;
                if fd > 2 {
                    libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
                }
            }
        } else {
            // The list did not fit: every number up to the limit.
            let mut limit: libc::rlimit = std::mem::zeroed();
            let max = if libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) == 0 {
                limit.rlim_cur.min(1 << 20) as libc::c_int
            } else {
                1 << 16
            };
            for fd in 3..max {
                libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
            }
        }
    }
}

fn cstring(text: &str, what: &str) -> Result<CString, Error> {
    CString::new(text).map_err(|_| Error::InvalidPolicy(format!("{what} contains a NUL byte")))
}

pub(crate) fn run(policy: &Policy, command: &Command) -> Result<ExitCode, Error> {
    // macOS' own folders first, so the user's rules can cover them; the
    // run's temp folder last, so no rule can.
    let mut rules: Vec<(PathBuf, Access)> = Vec::new();
    for dir in seatbelt::SYSTEM_READ_ONLY {
        if let Ok(path) = real_path(Path::new(dir)) {
            rules.push((path, Access::ReadOnly));
        }
    }
    rules.extend(resolve_rules(policy)?);
    let temp = RunTemp::create()?;
    let temp_path = utf8(
        real_path(&temp.0).map_err(|e| Error::Setup(format!("temp folder: {e}")))?,
        &temp.0,
    )?;
    let temp_dir = temp_path.to_str().unwrap_or_default().to_owned();
    rules.push((temp_path, Access::ReadWrite));
    let rules = crate::policy::drop_covered(rules, covers);
    let linked = linked_elsewhere(&rules);
    if !linked.is_empty() {
        eprintln!(
            "roomwrap: warning: {} hidden file(s) have another name (a hard link) elsewhere, \
             which the command can read if it is in a bound folder, for example {}",
            linked.len(),
            linked[0].display()
        );
    }
    let locked = seatbelt::write_locks(&rules, Path::is_dir);
    let profile = seatbelt::profile(&rules, &locked, policy.network, policy.desktop);

    // Everything the child needs is built here, before the fork.
    let profile_text = cstring(&profile.text, "the profile")?;
    let mut param_strings: Vec<CString> = Vec::new();
    for (key, value) in &profile.params {
        param_strings.push(cstring(key, "a parameter name")?);
        param_strings.push(cstring(value, value)?);
    }
    let mut param_ptrs: Vec<*const c_char> = param_strings.iter().map(|s| s.as_ptr()).collect();
    param_ptrs.push(std::ptr::null());

    let mut base: Vec<(OsString, OsString)> = std::env::vars_os().collect();
    for key in ["TMPDIR", "TMP", "TEMP"] {
        base.retain(|(k, _)| k != key);
        base.push((key.into(), temp_dir.clone().into()));
    }
    let mut env = command.environment(base);
    for key in ["TMPDIR", "TMP", "TEMP"] {
        if !env.iter().any(|(k, _)| k == key) && !command.unsets(key) {
            env.push((key.into(), temp_dir.clone().into()));
        }
    }

    // SAFETY: isatty has no preconditions.
    let own_group = unsafe { libc::isatty(libc::STDIN_FILENO) } == 0;
    // Room for the list of open files, made before the fork.
    let mut fds: Vec<libc::proc_fdinfo> = Vec::with_capacity(8192);
    let fds_ptr = fds.as_mut_ptr() as usize;
    let fds_bytes = (fds.capacity() * std::mem::size_of::<libc::proc_fdinfo>()) as libc::c_int;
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
            // A session of its own: no terminal it could type into.
            if own_group && libc::setsid() < 0 {
                return Err(io::Error::last_os_error());
            }
            close_inherited(fds_ptr as *mut libc::proc_fdinfo, fds_bytes);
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
    let target = if own_group { -pid } else { pid };
    let registered = Registered::new(target);
    let watch = ParentWatch::start(target);
    drop(param_ptrs);
    drop(profile_text);
    drop(param_strings);
    drop(fds);

    let status = process.wait();
    if own_group {
        // Whatever the command left running goes with it.
        kill_target(target, libc::SIGKILL);
    }
    drop(watch);
    drop(registered);
    drop(temp);
    let status = status.map_err(|e| Error::Spawn(format!("waiting for the command: {e}")))?;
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
