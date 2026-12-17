// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Seatbelt backend for macOS.
//!
//! The command starts under a Seatbelt profile made for the run (see
//! `seatbelt`), through `/usr/bin/sandbox-exec -p`, so the sandbox library
//! runs in a fresh process and never between fork and exec. Like a fresh bubblewrap sandbox it can read only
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
use std::io;
use std::os::unix::ffi::OsStrExt as _;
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

/// The terminals roomwrap's standard input, output and error are on.
fn terminals() -> Vec<PathBuf> {
    let mut ttys: Vec<PathBuf> = Vec::new();
    for fd in 0..3 {
        let mut buf = [0 as libc::c_char; 128];
        // SAFETY: ttyname_r writes at most buf.len() bytes, NUL included.
        let ok = unsafe { libc::ttyname_r(fd, buf.as_mut_ptr(), buf.len()) } == 0;
        if ok {
            // SAFETY: ttyname_r succeeded, so buf holds a C string.
            let name = unsafe { std::ffi::CStr::from_ptr(buf.as_ptr()) };
            let path = PathBuf::from(std::ffi::OsStr::from_bytes(name.to_bytes()));
            if !ttys.contains(&path) {
                ttys.push(path);
            }
        }
    }
    ttys
}

/// macOS' own tool that applies a profile and runs a command under it.
const SANDBOX_EXEC: &str = "/usr/bin/sandbox-exec";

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
    /// Watch `parent`, roomwrap's parent when the run began. Fails, so the
    /// run can stop, when the watch can't be set up; kills the command at
    /// once when the parent is already gone.
    fn start(parent: libc::pid_t, target: i32) -> io::Result<Option<Self>> {
        // Started by launchd, or already orphaned when the run began:
        // nothing to wait for.
        if parent <= 1 {
            return Ok(None);
        }
        let mut pipe = [0; 2];
        // SAFETY: a pipe to wake the watch with.
        if unsafe { libc::pipe(pipe.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        for fd in pipe {
            // SAFETY: fd is one of ours.
            unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
        }
        let [read, write] = pipe;
        let close_pipe = || {
            // SAFETY: closing our own pipe.
            unsafe {
                libc::close(read);
                libc::close(write);
            }
        };
        // SAFETY: a new kqueue; registering plain data on it.
        let queue = unsafe { libc::kqueue() };
        if queue < 0 {
            let error = io::Error::last_os_error();
            close_pipe();
            return Err(error);
        }
        let mut changes: [libc::kevent; 2] = unsafe { std::mem::zeroed() };
        changes[0].ident = parent as usize;
        changes[0].filter = libc::EVFILT_PROC;
        changes[0].flags = libc::EV_ADD | libc::EV_ONESHOT;
        changes[0].fflags = libc::NOTE_EXIT;
        changes[1].ident = read as usize;
        changes[1].filter = libc::EVFILT_READ;
        changes[1].flags = libc::EV_ADD;
        // SAFETY: registering the two events, receiving none.
        let added = unsafe {
            libc::kevent(
                queue,
                changes.as_ptr(),
                2,
                std::ptr::null_mut(),
                0,
                std::ptr::null(),
            )
        };
        let error = io::Error::last_os_error();
        // SAFETY: getppid has no preconditions.
        let gone = unsafe { libc::getppid() } != parent;
        if added < 0 && !(error.raw_os_error() == Some(libc::ESRCH) || gone) {
            // SAFETY: closing our own descriptors.
            unsafe { libc::close(queue) };
            close_pipe();
            return Err(error);
        }
        if added < 0 || gone {
            // The parent died before the watch was in place.
            kill_target(target, libc::SIGKILL);
            // SAFETY: closing our own descriptors.
            unsafe { libc::close(queue) };
            close_pipe();
            return Ok(None);
        }
        let thread = std::thread::spawn(move || {
            // SAFETY: waiting on our kqueue; all values are plain data.
            unsafe {
                let mut event: libc::kevent = std::mem::zeroed();
                let n = loop {
                    let n =
                        libc::kevent(queue, std::ptr::null(), 0, &mut event, 1, std::ptr::null());
                    if n >= 0 || *libc::__error() != libc::EINTR {
                        break n;
                    }
                };
                let parent_gone =
                    (n > 0 && event.filter == libc::EVFILT_PROC) || libc::getppid() != parent;
                // A failed wait can't tell the parent is alive: stop the
                // command rather than leave it unwatched.
                if parent_gone || n < 0 {
                    kill_target(target, libc::SIGKILL);
                }
                libc::close(queue);
                libc::close(read);
            }
        });
        Ok(Some(Self {
            wake: write,
            thread: Some(thread),
        }))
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

/// The program the command names, found the way `execvp` would with the
/// command's own `PATH`, so roomwrap can report a missing program itself.
fn find_program(program: &str, cwd: &Path, env: &[(OsString, OsString)]) -> Result<PathBuf, Error> {
    use std::os::unix::fs::PermissionsExt;
    let runnable = |path: &Path| {
        path.metadata()
            .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
    };
    if program.contains('/') {
        let path = cwd.join(program);
        return if runnable(&path) {
            Ok(PathBuf::from(program))
        } else {
            Err(Error::Spawn(format!(
                "{program}: not found or not runnable"
            )))
        };
    }
    let path = env
        .iter()
        .rev()
        .find(|(k, _)| k == "PATH")
        .map(|(_, v)| v.clone())
        .unwrap_or_else(|| "/usr/bin:/bin:/usr/sbin:/sbin".into());
    std::env::split_paths(&path)
        .map(|dir| cwd.join(dir).join(program))
        .find(|candidate| runnable(candidate))
        .ok_or_else(|| Error::Spawn(format!("{program}: not found")))
}

pub(crate) fn run(policy: &Policy, command: &Command) -> Result<ExitCode, Error> {
    // The parent to outlive, taken before anything can make roomwrap an
    // orphan.
    // SAFETY: getppid has no preconditions.
    let parent = unsafe { libc::getppid() };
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
    let profile = seatbelt::profile(
        &rules,
        &locked,
        policy.network,
        policy.desktop,
        &terminals(),
    );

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
    let own_group = policy.new_session || unsafe { libc::isatty(libc::STDIN_FILENO) } == 0;
    // Room for the list of open files, made before the fork.
    let mut fds: Vec<libc::proc_fdinfo> = Vec::with_capacity(8192);
    let fds_ptr = fds.as_mut_ptr() as usize;
    let fds_bytes = (fds.capacity() * std::mem::size_of::<libc::proc_fdinfo>()) as libc::c_int;
    let cwd = match &command.cwd {
        Some(dir) => dir.clone(),
        None => {
            std::env::current_dir().map_err(|e| Error::Setup(format!("the current folder: {e}")))?
        }
    };
    let program = find_program(&command.argv[0], &cwd, &env)?;
    let mut child = std::process::Command::new(SANDBOX_EXEC);
    child.arg("-p").arg(&profile.text);
    for (key, value) in &profile.params {
        child.arg("-D").arg(format!("{key}={value}"));
    }
    child
        .arg("--")
        .arg(&program)
        .args(&command.argv[1..])
        .env_clear()
        .envs(env)
        .current_dir(&cwd);
    // SAFETY: the closure runs in the forked child before exec and only
    // makes system calls, into memory made before the fork.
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
            Ok(())
        });
    }

    let mut process = child
        .spawn()
        .map_err(|e| Error::Spawn(format!("{SANDBOX_EXEC}: {e}")))?;
    let pid = process.id() as i32;
    let target = if own_group { -pid } else { pid };
    let registered = Registered::new(target);
    drop(fds);
    let watch = match ParentWatch::start(parent, target) {
        Ok(watch) => watch,
        Err(e) => {
            kill_target(target, libc::SIGKILL);
            let _ = process.wait();
            return Err(Error::Setup(format!("watching roomwrap's parent: {e}")));
        }
    };

    let status = process.wait();
    if own_group || status.is_err() {
        // Whatever the command left running goes with it, and a command
        // roomwrap can no longer wait for is stopped.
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
