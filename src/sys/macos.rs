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
//! When roomwrap's standard input is not a terminal, or with
//! `--new-session`, the command runs in a session of its own, with no
//! terminal to type into, and the whole process group is killed when the
//! command exits, when roomwrap is told to stop, or when roomwrap's parent
//! dies. Once the command has exited, every process still running under the
//! run's profile is killed too, wherever it went. Only standard input,
//! output and error are passed on; every other open file is closed for the
//! command, and a terminal it may only write to is opened again for
//! writing.

use std::ffi::CString;
use std::ffi::OsString;
use std::io;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::process::CommandExt;
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::AtomicI32;
use std::sync::atomic::Ordering;

use crate::Access;
use crate::Command;
use crate::Error;
use crate::ExitCode;
use crate::Policy;
use crate::sys::fault::step;
use crate::sys::seatbelt;

/// The terminal file descriptor `fd` is on, if any.
fn terminal(fd: libc::c_int) -> Option<PathBuf> {
    let mut buf = [0 as libc::c_char; 128];
    // SAFETY: ttyname_r writes at most buf.len() bytes, NUL included.
    if unsafe { libc::ttyname_r(fd, buf.as_mut_ptr(), buf.len()) } != 0 {
        return None;
    }
    // SAFETY: ttyname_r succeeded, so buf holds a C string.
    let name = unsafe { std::ffi::CStr::from_ptr(buf.as_ptr()) };
    Some(PathBuf::from(std::ffi::OsStr::from_bytes(name.to_bytes())))
}

/// The terminals roomwrap's standard input, output and error are on, each
/// with whether the command may read it: only the input's.
fn terminals() -> Vec<(PathBuf, bool)> {
    let input = terminal(0);
    let mut ttys: Vec<(PathBuf, bool)> = Vec::new();
    for tty in [terminal(0), terminal(1), terminal(2)]
        .into_iter()
        .flatten()
    {
        if !ttys.iter().any(|(seen, _)| *seen == tty) {
            let readable = input.as_ref() == Some(&tty);
            ttys.push((tty, readable));
        }
    }
    ttys
}

/// With a session of its own, the command gets pipes in place of the
/// terminals roomwrap's standard input, output and error are on, and
/// roomwrap copies between them while the run lasts. A process the run
/// leaves behind then holds only pipes roomwrap has closed, never the
/// user's terminal, whose keys it could read after the run.
struct Relays {
    done: std::sync::Arc<std::sync::atomic::AtomicBool>,
    threads: Vec<std::thread::JoinHandle<()>>,
}

/// How long the output relays go on once the command has ended.
const DRAIN: std::time::Duration = std::time::Duration::from_millis(100);

/// Wait up to 50 ms for `fd` to be readable.
fn readable(fd: libc::c_int) -> bool {
    let mut poll = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: one pollfd of ours.
    unsafe { libc::poll(&mut poll, 1, 50) > 0 }
}

/// Copy what `from` has now into `to`; false at the end, on an error, or
/// when `done` is set while `to` (non-blocking) is full: a process that
/// holds the pipe and never reads can't keep roomwrap waiting.
fn copy_once(from: libc::c_int, to: libc::c_int, done: &AtomicBool) -> bool {
    let mut buf = [0u8; 16384];
    // SAFETY: reading into and writing from our own buffer; one pollfd of
    // ours.
    unsafe {
        let n = libc::read(from, buf.as_mut_ptr().cast(), buf.len());
        if n <= 0 {
            return false;
        }
        let mut sent = 0;
        while sent < n as usize {
            let m = libc::write(to, buf[sent..].as_ptr().cast(), n as usize - sent);
            if m > 0 {
                sent += m as usize;
                continue;
            }
            if m == 0 || io::Error::last_os_error().raw_os_error() != Some(libc::EAGAIN) {
                return false;
            }
            if done.load(Ordering::SeqCst) {
                return false;
            }
            let mut poll = libc::pollfd {
                fd: to,
                events: libc::POLLOUT,
                revents: 0,
            };
            libc::poll(&mut poll, 1, 50);
        }
    }
    true
}

impl Relays {
    fn new() -> Self {
        Self {
            done: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            threads: Vec::new(),
        }
    }

    /// For standard input on a terminal: the pipe the command reads.
    fn input(&mut self) -> io::Result<std::io::PipeReader> {
        use std::os::fd::AsRawFd;
        let (reader, writer) = std::io::pipe()?;
        // SAFETY: fcntl on our own descriptor.
        unsafe {
            let flags = libc::fcntl(writer.as_raw_fd(), libc::F_GETFL);
            if flags < 0
                || libc::fcntl(writer.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) < 0
            {
                return Err(io::Error::last_os_error());
            }
        }
        let done = self.done.clone();
        self.threads.push(std::thread::spawn(move || {
            while !done.load(Ordering::SeqCst) {
                if readable(libc::STDIN_FILENO)
                    && !done.load(Ordering::SeqCst)
                    && !copy_once(libc::STDIN_FILENO, writer.as_raw_fd(), &done)
                {
                    break;
                }
            }
        }));
        Ok(reader)
    }

    /// For standard output or error on a terminal: the pipe the command
    /// writes.
    fn output(&mut self, fd: libc::c_int) -> io::Result<std::io::PipeWriter> {
        use std::os::fd::AsRawFd;
        let (reader, writer) = std::io::pipe()?;
        let done = self.done.clone();
        self.threads.push(std::thread::spawn(move || {
            // Once the run is over, what is left in the pipe for a moment
            // and then nothing more: a leftover that keeps writing can
            // neither hold roomwrap up nor reach the terminal after it.
            let mut until = None;
            loop {
                if until.is_none() && done.load(Ordering::SeqCst) {
                    until = Some(std::time::Instant::now() + DRAIN);
                }
                if until.is_some_and(|t| std::time::Instant::now() >= t) {
                    break;
                }
                let ready = readable(reader.as_raw_fd());
                if ready && !copy_once(reader.as_raw_fd(), fd, &done) {
                    break;
                }
                if !ready && until.is_some() {
                    break;
                }
            }
        }));
        Ok(writer)
    }

    /// Stop copying, once every process of the run is gone.
    fn finish(self) {
        self.done.store(true, Ordering::SeqCst);
        for thread in self.threads {
            let _ = thread.join();
        }
    }
}

/// Whether roomwrap's controlling terminal, the one `/dev/tty` opens, is
/// the terminal its standard input is on.
fn controls_input() -> bool {
    // The kernel's record of the controlling terminal: a stat of /dev/tty
    // shows /dev/tty itself, not the terminal it stands for.
    // SAFETY: proc_pidinfo and fstat fill our own, correctly sized buffers.
    unsafe {
        let mut info: libc::proc_bsdinfo = std::mem::zeroed();
        let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
        let got = libc::proc_pidinfo(
            libc::getpid(),
            libc::PROC_PIDTBSDINFO,
            0,
            (&raw mut info).cast(),
            size,
        );
        let mut input: libc::stat = std::mem::zeroed();
        got == size
            && info.e_tdev != u32::MAX
            && info.e_tdev != 0
            && libc::fstat(libc::STDIN_FILENO, &mut input) == 0
            && input.st_rdev as u32 == info.e_tdev
    }
}

/// For standard output or error on a terminal the command may not read: the
/// terminal opened again for writing only, so the command can't read keys
/// through it.
fn write_only(fd: libc::c_int) -> Result<Option<std::fs::File>, Error> {
    use std::os::unix::fs::OpenOptionsExt;
    let Some(tty) = terminal(fd) else {
        return Ok(None);
    };
    if terminal(0).as_ref() == Some(&tty) {
        return Ok(None);
    }
    std::fs::OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_NOCTTY)
        .open(&tty)
        .map(Some)
        .map_err(|e| Error::Setup(format!("{}: {e}", tty.display())))
}

unsafe extern "C" {
    /// From libsandbox, part of libSystem: whether `pid` may do
    /// `operation`; 0 for yes, 1 for no. With no operation, whether it is
    /// sandboxed at all.
    fn sandbox_check(
        pid: libc::pid_t,
        operation: *const libc::c_char,
        filter: libc::c_int,
        ...
    ) -> libc::c_int;
}

const SANDBOX_FILTER_NONE: libc::c_int = 0;
const SANDBOX_FILTER_PATH: libc::c_int = 1;
const SANDBOX_CHECK_NO_REPORT: libc::c_int = 0x4000_0000;

/// How many of the mark's checks rule most processes out before the rest
/// are checked: another run's process, its pattern random too, passes them
/// once in 64.
const QUICK_CHECKS: usize = 6;

/// Whether `pid` runs under this run's profile (see `seatbelt::RunMark`).
fn in_run(pid: libc::pid_t, mark: &[(CString, bool)]) -> bool {
    let op = c"file-read-xattr".as_ptr();
    let filter = SANDBOX_FILTER_PATH | SANDBOX_CHECK_NO_REPORT;
    // SAFETY: plain queries, with valid C strings.
    unsafe {
        sandbox_check(pid, std::ptr::null(), SANDBOX_FILTER_NONE) > 0
            && mark.iter().all(|(file, yes)| {
                sandbox_check(pid, op, filter, file.as_ptr()) == i32::from(!*yes)
            })
    }
}

/// The files of this run's mark: regular files of /usr/bin, on the sealed
/// system volume, where nothing can remove or rename them. A random
/// pattern over 64 of them sets this run apart from every other run.
fn run_mark() -> Result<seatbelt::RunMark, Error> {
    let dir = Path::new("/usr/bin");
    let mut files: Vec<PathBuf> = step("mark the run")
        .and_then(|()| std::fs::read_dir(dir))
        .map_err(|e| Error::Setup(format!("{}: {e}", dir.display())))?
        .filter_map(|entry| entry.ok())
        .filter(|entry| {
            let name = entry.file_name();
            let plain = name.to_str().is_some_and(|n| {
                n.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
            });
            plain && entry.file_type().is_ok_and(|t| t.is_file())
        })
        .map(|entry| entry.path())
        .collect();
    files.sort();
    files.truncate(64);
    if files.len() < 32 {
        return Err(Error::Setup(format!(
            "{} holds too few files to mark the run's processes",
            dir.display()
        )));
    }
    // SAFETY: arc4random has no preconditions.
    let pattern = unsafe { u64::from(libc::arc4random()) << 32 | u64::from(libc::arc4random()) };
    // A pattern with both sides, always: flip the first two bits apart.
    let pattern = (pattern & !0b11) | 0b01;
    seatbelt::RunMark::new(&files, pattern)
        .ok_or_else(|| Error::Setup("marking the run's processes".into()))
}

/// Kill every process still running under this run's profile, wherever it
/// went: another process group, another session, adopted by launchd. Goes
/// on until none is left, so one forking as it dies is caught too.
fn kill_leftovers(mark: &seatbelt::RunMark, session: Option<libc::pid_t>) {
    // One file of each side first, so most processes are ruled out at once.
    let mut checks: Vec<(CString, bool)> = Vec::new();
    for (yes, no) in mark.yes.iter().zip(&mark.no) {
        for (file, allowed) in [(yes, true), (no, false)] {
            let Ok(c) = CString::new(file.as_os_str().as_bytes()) else {
                return;
            };
            checks.push((c, allowed));
        }
    }
    let paired = mark.yes.len().min(mark.no.len());
    for (file, allowed) in mark.yes[paired..]
        .iter()
        .map(|f| (f, true))
        .chain(mark.no[paired..].iter().map(|f| (f, false)))
    {
        let Ok(c) = CString::new(file.as_os_str().as_bytes()) else {
            return;
        };
        checks.push((c, allowed));
    }
    // The first pair is the same in every run (see `run_mark`): it rules
    // nothing out, so it goes last.
    let fixed = checks.len().min(2);
    checks.rotate_left(fixed);
    // SAFETY: getpid and getsid(0) have no preconditions.
    let (me, my_session) = unsafe { (libc::getpid(), libc::getsid(0)) };
    let mut pids: Vec<libc::pid_t> = vec![0; 8192];
    // First the run's own session, when it has one: a cheap test, so the
    // list is gone through again and again (the kernel lists the newest
    // processes first),
    // until it has stayed empty for a while. A chain of forks lives a few
    // microseconds per link, too short for the slower test below.
    if let Some(session) = session {
        let mut quiet = 0;
        for _ in 0..5000 {
            let Some(n) = list_pids(&mut pids) else {
                break;
            };
            let mut found = false;
            for &pid in &pids[..n] {
                // SAFETY: getsid has no preconditions.
                if pid > 1 && pid != me && unsafe { libc::getsid(pid) } == session {
                    kill_with_group(pid, my_session);
                    found = true;
                }
            }
            if found {
                quiet = 0;
            } else {
                quiet += 1;
                if quiet == 100 {
                    break;
                }
            }
        }
    }
    let quick = &checks[..checks.len().min(QUICK_CHECKS)];
    let mut quiet = 0;
    for _ in 0..400 {
        let Some(n) = list_pids(&mut pids) else {
            return;
        };
        // The kernel lists the newest processes first, so the link a chain
        // of forks is on is checked first. (Not by pid: pids wrap.)
        let mut found = false;
        for &pid in &pids[..n] {
            if pid <= 1 || pid == me {
                continue;
            }
            // SAFETY: getsid has no preconditions.
            if session.is_some_and(|s| unsafe { libc::getsid(pid) } == s) {
                kill_with_group(pid, my_session);
                found = true;
                continue;
            }
            // Nothing is done to a process until the whole mark is checked:
            // another run's process is never stopped or signalled.
            if !in_run(pid, quick) || !in_run(pid, &checks) {
                continue;
            }
            // Ours: stopped, so it can't fork while what it forked already
            // is found, then killed with all of it.
            // SAFETY: a process of this run.
            unsafe { libc::kill(pid, libc::SIGSTOP) };
            kill_tree(pid, my_session, 0);
            found = true;
        }
        if found {
            quiet = 0;
            continue;
        }
        quiet += 1;
        if quiet == 10 {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
    eprintln!("roomwrap: warning: processes of the command were still starting after it ended");
}

/// Kills `pid`, a stopped process of the run, and every process under it:
/// its children are in the run's sandbox too, and while it is stopped they
/// stay its children, so a link that forked before it stopped is found.
fn kill_tree(pid: libc::pid_t, my_session: libc::pid_t, depth: usize) {
    if depth < 64 {
        let mut children: Vec<libc::pid_t> = vec![0; 256];
        let bytes = (children.len() * std::mem::size_of::<libc::pid_t>()) as libc::c_int;
        // SAFETY: the buffer holds `bytes` bytes.
        let n = unsafe { libc::proc_listchildpids(pid, children.as_mut_ptr().cast(), bytes) };
        for &child in &children[..(n.max(0) as usize).min(children.len())] {
            if child > 1 {
                // SAFETY: a child of a process of the run.
                unsafe { libc::kill(child, libc::SIGSTOP) };
                kill_tree(child, my_session, depth + 1);
            }
        }
    }
    kill_with_group(pid, my_session);
}

/// Waits for `pid` to end, leaving it to be reaped later.
fn wait_unreaped(pid: libc::pid_t) -> io::Result<()> {
    step("wait for the command")?;
    loop {
        // SAFETY: waitid fills our own siginfo.
        let r = unsafe {
            let mut info: libc::siginfo_t = std::mem::zeroed();
            libc::waitid(
                libc::P_PID,
                pid as libc::id_t,
                &mut info,
                libc::WEXITED | libc::WNOWAIT,
            )
        };
        if r == 0 {
            return Ok(());
        }
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
}

/// Every pid, into `pids`, grown as needed; how many, or None on an error.
fn list_pids(pids: &mut Vec<libc::pid_t>) -> Option<usize> {
    loop {
        let bytes = (pids.len() * std::mem::size_of::<libc::pid_t>()) as libc::c_int;
        // SAFETY: the buffer holds `bytes` bytes.
        let n = unsafe { libc::proc_listallpids(pids.as_mut_ptr().cast(), bytes) };
        if n < 0 {
            return None;
        }
        let n = n as usize;
        if n < pids.len() {
            return Some(n);
        }
        pids.resize(n * 2, 0);
    }
}

/// Kills `pid`, a process of the run, and with it its whole process group
/// when that group is in a session other than roomwrap's. Only processes of
/// the run can make such a session or join a group in it, so the group is the
/// run's, and one `killpg` also takes the children a process forks while the
/// sweep looks, which one at a time it would miss. A group in roomwrap's own
/// session is left to the one kill: a command there can join the caller's
/// group, so killing that group could kill the caller.
fn kill_with_group(pid: libc::pid_t, my_session: libc::pid_t) {
    // SAFETY: plain syscalls on a process of this run.
    unsafe {
        let session = libc::getsid(pid);
        let group = libc::getpgid(pid);
        if session > 1 && my_session > 0 && session != my_session && group > 1 {
            // A child joins its parent's group in the same step that forks
            // it, so the group is never empty while a chain of forks goes on:
            // kill until there is no one left to kill.
            for _ in 0..100_000 {
                if libc::killpg(group, libc::SIGKILL) != 0 {
                    break;
                }
                std::thread::yield_now();
            }
        }
        libc::kill(pid, libc::SIGKILL);
    }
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
    let mut remounts = Vec::new();
    for (at, path) in &policy.remounts {
        let real = real_path(path)
            .map_err(|e| Error::InvalidPolicy(format!("--remount-ro {}: {e}", path.display())))?;
        remounts.push((*at, utf8(real, path)?));
    }
    crate::policy::apply_remounts(out, remounts, covers)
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
        let base = step("make the temp folder")
            .and_then(|()| std::fs::canonicalize(std::env::temp_dir()))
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
        let removed =
            step("remove the temp folder").and_then(|()| std::fs::remove_dir_all(&self.0));
        if let Err(e) = removed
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
        step("watch the parent")?;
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

/// Every run can resolve paths here, so there is nothing to do for `_realpath`.
pub(crate) fn run(policy: &Policy, command: &Command, _realpath: bool) -> Result<ExitCode, Error> {
    // With SIGCHLD ignored the kernel reaps the command at once, and its
    // pid, group and session could go to a process outside the run while
    // roomwrap still signals them.
    // SAFETY: reading the current action into our own struct.
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        if libc::sigaction(libc::SIGCHLD, std::ptr::null(), &mut action) != 0
            || action.sa_sigaction == libc::SIG_IGN
            || action.sa_flags & libc::SA_NOCLDWAIT != 0
        {
            return Err(Error::Setup(
                "SIGCHLD is ignored in this process: roomwrap has to wait for the command".into(),
            ));
        }
    }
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
    let mark = run_mark()?;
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
    // SAFETY: isatty has no preconditions.
    let input_tty = unsafe { libc::isatty(libc::STDIN_FILENO) } == 1;
    // A session of its own, with no controlling terminal, unless it keeps
    // the user's terminal for its input: then that terminal must be the
    // one /dev/tty opens, or /dev/tty would reach another terminal.
    let own_group = policy.new_session || !input_tty || !controls_input();
    let profile = seatbelt::profile(
        &rules,
        &locked,
        policy.network,
        policy.desktop,
        // With a session of its own, the command gets no terminal at all.
        &if own_group { Vec::new() } else { terminals() },
        &mark,
        &seatbelt::Extra {
            dev_tty: !own_group,
        },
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

    // Room for the list of open files, made before the fork.
    let mut fds: Vec<libc::proc_fdinfo> = Vec::with_capacity(8192);
    let fds_ptr = fds.as_mut_ptr() as usize;
    let fds_bytes = (fds.capacity() * std::mem::size_of::<libc::proc_fdinfo>()) as libc::c_int;
    let cwd = match &command.cwd {
        Some(dir) => std::fs::metadata(dir)
            .map(|_| dir.clone())
            .map_err(|e| Error::InvalidPolicy(format!("--chdir {}: {e}", dir.display())))?,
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
    let mut relays = Relays::new();
    if own_group {
        let setup = |e: io::Error| Error::Setup(format!("relaying the terminal: {e}"));
        // SAFETY: isatty has no preconditions.
        let tty = |fd| unsafe { libc::isatty(fd) } == 1;
        if tty(libc::STDIN_FILENO) {
            child.stdin(relays.input().map_err(setup)?);
        }
        if tty(libc::STDOUT_FILENO) {
            child.stdout(relays.output(libc::STDOUT_FILENO).map_err(setup)?);
        }
        if tty(libc::STDERR_FILENO) {
            child.stderr(relays.output(libc::STDERR_FILENO).map_err(setup)?);
        }
    } else {
        if let Some(out) = write_only(libc::STDOUT_FILENO)? {
            child.stdout(out);
        }
        if let Some(err) = write_only(libc::STDERR_FILENO)? {
            child.stderr(err);
        }
    }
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

    let spawned = step("start the command").and_then(|()| child.spawn());
    // The command's ends of the relays, closed here.
    drop(child);
    let mut process = match spawned {
        Ok(process) => process,
        Err(e) => {
            relays.finish();
            return Err(Error::Spawn(format!("{SANDBOX_EXEC}: {e}")));
        }
    };
    let pid = process.id() as i32;
    let target = if own_group { -pid } else { pid };
    let registered = Registered::new(target);
    drop(fds);
    let watch = match ParentWatch::start(parent, target) {
        Ok(watch) => watch,
        Err(e) => {
            kill_target(target, libc::SIGKILL);
            let _ = wait_unreaped(pid);
            relays.finish();
            kill_leftovers(&mark, own_group.then_some(pid));
            drop(registered);
            let _ = process.wait();
            return Err(Error::Setup(format!("watching roomwrap's parent: {e}")));
        }
    };

    // The command stays unreaped until the end, so its pid, and with it
    // the ids of its process group and session, can't go to a process
    // outside the run while roomwrap still signals them.
    let waited = wait_unreaped(pid);
    if own_group || waited.is_err() {
        // Whatever the command left running goes with it, and a command
        // roomwrap can no longer wait for is stopped.
        kill_target(target, libc::SIGKILL);
    }
    // What the command wrote goes out, and nothing after: what the user
    // types from now on reaches no process of the run.
    relays.finish();
    // And whatever left the group, or the session: nothing of the run
    // outlives it.
    kill_leftovers(&mark, own_group.then_some(pid));
    drop(watch);
    drop(registered);
    let status = step("reap the command").and_then(|()| process.wait());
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

/// macOS lets a sandbox resolve paths, so there is nothing to change.
pub(crate) fn set_realpath(_allow: bool) -> Result<(), Error> {
    Ok(())
}

#[cfg(test)]
#[path = "macos_failing.rs"]
mod failing;
