// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Cutting a path out of the ACEs it inherits, for one run.
//!
//! Windows ignores deny ACEs in the container check, so a hidden path, or a
//! read-only one, inside a bind can't be fenced off with a deny ACE. Instead
//! the path's DACL is protected for the run: the ACEs it inherits are copied
//! in as explicit ones, except those for the run's own capabilities, and
//! inheritance from above is cut. Everything else keeps the access it had.
//! When the run ends, the path gets back the explicit ACEs it had before and
//! inherits again.
//!
//! Runs at the same time can cut out the same path, so the cut is shared.
//! The first run saves the path's explicit ACEs under
//! `%LOCALAPPDATA%\roomwrap\carves`, and every hold on the cut leaves a file
//! there named after its process and a number unique in that process, so two
//! runs in one process never share a name. A later run removes its own
//! capabilities from the already protected DACL. Only the last hold to let go
//! restores the path. A run that was killed leaves its file behind; it no
//! longer counts once its process is known to be gone, and the next run to
//! cut or restore the path cleans up after it. A process that can't be looked
//! at counts as running, so an error never reopens a cut early.
//!
//! The saved ACEs are written whole before the DACL changes (a new file,
//! renamed into place) and start with a marker, so a cut can't be put back
//! from a list that was only half written. Every step is taken under one
//! lock: a file in the state folder, locked by the operating system, so it
//! holds across every Windows session of the user and is let go when a run
//! dies.

use super::winutil::to_wide;
use anyhow::Result;
use anyhow::anyhow;
use std::ffi::c_void;
use std::path::Path;
use std::path::PathBuf;
use windows_sys::Win32::Foundation::CloseHandle;
use windows_sys::Win32::Foundation::ERROR_INVALID_PARAMETER;
use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::Foundation::FILETIME;
use windows_sys::Win32::Foundation::GetLastError;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::Foundation::HLOCAL;
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Foundation::STILL_ACTIVE;
use windows_sys::Win32::Security::ACE_HEADER;
use windows_sys::Win32::Security::ACL;
use windows_sys::Win32::Security::ACL_REVISION;
use windows_sys::Win32::Security::ACL_SIZE_INFORMATION;
use windows_sys::Win32::Security::AclSizeInformation;
use windows_sys::Win32::Security::AddAce;
use windows_sys::Win32::Security::Authorization::GetNamedSecurityInfoW;
use windows_sys::Win32::Security::Authorization::SE_FILE_OBJECT;
use windows_sys::Win32::Security::Authorization::SetNamedSecurityInfoW;
use windows_sys::Win32::Security::DACL_SECURITY_INFORMATION;
use windows_sys::Win32::Security::EqualSid;
use windows_sys::Win32::Security::GetAce;
use windows_sys::Win32::Security::GetAclInformation;
use windows_sys::Win32::Security::GetSecurityDescriptorControl;
use windows_sys::Win32::Security::InitializeAcl;
use windows_sys::Win32::Security::PROTECTED_DACL_SECURITY_INFORMATION;
use windows_sys::Win32::Security::SE_DACL_PROTECTED;
use windows_sys::Win32::Security::UNPROTECTED_DACL_SECURITY_INFORMATION;
use windows_sys::Win32::System::Threading::GetCurrentProcess;
use windows_sys::Win32::System::Threading::GetExitCodeProcess;
use windows_sys::Win32::System::Threading::GetProcessTimes;
use windows_sys::Win32::System::Threading::OpenProcess;
use windows_sys::Win32::System::Threading::PROCESS_QUERY_LIMITED_INFORMATION;

const INHERITED_ACE: u8 = 0x10;
const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
const ACCESS_DENIED_ACE_TYPE: u8 = 1;

/// A run's hold on a path cut out of its inherited ACEs; [`Carve::restore`]
/// lets go, and the last run to let go puts the path back.
pub struct Carve {
    path: PathBuf,
    /// Where the cut's shared state lives.
    dir: PathBuf,
    /// This hold's file in `dir`.
    holder: String,
}

struct Dacl {
    sd: *mut c_void,
    acl: *mut ACL,
}

impl Drop for Dacl {
    fn drop(&mut self) {
        if !self.sd.is_null() {
            unsafe { LocalFree(self.sd as HLOCAL) };
        }
    }
}

unsafe fn read_dacl(path: &Path) -> Result<(Dacl, bool)> {
    let mut dacl = Dacl {
        sd: std::ptr::null_mut(),
        acl: std::ptr::null_mut(),
    };
    let code = unsafe {
        GetNamedSecurityInfoW(
            to_wide(path).as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut dacl.acl,
            std::ptr::null_mut(),
            &mut dacl.sd,
        )
    };
    if code != ERROR_SUCCESS {
        return Err(anyhow!("GetNamedSecurityInfoW failed: {code}"));
    }
    let mut control: u16 = 0;
    let mut revision: u32 = 0;
    if unsafe { GetSecurityDescriptorControl(dacl.sd, &mut control, &mut revision) } == 0 {
        return Err(anyhow!("GetSecurityDescriptorControl failed"));
    }
    Ok((dacl, control & SE_DACL_PROTECTED != 0))
}

/// The ACEs of `acl`, as raw bytes.
unsafe fn aces(acl: *mut ACL) -> Result<Vec<Vec<u8>>> {
    if acl.is_null() {
        return Ok(Vec::new());
    }
    let mut info: ACL_SIZE_INFORMATION = unsafe { std::mem::zeroed() };
    if unsafe {
        GetAclInformation(
            acl,
            &mut info as *mut _ as *mut c_void,
            std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        )
    } == 0
    {
        return Err(anyhow!("GetAclInformation failed"));
    }
    let mut out = Vec::with_capacity(info.AceCount as usize);
    for i in 0..info.AceCount {
        let mut ace: *mut c_void = std::ptr::null_mut();
        if unsafe { GetAce(acl, i, &mut ace) } == 0 {
            return Err(anyhow!("GetAce failed"));
        }
        let size = unsafe { (*(ace as *const ACE_HEADER)).AceSize } as usize;
        out.push(unsafe { std::slice::from_raw_parts(ace as *const u8, size) }.to_vec());
    }
    Ok(out)
}

fn flags(ace: &[u8]) -> u8 {
    ace[1]
}

/// Whether `ace` is a plain allow or deny ACE for one of `sids`.
unsafe fn is_for(ace: &[u8], sids: &[*mut c_void]) -> bool {
    if ace[0] != ACCESS_ALLOWED_ACE_TYPE && ace[0] != ACCESS_DENIED_ACE_TYPE {
        return false;
    }
    // ACE_HEADER, then the access mask, then the SID.
    let sid = ace[std::mem::size_of::<ACE_HEADER>() + 4..].as_ptr() as *mut c_void;
    sids.iter().any(|s| unsafe { EqualSid(sid, *s) } != 0)
}

/// An ACL holding `aces`, in a DWORD-aligned buffer.
unsafe fn build_acl(aces: &[Vec<u8>]) -> Result<Vec<u32>> {
    let size = std::mem::size_of::<ACL>() + aces.iter().map(Vec::len).sum::<usize>();
    let mut buffer = vec![0u32; size.div_ceil(4)];
    let acl = buffer.as_mut_ptr() as *mut ACL;
    if unsafe { InitializeAcl(acl, (buffer.len() * 4) as u32, ACL_REVISION) } == 0 {
        return Err(anyhow!("InitializeAcl failed"));
    }
    for ace in aces {
        if unsafe {
            AddAce(
                acl,
                ACL_REVISION,
                u32::MAX,
                ace.as_ptr() as *const c_void,
                ace.len() as u32,
            )
        } == 0
        {
            return Err(anyhow!("AddAce failed"));
        }
    }
    Ok(buffer)
}

unsafe fn write_dacl(path: &Path, aces: &[Vec<u8>], info: u32) -> Result<()> {
    let mut buffer = unsafe { build_acl(aces)? };
    let code = unsafe {
        SetNamedSecurityInfoW(
            to_wide(path).as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | info,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            buffer.as_mut_ptr() as *mut ACL,
            std::ptr::null_mut(),
        )
    };
    if code != ERROR_SUCCESS {
        return Err(anyhow!("SetNamedSecurityInfoW failed: {code}"));
    }
    Ok(())
}

/// What every saved ACE list starts with. A file without it was not written
/// whole by this code and is never put back.
const MAGIC: &[u8] = b"roomwrap-carve-1\n";

/// Serialize ACEs as a marked, length-prefixed list.
fn encode(aces: &[Vec<u8>]) -> Vec<u8> {
    let mut out = MAGIC.to_vec();
    for ace in aces {
        out.extend_from_slice(&(ace.len() as u16).to_le_bytes());
        out.extend_from_slice(ace);
    }
    out
}

fn decode(bytes: &[u8]) -> Result<Vec<Vec<u8>>> {
    let mut bytes = bytes
        .strip_prefix(MAGIC)
        .ok_or_else(|| anyhow!("not a saved ACE list"))?;
    let mut out = Vec::new();
    while !bytes.is_empty() {
        if bytes.len() < 2 {
            return Err(anyhow!("truncated ACE list"));
        }
        let len = u16::from_le_bytes([bytes[0], bytes[1]]) as usize;
        let ace = bytes
            .get(2..2 + len)
            .ok_or_else(|| anyhow!("truncated ACE list"))?;
        out.push(ace.to_vec());
        bytes = &bytes[2 + len..];
    }
    Ok(out)
}

/// Where shared cut state lives.
fn state_root() -> PathBuf {
    std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("roomwrap")
        .join("carves")
}

fn state_dir(path: &Path) -> PathBuf {
    use sha2::Digest;
    let digest = sha2::Sha256::digest(crate::policy::path_key(path).as_bytes());
    let name: String = digest[..12].iter().map(|b| format!("{b:02x}")).collect();
    state_root().join(name)
}

/// A process's start time, which tells it apart from a later process that
/// reuses its id.
fn start_time(process: HANDLE) -> Option<u64> {
    let zero = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let (mut created, mut exited, mut kernel, mut user) = (zero, zero, zero, zero);
    let ok = unsafe { GetProcessTimes(process, &mut created, &mut exited, &mut kernel, &mut user) };
    (ok != 0).then(|| (u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime))
}

/// A new holder name: this process's id and start time, then a number no
/// other hold in this process has, so runs on several threads never share
/// one.
fn holder_name() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let time = start_time(unsafe { GetCurrentProcess() }).unwrap_or_default();
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    format!("holder-{}-{time}-{n}", std::process::id())
}

/// What a look at a holder's process found.
#[derive(Debug, PartialEq)]
enum Seen {
    /// Running, and started when the holder says.
    Running { started: Option<u64> },
    /// Known to be gone: no such process, or it has exited.
    Gone,
    /// The look failed; the process may well be running.
    Unknown,
}

fn look(pid: u32) -> Seen {
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if process.is_null() {
        // Only an id no process has is proof the holder is gone; access
        // denied and the like say nothing.
        return if unsafe { GetLastError() } == ERROR_INVALID_PARAMETER {
            Seen::Gone
        } else {
            Seen::Unknown
        };
    }
    // A process that has exited but still has a handle open keeps its times,
    // so also check it is running.
    let mut code = 0u32;
    let seen = if unsafe { GetExitCodeProcess(process, &mut code) } == 0 {
        Seen::Unknown
    } else if code != STILL_ACTIVE as u32 {
        Seen::Gone
    } else {
        Seen::Running {
            started: start_time(process),
        }
    };
    unsafe { CloseHandle(process) };
    seen
}

/// Whether a holder, with what a look at its process found, may still hold
/// the cut. Only a holder known to be gone does not.
fn holds(time: u64, seen: Seen) -> bool {
    match seen {
        Seen::Gone => false,
        // Another process has the id now: the holder is gone.
        Seen::Running { started: Some(t) } => t == time,
        Seen::Running { started: None } | Seen::Unknown => true,
    }
}

/// Whether the hold a file names may still be in place. A name this code
/// never writes doesn't count.
fn holder_alive(name: &str) -> bool {
    let mut parts = name.strip_prefix("holder-").unwrap_or("").splitn(3, '-');
    let (Some(Ok(pid)), Some(Ok(time))) = (
        parts.next().map(str::parse::<u32>),
        parts.next().map(str::parse::<u64>),
    ) else {
        return false;
    };
    holds(time, look(pid))
}

/// The holders of a cut that are still running; files of the others are
/// removed.
fn live_holders(dir: &Path) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut live = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.starts_with("holder-") {
            continue;
        }
        if holder_alive(&name) {
            live.push(name);
        } else {
            let _ = std::fs::remove_file(entry.path());
        }
    }
    live
}

/// One lock for every cut by this user, held while a cut is taken or let go:
/// a lock on a file next to the state it guards, so it covers every session
/// that shares the state, and the system lets go of it when a run dies.
struct Lock(#[allow(dead_code)] std::fs::File);

impl Lock {
    fn take() -> Result<Self> {
        let root = state_root();
        std::fs::create_dir_all(&root)?;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(root.join("lock"))?;
        file.lock()?;
        Ok(Self(file))
    }
}

/// Write `bytes` to `path` whole or not at all: a new file, renamed into
/// place.
fn write_whole(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let tmp = path.with_extension("new");
    let mut file = std::fs::File::create(&tmp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// Put `path` back from the saved state in `dir` and forget the state.
///
/// A saved list that can't be read is never written over the path: the path
/// inherits again and keeps the ACEs it has now, which hold its own ones
/// (the copies of what it inherited only repeat what comes from above). A
/// path that is gone needs nothing put back.
fn put_back(path: &Path, dir: &Path) -> Result<()> {
    if std::fs::symlink_metadata(path).is_err() {
        let _ = std::fs::remove_dir_all(dir);
        return Ok(());
    }
    let saved = std::fs::read(dir.join("explicit"))
        .map_err(anyhow::Error::from)
        .and_then(|bytes| decode(&bytes));
    let aces = match saved {
        Ok(aces) => aces,
        Err(e) => {
            eprintln!(
                "roomwrap: warning: the saved ACEs of {} could not be read ({e:#}); \
                 it inherits again and keeps the ACEs it has now",
                path.display()
            );
            let (dacl, _) = unsafe { read_dacl(path)? };
            unsafe { aces(dacl.acl)? }
                .into_iter()
                .filter(|ace| flags(ace) & INHERITED_ACE == 0)
                .collect()
        }
    };
    unsafe { write_dacl(path, &aces, UNPROTECTED_DACL_SECURITY_INFORMATION)? };
    let _ = std::fs::remove_dir_all(dir);
    Ok(())
}

/// The ACEs a cut path keeps: every ACE that is not for `sids`, the inherited
/// ones made explicit, after the explicit ones, in the order Windows
/// evaluates them.
unsafe fn cut(all: &[Vec<u8>], sids: &[*mut c_void]) -> Vec<Vec<u8>> {
    let mut kept: Vec<Vec<u8>> = all
        .iter()
        .filter(|ace| flags(ace) & INHERITED_ACE == 0 && !unsafe { is_for(ace, sids) })
        .cloned()
        .collect();
    for ace in all.iter().filter(|ace| flags(ace) & INHERITED_ACE != 0) {
        if unsafe { is_for(ace, sids) } {
            continue;
        }
        let mut copy = ace.clone();
        copy[1] &= !INHERITED_ACE;
        kept.push(copy);
    }
    kept
}

/// Stop `path` from inheriting ACEs for `sids` until the returned carve is
/// restored. Returns `None` when it inherits none of them.
///
/// # Safety
/// Every pointer in `sids` must point to a valid SID.
pub unsafe fn carve(path: &Path, sids: &[*mut c_void]) -> Result<Option<Carve>> {
    let _lock = Lock::take()?;
    let dir = state_dir(path);
    let held = dir.join("explicit").exists();
    if held && live_holders(&dir).is_empty() {
        // Left by runs that were killed: put the path back first.
        put_back(path, &dir)?;
    }
    // A run that died before saving its list may have left a part.
    let _ = std::fs::remove_file(dir.join("explicit.new"));
    let (dacl, protected) = unsafe { read_dacl(path)? };
    let all = unsafe { aces(dacl.acl)? };
    let first = !dir.join("explicit").exists();
    if !first {
        // Another run holds the cut: take out this run's capabilities too.
        // Should the path inherit again meanwhile (changed by hand), cut it
        // again.
        let kept = unsafe { cut(&all, sids) };
        if kept != all || !protected {
            unsafe { write_dacl(path, &kept, PROTECTED_DACL_SECURITY_INFORMATION)? };
        }
    } else {
        if protected {
            // Protected by its owner: nothing reaches the path from above.
            return Ok(None);
        }
        if !all
            .iter()
            .any(|ace| flags(ace) & INHERITED_ACE != 0 && unsafe { is_for(ace, sids) })
        {
            return Ok(None);
        }
        let explicit: Vec<Vec<u8>> = all
            .iter()
            .filter(|ace| flags(ace) & INHERITED_ACE == 0)
            .cloned()
            .collect();
        std::fs::create_dir_all(&dir)?;
        // Saved whole before the DACL changes, so a cut always has its list.
        write_whole(&dir.join("explicit"), &encode(&explicit))?;
        let kept = unsafe { cut(&all, sids) };
        if let Err(e) = unsafe { write_dacl(path, &kept, PROTECTED_DACL_SECURITY_INFORMATION) } {
            let _ = std::fs::remove_dir_all(&dir);
            return Err(e);
        }
    }
    let holder = holder_name();
    if let Err(e) = std::fs::write(dir.join(&holder), b"") {
        // Without its file the hold would not count: let go at once.
        if live_holders(&dir).is_empty() {
            put_back(path, &dir)?;
        }
        return Err(e.into());
    }
    Ok(Some(Carve {
        path: path.to_path_buf(),
        dir,
        holder,
    }))
}

impl Carve {
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Let go of the cut. The last run to let go gives the path back its own
    /// explicit ACEs and lets it inherit again.
    pub fn restore(&self) -> Result<()> {
        let _lock = Lock::take()?;
        let _ = std::fs::remove_file(self.dir.join(&self.holder));
        if !self.dir.join("explicit").exists() || !live_holders(&self.dir).is_empty() {
            return Ok(());
        }
        put_back(&self.path, &self.dir)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ace_lists_round_trip() {
        let aces = vec![vec![0u8, 1, 2, 3], vec![], vec![9u8; 300]];
        assert_eq!(decode(&encode(&aces)).unwrap(), aces);
        assert_eq!(decode(&encode(&[])).unwrap(), Vec::<Vec<u8>>::new());
        let mut cut_short = encode(&aces);
        cut_short.truncate(cut_short.len() - 1);
        assert!(decode(&cut_short).is_err());
        // An empty or unmarked file is not an empty list.
        assert!(decode(&[]).is_err());
        assert!(decode(&[5, 0, 1]).is_err());
    }

    #[test]
    fn this_process_is_a_live_holder() {
        assert!(holder_alive(&holder_name()));
        assert!(!holder_alive("holder-garbage"));
    }

    #[test]
    fn holds_in_one_process_have_their_own_names() {
        let (a, b) = (holder_name(), holder_name());
        assert_ne!(a, b);
        assert!(holder_alive(&a) && holder_alive(&b));
    }

    #[test]
    fn only_a_holder_known_to_be_gone_lets_go() {
        assert!(!holds(7, Seen::Gone));
        assert!(holds(7, Seen::Unknown));
        assert!(holds(7, Seen::Running { started: None }));
        assert!(holds(7, Seen::Running { started: Some(7) }));
        assert!(!holds(7, Seen::Running { started: Some(8) }));
    }

    #[test]
    fn an_id_no_process_has_is_gone() {
        // Process ids are multiples of four, so this one is never in use.
        assert_eq!(look(0xFFFF_FFF1), Seen::Gone);
    }

    #[test]
    fn the_lock_is_a_file_lock_the_system_holds() {
        let held = Lock::take().unwrap();
        let other = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(state_root().join("lock"))
            .unwrap();
        assert!(other.try_lock().is_err());
        drop(held);
        other.try_lock().unwrap();
    }
}
