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
//! `AppData\Local\roomwrap\carves` in the user's profile folder, and every hold on the cut leaves a file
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

use super::object;
use super::object::Id;
use anyhow::Result;
use anyhow::anyhow;
use std::ffi::c_void;
use std::fs::File;
use std::os::windows::io::AsRawHandle;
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
use windows_sys::Win32::Security::Authorization::GetSecurityInfo;
use windows_sys::Win32::Security::Authorization::SE_FILE_OBJECT;
use windows_sys::Win32::Security::Authorization::SetSecurityInfo;
use windows_sys::Win32::Security::DACL_SECURITY_INFORMATION;
use windows_sys::Win32::Security::EqualSid;
use windows_sys::Win32::Security::GetAce;
use windows_sys::Win32::Security::GetAclInformation;
use windows_sys::Win32::Security::GetSecurityDescriptorControl;
use windows_sys::Win32::Security::InitializeAcl;
use windows_sys::Win32::Security::PROTECTED_DACL_SECURITY_INFORMATION;
use windows_sys::Win32::Security::SE_DACL_PROTECTED;
use windows_sys::Win32::Security::UNPROTECTED_DACL_SECURITY_INFORMATION;
use windows_sys::Win32::Storage::FileSystem::READ_CONTROL;
use windows_sys::Win32::Storage::FileSystem::WRITE_DAC;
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
    /// The object cut.
    id: Id,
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

/// The DACL of an open object, and whether it is protected.
unsafe fn read_dacl(file: &File) -> Result<(Dacl, bool)> {
    let mut dacl = Dacl {
        sd: std::ptr::null_mut(),
        acl: std::ptr::null_mut(),
    };
    let code = unsafe {
        GetSecurityInfo(
            file.as_raw_handle() as _,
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
        return Err(anyhow!("GetSecurityInfo failed: {code}"));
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

/// The SID in `ace`, for every kind of allow and deny ACE (plain, object,
/// callback, callback object), when it fits in the ACE.
fn sid_of(ace: &[u8]) -> Option<&[u8]> {
    let header = std::mem::size_of::<ACE_HEADER>();
    // After the header, the access mask; object ACEs then have flags and up
    // to two GUIDs.
    let start = match ace.first()? {
        0 | 1 | 9 | 10 => header + 4,
        5 | 6 | 11 | 12 => {
            let flags = u32::from_le_bytes(ace.get(header + 4..header + 8)?.try_into().ok()?);
            header + 8 + 16 * (flags & 1 != 0) as usize + 16 * (flags & 2 != 0) as usize
        }
        _ => return None,
    };
    let sid = ace.get(start..)?;
    let count = *sid.get(1)? as usize;
    if sid.first() != Some(&1) || sid.len() < 8 + 4 * count {
        return None;
    }
    Some(&sid[..8 + 4 * count])
}

/// Whether `ace` allows something: plain, object, callback or callback
/// object.
fn is_allow(ace: &[u8]) -> bool {
    matches!(ace.first(), Some(0 | 5 | 9 | 11))
}

/// Whether `ace`, of any allow or deny kind, is for one of `sids`.
unsafe fn is_for(ace: &[u8], sids: &[*mut c_void]) -> bool {
    let Some(sid) = sid_of(ace) else {
        return false;
    };
    let sid = sid.as_ptr() as *mut c_void;
    sids.iter().any(|s| unsafe { EqualSid(sid, *s) } != 0)
}

/// For an app package SID (`S-1-15-...`), its first subauthority: 2 for
/// packages and containers, 3 for capabilities.
fn app_package_kind(sid: &[u8]) -> Option<u32> {
    if sid.len() >= 12 && sid[1] >= 1 && sid[2..8] == [0, 0, 0, 0, 0, 15] {
        Some(u32::from_le_bytes([sid[8], sid[9], sid[10], sid[11]]))
    } else {
        None
    }
}

/// Whether `ace` allows an app package SID of one of the given kinds.
fn allows_app_package(ace: &[u8], kinds: &[u32]) -> bool {
    is_allow(ace)
        && sid_of(ace)
            .and_then(app_package_kind)
            .is_some_and(|kind| kinds.contains(&kind))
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

unsafe fn write_dacl(file: &File, aces: &[Vec<u8>], info: u32) -> Result<()> {
    let mut buffer = unsafe { build_acl(aces)? };
    let code = unsafe {
        SetSecurityInfo(
            file.as_raw_handle() as _,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | info,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            buffer.as_mut_ptr() as *mut ACL,
            std::ptr::null_mut(),
        )
    };
    if code != ERROR_SUCCESS {
        return Err(anyhow!("SetSecurityInfo failed: {code}"));
    }
    Ok(())
}

/// Whether `ace` is well formed: its size is its length, and an allow or
/// deny ACE holds a valid SID that fits in it.
fn valid_ace(ace: &[u8]) -> bool {
    let header = std::mem::size_of::<ACE_HEADER>();
    if ace.len() < header || u16::from_le_bytes([ace[2], ace[3]]) as usize != ace.len() {
        return false;
    }
    if ace[0] != ACCESS_ALLOWED_ACE_TYPE && ace[0] != ACCESS_DENIED_ACE_TYPE {
        return true;
    }
    let start = header + 4;
    // A SID is at least 8 bytes: revision, count, authority.
    if ace.len() < start + 8 {
        return false;
    }
    let count = ace[start + 1] as usize;
    ace.len() >= start + 8 + 4 * count && ace[start] == 1
}

/// What a saved state starts with. A file without it was not written whole
/// by this code and is never put back.
const MAGIC: &[u8] = b"roomwrap-carve-2\n";

/// What a cut path had before the first run cut it, and what the runs wrote
/// on it since.
#[derive(Debug, PartialEq)]
struct State {
    /// The object the state is for.
    id: Id,
    /// Whether its DACL was protected.
    protected: bool,
    /// Its explicit ACEs.
    saved: Vec<Vec<u8>>,
    /// The ACEs the runs last wrote, so changes made meanwhile by someone
    /// else can be told apart and kept.
    written: Vec<Vec<u8>>,
}

fn encode_list(out: &mut Vec<u8>, aces: &[Vec<u8>]) {
    out.extend_from_slice(&(aces.len() as u32).to_le_bytes());
    for ace in aces {
        out.extend_from_slice(&(ace.len() as u16).to_le_bytes());
        out.extend_from_slice(ace);
    }
}

fn decode_list(bytes: &mut &[u8]) -> Result<Vec<Vec<u8>>> {
    fn take<'a>(bytes: &mut &'a [u8], n: usize) -> Result<&'a [u8]> {
        if bytes.len() < n {
            return Err(anyhow!("truncated state"));
        }
        let (head, rest) = bytes.split_at(n);
        *bytes = rest;
        Ok(head)
    }
    let count = u32::from_le_bytes(take(bytes, 4)?.try_into()?) as usize;
    let mut out = Vec::new();
    for _ in 0..count {
        let len = u16::from_le_bytes(take(bytes, 2)?.try_into()?) as usize;
        let ace = take(bytes, len)?;
        if !valid_ace(ace) {
            return Err(anyhow!("malformed ACE in state"));
        }
        out.push(ace.to_vec());
    }
    Ok(out)
}

impl State {
    fn encode(&self) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        out.extend_from_slice(&self.id);
        out.push(u8::from(self.protected));
        encode_list(&mut out, &self.saved);
        encode_list(&mut out, &self.written);
        out
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut bytes = bytes
            .strip_prefix(MAGIC)
            .ok_or_else(|| anyhow!("not a saved cut"))?;
        if bytes.len() < 25 {
            return Err(anyhow!("truncated state"));
        }
        let id: Id = bytes[..24].try_into()?;
        let protected = match bytes[24] {
            0 => false,
            1 => true,
            _ => return Err(anyhow!("malformed state")),
        };
        bytes = &bytes[25..];
        let saved = decode_list(&mut bytes)?;
        let written = decode_list(&mut bytes)?;
        if !bytes.is_empty() {
            return Err(anyhow!("trailing bytes in state"));
        }
        Ok(Self {
            id,
            protected,
            saved,
            written,
        })
    }

    fn read(dir: &Path) -> Result<Self> {
        Self::decode(&std::fs::read(dir.join("state"))?)
    }

    fn write(&self, dir: &Path) -> Result<()> {
        write_whole(&dir.join("state"), &self.encode())
    }
}

/// Where shared cut state lives.
fn state_root() -> PathBuf {
    super::state_dir().join("carves")
}

/// The state of the cut on one object at one path.
fn state_dir(path: &Path, id: &Id) -> PathBuf {
    use sha2::Digest;
    let key = format!("{}#{}", crate::policy::path_key(path), object::hex(id));
    let digest = sha2::Sha256::digest(key.as_bytes());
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

/// The holders of a cut that may still be running; files of the others are
/// removed. An error reading the folder is returned, never taken for an
/// empty one.
fn live_holders(dir: &Path) -> Result<Vec<String>> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.into()),
    };
    let mut live = Vec::new();
    for entry in entries {
        let entry = entry?;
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
    Ok(live)
}

/// One lock for every cut by this user, held while a cut is taken or let go:
/// a lock on a file next to the state it guards, so it covers every session
/// that shares the state, and the system lets go of it when a run dies.
pub struct Lock(#[allow(dead_code)] std::fs::File);

impl Lock {
    pub fn take() -> Result<Self> {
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

/// Open the object at `path` to change its DACL, if it is still the one with
/// `id`.
fn open_same(path: &Path, id: &Id) -> Result<Option<File>> {
    let file = match object::open(path, READ_CONTROL | WRITE_DAC, true) {
        Ok(file) => file,
        Err(e)
            if e.downcast_ref::<std::io::Error>()
                .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound) =>
        {
            return Ok(None);
        }
        Err(e) => return Err(e),
    };
    Ok((object::id(&file)? == *id).then_some(file))
}

/// `now` without the ACEs in `written`, each taken out once.
fn added_since(now: &[Vec<u8>], written: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let mut left: Vec<&Vec<u8>> = written.iter().collect();
    let mut out = Vec::new();
    for ace in now {
        match left.iter().position(|w| *w == ace) {
            Some(i) => {
                left.remove(i);
            }
            None => out.push(ace.clone()),
        }
    }
    out
}

/// Put the object `id` at `path` back from the saved state in `dir`, and
/// forget the state.
///
/// The object gets back its own explicit ACEs, plus any ACE someone else
/// added while it was cut, and inherits again unless it was protected. A
/// state that can't be read is never written over the object: it inherits
/// again and keeps the ACEs it has now, which hold its own ones (the copies
/// of what it inherited only repeat what comes from above). An object that
/// is gone, or is no longer at the path, can't be put back here.
fn put_back(path: &Path, id: &Id, dir: &Path) -> Result<()> {
    let Some(file) = open_same(path, id)? else {
        eprintln!(
            "roomwrap: warning: {} is gone or was replaced since it was cut; \
             its saved ACEs are dropped",
            path.display()
        );
        let _ = std::fs::remove_dir_all(dir);
        return Ok(());
    };
    let (dacl, _) = unsafe { read_dacl(&file)? };
    let now: Vec<Vec<u8>> = unsafe { aces(dacl.acl)? }
        .into_iter()
        .filter(|ace| flags(ace) & INHERITED_ACE == 0)
        .collect();
    let (aces, protected) = match State::read(dir) {
        Ok(state) if state.id == *id => {
            let mut aces = state.saved;
            aces.extend(added_since(&now, &state.written));
            (aces, state.protected)
        }
        Ok(_) => return Err(anyhow!("the saved cut is for another object")),
        Err(e) => {
            eprintln!(
                "roomwrap: warning: the saved ACEs of {} could not be read ({e:#}); \
                 it inherits again and keeps the ACEs it has now",
                path.display()
            );
            (now, false)
        }
    };
    let info = if protected {
        PROTECTED_DACL_SECURITY_INFORMATION
    } else {
        UNPROTECTED_DACL_SECURITY_INFORMATION
    };
    unsafe { write_dacl(&file, &aces, info)? };
    let _ = std::fs::remove_dir_all(dir);
    Ok(())
}

/// The ACEs a cut path keeps: every ACE that is not for `sids` and does
/// not let in another app container, the inherited ones made explicit, after
/// the explicit ones, in the order Windows evaluates them.
unsafe fn cut(all: &[Vec<u8>], sids: &[*mut c_void]) -> Vec<Vec<u8>> {
    // Its own grants to packages and containers go too: a container of a
    // fixed name, such as a loopback one, could hold one. Its own capability
    // grants stay; they are other runs' rules on this very path.
    let mut kept: Vec<Vec<u8>> = all
        .iter()
        .filter(|ace| {
            flags(ace) & INHERITED_ACE == 0
                && !unsafe { is_for(ace, sids) }
                && !allows_app_package(ace, &[2])
        })
        .cloned()
        .collect();
    for ace in all.iter().filter(|ace| flags(ace) & INHERITED_ACE != 0) {
        // No grant to an app container or a capability is copied in: a copy
        // made for this run would outlast it as the path's own, and let in a
        // later run with other rules that holds that capability. Other runs
        // lose what they inherited here until the cut is put back.
        if unsafe { is_for(ace, sids) } || allows_app_package(ace, &[2, 3]) {
            continue;
        }
        let mut copy = ace.clone();
        copy[1] &= !INHERITED_ACE;
        kept.push(copy);
    }
    kept
}

/// Take every ACE for `sids` off the object `id` at `path`, inherited or
/// not, with every grant to another app container, until the returned carve
/// is restored. The path is cut even when nothing on it lets this run in
/// now, so a cut above it that another run lets go of can't let this run in
/// later. Returns `None` only when nothing would change and nothing can come
/// in: its DACL inherits nothing, or `may_skip` (no rule of this run is
/// above it) and its DACL can't be changed.
///
/// # Safety
/// Every pointer in `sids` must point to a valid SID.
pub unsafe fn carve(
    path: &Path,
    id: &Id,
    sids: &[*mut c_void],
    may_skip: bool,
) -> Result<Option<Carve>> {
    let _lock = Lock::take()?;
    let dir = state_dir(path, id);
    let file = open_same(path, id)?.ok_or_else(|| anyhow!("changed while setting up"))?;
    if dir.join("state").exists() && live_holders(&dir)?.is_empty() {
        // Left by runs that were killed: put the path back first.
        put_back(path, id, &dir)?;
    }
    // A run that died before saving its state may have left a part.
    let _ = std::fs::remove_file(dir.join("state.new"));
    let (dacl, protected) = unsafe { read_dacl(&file)? };
    if dacl.acl.is_null() {
        return Err(anyhow!(
            "it has no DACL, so anyone may open it, a container included"
        ));
    }
    let all = unsafe { aces(dacl.acl)? };
    let kept = unsafe { cut(&all, sids) };
    match State::read(&dir) {
        Ok(mut state) => {
            // Another run holds the cut: take out this run's capabilities
            // too. Should the path inherit again meanwhile (changed by hand),
            // cut it again.
            if kept != all || !protected {
                unsafe { write_dacl(&file, &kept, PROTECTED_DACL_SECURITY_INFORMATION)? };
                state.written = kept;
                state.write(&dir)?;
            }
        }
        Err(_) if !dir.join("state").exists() => {
            let lets_in = all
                .iter()
                .any(|ace| (unsafe { is_for(ace, sids) }) || allows_app_package(ace, &[2, 3]));
            if !lets_in && protected {
                // Nothing on it lets this run in, and nothing can come in
                // from above.
                return Ok(None);
            }
            std::fs::create_dir_all(&dir)?;
            // Saved whole before the DACL changes, so a cut always has it.
            let state = State {
                id: *id,
                protected,
                saved: all
                    .iter()
                    .filter(|ace| flags(ace) & INHERITED_ACE == 0)
                    .cloned()
                    .collect(),
                written: kept.clone(),
            };
            state.write(&dir)?;
            if let Err(e) = unsafe { write_dacl(&file, &kept, PROTECTED_DACL_SECURITY_INFORMATION) }
            {
                let _ = std::fs::remove_dir_all(&dir);
                if !lets_in && may_skip {
                    // Not ours to change, say a system folder, and nothing
                    // of this run is above it to come in.
                    return Ok(None);
                }
                return Err(e);
            }
        }
        Err(e) => return Err(e.context("read the saved cut")),
    }
    let holder = holder_name();
    if let Err(e) = std::fs::write(dir.join(&holder), b"") {
        // Without its file the hold would not count: let go at once.
        if live_holders(&dir)?.is_empty() {
            put_back(path, id, &dir)?;
        }
        return Err(e.into());
    }
    Ok(Some(Carve {
        path: path.to_path_buf(),
        id: *id,
        dir,
        holder,
    }))
}

impl Carve {
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Let go of the cut. The last run to let go gives the path back its own
    /// explicit ACEs and lets it inherit again. If the other holders can't be
    /// listed, the cut stays.
    pub fn restore(&self) -> Result<()> {
        let _lock = Lock::take()?;
        let _ = std::fs::remove_file(self.dir.join(&self.holder));
        if !self.dir.join("state").exists() || !live_holders(&self.dir)?.is_empty() {
            return Ok(());
        }
        put_back(&self.path, &self.id, &self.dir)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An allow ACE for Everyone (S-1-1-0) with `mask`.
    fn ace(mask: u8) -> Vec<u8> {
        let mut ace = vec![ACCESS_ALLOWED_ACE_TYPE, 0, 20, 0, mask, 0, 0, 0];
        ace.extend_from_slice(&[1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0]);
        ace
    }

    /// An ACE of `kind` for `S-1-15-<sub>-7`, with object flags `object`
    /// for the object kinds.
    fn package_ace(kind: u8, sub: u32, object: u32) -> Vec<u8> {
        let mut body = vec![0xff, 0, 0, 0];
        if matches!(kind, 5 | 6 | 11 | 12) {
            body.extend_from_slice(&object.to_le_bytes());
            body.extend(std::iter::repeat_n(0xaa, 16 * object.count_ones() as usize));
        }
        body.extend_from_slice(&[1, 2, 0, 0, 0, 0, 0, 15]);
        body.extend_from_slice(&sub.to_le_bytes());
        body.extend_from_slice(&7u32.to_le_bytes());
        if matches!(kind, 9 | 11) {
            body.extend_from_slice(b"appdata");
        }
        let size = (4 + body.len()) as u16;
        let mut ace = vec![kind, 0];
        ace.extend_from_slice(&size.to_le_bytes());
        ace.extend(body);
        ace
    }

    #[test]
    fn grants_to_app_packages_are_found_in_every_kind_of_ace() {
        for kind in [0u8, 5, 9, 11] {
            for object in [0u32, 1, 3] {
                assert!(allows_app_package(&package_ace(kind, 3, object), &[3]));
                assert!(allows_app_package(&package_ace(kind, 2, object), &[2, 3]));
                assert!(!allows_app_package(&package_ace(kind, 2, object), &[3]));
            }
        }
        // Denies allow nothing; other authorities are not app packages.
        assert!(!allows_app_package(&package_ace(1, 3, 0), &[3]));
        assert!(!allows_app_package(&ace(1), &[2, 3]));
        // A SID that does not fit is no SID.
        let mut short = package_ace(0, 3, 0);
        short.truncate(14);
        assert!(sid_of(&short).is_none());
    }

    #[test]
    fn states_round_trip_and_refuse_what_was_not_written_whole() {
        let state = State {
            id: [7; 24],
            protected: true,
            saved: vec![ace(1), ace(2)],
            written: vec![ace(3)],
        };
        assert_eq!(State::decode(&state.encode()).unwrap(), state);
        let mut cut_short = state.encode();
        cut_short.truncate(cut_short.len() - 1);
        assert!(State::decode(&cut_short).is_err());
        // An empty or unmarked file is not an empty list.
        assert!(State::decode(&[]).is_err());
        assert!(State::decode(&[5, 0, 1]).is_err());
        // Nor is one with an ACE that doesn't hold together.
        let mut bad = ace(1);
        bad[2] = 40;
        let broken = State {
            saved: vec![bad],
            ..state
        };
        assert!(State::decode(&broken.encode()).is_err());
    }

    #[test]
    fn aces_added_meanwhile_are_kept() {
        let written = vec![ace(1), ace(2), ace(2)];
        let now = vec![ace(1), ace(2), ace(9), ace(2), ace(2)];
        assert_eq!(added_since(&now, &written), vec![ace(9), ace(2)]);
    }

    /// An allow or deny ACE for `sid`.
    fn entry(kind: u8, sid: &[u8], mask: u32, flags: u8) -> Vec<u8> {
        let mut ace = vec![kind, flags, (8 + sid.len()) as u8, 0];
        ace.extend_from_slice(&mask.to_le_bytes());
        ace.extend_from_slice(sid);
        ace
    }

    const FULL: u32 = 0x001F_01FF;
    const MODIFY: u32 = 0x0013_01BF;
    const READ: u32 = 0x0012_00A9;
    /// Inherited by files and folders below.
    const BELOW: u8 = 0x3;
    const EVERYONE: &[u8] = &[1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];
    const GUESTS: &[u8] = &[1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x22, 2, 0, 0];
    const USERS: &[u8] = &[1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x21, 2, 0, 0];
    const EVERY_APP: &[u8] = &[1, 2, 0, 0, 0, 0, 0, 15, 2, 0, 0, 0, 1, 0, 0, 0];

    /// A real folder to cut, inside one that lets Everyone and Users in and
    /// passes that on.
    struct Folder {
        parent: PathBuf,
        path: PathBuf,
        id: Id,
    }

    impl Folder {
        fn new(name: &str) -> Self {
            let parent =
                std::env::temp_dir().join(format!("roomwrap-carve-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&parent);
            std::fs::create_dir_all(parent.join("cut")).unwrap();
            let parent = dunce::canonicalize(parent).unwrap();
            let path = parent.join("cut");
            let id = object::id(&object::open(&path, READ_CONTROL, true).unwrap()).unwrap();
            let folder = Self { parent, path, id };
            set(
                &folder.parent,
                &[
                    entry(0, EVERYONE, FULL, BELOW),
                    entry(0, USERS, READ, BELOW),
                ],
                true,
            );
            folder
        }

        fn state(&self) -> PathBuf {
            state_dir(&self.path, &self.id).join("state")
        }

        fn cut(&self) -> Carve {
            unsafe { carve(&self.path, &self.id, &[], false) }
                .unwrap()
                .expect("a cut")
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(state_dir(&self.path, &self.id));
            let _ = std::fs::remove_dir_all(&self.parent);
        }
    }

    /// Give `path` these explicit ACEs, as an administrator would.
    fn set(path: &Path, aces: &[Vec<u8>], protected: bool) {
        let info = if protected {
            PROTECTED_DACL_SECURITY_INFORMATION
        } else {
            UNPROTECTED_DACL_SECURITY_INFORMATION
        };
        let file = object::open(path, READ_CONTROL | WRITE_DAC, true).unwrap();
        unsafe { write_dacl(&file, aces, info) }.unwrap();
    }

    /// Every ACE on `path`, inherited ones too, and whether it is protected.
    fn get(path: &Path) -> (Vec<Vec<u8>>, bool) {
        let file = object::open(path, READ_CONTROL, true).unwrap();
        let (dacl, protected) = unsafe { read_dacl(&file) }.unwrap();
        (unsafe { aces(dacl.acl) }.unwrap(), protected)
    }

    /// Change the ACEs on `path` the way an administrator would meanwhile.
    fn edit(path: &Path, change: impl FnOnce(&mut Vec<Vec<u8>>)) {
        let (mut aces, protected) = get(path);
        aces.retain(|ace| flags(ace) & INHERITED_ACE == 0);
        change(&mut aces);
        set(path, &aces, protected);
    }

    /// What `path` had, inherited ones included, is what it has.
    #[test]
    fn a_cut_put_back_leaves_the_folder_as_it_was() {
        let folder = Folder::new("round-trip");
        // One the cut takes out, between two it keeps, one of them the same
        // as an inherited one, and one with generic rights for what is below.
        let own = [
            entry(1, GUESTS, READ, 0),
            entry(0, EVERY_APP, READ, BELOW),
            entry(0, USERS, READ, BELOW),
            entry(0, GUESTS, 0x1000_0000, BELOW | 0x8),
        ];
        for protected in [false, true] {
            set(&folder.path, &own, protected);
            let before = get(&folder.path);
            let first = folder.cut();
            let (cut, is_protected) = get(&folder.path);
            assert!(is_protected && !cut.iter().any(|ace| allows_app_package(ace, &[2])));
            let second = folder.cut();
            first.restore().unwrap();
            assert!(get(&folder.path).1, "still held");
            second.restore().unwrap();
            assert_eq!(get(&folder.path), before);
            assert!(!folder.state().exists());
        }
    }

    #[test]
    fn a_cut_whose_saved_state_is_damaged_stays_closed() {
        for protected in [true, false] {
            let folder = Folder::new(&format!("damaged-{protected}"));
            set(
                &folder.path,
                &[
                    entry(0, EVERYONE, FULL, BELOW),
                    entry(0, EVERY_APP, READ, 0),
                ],
                protected,
            );
            let held = folder.cut();
            let cut = get(&folder.path);
            std::fs::write(folder.state(), b"damaged").unwrap();
            let _ = held.restore();
            assert_eq!(get(&folder.path), cut, "protected before: {protected}");
            assert_eq!(std::fs::read(folder.state()).unwrap(), b"damaged");
            // A later run is not stuck on it, and changes nothing either.
            let later = folder.cut();
            assert_eq!(get(&folder.path), cut);
            let _ = later.restore();
            assert_eq!(get(&folder.path), cut);
            assert_eq!(std::fs::read(folder.state()).unwrap(), b"damaged");
        }
    }

    #[test]
    fn a_state_that_can_be_read_again_is_put_back() {
        let folder = Folder::new("unreadable");
        set(
            &folder.path,
            &[
                entry(0, EVERYONE, FULL, BELOW),
                entry(0, EVERY_APP, READ, 0),
            ],
            true,
        );
        let before = get(&folder.path);
        let held = folder.cut();
        let cut = get(&folder.path);
        // A folder in its place can't be read as a file.
        let aside = folder.state().with_extension("aside");
        std::fs::rename(folder.state(), &aside).unwrap();
        std::fs::create_dir(folder.state()).unwrap();
        let _ = held.restore();
        assert_eq!(get(&folder.path), cut);
        let later = folder.cut();
        assert_eq!(get(&folder.path), cut);
        std::fs::remove_dir(folder.state()).unwrap();
        std::fs::rename(&aside, folder.state()).unwrap();
        later.restore().unwrap();
        assert_eq!(get(&folder.path), before);
    }

    #[test]
    fn a_damaged_state_does_not_stop_a_later_cut() {
        let folder = Folder::new("damaged-reopened");
        let held = folder.cut();
        std::fs::write(folder.state(), b"damaged").unwrap();
        let _ = held.restore();
        // Someone put the folder right by hand, and let every app in.
        let own = [
            entry(0, EVERYONE, FULL, BELOW),
            entry(0, EVERY_APP, READ, 0),
        ];
        set(&folder.path, &own, false);
        let before = get(&folder.path);
        let later = folder.cut();
        let (cut, protected) = get(&folder.path);
        assert!(protected && !cut.iter().any(|ace| allows_app_package(ace, &[2])));
        later.restore().unwrap();
        assert_eq!(get(&folder.path), before);
        // The damaged file is still there for whoever wants to look.
        let kept = std::fs::read_dir(folder.state().parent().unwrap())
            .unwrap()
            .any(|entry| std::fs::read(entry.unwrap().path()).unwrap() == b"damaged");
        assert!(kept);
    }

    #[test]
    fn an_ace_taken_off_during_the_run_stays_off() {
        let folder = Folder::new("taken-off");
        let own = [
            entry(0, EVERYONE, FULL, BELOW),
            entry(0, GUESTS, READ, BELOW),
            entry(0, EVERY_APP, READ, 0),
        ];
        for between_holds in [false, true] {
            set(&folder.path, &own, false);
            let first = folder.cut();
            edit(&folder.path, |aces| aces.retain(|ace| *ace != own[1]));
            // A second run cutting it again must not lose track of that.
            let second = between_holds.then(|| {
                edit(&folder.path, |aces| aces.push(own[2].clone()));
                folder.cut()
            });
            first.restore().unwrap();
            if let Some(second) = second {
                second.restore().unwrap();
            }
            let (now, protected) = get(&folder.path);
            assert!(!protected);
            assert!(!now.contains(&own[1]), "it came back");
            // What the cut itself took out does come back, once.
            assert_eq!(now.iter().filter(|ace| **ace == own[2]).count(), 1);
            assert!(now.contains(&own[0]));
        }
    }

    #[test]
    fn an_ace_changed_during_the_run_stays_changed() {
        let folder = Folder::new("changed");
        let wide = entry(0, GUESTS, MODIFY, BELOW);
        let narrow = entry(0, GUESTS, READ, BELOW);
        set(
            &folder.path,
            &[entry(0, EVERYONE, FULL, BELOW), wide.clone()],
            false,
        );
        let held = folder.cut();
        edit(&folder.path, |aces| {
            for ace in aces.iter_mut().filter(|ace| **ace == wide) {
                *ace = narrow.clone();
            }
        });
        held.restore().unwrap();
        let (now, _) = get(&folder.path);
        assert!(now.contains(&narrow) && !now.contains(&wide));
    }

    /// While a folder is cut, what it inherited is on it as its own. Taking
    /// one of those off must not be undone by inheriting it again.
    #[test]
    fn an_inherited_ace_taken_off_during_the_run_stays_off() {
        let folder = Folder::new("inherited-off");
        let users = entry(0, USERS, READ, BELOW);
        let held = folder.cut();
        edit(&folder.path, |aces| {
            assert!(aces.contains(&users));
            aces.retain(|ace| *ace != users);
        });
        held.restore().unwrap();
        let (now, protected) = get(&folder.path);
        assert!(protected);
        assert_eq!(now, [entry(0, EVERYONE, FULL, BELOW)]);
    }

    /// Giving more to someone the folder already let in is no reason to stop
    /// inheriting.
    #[test]
    fn an_ace_widened_during_the_run_keeps_the_folder_inheriting() {
        let folder = Folder::new("widened");
        let users = entry(0, USERS, READ, BELOW);
        let more = entry(0, USERS, MODIFY, BELOW);
        let held = folder.cut();
        edit(&folder.path, |aces| {
            for ace in aces.iter_mut().filter(|ace| **ace == users) {
                *ace = more.clone();
            }
        });
        held.restore().unwrap();
        let (now, protected) = get(&folder.path);
        assert!(!protected);
        assert_eq!(
            now.iter()
                .filter(|ace| flags(ace) & INHERITED_ACE == 0)
                .count(),
            1
        );
        assert_eq!(now[0], more);
    }

    /// Windows reads ACEs in order, so a deny only holds ahead of the allows.
    #[test]
    fn a_deny_added_during_the_run_stays_ahead_of_the_allows() {
        let folder = Folder::new("deny-first");
        let deny = entry(1, GUESTS, READ, BELOW);
        set(&folder.path, &[entry(0, EVERYONE, FULL, BELOW)], false);
        let held = folder.cut();
        edit(&folder.path, |aces| aces.insert(0, deny.clone()));
        held.restore().unwrap();
        assert_eq!(get(&folder.path).0[0], deny);
    }

    /// A run killed at any point leaves what the next one needs to put the
    /// folder back exactly.
    #[test]
    fn the_next_run_recovers_from_a_run_killed_at_any_point() {
        let folder = Folder::new("killed");
        let own = [
            entry(0, EVERY_APP, READ, 0),
            entry(0, USERS, READ, BELOW),
            entry(0, EVERYONE, FULL, BELOW),
        ];
        for protected in [false, true] {
            set(&folder.path, &own, protected);
            let before = get(&folder.path);
            let held = folder.cut();
            let cut = get(&folder.path);
            let state = std::fs::read(folder.state()).unwrap();
            held.restore().unwrap();
            let dir = folder.state().parent().unwrap().to_path_buf();
            let after_a_kill = |what: &str| {
                folder.cut().restore().unwrap();
                assert_eq!(get(&folder.path), before, "killed {what}, {protected}");
                assert!(!folder.state().exists());
            };
            // Half way through saving the state.
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("state.new"), &state[..state.len() / 2]).unwrap();
            after_a_kill("while saving");
            // With the state saved and nothing cut yet; the same as killed
            // with the folder put back and the state not yet removed.
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(folder.state(), &state).unwrap();
            after_a_kill("before the cut");
            // With the folder cut, before and after its hold was written.
            for holder in [None, Some("holder-4294963185-1-0")] {
                std::fs::create_dir_all(&dir).unwrap();
                std::fs::write(folder.state(), &state).unwrap();
                set(&folder.path, &cut.0, true);
                if let Some(holder) = holder {
                    std::fs::write(dir.join(holder), b"").unwrap();
                }
                after_a_kill("during the run");
            }
        }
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
