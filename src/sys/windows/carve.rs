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
//! `%LOCALAPPDATA%\roomwrap\carves`, and every run that holds the cut leaves
//! a file there named after its process. A later run removes its own
//! capabilities from the already protected DACL. Only the last run to leave
//! restores the path. A run that was killed leaves its file behind; it no
//! longer counts once its process is gone, and the next run to cut or
//! restore the path cleans up after it.

use super::winutil::to_wide;
use anyhow::Result;
use anyhow::anyhow;
use std::ffi::c_void;
use std::path::Path;
use std::path::PathBuf;
use windows_sys::Win32::Foundation::CloseHandle;
use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::Foundation::FILETIME;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::Foundation::HLOCAL;
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Foundation::WAIT_ABANDONED;
use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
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
use windows_sys::Win32::System::Threading::CreateMutexW;
use windows_sys::Win32::System::Threading::GetCurrentProcess;
use windows_sys::Win32::System::Threading::GetProcessTimes;
use windows_sys::Win32::System::Threading::INFINITE;
use windows_sys::Win32::System::Threading::OpenProcess;
use windows_sys::Win32::System::Threading::PROCESS_QUERY_LIMITED_INFORMATION;
use windows_sys::Win32::System::Threading::ReleaseMutex;
use windows_sys::Win32::System::Threading::WaitForSingleObject;

const INHERITED_ACE: u8 = 0x10;
const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
const ACCESS_DENIED_ACE_TYPE: u8 = 1;

/// A run's hold on a path cut out of its inherited ACEs; [`Carve::restore`]
/// lets go, and the last run to let go puts the path back.
pub struct Carve {
    path: PathBuf,
    /// Where the cut's shared state lives.
    dir: PathBuf,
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

/// Serialize ACEs as a length-prefixed list.
fn encode(aces: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for ace in aces {
        out.extend_from_slice(&(ace.len() as u16).to_le_bytes());
        out.extend_from_slice(ace);
    }
    out
}

fn decode(mut bytes: &[u8]) -> Result<Vec<Vec<u8>>> {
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

/// This process's holder name: its id and start time.
fn holder_name() -> String {
    let time = start_time(unsafe { GetCurrentProcess() }).unwrap_or_default();
    format!("holder-{}-{time}", std::process::id())
}

/// Whether the process a holder file names is still running.
fn holder_alive(name: &str) -> bool {
    let mut parts = name.strip_prefix("holder-").unwrap_or("").splitn(2, '-');
    let (Some(Ok(pid)), Some(Ok(time))) = (
        parts.next().map(str::parse::<u32>),
        parts.next().map(str::parse::<u64>),
    ) else {
        return false;
    };
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if process.is_null() {
        return false;
    }
    // A process that has exited but still has a handle open keeps its times,
    // so also check it is running.
    let mut code = 0u32;
    let running = unsafe {
        windows_sys::Win32::System::Threading::GetExitCodeProcess(process, &mut code) != 0
            && code == windows_sys::Win32::Foundation::STILL_ACTIVE as u32
    };
    let same = start_time(process) == Some(time);
    unsafe { CloseHandle(process) };
    running && same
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

/// One lock for every cut by this user, held while a cut is taken or let go.
struct Lock(HANDLE);

impl Lock {
    fn take() -> Result<Self> {
        let name = to_wide("Local\\roomwrap-carves");
        let mutex = unsafe { CreateMutexW(std::ptr::null(), 0, name.as_ptr()) };
        if mutex.is_null() {
            return Err(anyhow!("CreateMutexW failed"));
        }
        match unsafe { WaitForSingleObject(mutex, INFINITE) } {
            // Abandoned: a run died holding it. The state on disk is still
            // consistent enough to use, since each step is checked again.
            WAIT_OBJECT_0 | WAIT_ABANDONED => Ok(Self(mutex)),
            _ => {
                unsafe { CloseHandle(mutex) };
                Err(anyhow!("waiting for the carve lock failed"))
            }
        }
    }
}

impl Drop for Lock {
    fn drop(&mut self) {
        unsafe {
            ReleaseMutex(self.0);
            CloseHandle(self.0);
        }
    }
}

/// Put `path` back from the saved state in `dir` and forget the state.
fn put_back(path: &Path, dir: &Path) -> Result<()> {
    let original = decode(&std::fs::read(dir.join("explicit"))?)?;
    unsafe { write_dacl(path, &original, UNPROTECTED_DACL_SECURITY_INFORMATION)? };
    let _ = std::fs::remove_dir_all(dir);
    Ok(())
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
    let (dacl, protected) = unsafe { read_dacl(path)? };
    let all = unsafe { aces(dacl.acl)? };
    if dir.join("explicit").exists() {
        // Another run holds the cut: take out this run's capabilities too.
        let kept: Vec<Vec<u8>> = all
            .iter()
            .filter(|ace| !unsafe { is_for(ace, sids) })
            .cloned()
            .collect();
        if kept.len() != all.len() {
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
        std::fs::write(dir.join("explicit"), encode(&explicit))?;
        std::fs::write(
            dir.join("path"),
            path.as_os_str().to_string_lossy().as_bytes(),
        )?;
        // Keep the order Windows evaluates them in: the explicit ACEs, then
        // the inherited ones, now explicit.
        let mut kept = explicit;
        for ace in all.iter().filter(|ace| flags(ace) & INHERITED_ACE != 0) {
            if unsafe { is_for(ace, sids) } {
                continue;
            }
            let mut copy = ace.clone();
            copy[1] &= !INHERITED_ACE;
            kept.push(copy);
        }
        if let Err(e) = unsafe { write_dacl(path, &kept, PROTECTED_DACL_SECURITY_INFORMATION) } {
            let _ = std::fs::remove_dir_all(&dir);
            return Err(e);
        }
    }
    std::fs::write(dir.join(holder_name()), b"")?;
    Ok(Some(Carve {
        path: path.to_path_buf(),
        dir,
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
        let _ = std::fs::remove_file(self.dir.join(holder_name()));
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
        assert!(decode(&[5, 0, 1]).is_err());
    }

    #[test]
    fn this_process_is_a_live_holder() {
        assert!(holder_alive(&holder_name()));
        assert!(!holder_alive("holder-4-0"));
        assert!(!holder_alive("holder-garbage"));
    }
}
