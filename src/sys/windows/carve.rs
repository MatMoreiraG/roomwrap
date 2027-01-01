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
//! When the run ends, the cut is undone: the copies go, the ACEs the cut took
//! out come back, and the path inherits again unless it didn't before.
//! Whatever someone else changed on the path meanwhile stays as they left it.
//!
//! Runs at the same time can cut out the same path, so the cut is shared.
//! What undoes it, the path's state, is saved under
//! `AppData\Local\roomwrap\carves` in the user's profile folder, and every
//! hold on the cut leaves a file there named after its process and a number
//! unique in that process, so two runs in one process never share a name. A
//! later run removes its own capabilities from the already protected DACL.
//! Only the last hold to let go restores the path. A run that was killed
//! leaves its file behind; it no longer counts once its process is known to
//! be gone, and the next run to cut or restore the path cleans up after it. A
//! process that can't be looked at counts as running, so an error never
//! reopens a cut early.
//!
//! The DACL itself says which state is its own. Each change to a cut is one
//! write of the DACL that also leaves a mark on it: an ACE for a SID nobody
//! has, with a number made for that write, which the state is saved under
//! beforehand. Undoing the cut takes the mark off in the same write. So a
//! state no mark names, left by a run that was killed or by a delete that
//! failed, is of no use, and never gives back what someone has since taken
//! away. The mark also names the Windows account, as each keeps its own
//! state: a path another account has cut is refused, not cut twice.
//!
//! The state goes by the object, not its path, so hard links to one file
//! share one cut, as they share one DACL.
//!
//! A state that can't be read is left where it is and the path stays cut:
//! that path has less access than it should, never more, and nothing needed
//! to put it back is lost. Every change to a file's DACL, grants included, is made
//! under one [`Lock`], which holds across every Windows session and account
//! and is let go when a run dies.

use super::super::fault::step;
use super::object;
use super::object::Id;
use super::winutil::to_wide;
use anyhow::Context;
use anyhow::Result;
use anyhow::anyhow;
use sha2::Digest;
use sha2::Sha256;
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
use windows_sys::Win32::Foundation::{WAIT_ABANDONED, WAIT_OBJECT_0, WAIT_TIMEOUT};
use windows_sys::Win32::Security::ACE_HEADER;
use windows_sys::Win32::Security::ACL;
use windows_sys::Win32::Security::ACL_REVISION;
use windows_sys::Win32::Security::ACL_SIZE_INFORMATION;
use windows_sys::Win32::Security::AclSizeInformation;
use windows_sys::Win32::Security::AddAce;
use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
use windows_sys::Win32::Security::Authorization::GetSecurityInfo;
use windows_sys::Win32::Security::Authorization::SDDL_REVISION_1;
use windows_sys::Win32::Security::Authorization::SE_FILE_OBJECT;
use windows_sys::Win32::Security::Authorization::SetSecurityInfo;
use windows_sys::Win32::Security::CreatePrivateObjectSecurityEx;
use windows_sys::Win32::Security::DACL_SECURITY_INFORMATION;
use windows_sys::Win32::Security::DestroyPrivateObjectSecurity;
use windows_sys::Win32::Security::EqualSid;
use windows_sys::Win32::Security::GENERIC_MAPPING;
use windows_sys::Win32::Security::GROUP_SECURITY_INFORMATION;
use windows_sys::Win32::Security::GetAce;
use windows_sys::Win32::Security::GetAclInformation;
use windows_sys::Win32::Security::GetSecurityDescriptorControl;
use windows_sys::Win32::Security::GetSecurityDescriptorDacl;
use windows_sys::Win32::Security::InitializeAcl;
use windows_sys::Win32::Security::OWNER_SECURITY_INFORMATION;
use windows_sys::Win32::Security::PROTECTED_DACL_SECURITY_INFORMATION;
use windows_sys::Win32::Security::SE_DACL_PROTECTED;
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Security::UNPROTECTED_DACL_SECURITY_INFORMATION;
use windows_sys::Win32::Security::{
    SEF_AVOID_OWNER_CHECK, SEF_AVOID_PRIVILEGE_CHECK, SEF_DACL_AUTO_INHERIT,
};
use windows_sys::Win32::Storage::FileSystem::FILE_ALL_ACCESS;
use windows_sys::Win32::Storage::FileSystem::FILE_GENERIC_EXECUTE;
use windows_sys::Win32::Storage::FileSystem::FILE_GENERIC_READ;
use windows_sys::Win32::Storage::FileSystem::FILE_GENERIC_WRITE;
use windows_sys::Win32::Storage::FileSystem::READ_CONTROL;
use windows_sys::Win32::Storage::FileSystem::SYNCHRONIZE;
use windows_sys::Win32::Storage::FileSystem::WRITE_DAC;
use windows_sys::Win32::System::Threading::CreateMutexExW;
use windows_sys::Win32::System::Threading::GetCurrentProcess;
use windows_sys::Win32::System::Threading::GetExitCodeProcess;
use windows_sys::Win32::System::Threading::GetProcessTimes;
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
    /// The object cut.
    id: Id,
    /// Where the cut's shared state lives.
    dir: PathBuf,
    /// This hold's file in `dir`.
    holder: String,
}

pub(super) struct Dacl {
    sd: *mut c_void,
    pub(super) acl: *mut ACL,
}

impl Drop for Dacl {
    fn drop(&mut self) {
        if !self.sd.is_null() {
            unsafe { LocalFree(self.sd as HLOCAL) };
        }
    }
}

/// The DACL of an open object, and whether it is protected.
pub(super) unsafe fn read_dacl(file: &File) -> Result<(Dacl, bool)> {
    step("read a DACL")?;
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
pub(super) unsafe fn aces(acl: *mut ACL) -> Result<Vec<Vec<u8>>> {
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

pub(super) unsafe fn write_dacl(file: &File, aces: &[Vec<u8>], info: u32) -> Result<()> {
    step("write a DACL")?;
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
    step("be done writing a DACL")?;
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

/// The number of one write of a cut, in the mark it leaves on the DACL.
type Number = [u8; 16];

/// What the SID of a mark starts with, up to the account: revision 1, seven
/// subauthorities, the authority for resource managers' own use, `rwct`.
pub(super) const MARK: [u8; 12] = [1, 7, 0, 0, 0, 0, 0, 9, b'r', b'w', b'c', b't'];

/// This Windows account in a mark, by where it keeps its states.
fn account() -> [u8; 8] {
    let root = state_root().to_string_lossy().to_lowercase();
    *Sha256::digest(root.as_bytes()).first_chunk().unwrap()
}

/// The ACE that marks a cut. It lets in nobody. Its one right is there
/// because tools drop ACEs without any.
fn mark(account: [u8; 8], number: &Number) -> Vec<u8> {
    let mut ace = vec![ACCESS_ALLOWED_ACE_TYPE, 0, 44, 0];
    ace.extend_from_slice(&SYNCHRONIZE.to_le_bytes());
    ace.extend_from_slice(&MARK);
    ace.extend_from_slice(&account);
    ace.extend_from_slice(number);
    ace
}

/// What an object's DACL says.
struct Now {
    /// Its ACEs, the mark left out; `None` without a DACL, which lets
    /// everyone in.
    aces: Option<Vec<Vec<u8>>>,
    protected: bool,
    mark: Option<Number>,
}

/// Read the DACL of `file`. One another Windows account has cut is an error:
/// only that account can tell when to put it back, and how.
fn read(file: &File) -> Result<Now> {
    let (dacl, protected) = unsafe { read_dacl(file)? };
    let (marks, aces): (Vec<_>, Vec<_>) = unsafe { aces(dacl.acl)? }
        .into_iter()
        .partition(|ace| sid_of(ace).is_some_and(|sid| sid.starts_with(&MARK)));
    let mut mark = None;
    for ace in marks {
        let (account_, number) = ace[20..].split_at(8);
        if account_ != account() {
            return Err(anyhow!(
                "a run of another Windows account has it cut off, or was killed while it did; \
                 run roomwrap on it from that account or, once no run uses it, `icacls PATH \
                 /reset` takes off all it has of its own"
            ));
        }
        mark = Some(number.try_into()?);
    }
    Ok(Now {
        aces: (!dacl.acl.is_null()).then_some(aces),
        protected,
        mark,
    })
}

/// What a saved state starts with; it ends with a checksum. A file without
/// them was not written whole by this code and is never put back.
const MAGIC: &[u8] = b"roomwrap-carve-3\n";

/// What a cut path has of its own, and what the runs wrote on it.
#[derive(Debug, PartialEq)]
struct State {
    /// Whether its DACL is to be protected once the cut is undone.
    protected: bool,
    /// Its own explicit ACEs, as of the last cut.
    saved: Vec<Vec<u8>>,
    /// The copies of inherited ACEs the cuts put on it.
    copies: Vec<Vec<u8>>,
    /// The ACEs the last cut wrote, its mark aside: `saved` without what the
    /// cut took out, and `copies`. Any other difference from the ACEs on the
    /// path was made by someone else.
    written: Vec<Vec<u8>>,
}

fn encode_list(out: &mut Vec<u8>, aces: &[Vec<u8>]) {
    out.extend_from_slice(&(aces.len() as u32).to_le_bytes());
    for ace in aces {
        out.extend_from_slice(&(ace.len() as u16).to_le_bytes());
        out.extend_from_slice(ace);
    }
}

fn take<'a>(bytes: &mut &'a [u8], n: usize) -> Result<&'a [u8]> {
    let (head, rest) = bytes
        .split_at_checked(n)
        .ok_or_else(|| anyhow!("truncated state"))?;
    *bytes = rest;
    Ok(head)
}

fn decode_flag(bytes: &mut &[u8]) -> Result<bool> {
    match take(bytes, 1)? {
        [0] => Ok(false),
        [1] => Ok(true),
        _ => Err(anyhow!("malformed state")),
    }
}

fn decode_list(bytes: &mut &[u8]) -> Result<Vec<Vec<u8>>> {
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
        out.push(u8::from(self.protected));
        encode_list(&mut out, &self.saved);
        encode_list(&mut out, &self.copies);
        encode_list(&mut out, &self.written);
        let sum = Sha256::digest(&out);
        out.extend_from_slice(&sum);
        out
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let (body, sum) = bytes
            .split_last_chunk::<32>()
            .ok_or_else(|| anyhow!("truncated state"))?;
        let mut rest = body
            .strip_prefix(MAGIC)
            .filter(|_| Sha256::digest(body)[..] == sum[..])
            .ok_or_else(|| anyhow!("not a whole saved cut"))?;
        let state = Self {
            protected: decode_flag(&mut rest)?,
            saved: decode_list(&mut rest)?,
            copies: decode_list(&mut rest)?,
            written: decode_list(&mut rest)?,
        };
        if !rest.is_empty() {
            return Err(anyhow!("trailing bytes in state"));
        }
        Ok(state)
    }

    /// The state a mark names, or `None` when there is none. An error says a
    /// state is there but can't be read.
    fn load(dir: &Path, mark: Option<Number>) -> Result<Option<Self>> {
        let Some(number) = mark else {
            return Ok(None);
        };
        let read = step("read the state").and_then(|()| std::fs::read(state_file(dir, &number)));
        match read {
            Ok(bytes) => Self::decode(&bytes).map(Some),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// Save it for the mark with `number`, all the way to the disk.
    fn write(&self, dir: &Path, number: &Number) -> Result<()> {
        use std::io::Write;
        step("make the state's folder")?;
        std::fs::create_dir_all(dir)?;
        step("create the state")?;
        let mut file = File::create(state_file(dir, number))?;
        let bytes = self.encode();
        let (half, rest) = bytes.split_at(bytes.len() / 2);
        file.write_all(half)?;
        step("write the state")?;
        file.write_all(rest)?;
        file.sync_all()?;
        Ok(())
    }

    /// The path's own explicit ACEs, given the explicit ones on it `now`.
    ///
    /// It starts from what is there now, so an ACE someone took off, changed
    /// or added stays that way, in the order they left. The copies of
    /// inherited ACEs go, and what the cut took out comes back in its place.
    fn own(&self, now: &[Vec<u8>]) -> Vec<Vec<u8>> {
        if now == self.written {
            return self.saved.clone();
        }
        // No copy was put there of one the path also has of its own.
        let put = without(&self.written, &self.saved);
        let mut own = without(now, &without(&put, &without(&self.written, now)));
        let mut dropped = without(
            &without(&self.saved, &self.written),
            &without(now, &self.written),
        );
        let mut next = 0;
        for ace in &self.saved {
            if let Some(i) = dropped.iter().position(|d| d == ace) {
                if is_allow(ace) {
                    // Never ahead of a deny, which would no longer hold.
                    let deny = own.iter().rposition(|o| !is_allow(o));
                    next = next.max(deny.map_or(0, |i| i + 1));
                }
                own.insert(next, dropped.remove(i));
                next += 1;
            } else if let Some(i) = own[next..].iter().position(|o| o == ace) {
                next += i + 1;
            }
        }
        own
    }

    /// What the path's explicit ACEs are with the cut undone, and whether it
    /// is protected then, given the explicit ones on it `now`, whether it
    /// `is_protected`, and what it would inherit.
    ///
    /// If someone took off one of the copies, inheriting again would bring it
    /// back: the path then stays protected, and has what it would inherit,
    /// but for that one, as its own.
    fn undone(
        &self,
        now: &[Vec<u8>],
        is_protected: bool,
        inherits: impl FnOnce() -> Result<Vec<Vec<u8>>>,
    ) -> Result<(Vec<Vec<u8>>, bool)> {
        let mut own = self.own(now);
        // Still there as it was, or as part of one that lets in more.
        let is_there = |copy: &Vec<u8>| now.contains(copy) || own.iter().any(|o| includes(o, copy));
        let off: Vec<_> = self.copies.iter().filter(|c| !is_there(c)).collect();
        if !is_protected || self.protected || off.is_empty() {
            let as_written = now == self.written;
            return Ok((own, self.protected && (is_protected || as_written)));
        }
        own.extend(inherits()?.into_iter().filter(|ace| {
            if self.copies.contains(ace) {
                return now.contains(ace);
            }
            // Given to the folder above during the run. Not again to someone
            // just taken off, nor to what a cut never copies.
            !is_allow(ace)
                || !allows_app_package(ace, &[2, 3])
                    && !off
                        .iter()
                        .any(|off| is_allow(off) && sid_of(off) == sid_of(ace))
        }));
        Ok((own, true))
    }
}

/// Where shared cut state lives.
fn state_root() -> PathBuf {
    super::state_dir().join("carves")
}

/// The state of the cut on one object.
pub(super) fn state_dir(id: &Id) -> PathBuf {
    state_root().join(object::hex(id))
}

/// The file for the state of the mark with `number`.
fn state_file(dir: &Path, number: &Number) -> PathBuf {
    dir.join(format!("state-{:032x}", u128::from_be_bytes(*number)))
}

/// Whether a run of the version before may still hold the object `id`. That
/// version left no mark and kept its state by path, in a folder with a
/// shorter name, so it can't tell when another run needs the cut and puts
/// back what it saved. What one that was killed left is not put back either:
/// nothing says whether it still applies.
fn held_by_older_version(path: &Path, id: &Id) -> Result<bool> {
    const MAGIC_2: &[u8] = b"roomwrap-carve-2\n";
    step("look for an older version's holds")?;
    for entry in std::fs::read_dir(state_root())? {
        let entry = entry?;
        if entry.file_name().len() != 24 || !entry.file_type()?.is_dir() {
            continue;
        }
        let dir = entry.path();
        let state = std::fs::read(dir.join("state"));
        let of = state.as_ref().ok().and_then(|s| s.strip_prefix(MAGIC_2));
        let of = of.and_then(|rest| rest.first_chunk::<24>());
        if of.is_some_and(|of| of != id) {
            continue;
        }
        if !live_holders(&dir)?.is_empty() {
            return Ok(true);
        }
        if of.is_some() {
            let aside = set_aside(&dir.join("state"), &dir)?;
            eprintln!(
                "roomwrap: warning: an older roomwrap was killed while it had {} cut off from \
                 what it inherits; once no run uses it, `icacls PATH /inheritance:e` lets it \
                 inherit again, and what it had of its own is in {}",
                path.display(),
                aside.display()
            );
        }
    }
    Ok(false)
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
        // A holder that couldn't read its own start time wrote 0.
        Seen::Running { started: Some(t) } => t == time || time == 0,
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
    let entries = match step("list the holders").and_then(|()| std::fs::read_dir(dir)) {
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
/// that shares the state, and the system lets go of it when a run dies. With it
/// goes a lock that every account shares, so whoever holds this may change a
/// DACL.
#[allow(dead_code)]
pub struct Lock {
    // Let go of first.
    shared: Shared,
    file: File,
}

impl Lock {
    pub fn take() -> Result<Self> {
        step("lock")?;
        let root = state_root();
        std::fs::create_dir_all(&root)?;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(root.join("lock"))?;
        file.lock()?;
        let shared = Shared::take().context("lock every account's permission changes")?;
        Ok(Self { shared, file })
    }
}

/// The part of a [`Lock`] that every Windows account shares, as each keeps its
/// own states: without it two could change one DACL at once, and the last to
/// write would undo what the other did, mark included.
struct Shared(HANDLE);

impl Shared {
    fn take() -> Result<Self> {
        step("lock every account out")?;
        // SYNCHRONIZE and MUTEX_MODIFY_STATE, for any account of the machine.
        const USE: u32 = 0x10_0001;
        let error = || std::io::Error::last_os_error();
        let mut attributes = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: std::ptr::null_mut(),
            bInheritHandle: 0,
        };
        let lock = unsafe {
            if ConvertStringSecurityDescriptorToSecurityDescriptorW(
                to_wide("D:(A;;0x100001;;;AU)").as_ptr(),
                SDDL_REVISION_1,
                &mut attributes.lpSecurityDescriptor,
                std::ptr::null_mut(),
            ) == 0
            {
                return Err(error().into());
            }
            let name = to_wide("Global\\roomwrap-permissions");
            let handle = CreateMutexExW(&attributes, name.as_ptr(), 0, USE);
            let failed = handle.is_null().then(error);
            LocalFree(attributes.lpSecurityDescriptor as HLOCAL);
            if let Some(e) = failed {
                return Err(e.into());
            }
            Self(handle)
        };
        // Runs of this account wait for each other before this.
        for (wait, warn) in [(5_000, true), (600_000, false)] {
            match unsafe { WaitForSingleObject(lock.0, wait) } {
                // An account whose run died with it left the DACL whole.
                WAIT_OBJECT_0 | WAIT_ABANDONED => return Ok(lock),
                WAIT_TIMEOUT if warn => eprintln!(
                    "roomwrap: waiting for a run of another Windows account to change permissions"
                ),
                WAIT_TIMEOUT => {}
                _ => return Err(error().into()),
            }
        }
        Err(anyhow!(
            "a run of another Windows account has been changing permissions for too long"
        ))
    }
}

impl Drop for Shared {
    fn drop(&mut self) {
        unsafe {
            // Fails harmlessly when it was never got.
            ReleaseMutex(self.0);
            CloseHandle(self.0);
        }
    }
}

/// Open the object at `path` to change its DACL, if it is still the one with
/// `id`.
fn open_same(path: &Path, id: &Id) -> Result<Option<File>> {
    step("open the path")?;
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

/// `aces` without those in `others`, each taken out once, the last one
/// first: a cut puts its copies after the path's own.
fn without(aces: &[Vec<u8>], others: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let mut left: Vec<&Vec<u8>> = others.iter().collect();
    let mut out = Vec::new();
    for ace in aces.iter().rev() {
        match left.iter().position(|o| *o == ace) {
            Some(i) => {
                left.remove(i);
            }
            None => out.push(ace.clone()),
        }
    }
    out.reverse();
    out
}

/// Whether `ace` is `other`, or the same with more rights or passed on to
/// more of what is below, as tools make of two ACEs for the same account.
fn includes(ace: &[u8], other: &[u8]) -> bool {
    let mask = |ace: &[u8]| Some(u32::from_le_bytes(ace.get(4..8)?.try_into().ok()?));
    let (Some(rights), Some(others)) = (mask(ace), mask(other)) else {
        return ace == other;
    };
    let below = 0x3; // files and folders
    let (flags, wanted) = (flags(ace), flags(other));
    ace[0] == other[0]
        && ace[8..] == other[8..]
        && rights & others == others
        && flags & !below == wanted & !below
        && flags & wanted & below == wanted & below
}

/// The ACEs that are the path's own, not inherited.
fn explicit(all: &[Vec<u8>]) -> Vec<Vec<u8>> {
    all.iter()
        .filter(|ace| flags(ace) & INHERITED_ACE == 0)
        .cloned()
        .collect()
}

/// The explicit ACEs that stand for what the open object would inherit if it
/// were not protected.
fn inheritable(path: &Path, file: &File) -> Result<Vec<Vec<u8>>> {
    step("work out what it inherits")?;
    let parent = path.parent().context("it has no parent")?;
    let (above, _) = unsafe { read_dacl(&object::open(parent, READ_CONTROL, true)?)? };
    // Its owner and group stand in for CREATOR OWNER and CREATOR GROUP.
    let mut own = Dacl {
        sd: std::ptr::null_mut(),
        acl: std::ptr::null_mut(),
    };
    let code = unsafe {
        GetSecurityInfo(
            file.as_raw_handle() as _,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut own.sd,
        )
    };
    if code != ERROR_SUCCESS {
        return Err(anyhow!("GetSecurityInfo failed: {code}"));
    }
    let mapping = GENERIC_MAPPING {
        GenericRead: FILE_GENERIC_READ,
        GenericWrite: FILE_GENERIC_WRITE,
        GenericExecute: FILE_GENERIC_EXECUTE,
        GenericAll: FILE_ALL_ACCESS,
    };
    let mut made: *mut c_void = std::ptr::null_mut();
    if unsafe {
        CreatePrivateObjectSecurityEx(
            above.sd,
            own.sd,
            &mut made,
            std::ptr::null(),
            file.metadata()?.is_dir().into(),
            SEF_DACL_AUTO_INHERIT | SEF_AVOID_PRIVILEGE_CHECK | SEF_AVOID_OWNER_CHECK,
            std::ptr::null_mut(),
            &mapping,
        )
    } == 0
    {
        return Err(std::io::Error::last_os_error()).context("work out what it inherits");
    }
    let (mut present, mut defaulted) = (0, 0);
    let mut acl: *mut ACL = std::ptr::null_mut();
    let all = unsafe {
        GetSecurityDescriptorDacl(made, &mut present, &mut acl, &mut defaulted);
        let all = aces(acl);
        DestroyPrivateObjectSecurity(&made);
        all
    }?;
    Ok(all
        .into_iter()
        .filter(|ace| flags(ace) & INHERITED_ACE != 0)
        .map(as_explicit)
        .collect())
}

fn as_explicit(mut ace: Vec<u8>) -> Vec<u8> {
    ace[1] &= !INHERITED_ACE;
    ace
}

/// What to do about a path whose cut can't be undone.
fn kept(dir: &Path) -> String {
    format!(
        "it stays cut off from what it inherits; once no run uses it, `icacls PATH /reset` lets \
         it inherit again, without what it had of its own; see {}",
        dir.display()
    )
}

/// Undo the cut on the open object at `path` and forget it, and say whether
/// there was one: without a mark it was undone already, or someone replaced
/// the whole DACL, and it stays as it is. On any error the state stays where
/// it is, for a later run or the user to put the path back from.
fn undo(path: &Path, file: &File, dir: &Path) -> Result<bool> {
    let kept = || kept(dir);
    let now = read(file)?;
    if let (Some(aces), Some(_)) = (&now.aces, now.mark) {
        let state = State::load(dir, now.mark)
            .and_then(|state| state.ok_or_else(|| anyhow!("its saved ACEs are gone")))
            .with_context(kept)?;
        let (own, protected) = state
            .undone(&explicit(aces), now.protected, || inheritable(path, file))
            .with_context(kept)?;
        let info = if protected {
            PROTECTED_DACL_SECURITY_INFORMATION
        } else {
            UNPROTECTED_DACL_SECURITY_INFORMATION
        };
        unsafe { write_dacl(file, &own, info) }
            .with_context(|| format!("put it back from {}", dir.display()))?;
    }
    // No mark names any of these now. One that can't be removed is of no use
    // to anyone, so that is no error.
    for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        if entry.file_name().to_string_lossy().starts_with("state-") {
            let _ = step("remove the state").and_then(|()| std::fs::remove_file(entry.path()));
        }
    }
    let _ = std::fs::remove_dir(dir);
    Ok(now.mark.is_some())
}

/// Move the state in `file` out of the way, for whoever wants to look at it.
fn set_aside(file: &Path, dir: &Path) -> Result<PathBuf> {
    let free = (1..)
        .map(|n| dir.join(format!("damaged-{n}")))
        .find(|free| !free.exists())
        .context("no name left for a state to set aside")?;
    std::fs::rename(file, &free).context("set a state aside")?;
    Ok(free)
}

/// The ACEs a cut path keeps: every ACE that is not for `sids` and does
/// not let in another app container: its explicit ones, and copies of the
/// inherited ones made explicit, which go after them, in the order Windows
/// evaluates them.
unsafe fn cut(all: &[Vec<u8>], sids: &[*mut c_void]) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
    // Its own grants to packages and containers go too: a container of a
    // fixed name, such as a loopback one, could hold one. Its own capability
    // grants stay; they are other runs' rules on this very path.
    let kept = all
        .iter()
        .filter(|ace| {
            flags(ace) & INHERITED_ACE == 0
                && !unsafe { is_for(ace, sids) }
                && !allows_app_package(ace, &[2])
        })
        .cloned()
        .collect();
    let mut copies = Vec::new();
    for ace in all.iter().filter(|ace| flags(ace) & INHERITED_ACE != 0) {
        // No grant to an app container or a capability is copied in: a copy
        // made for this run would outlast it as the path's own, and let in a
        // later run with other rules that holds that capability. Other runs
        // lose what they inherited here until the cut is put back.
        if unsafe { is_for(ace, sids) } || allows_app_package(ace, &[2, 3]) {
            continue;
        }
        copies.push(as_explicit(ace.clone()));
    }
    (kept, copies)
}

/// Take every ACE for `sids` off the object `id` at `path`, inherited or
/// not, with every grant to another app container, until the returned carve
/// is restored. The path is cut even when nothing on it lets this run in
/// now: a cut above it that another run lets go of can't let this run in
/// later, and Windows works out again what everything below it inherits, for
/// what was moved there with the grants of the place it came from.
///
/// # Safety
/// Every pointer in `sids` must point to a valid SID.
pub unsafe fn carve(path: &Path, id: &Id, sids: &[*mut c_void]) -> Result<Carve> {
    let _lock = Lock::take()?;
    let dir = state_dir(id);
    if held_by_older_version(path, id)? {
        return Err(anyhow!(
            "a run of an older roomwrap has it cut off and could open it again; wait for it to end"
        ));
    }
    let file = open_same(path, id)?.ok_or_else(|| anyhow!("changed while setting up"))?;
    let mut now = read(&file)?;
    let mut state = State::load(&dir, now.mark);
    if matches!(state, Ok(Some(_))) && live_holders(&dir)?.is_empty() {
        // Left by runs that were killed: put the path back first.
        undo(path, &file, &dir)?;
        now = read(&file)?;
        state = State::load(&dir, now.mark);
    }
    let Some(all) = now.aces else {
        return Err(anyhow!(
            "it has no DACL, so anyone may open it, a container included"
        ));
    };
    let (mut kept, copies) = unsafe { cut(&all, sids) };
    for copy in &copies {
        // Windows would merge it with the one that is there.
        if !kept.contains(copy) {
            kept.push(copy.clone());
        }
    }
    let as_cut = kept == all && now.protected;
    let state = match state {
        // It can't be read, but nothing else changed: hold it as it is.
        Err(_) if as_cut => None,
        Ok(Some(state)) => {
            // Another run holds the cut: take out this run's capabilities
            // too. Should the path inherit again meanwhile (changed by hand),
            // cut it again.
            let explicit = explicit(&all);
            // Those this run cuts are not taken off by anyone.
            let mut before = state.copies.clone();
            before.retain(|copy| {
                !unsafe { is_for(copy, sids) } && (now.protected || explicit.contains(copy))
            });
            Some(State {
                protected: state.protected && (now.protected || explicit == state.written),
                saved: state.own(&explicit),
                // One someone took off stays here: that it is missing is how
                // the end of the cut knows.
                copies: [before, copies].concat(),
                written: kept,
            })
        }
        // It may well be read next time, so nothing is written over it.
        Err(e) if e.downcast_ref::<std::io::Error>().is_some() => {
            return Err(e.context(format!("read the saved cut in {}", dir.display())));
        }
        // No state, or a damaged one and a path that is no longer as the cut
        // left it: what it has now is its own.
        none => {
            if let Some(number) = now.mark {
                let what = match none {
                    Err(damage) => {
                        let aside = set_aside(&state_file(&dir, &number), &dir)?;
                        format!(
                            "can't be read ({damage:#}) and are kept as {}",
                            aside.display()
                        )
                    }
                    Ok(_) => "are gone".to_string(),
                };
                eprintln!(
                    "roomwrap: warning: {} was cut off from what it inherits, and its saved ACEs \
                     {what}; the ones it has now count as its own, and once no run uses it, \
                     `icacls PATH /reset` lets it inherit again",
                    path.display()
                );
            }
            Some(State {
                protected: now.protected,
                saved: explicit(&all),
                copies,
                written: kept,
            })
        }
    };
    // The state is saved whole before the one write that makes it count.
    // Windows changes what is below the path first and the path last, so a
    // path with the mark is cut all the way down.
    let (number, mut write) = match &state {
        Some(state) => {
            let seed = format!("{}-{:?}", holder_name(), std::time::SystemTime::now());
            let number: Number = *Sha256::digest(seed.as_bytes()).first_chunk().unwrap();
            if let Err(e) = state.write(&dir, &number) {
                let _ = std::fs::remove_file(state_file(&dir, &number));
                let _ = std::fs::remove_dir(&dir);
                return Err(e).context("save its ACEs");
            }
            (number, state.written.clone())
        }
        None => (now.mark.context("no mark")?, all),
    };
    write.push(mark(account(), &number));
    if let Err(e) = unsafe { write_dacl(&file, &write, PROTECTED_DACL_SECURITY_INFORMATION) } {
        if now.mark != Some(number) {
            if read(&file)?.mark != Some(number) {
                let _ = std::fs::remove_file(state_file(&dir, &number));
                let _ = std::fs::remove_dir(&dir);
            } else if live_holders(&dir)?.is_empty() {
                // It is cut all the same.
                undo(path, &file, &dir)?;
            }
        }
        return Err(e);
    }
    if let Some(old) = now.mark.filter(|old| *old != number) {
        let _ = step("remove the state before")
            .and_then(|()| std::fs::remove_file(state_file(&dir, &old)));
    }
    let holder = holder_name();
    let hold = step("write the hold").and_then(|()| std::fs::write(dir.join(&holder), b""));
    if let Err(e) = hold {
        // Without its file the hold would not count: let go at once.
        if live_holders(&dir)?.is_empty() {
            undo(path, &file, &dir)?;
        }
        return Err(e).context("hold the cut");
    }
    Ok(Carve {
        path: path.to_path_buf(),
        id: *id,
        dir,
        holder,
    })
}

impl Carve {
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Let go of the cut. The last run to let go undoes it, under `lock`. If
    /// that could not be had, or the other holders can't be listed, the cut
    /// stays, but this run no longer holds it.
    pub fn restore(&self, lock: &Result<Lock>) -> Result<()> {
        const STAYS: &str = "it stays cut off until the next run that cuts it";
        let holder = self.dir.join(&self.holder);
        match step("remove the hold").and_then(|()| std::fs::remove_file(holder)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e).context(STAYS),
            _ => {}
        }
        if let Err(e) = lock {
            return Err(anyhow!("{STAYS}: {e:#}"));
        }
        if !live_holders(&self.dir).context(STAYS)?.is_empty() {
            return Ok(());
        }
        // One that started meanwhile saved the path as cut, and leaves it so.
        if held_by_older_version(&self.path, &self.id).context(STAYS)? {
            return Err(anyhow!(
                "a run of an older roomwrap has it cut off too; {STAYS}"
            ));
        }
        let file = open_same(&self.path, &self.id)?
            .ok_or_else(|| anyhow!("it is gone or was replaced since it was cut"))
            .with_context(|| kept(&self.dir))?;
        if !undo(&self.path, &file, &self.dir)? {
            return Err(anyhow!(
                "someone replaced it during the run; it stays as it is now"
            ));
        }
        Ok(())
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
        let long = [&[1, 3], &USERS[2..]].concat();
        assert!(sid_of(&entry(0, &long, READ, 0)).is_none());
        assert_eq!(app_package_kind(EVERY_APP), Some(2));
        assert_eq!(app_package_kind(&EVERY_APP[..8]), None);
        assert_eq!(app_package_kind(&[&[1, 0], &EVERY_APP[2..]].concat()), None);
        assert_eq!(app_package_kind(USERS), None);
    }

    #[test]
    fn an_ace_is_valid_when_its_size_and_sid_hold_together() {
        let nobody = [1, 0, 0, 0, 0, 0, 0, 0];
        for kind in [0, 1] {
            assert!(valid_ace(&entry(kind, USERS, READ, 0)));
            assert!(valid_ace(&entry(kind, &nobody, READ, 0)));
            // A SID longer than what is there, one of a kind there isn't,
            // and none at all.
            assert!(!valid_ace(&entry(
                kind,
                &[&[1, 3], &USERS[2..]].concat(),
                READ,
                0
            )));
            assert!(!valid_ace(&entry(
                kind,
                &[&[2], &USERS[1..]].concat(),
                READ,
                0
            )));
            assert!(!valid_ace(&entry(kind, &[], READ, 0)));
        }
        // Of the other kinds only the size is looked at.
        assert!(valid_ace(&[17, 0, 4, 0]));
        assert!(valid_ace(&entry(17, &[9; 8], READ, 0)));
        assert!(!valid_ace(&[17, 0, 5, 0]));
        assert!(!valid_ace(&[17, 0, 3]));
        assert!(!valid_ace(&[]));
    }

    /// What was taken out goes back where it was, and never ahead of a deny.
    #[test]
    fn what_a_cut_took_out_goes_back_in_its_place() {
        let [a, b, c, d] = [EVERYONE, USERS, GUESTS, EVERY_APP].map(|sid| entry(0, sid, READ, 0));
        let state = |saved: &[&Vec<u8>], written: &[&Vec<u8>]| State {
            protected: true,
            saved: saved.iter().copied().cloned().collect(),
            copies: Vec::new(),
            written: written.iter().copied().cloned().collect(),
        };
        let inherits = || Ok(Vec::new());
        let now = [a.clone(), c.clone(), d.clone()];
        let (aces, _) = state(&[&a, &b, &c], &[&a, &c])
            .undone(&now, true, inherits)
            .unwrap();
        assert_eq!(aces, [a.clone(), b.clone(), c.clone(), d.clone()]);
        // Two of them in a row, too.
        let now = [a.clone(), d.clone()];
        let (aces, _) = state(&[&a, &b, &c], &[&a])
            .undone(&now, true, inherits)
            .unwrap();
        assert_eq!(aces, [a.clone(), b, c, d]);
        let deny = entry(1, GUESTS, READ, 0);
        let (aces, _) = state(&[&a], &[])
            .undone(std::slice::from_ref(&deny), true, inherits)
            .unwrap();
        assert_eq!(aces, [deny, a]);
    }

    #[test]
    fn states_round_trip_and_refuse_what_was_not_written_whole() {
        let state = State {
            protected: true,
            saved: vec![ace(1), ace(2)],
            copies: vec![ace(3)],
            written: vec![ace(1), ace(3)],
        };
        let whole = state.encode();
        assert_eq!(State::decode(&whole).unwrap(), state);
        for len in 0..whole.len() {
            assert!(State::decode(&whole[..len]).is_err(), "cut at {len}");
        }
        for bit in 0..whole.len() * 8 {
            let mut flipped = whole.clone();
            flipped[bit / 8] ^= 1 << (bit % 8);
            assert!(State::decode(&flipped).is_err(), "bit {bit} flipped");
        }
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
    fn aces_are_taken_out_once_each() {
        let written = vec![ace(1), ace(2), ace(2)];
        let now = vec![ace(1), ace(2), ace(9), ace(2), ace(2)];
        assert_eq!(without(&now, &written), vec![ace(2), ace(9)]);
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
    /// A capability a run may hold.
    const CAPABILITY: &[u8] = &[1, 2, 0, 0, 0, 0, 0, 15, 3, 0, 0, 0, 9, 9, 0, 0];

    impl Carve {
        fn undo(&self) -> Result<()> {
            self.restore(&Lock::take())
        }
    }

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

        /// The one state saved for it, or where there would be one.
        fn state(&self) -> PathBuf {
            let dir = state_dir(&self.id);
            let mut states = std::fs::read_dir(&dir).into_iter().flatten().flatten();
            let state = states.find(|e| e.file_name().to_string_lossy().starts_with("state-"));
            state.map_or(dir.join("state-none"), |e| e.path())
        }

        fn cut(&self) -> Carve {
            self.cut_for(&[])
        }

        /// Cut it for a run that holds `sids`.
        fn cut_for(&self, sids: &[&[u8]]) -> Carve {
            let sids: Vec<*mut c_void> = sids.iter().map(|s| s.as_ptr() as *mut c_void).collect();
            unsafe { carve(&self.path, &self.id, &sids) }.unwrap()
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(state_dir(&self.id));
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
            entry(1, GUESTS, MODIFY, 0),
        ];
        for protected in [false, true] {
            set(&folder.path, &own, protected);
            let before = get(&folder.path);
            let first = folder.cut();
            let (cut, is_protected) = get(&folder.path);
            assert!(is_protected && !cut.iter().any(|ace| allows_app_package(ace, &[2])));
            let second = folder.cut();
            first.undo().unwrap();
            assert!(get(&folder.path).1, "still held");
            second.undo().unwrap();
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
            let _ = held.undo();
            assert_eq!(get(&folder.path), cut, "protected before: {protected}");
            assert_eq!(std::fs::read(folder.state()).unwrap(), b"damaged");
            // A later run is not stuck on it, and changes nothing either.
            let later = folder.cut();
            assert_eq!(get(&folder.path), cut);
            let _ = later.undo();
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
        let state = folder.state();
        let aside = state.with_file_name("aside");
        std::fs::rename(&state, &aside).unwrap();
        std::fs::create_dir(&state).unwrap();
        let _ = held.undo();
        assert_eq!(get(&folder.path), cut);
        let later = folder.cut();
        assert_eq!(get(&folder.path), cut);
        std::fs::remove_dir(&state).unwrap();
        std::fs::rename(&aside, &state).unwrap();
        later.undo().unwrap();
        assert_eq!(get(&folder.path), before);
    }

    #[test]
    fn a_damaged_state_does_not_stop_a_later_cut() {
        let folder = Folder::new("damaged-reopened");
        let held = folder.cut();
        std::fs::write(folder.state(), b"damaged").unwrap();
        let _ = held.undo();
        // Someone let every app in meanwhile.
        let app = entry(0, EVERY_APP, READ, 0);
        edit(&folder.path, |aces| aces.push(app.clone()));
        let own = || {
            let file = object::open(&folder.path, READ_CONTROL, true).unwrap();
            let now = read(&file).unwrap();
            (now.aces.unwrap(), now.protected)
        };
        let before = own();
        let later = folder.cut();
        assert!(!own().0.contains(&app));
        later.undo().unwrap();
        assert_eq!(own(), before);
        // The damaged file is still there for whoever wants to look.
        let kept = state_dir(&folder.id).join("damaged-1");
        assert_eq!(std::fs::read(kept).unwrap(), b"damaged");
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
            first.undo().unwrap();
            if let Some(second) = second {
                second.undo().unwrap();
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
        held.undo().unwrap();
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
        held.undo().unwrap();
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
        held.undo().unwrap();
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
        held.undo().unwrap();
        assert_eq!(get(&folder.path).0[0], deny);
    }

    /// The order of the ACEs matters even where the path has one of its own
    /// that is the same as one it inherits.
    #[test]
    fn a_deny_that_is_also_inherited_stays_ahead_of_the_allows() {
        let folder = Folder::new("deny-twice");
        let deny = entry(1, GUESTS, READ, BELOW);
        let all = entry(0, EVERYONE, FULL, BELOW);
        set(&folder.parent, &[deny.clone(), all.clone()], true);
        set(&folder.path, &[deny.clone(), all.clone()], false);
        let before = get(&folder.path);
        folder.cut().undo().unwrap();
        assert_eq!(get(&folder.path), before);
        // The same when something else on it changed meanwhile.
        let held = folder.cut();
        let users = entry(0, USERS, MODIFY, BELOW);
        edit(&folder.path, |aces| aces.push(users.clone()));
        held.undo().unwrap();
        let (now, _) = get(&folder.path);
        assert_eq!(now[..3], [deny, all, users]);
    }

    /// `icacls PATH /inheritance:e`, as the README says to put a path right
    /// after a kill, on a path that did not inherit before.
    #[test]
    fn inheriting_again_by_hand_does_not_open_a_protected_folder() {
        let folder = Folder::new("inherit-by-hand");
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
        let (cut, _) = get(&folder.path);
        set(&folder.path, &cut, false);
        held.undo().unwrap();
        assert_eq!(get(&folder.path), before);
    }

    /// Whatever replaced the whole ACL meanwhile is what stays.
    #[test]
    fn an_acl_replaced_during_the_run_stays() {
        let folder = Folder::new("replaced");
        set(&folder.path, &[entry(0, EVERY_APP, READ, 0)], false);
        for taken_off in [false, true] {
            let held = folder.cut();
            if taken_off {
                let file = object::open(&folder.path, READ_CONTROL | WRITE_DAC, true).unwrap();
                let code = unsafe {
                    SetSecurityInfo(
                        file.as_raw_handle() as _,
                        SE_FILE_OBJECT,
                        DACL_SECURITY_INFORMATION,
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                    )
                };
                assert_eq!(code, ERROR_SUCCESS);
            } else {
                set(&folder.path, &[], false);
            }
            let replaced = get(&folder.path);
            assert!(held.undo().is_err(), "it says so");
            assert_eq!(get(&folder.path), replaced);
            assert!(!folder.state().exists());
        }
    }

    /// Two names of one file have one DACL, so they share one cut: the first
    /// to let go must not open the file to the other.
    #[test]
    fn hard_links_to_one_file_share_its_cut() {
        let folder = Folder::new("links");
        let (a, b) = (folder.path.join("a"), folder.path.join("b"));
        std::fs::write(&a, "x").unwrap();
        std::fs::hard_link(&a, &b).unwrap();
        let before = get(&a);
        let id = object::id(&object::open(&a, READ_CONTROL, true).unwrap()).unwrap();
        let hold = |path: &Path| unsafe { carve(path, &id, &[]) }.unwrap();
        let (first, second) = (hold(&a), hold(&b));
        first.undo().unwrap();
        assert!(get(&b).1, "opened while the other name was still cut");
        second.undo().unwrap();
        assert_eq!(get(&b), before);
    }

    #[test]
    fn a_later_run_cuts_its_own_capabilities_too() {
        let folder = Folder::new("capabilities");
        let sub = folder.path.join("sub");
        std::fs::create_dir(&sub).unwrap();
        let own = [
            entry(0, EVERYONE, FULL, BELOW),
            entry(0, CAPABILITY, READ, BELOW),
        ];
        set(&folder.path, &own, false);
        let before = (get(&folder.path), get(&sub));
        let lets_in = |path: &Path| get(path).0.iter().any(|ace| allows_app_package(ace, &[3]));
        let first = folder.cut();
        assert!(lets_in(&folder.path) && lets_in(&sub), "another run's rule");
        let second = folder.cut_for(&[CAPABILITY]);
        assert!(!lets_in(&folder.path) && !lets_in(&sub));
        first.undo().unwrap();
        assert!(!lets_in(&folder.path) && !lets_in(&sub));
        second.undo().unwrap();
        assert_eq!((get(&folder.path), get(&sub)), before);
    }

    #[test]
    fn an_inherited_ace_changed_and_then_taken_off_stays_off() {
        let folder = Folder::new("changed-then-off");
        let users = entry(0, USERS, READ, BELOW);
        let more = entry(0, USERS, MODIFY, BELOW);
        let first = folder.cut();
        edit(&folder.path, |aces| {
            for ace in aces.iter_mut().filter(|ace| **ace == users) {
                *ace = more.clone();
            }
            // So the next run has something to cut.
            aces.push(entry(0, EVERY_APP, READ, 0));
        });
        let second = folder.cut();
        edit(&folder.path, |aces| aces.retain(|ace| *ace != more));
        first.undo().unwrap();
        second.undo().unwrap();
        let (now, protected) = get(&folder.path);
        assert!(protected);
        assert!(!now.contains(&users) && !now.contains(&more));
    }

    #[test]
    fn a_state_damaged_while_two_runs_hold_it_opens_nothing() {
        let folder = Folder::new("damaged-shared");
        let (first, second) = (folder.cut(), folder.cut());
        let cut = get(&folder.path);
        std::fs::write(folder.state(), b"damaged").unwrap();
        let third = folder.cut();
        first.undo().unwrap();
        second.undo().unwrap();
        assert_eq!(get(&folder.path), cut);
        assert!(third.undo().is_err());
        assert_eq!(get(&folder.path), cut);
    }

    /// Left behind, a state must not undo what someone changes from then on.
    #[test]
    fn a_state_that_cannot_be_removed_gives_nothing_back() {
        let folder = Folder::new("stuck-state");
        let app = entry(0, EVERY_APP, READ, 0);
        set(&folder.path, std::slice::from_ref(&app), false);
        let held = folder.cut();
        let open = object::open(&folder.state(), 0x8000_0000, false).unwrap();
        let _ = held.undo();
        assert!(get(&folder.path).0.contains(&app));
        edit(&folder.path, |aces| aces.retain(|ace| *ace != app));
        let revoked = get(&folder.path);
        drop(open);
        folder.cut().undo().unwrap();
        assert_eq!(get(&folder.path), revoked);
        assert!(!folder.state().exists());
    }

    /// The same for the state of a run killed just before it widened a cut.
    #[test]
    fn a_state_saved_for_a_cut_never_made_gives_nothing_back() {
        let folder = Folder::new("never-made");
        let capability = entry(0, CAPABILITY, READ, 0);
        set(&folder.path, std::slice::from_ref(&capability), false);
        let first = folder.cut();
        let (cut, old) = (get(&folder.path), folder.state());
        let saved = std::fs::read(&old).unwrap();
        std::mem::forget(folder.cut_for(&[CAPABILITY]));
        // As if it had got no further than saving its state.
        assert_ne!(folder.state(), old);
        std::fs::write(&old, saved).unwrap();
        set(&folder.path, &cut.0, true);
        edit(&folder.path, |aces| aces.retain(|ace| *ace != capability));
        for entry in std::fs::read_dir(state_dir(&folder.id)).unwrap() {
            let entry = entry.unwrap();
            if entry.file_name().to_string_lossy().starts_with("holder-") {
                std::fs::remove_file(entry.path()).unwrap();
            }
        }
        first.undo().unwrap();
        let (now, protected) = get(&folder.path);
        assert!(!protected && !now.contains(&capability));
        assert!(!state_dir(&folder.id).exists());
    }

    /// A hold of the version before this one on the object `id`, which goes
    /// by the path it was cut through: any name of the right length will do.
    /// That version takes the same lock, which other tests rely on too.
    fn older_hold(id: &Id, holder: &str) -> PathBuf {
        let _lock = Lock::take().unwrap();
        let dir = state_root().join(&object::hex(id)[..24]);
        std::fs::create_dir_all(&dir).unwrap();
        let state = [&b"roomwrap-carve-2\n"[..], id, &[0; 9]].concat();
        std::fs::write(dir.join("state"), state).unwrap();
        std::fs::write(dir.join(holder), b"").unwrap();
        dir
    }

    fn remove_older(dir: PathBuf) {
        let _lock = Lock::take().unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// That version puts back what it saved whoever else needs the cut, so
    /// the two never hold one object, whatever the path each came by.
    #[test]
    fn an_older_version_never_opens_what_another_run_has_cut() {
        let folder = Folder::new("older");
        let older = older_hold(&folder.id, &holder_name());
        let cut = || unsafe { carve(&folder.path, &folder.id, &[]) };
        let before = get(&folder.path);
        assert!(cut().is_err());
        assert_eq!(get(&folder.path), before);
        remove_older(older);
        // One that starts later saves the path as cut, and leaves it so.
        let held = folder.cut();
        let closed = get(&folder.path);
        let older = older_hold(&folder.id, &holder_name());
        assert!(held.undo().is_err(), "it says so");
        assert_eq!(get(&folder.path), closed);
        remove_older(older);
        // One on another object is no trouble, and neither is one that died:
        // what it saved is kept, but not put back.
        let other = older_hold(&[7; 24], &holder_name());
        let older = older_hold(&folder.id, "holder-4294963185-1-0");
        folder.cut().undo().unwrap();
        assert_eq!(get(&folder.path), before);
        assert!(older.join("damaged-1").exists() && !older.join("state").exists());
        remove_older(other);
        remove_older(older);
    }

    #[test]
    fn a_path_another_account_has_cut_is_refused() {
        let folder = Folder::new("account");
        let theirs = mark([7; 8], &[9; 16]);
        set(&folder.path, &[entry(0, EVERYONE, FULL, 0), theirs], true);
        let before = get(&folder.path);
        assert!(unsafe { carve(&folder.path, &folder.id, &[]) }.is_err());
        assert_eq!(get(&folder.path), before);
    }

    /// Kept from inheriting, the path doesn't also keep what the folder above
    /// no longer lets in.
    #[test]
    fn what_the_folder_above_took_off_during_the_run_does_not_stay() {
        let folder = Folder::new("above");
        let [everyone, users, guests] =
            [EVERYONE, USERS, GUESTS].map(|sid| entry(0, sid, READ, BELOW));
        let owner = entry(0, &[1, 1, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0], FULL, BELOW | 0x8);
        let above = [
            everyone.clone(),
            users.clone(),
            guests.clone(),
            owner.clone(),
        ];
        set(&folder.parent, &above, true);
        let held = folder.cut();
        let all = get(&folder.path).0.len();
        edit(&folder.path, |aces| aces.retain(|ace| *ace != users));
        set(
            &folder.parent,
            &[everyone.clone(), users.clone(), owner],
            true,
        );
        held.undo().unwrap();
        let (now, protected) = get(&folder.path);
        assert!(protected && now.contains(&everyone));
        assert!(!now.contains(&users) && !now.contains(&guests));
        // All but those two and the mark: what stands for CREATOR OWNER too.
        assert_eq!(now.len(), all - 3);
    }

    /// Also when another one covered it then, which the folder above has since
    /// taken back.
    #[test]
    fn an_inherited_ace_taken_off_beside_a_wider_one_stays_off() {
        let folder = Folder::new("taken-beside-wider");
        let [read, full] = [READ, FULL].map(|mask| entry(0, USERS, mask, BELOW));
        let all = entry(0, EVERYONE, FULL, BELOW);
        set(&folder.parent, &[all.clone(), read.clone(), full], true);
        let held = folder.cut();
        edit(&folder.path, |aces| aces.retain(|ace| *ace != read));
        set(&folder.parent, &[all.clone(), read], true);
        held.undo().unwrap();
        assert_eq!(get(&folder.path), (vec![all], true));
    }

    /// A deny the path has of its own and inherits too is one ACE in the cut.
    /// It is still the path's own after another run's.
    #[test]
    fn a_deny_that_is_also_inherited_stays_the_paths_own() {
        let folder = Folder::new("own-deny");
        let deny = entry(1, GUESTS, MODIFY, BELOW);
        let allow = entry(0, GUESTS, FULL, BELOW);
        let all = entry(0, EVERYONE, FULL, BELOW);
        set(&folder.parent, &[deny.clone(), all], true);
        set(&folder.path, &[deny.clone(), allow.clone()], false);
        let before = get(&folder.path);
        let first = folder.cut();
        // So that it isn't just as the cut left it.
        edit(&folder.path, |aces| aces.push(entry(0, EVERYONE, READ, 0)));
        let second = folder.cut();
        first.undo().unwrap();
        second.undo().unwrap();
        let (now, protected) = get(&folder.path);
        assert!(!protected);
        assert!(now.iter().position(|ace| *ace == deny) < now.iter().position(|ace| *ace == allow));
        assert!(now.contains(&deny), "{now:?} was {before:?}");
    }

    /// The same whenever it happens beside a second run, and what the folder
    /// above came to keep out meanwhile is kept out.
    #[test]
    fn a_path_kept_from_inheriting_follows_the_folder_above_until_the_end() {
        let folder = Folder::new("above-until");
        let all = entry(0, EVERYONE, FULL, BELOW);
        let [users, guests] = [USERS, GUESTS].map(|sid| entry(0, sid, READ, BELOW));
        let deny = entry(1, GUESTS, MODIFY, BELOW);
        let more = entry(0, EVERYONE, READ, 0);
        for (when, edited) in [(0, false), (1, false), (1, true), (2, false)] {
            set(&folder.path, &[], false);
            set(
                &folder.parent,
                &[all.clone(), users.clone(), guests.clone()],
                true,
            );
            let change = || {
                set(
                    &folder.parent,
                    &[deny.clone(), all.clone(), users.clone()],
                    true,
                )
            };
            let first = folder.cut();
            edit(&folder.path, |aces| aces.retain(|ace| *ace != users));
            if when == 0 {
                change();
            }
            let second = folder.cut();
            if edited {
                edit(&folder.path, |aces| aces.insert(0, more.clone()));
            }
            if when == 1 {
                change();
            }
            first.undo().unwrap();
            if when == 2 {
                change();
            }
            second.undo().unwrap();
            let mut left = vec![deny.clone(), all.clone()];
            if edited {
                left.insert(0, more.clone());
            }
            assert_eq!(get(&folder.path), (left, true), "{when} {edited}");
        }
    }

    /// What is moved into a folder keeps the grants of where it came from
    /// until something makes Windows work them out again.
    #[test]
    fn a_cut_covers_what_was_moved_in_before_it() {
        let folder = Folder::new("moved");
        set(&folder.path, &[entry(0, EVERYONE, FULL, BELOW)], true);
        let capability = entry(0, CAPABILITY, READ, BELOW);
        let all = entry(0, EVERYONE, FULL, BELOW);
        set(&folder.parent, &[all, capability], true);
        let other = folder.cut();
        let (from, to) = (folder.parent.join("x"), folder.path.join("x"));
        std::fs::write(&from, "x").unwrap();
        std::fs::rename(&from, &to).unwrap();
        let lets_in = || get(&to).0.iter().any(|ace| allows_app_package(ace, &[3]));
        assert!(lets_in(), "nothing to test");
        let held = folder.cut_for(&[CAPABILITY]);
        assert!(!lets_in());
        held.undo().unwrap();
        other.undo().unwrap();
    }

    /// Two accounts can't both find a path uncut and cut it.
    #[test]
    fn a_cut_waits_for_another_account_to_finish_its_own() {
        let folder = Folder::new("shared-lock");
        let theirs = Shared::take().unwrap();
        let (path, id) = (folder.path.clone(), folder.id);
        let cutting = std::thread::spawn(move || unsafe { carve(&path, &id, &[]) }.is_err());
        std::thread::sleep(std::time::Duration::from_millis(500));
        assert!(!cutting.is_finished());
        edit(&folder.path, |aces| aces.push(mark([7; 8], &[9; 16])));
        drop(theirs);
        assert!(cutting.join().unwrap(), "refused, now that it can see it");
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
            let file = folder.state();
            let state = std::fs::read(&file).unwrap();
            held.undo().unwrap();
            let dir = state_dir(&folder.id);
            let after_a_kill = |what: &str| {
                folder.cut().undo().unwrap();
                assert_eq!(get(&folder.path), before, "killed {what}, {protected}");
                assert!(!folder.state().exists());
            };
            // Half way through saving the state.
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(&file, &state[..state.len() / 2]).unwrap();
            after_a_kill("while saving");
            // With the state saved and nothing cut yet; the same as killed
            // with the folder put back and the state not yet removed.
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(&file, &state).unwrap();
            after_a_kill("before the cut");
            // With the folder cut, before and after its hold was written.
            for holder in [None, Some("holder-4294963185-1-0")] {
                std::fs::create_dir_all(&dir).unwrap();
                std::fs::write(&file, &state).unwrap();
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
        assert!(holds(0, Seen::Running { started: Some(8) }));
    }

    #[test]
    fn a_look_tells_a_running_process_from_one_that_is_gone() {
        // Process ids are multiples of four, so this one is never in use.
        assert_eq!(look(0xFFFF_FFF1), Seen::Gone);
        let mut child = std::process::Command::new("cmd")
            .args(["/d", "/c", "exit 0"])
            .spawn()
            .unwrap();
        child.wait().unwrap();
        // Its id is still taken: `child` has it open.
        assert_eq!(look(child.id()), Seen::Gone);
        let Seen::Running {
            started: Some(started),
        } = look(std::process::id())
        else {
            panic!("this process is running");
        };
        // In tenths of microseconds since 1601.
        let since_1970 = started / 10_000_000 - 11_644_473_600;
        let now = std::time::UNIX_EPOCH.elapsed().unwrap().as_secs();
        assert!((now - 86_400..=now).contains(&since_1970));
    }

    /// Only a path that isn't there, or another object now, needs nothing
    /// put back. Any other failure is one.
    #[test]
    fn a_path_that_cannot_be_opened_is_not_one_that_is_gone() {
        let folder = Folder::new("gone");
        assert!(open_same(&folder.path, &folder.id).unwrap().is_some());
        assert!(open_same(&folder.parent, &folder.id).unwrap().is_none());
        let gone = folder.parent.join("gone");
        assert!(open_same(&gone, &folder.id).unwrap().is_none());
        assert!(open_same(&folder.parent.join("a|b"), &folder.id).is_err());
        assert_eq!(live_holders(&gone).unwrap(), Vec::<String>::new());
        assert!(live_holders(&folder.parent.join("a|b")).is_err());
    }

    #[test]
    fn an_ace_includes_the_same_with_less() {
        let read = entry(0, USERS, READ, 0x2);
        assert!(includes(&read, &read));
        assert!(includes(&entry(0, USERS, MODIFY, BELOW), &read));
        assert!(!includes(&read, &entry(0, USERS, MODIFY, 0x2)));
        assert!(!includes(&read, &entry(0, USERS, READ, BELOW)));
        assert!(!includes(&read, &entry(0, GUESTS, READ, 0x2)));
        assert!(!includes(&read, &entry(1, USERS, READ, 0x2)));
        // Only for what is below is less than also for the folder itself.
        assert!(!includes(&entry(0, USERS, READ, 0xA), &read));
    }

    /// Putting a run's grants on and taking them off rewrites the DACL too, so
    /// neither may happen while a run, of any account, is cutting the path.
    #[test]
    fn grants_change_only_under_the_lock_every_account_shares() {
        let folder = Folder::new("grants-lock");
        let granting = |policy: crate::Policy| {
            let (rules, pins) = super::super::resolve_rules(&policy).unwrap();
            super::super::prepare(&policy.profile, &rules, &pins).unwrap();
        };
        let revoking = |policy: crate::Policy| crate::revoke(&policy).unwrap();
        for change in [granting as fn(crate::Policy), revoking] {
            let policy = crate::Policy::new().bind(&folder.path);
            let theirs = Shared::take().unwrap();
            let before = get(&folder.path);
            let changing = std::thread::spawn(move || change(policy));
            std::thread::sleep(std::time::Duration::from_secs(1));
            assert!(!changing.is_finished());
            assert_eq!(get(&folder.path), before);
            drop(theirs);
            changing.join().unwrap();
            assert_ne!(get(&folder.path), before);
        }
    }

    #[test]
    fn the_lock_is_a_file_lock_the_system_holds() {
        let held = Lock::take().unwrap();
        assert!(state_root().starts_with(super::super::state_dir()));
        let other = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(state_root().join("lock"))
            .unwrap();
        assert!(other.try_lock().is_err());
        drop(held);
        // Another test may have taken it meanwhile.
        other.lock().unwrap();
    }
}
