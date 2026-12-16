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

use super::winutil::to_wide;
use anyhow::Result;
use anyhow::anyhow;
use std::ffi::c_void;
use std::path::Path;
use std::path::PathBuf;
use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::Foundation::HLOCAL;
use windows_sys::Win32::Foundation::LocalFree;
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

const INHERITED_ACE: u8 = 0x10;
const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
const ACCESS_DENIED_ACE_TYPE: u8 = 1;

/// A path cut out of its inherited ACEs; [`Carve::restore`] puts it back.
pub struct Carve {
    path: PathBuf,
    /// The path's explicit ACEs before the run, as raw bytes.
    explicit: Vec<Vec<u8>>,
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

/// Stop `path` from inheriting ACEs for `sids` until the returned carve is
/// restored. Returns `None` when it inherits none of them.
///
/// # Safety
/// Every pointer in `sids` must point to a valid SID.
pub unsafe fn carve(path: &Path, sids: &[*mut c_void]) -> Result<Option<Carve>> {
    let (dacl, protected) = unsafe { read_dacl(path)? };
    if protected {
        // Nothing reaches the path from above.
        return Ok(None);
    }
    let all = unsafe { aces(dacl.acl)? };
    let explicit: Vec<Vec<u8>> = all
        .iter()
        .filter(|ace| flags(ace) & INHERITED_ACE == 0)
        .cloned()
        .collect();
    if !all
        .iter()
        .any(|ace| flags(ace) & INHERITED_ACE != 0 && unsafe { is_for(ace, sids) })
    {
        return Ok(None);
    }
    // Keep the order Windows evaluates them in: the explicit ACEs, then the
    // inherited ones, now explicit.
    let mut kept = explicit.clone();
    for ace in all.iter().filter(|ace| flags(ace) & INHERITED_ACE != 0) {
        if unsafe { is_for(ace, sids) } {
            continue;
        }
        let mut copy = ace.clone();
        copy[1] &= !INHERITED_ACE;
        kept.push(copy);
    }
    unsafe { write_dacl(path, &kept, PROTECTED_DACL_SECURITY_INFORMATION)? };
    Ok(Some(Carve {
        path: path.to_path_buf(),
        explicit,
    }))
}

impl Carve {
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Give the path back its own explicit ACEs and let it inherit again.
    pub fn restore(&self) -> Result<()> {
        unsafe {
            write_dacl(
                &self.path,
                &self.explicit,
                UNPROTECTED_DACL_SECURITY_INFORMATION,
            )
        }
    }
}
