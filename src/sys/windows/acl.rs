// SPDX-License-Identifier: Apache-2.0
//
// Derived from OpenAI Codex, codex-rs/windows-sandbox-rs/src/acl.rs at commit
// 03236f1db794b3780121c3ac5701f697858fb5c5 (Apache License 2.0, see
// LICENSES/Apache-2.0.txt and NOTICE).
//
// Modified by the roomwrap authors: kept only the DACL helpers roomwrap uses
// (grants, deny ACEs and revocation), removed the owner, null-device and
// standard-user checks, added read grants, grant-for-file variants and a
// deny-all ACE for hidden paths, folded the deny-write and deny-read checks
// into one helper, made the null-device grant report errors, and adapted the
// imports to this crate.

// Upstream builds this code with the same allowance (Rust 2024 edition).
#![allow(unsafe_op_in_unsafe_fn)]

use super::winutil::to_wide;
use anyhow::Context;
use anyhow::Result;
use anyhow::anyhow;
use std::ffi::c_void;
use std::fs::OpenOptions;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use windows_sys::Win32::Foundation::CloseHandle;
use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::Foundation::GetLastError;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::Foundation::HLOCAL;
use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::ACCESS_ALLOWED_ACE;
use windows_sys::Win32::Security::ACCESS_DENIED_ACE;
use windows_sys::Win32::Security::ACE_HEADER;
use windows_sys::Win32::Security::ACL;
use windows_sys::Win32::Security::ACL_REVISION;
use windows_sys::Win32::Security::ACL_SIZE_INFORMATION;
use windows_sys::Win32::Security::AclSizeInformation;
use windows_sys::Win32::Security::AddAce;
use windows_sys::Win32::Security::Authorization::ACCESS_MODE;
use windows_sys::Win32::Security::Authorization::EXPLICIT_ACCESS_W;
use windows_sys::Win32::Security::Authorization::GRANT_ACCESS;
use windows_sys::Win32::Security::Authorization::GetNamedSecurityInfoW;
use windows_sys::Win32::Security::Authorization::GetSecurityInfo;
use windows_sys::Win32::Security::Authorization::SE_KERNEL_OBJECT;
use windows_sys::Win32::Security::Authorization::SET_ACCESS;
use windows_sys::Win32::Security::Authorization::SetEntriesInAclW;
use windows_sys::Win32::Security::Authorization::SetNamedSecurityInfoW;
use windows_sys::Win32::Security::Authorization::SetSecurityInfo;
use windows_sys::Win32::Security::Authorization::TRUSTEE_IS_SID;
use windows_sys::Win32::Security::Authorization::TRUSTEE_IS_UNKNOWN;
use windows_sys::Win32::Security::Authorization::TRUSTEE_W;
use windows_sys::Win32::Security::DACL_SECURITY_INFORMATION;
use windows_sys::Win32::Security::EqualSid;
use windows_sys::Win32::Security::GENERIC_MAPPING;
use windows_sys::Win32::Security::GetAce;
use windows_sys::Win32::Security::GetAclInformation;
use windows_sys::Win32::Security::InitializeAcl;
use windows_sys::Win32::Security::MapGenericMask;
use windows_sys::Win32::Storage::FileSystem::CreateFileW;
use windows_sys::Win32::Storage::FileSystem::DELETE;
use windows_sys::Win32::Storage::FileSystem::FILE_ALL_ACCESS;
use windows_sys::Win32::Storage::FileSystem::FILE_APPEND_DATA;
use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_NORMAL;
use windows_sys::Win32::Storage::FileSystem::FILE_DELETE_CHILD;
use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS;
use windows_sys::Win32::Storage::FileSystem::FILE_GENERIC_EXECUTE;
use windows_sys::Win32::Storage::FileSystem::FILE_GENERIC_READ;
use windows_sys::Win32::Storage::FileSystem::FILE_GENERIC_WRITE;
use windows_sys::Win32::Storage::FileSystem::FILE_READ_DATA;
use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_DELETE;
use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ;
use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_WRITE;
use windows_sys::Win32::Storage::FileSystem::FILE_WRITE_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::FILE_WRITE_DATA;
use windows_sys::Win32::Storage::FileSystem::FILE_WRITE_EA;
use windows_sys::Win32::Storage::FileSystem::OPEN_EXISTING;
use windows_sys::Win32::Storage::FileSystem::READ_CONTROL;
use windows_sys::Win32::Storage::FileSystem::SYNCHRONIZE;
use windows_sys::Win32::Storage::FileSystem::WRITE_DAC;
use windows_sys::Win32::Storage::FileSystem::WRITE_OWNER;
use windows_sys::Win32::System::SystemServices::MAXIMUM_ALLOWED;
const INHERIT_ONLY_ACE: u8 = 0x08;
const INHERITED_ACE: u8 = 0x10;
const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
const ACCESS_DENIED_ACE_TYPE: u8 = 1;
const GENERIC_READ_MASK: u32 = 0x8000_0000;
const GENERIC_WRITE_MASK: u32 = 0x4000_0000;
const GENERIC_EXECUTE_MASK: u32 = 0x2000_0000;
const GENERIC_ALL_MASK: u32 = 0x1000_0000;
const DENY_ACCESS: i32 = 3;

fn acl_api_result(path: &Path, operation: &str, code: u32) -> Result<()> {
    if code == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(anyhow!("{operation} failed for {}: {code}", path.display()))
    }
}

/// Fetch DACL via handle-based query; caller must LocalFree the returned SD.
///
/// # Safety
/// Caller must free the returned security descriptor with `LocalFree` and pass an existing path.
pub unsafe fn fetch_dacl_handle(path: &Path) -> Result<(*mut ACL, *mut c_void)> {
    // Rust's file opening supports extended-length paths without changing the
    // caller's spelling or resolving links before the existing reparse checks.
    let handle = OpenOptions::new()
        .access_mode(READ_CONTROL)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
        .with_context(|| format!("open ACL target {}", path.display()))?;
    unsafe { fetch_dacl_from_handle(&handle, path) }
}

/// The returned descriptor owns the DACL and must be freed with LocalFree.
pub(crate) unsafe fn fetch_dacl_from_handle(
    handle: &impl AsRawHandle,
    path: &Path,
) -> Result<(*mut ACL, *mut c_void)> {
    let mut p_sd: *mut c_void = std::ptr::null_mut();
    let mut p_dacl: *mut ACL = std::ptr::null_mut();
    let code = GetSecurityInfo(
        handle.as_raw_handle() as _,
        1, // SE_FILE_OBJECT
        DACL_SECURITY_INFORMATION,
        std::ptr::null_mut(),
        std::ptr::null_mut(),
        &mut p_dacl,
        std::ptr::null_mut(),
        &mut p_sd,
    );
    if code != ERROR_SUCCESS {
        return Err(anyhow!(
            "GetSecurityInfo failed for {}: {}",
            path.display(),
            code
        ));
    }
    Ok((p_dacl, p_sd))
}

/// Fast mask-based check: does an ACE for provided SIDs grant the desired mask? Skips inherit-only.
/// When `require_all_bits` is true, all bits in `desired_mask` must be present; otherwise any bit suffices.
pub unsafe fn dacl_mask_allows(
    p_dacl: *mut ACL,
    psids: &[*mut c_void],
    desired_mask: u32,
    require_all_bits: bool,
) -> bool {
    dacl_mask_allows_with_scope(
        p_dacl,
        psids,
        desired_mask,
        require_all_bits,
        AceScope::Effective,
    )
}

#[derive(Clone, Copy)]
enum AceScope {
    Effective,
    Explicit,
}

unsafe fn dacl_mask_allows_with_scope(
    p_dacl: *mut ACL,
    psids: &[*mut c_void],
    desired_mask: u32,
    require_all_bits: bool,
    scope: AceScope,
) -> bool {
    if p_dacl.is_null() {
        return false;
    }
    let mut info: ACL_SIZE_INFORMATION = std::mem::zeroed();
    let ok = GetAclInformation(
        p_dacl as *const ACL,
        &mut info as *mut _ as *mut c_void,
        std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
        AclSizeInformation,
    );
    if ok == 0 {
        return false;
    }
    let mapping = GENERIC_MAPPING {
        GenericRead: FILE_GENERIC_READ,
        GenericWrite: FILE_GENERIC_WRITE,
        GenericExecute: FILE_GENERIC_EXECUTE,
        GenericAll: FILE_ALL_ACCESS,
    };
    for i in 0..(info.AceCount as usize) {
        let mut p_ace: *mut c_void = std::ptr::null_mut();
        if GetAce(p_dacl as *const ACL, i as u32, &mut p_ace) == 0 {
            continue;
        }
        let hdr = &*(p_ace as *const ACE_HEADER);
        if hdr.AceType != ACCESS_ALLOWED_ACE_TYPE {
            continue; // not ACCESS_ALLOWED
        }
        if (hdr.AceFlags & INHERIT_ONLY_ACE) != 0 {
            continue;
        }
        // SET_ACCESS cannot replace an ACE inherited from an ancestor, so it cannot make
        // an explicit-only repair converge when that inherited ACE contains stale rights.
        if matches!(scope, AceScope::Explicit) && (hdr.AceFlags & INHERITED_ACE) != 0 {
            continue;
        }
        let base = p_ace as usize;
        let sid_ptr =
            (base + std::mem::size_of::<ACE_HEADER>() + std::mem::size_of::<u32>()) as *mut c_void;
        let mut matched = false;
        for sid in psids {
            if EqualSid(sid_ptr, *sid) != 0 {
                matched = true;
                break;
            }
        }
        if !matched {
            continue;
        }
        let ace = &*(p_ace as *const ACCESS_ALLOWED_ACE);
        let mut mask = ace.Mask;
        MapGenericMask(&mut mask, &mapping);
        if (require_all_bits && (mask & desired_mask) == desired_mask)
            || (!require_all_bits && (mask & desired_mask) != 0)
        {
            return true;
        }
    }
    false
}

/// Whether the DACL holds an effective deny ACE for `psid` that covers any
/// bit of `mask`.
pub unsafe fn dacl_has_deny_for_sid(p_dacl: *mut ACL, psid: *mut c_void, mask: u32) -> bool {
    if p_dacl.is_null() {
        return false;
    }
    let mut info: ACL_SIZE_INFORMATION = std::mem::zeroed();
    let ok = GetAclInformation(
        p_dacl as *const ACL,
        &mut info as *mut _ as *mut c_void,
        std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
        AclSizeInformation,
    );
    if ok == 0 {
        return false;
    }
    for i in 0..info.AceCount {
        let mut p_ace: *mut c_void = std::ptr::null_mut();
        if GetAce(p_dacl as *const ACL, i, &mut p_ace) == 0 {
            continue;
        }
        let hdr = &*(p_ace as *const ACE_HEADER);
        if hdr.AceType != ACCESS_DENIED_ACE_TYPE {
            continue; // ACCESS_DENIED_ACE_TYPE
        }
        if (hdr.AceFlags & INHERIT_ONLY_ACE) != 0 {
            continue;
        }
        let ace = &*(p_ace as *const ACCESS_DENIED_ACE);
        let base = p_ace as usize;
        let sid_ptr =
            (base + std::mem::size_of::<ACE_HEADER>() + std::mem::size_of::<u32>()) as *mut c_void;
        if EqualSid(sid_ptr, psid) != 0 && (ace.Mask & mask) != 0 {
            return true;
        }
    }
    false
}

enum DenyAceScope {
    Any,
}

unsafe fn dacl_has_deny_mask(p_dacl: *mut ACL, scope: DenyAceScope, deny_mask: u32) -> bool {
    if p_dacl.is_null() {
        return false;
    }
    let mut info: ACL_SIZE_INFORMATION = std::mem::zeroed();
    let ok = GetAclInformation(
        p_dacl as *const ACL,
        &mut info as *mut _ as *mut c_void,
        std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
        AclSizeInformation,
    );
    if ok == 0 {
        return false;
    }
    let mapping = GENERIC_MAPPING {
        GenericRead: FILE_GENERIC_READ,
        GenericWrite: FILE_GENERIC_WRITE,
        GenericExecute: FILE_GENERIC_EXECUTE,
        GenericAll: FILE_ALL_ACCESS,
    };
    for i in 0..info.AceCount {
        let mut p_ace: *mut c_void = std::ptr::null_mut();
        if GetAce(p_dacl as *const ACL, i, &mut p_ace) == 0 {
            continue;
        }
        let hdr = &*(p_ace as *const ACE_HEADER);
        if hdr.AceType != ACCESS_DENIED_ACE_TYPE {
            continue; // ACCESS_DENIED_ACE_TYPE
        }
        let ace = &*(p_ace as *const ACCESS_DENIED_ACE);
        let DenyAceScope::Any = scope;
        let mut denied_mask = ace.Mask;
        MapGenericMask(&mut denied_mask, &mapping);
        if ((ace.Mask | denied_mask) & deny_mask) != 0 {
            return true;
        }
    }
    false
}

// Grant DELETE on each inheriting descendant instead of FILE_DELETE_CHILD on
// its parent. A parent delete-child grant would bypass a direct deny-write ACE
// on protected children such as `.git` or an explicit read-only subpath.
const WRITE_ALLOW_MASK: u32 =
    FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE | DELETE;

unsafe fn dacl_allow_mask_needs_refresh(
    p_dacl: *mut ACL,
    psid: *mut c_void,
    allow_mask: u32,
    disallow_mask: u32,
) -> bool {
    !dacl_mask_allows(p_dacl, &[psid], allow_mask, /*require_all_bits*/ true)
        || dacl_mask_allows_with_scope(
            p_dacl,
            &[psid],
            disallow_mask,
            /*require_all_bits*/ false,
            AceScope::Explicit,
        )
}

unsafe fn ensure_allow_mask_aces_with_inheritance_impl(
    path: &Path,
    sids: &[*mut c_void],
    allow_mask: u32,
    disallow_mask: u32,
    access_mode: ACCESS_MODE,
    inheritance: u32,
) -> Result<bool> {
    // Only directories need MAXIMUM_ALLOWED to suppress child ACL propagation.
    // On active EXE/DLL files, it can request access that causes sharing violations.
    let directory = if inheritance == 0
        && path
            .metadata()
            .with_context(|| format!("inspect ACL target {}", path.display()))?
            .is_dir()
    {
        Some(
            OpenOptions::new()
                .access_mode(MAXIMUM_ALLOWED)
                .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
                .open(path)
                .context("open ACL target for root-only update (MAXIMUM_ALLOWED)")?,
        )
    } else {
        None
    };
    // A root-only grant must preserve existing permissions and deny ACEs.
    let access_mode = if inheritance == 0 {
        GRANT_ACCESS
    } else {
        access_mode
    };

    let (p_dacl, p_sd) = match directory.as_ref() {
        Some(directory) => {
            let mut security_descriptor: *mut c_void = std::ptr::null_mut();
            let mut acl: *mut ACL = std::ptr::null_mut();
            let code = GetSecurityInfo(
                directory.as_raw_handle() as HANDLE,
                /*objecttype*/ 1,
                DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut acl,
                std::ptr::null_mut(),
                &mut security_descriptor,
            );
            if code != ERROR_SUCCESS {
                if !security_descriptor.is_null() {
                    LocalFree(security_descriptor as HLOCAL);
                }
                return Err(anyhow!(
                    "read ACL for root-only update on {}: {code}",
                    path.display()
                ));
            }
            (acl, security_descriptor)
        }
        None => fetch_dacl_handle(path)?,
    };
    let mut entries: Vec<EXPLICIT_ACCESS_W> = Vec::new();
    for sid in sids {
        // A new allow can outrank another trustee's inherited deny, including a
        // file-only deny on children. Without the complete token, preserve every deny.
        if access_mode == GRANT_ACCESS
            && dacl_has_deny_mask(
                p_dacl,
                DenyAceScope::Any,
                allow_mask
                    | GENERIC_READ_MASK
                    | GENERIC_WRITE_MASK
                    | GENERIC_EXECUTE_MASK
                    | GENERIC_ALL_MASK,
            )
        {
            continue;
        }
        if !dacl_allow_mask_needs_refresh(p_dacl, *sid, allow_mask, disallow_mask)
            || inheritance == 0 && p_dacl.is_null()
        {
            continue;
        }
        entries.push(EXPLICIT_ACCESS_W {
            grfAccessPermissions: allow_mask,
            grfAccessMode: access_mode,
            grfInheritance: inheritance,
            Trustee: TRUSTEE_W {
                pMultipleTrustee: std::ptr::null_mut(),
                MultipleTrusteeOperation: 0,
                TrusteeForm: TRUSTEE_IS_SID,
                TrusteeType: TRUSTEE_IS_UNKNOWN,
                ptstrName: *sid as *mut u16,
            },
        });
    }
    let mut p_new_dacl: *mut ACL = std::ptr::null_mut();
    // Collect errors before releasing either allocation so every update path
    // shares the same cleanup, including failure to open the write handle.
    let result = (|| -> Result<bool> {
        if entries.is_empty() {
            return Ok(false);
        }
        let code2 = SetEntriesInAclW(
            entries.len() as u32,
            entries.as_ptr(),
            p_dacl,
            &mut p_new_dacl,
        );
        if code2 != ERROR_SUCCESS {
            return Err(anyhow!("SetEntriesInAclW failed: {code2}"));
        }
        // For files and inheriting directory grants, request ACL-write access only
        // when an update is needed. Use the same long-path support as the read handle.
        let handle = match directory {
            // MAXIMUM_ALLOWED suppresses propagation of existing inheritable ACEs too.
            Some(directory) => directory,
            None => OpenOptions::new()
                .access_mode(READ_CONTROL | WRITE_DAC)
                .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
                .open(path)
                .context("open ACL target for update (READ_CONTROL | WRITE_DAC)")?,
        };
        let code3 = SetSecurityInfo(
            handle.as_raw_handle() as _,
            1,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            p_new_dacl,
            std::ptr::null_mut(),
        );
        if code3 != ERROR_SUCCESS {
            return Err(anyhow!("SetSecurityInfo failed: {code3}"));
        }
        Ok(true)
    })();
    if !p_new_dacl.is_null() {
        LocalFree(p_new_dacl as HLOCAL);
    }
    if !p_sd.is_null() {
        LocalFree(p_sd as HLOCAL);
    }
    result
}

/// Ensure all provided SIDs have a write-capable allow ACE on the path.
/// Returns true if any ACE was added.
///
/// # Safety
/// Caller must pass valid SID pointers and an existing path; free the returned security descriptor with `LocalFree`.
pub unsafe fn ensure_allow_write_aces(path: &Path, sids: &[*mut c_void]) -> Result<bool> {
    ensure_allow_mask_aces_with_inheritance_impl(
        path,
        sids,
        WRITE_ALLOW_MASK,
        FILE_DELETE_CHILD,
        SET_ACCESS,
        CONTAINER_INHERIT_ACE | OBJECT_INHERIT_ACE,
    )
}

/// Adds a deny ACE to prevent write/append/delete for the given SID on the target path.
///
/// # Safety
/// Caller must ensure `psid` points to a valid SID and `path` refers to an existing file or directory.
pub unsafe fn add_deny_write_ace(path: &Path, psid: *mut c_void) -> Result<bool> {
    add_deny_ace(path, psid, DenyAceKind::Write)
}

/// Adds a deny ACE that keeps the given SID out of the path entirely: no
/// reading, listing, writing or deleting.
///
/// # Safety
/// Caller must ensure `psid` points to a valid SID and `path` refers to an existing file or directory.
pub unsafe fn add_deny_all_ace(path: &Path, psid: *mut c_void) -> Result<bool> {
    add_deny_ace(path, psid, DenyAceKind::All)
}

// FILE_GENERIC_WRITE also holds READ_CONTROL and SYNCHRONIZE, which a
// read-only path must keep.
const DENY_WRITE_MASK: u32 = (FILE_GENERIC_WRITE & !(READ_CONTROL | SYNCHRONIZE))
    | FILE_WRITE_DATA
    | FILE_APPEND_DATA
    | FILE_WRITE_EA
    | FILE_WRITE_ATTRIBUTES
    | DELETE
    | FILE_DELETE_CHILD
    | WRITE_DAC
    | WRITE_OWNER;

#[derive(Clone, Copy)]
enum DenyAceKind {
    Write,
    All,
}

impl DenyAceKind {
    fn mask(self) -> u32 {
        match self {
            Self::Write => DENY_WRITE_MASK,
            Self::All => FILE_ALL_ACCESS | GENERIC_ALL_MASK | DENY_WRITE_MASK,
        }
    }

    unsafe fn already_present(self, p_dacl: *mut ACL, psid: *mut c_void) -> bool {
        match self {
            Self::Write => dacl_has_deny_for_sid(p_dacl, psid, DENY_WRITE_MASK),
            Self::All => dacl_has_deny_for_sid(p_dacl, psid, FILE_READ_DATA),
        }
    }
}

unsafe fn deny_ace_already_present(
    handle: &std::fs::File,
    path: &Path,
    psid: *mut c_void,
    kind: DenyAceKind,
) -> Result<bool> {
    let (mut p_dacl, mut p_sd) = (std::ptr::null_mut(), std::ptr::null_mut());
    let code = GetSecurityInfo(
        handle.as_raw_handle() as _,
        1,
        DACL_SECURITY_INFORMATION,
        std::ptr::null_mut(),
        std::ptr::null_mut(),
        &mut p_dacl,
        std::ptr::null_mut(),
        &mut p_sd,
    );
    let result =
        acl_api_result(path, "GetSecurityInfo", code).map(|()| kind.already_present(p_dacl, psid));
    if !p_sd.is_null() {
        LocalFree(p_sd as HLOCAL);
    }
    result
}

unsafe fn add_deny_ace(path: &Path, psid: *mut c_void, kind: DenyAceKind) -> Result<bool> {
    let handle = match OpenOptions::new()
        .access_mode(READ_CONTROL | WRITE_DAC)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
    {
        Ok(handle) => handle,
        Err(write_error) => {
            let read_handle = OpenOptions::new()
                .access_mode(READ_CONTROL)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
                .open(path)
                .with_context(|| format!("open deny ACL target {}", path.display()))?;
            if deny_ace_already_present(&read_handle, path, psid, kind)? {
                return Ok(false);
            }
            return Err(write_error)
                .context("open deny ACL target for update (READ_CONTROL | WRITE_DAC)");
        }
    };
    let mut p_sd: *mut c_void = std::ptr::null_mut();
    let mut p_dacl: *mut ACL = std::ptr::null_mut();
    let code = GetSecurityInfo(
        handle.as_raw_handle() as _,
        1,
        DACL_SECURITY_INFORMATION,
        std::ptr::null_mut(),
        std::ptr::null_mut(),
        &mut p_dacl,
        std::ptr::null_mut(),
        &mut p_sd,
    );
    if code != ERROR_SUCCESS {
        if !p_sd.is_null() {
            LocalFree(p_sd as HLOCAL);
        }
        return Err(anyhow!(
            "GetSecurityInfo failed for {}: {code}",
            path.display()
        ));
    }
    let result = if kind.already_present(p_dacl, psid) {
        Ok(false)
    } else {
        let trustee = TRUSTEE_W {
            pMultipleTrustee: std::ptr::null_mut(),
            MultipleTrusteeOperation: 0,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_UNKNOWN,
            ptstrName: psid as *mut u16,
        };
        let mut explicit: EXPLICIT_ACCESS_W = std::mem::zeroed();
        explicit.grfAccessPermissions = kind.mask();
        explicit.grfAccessMode = DENY_ACCESS;
        explicit.grfInheritance = CONTAINER_INHERIT_ACE | OBJECT_INHERIT_ACE;
        explicit.Trustee = trustee;
        let mut p_new_dacl: *mut ACL = std::ptr::null_mut();
        let code2 = SetEntriesInAclW(1, &explicit, p_dacl, &mut p_new_dacl);
        let result = if let Err(err) = acl_api_result(path, "SetEntriesInAclW", code2) {
            Err(err)
        } else {
            let code3 = SetSecurityInfo(
                handle.as_raw_handle() as _,
                1,
                DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                p_new_dacl,
                std::ptr::null_mut(),
            );
            acl_api_result(path, "SetSecurityInfo", code3).map(|()| true)
        };
        if !p_new_dacl.is_null() {
            LocalFree(p_new_dacl as HLOCAL);
        }
        result
    };
    if !p_sd.is_null() {
        LocalFree(p_sd as HLOCAL);
    }
    result
}

/// Removes every explicit ACE (allow or deny) for one SID and propagates the
/// updated inherited ACL. `SetEntriesInAclW` with `REVOKE_ACCESS` only drops
/// allow ACEs, so the DACL is rebuilt by hand.
///
/// # Safety
/// Caller must pass a valid SID pointer and have authority to edit the target DACL.
pub unsafe fn remove_explicit_aces(path: &Path, psid: *mut c_void) -> Result<()> {
    let mut p_sd: *mut c_void = std::ptr::null_mut();
    let mut p_dacl: *mut ACL = std::ptr::null_mut();
    let code = GetNamedSecurityInfoW(
        to_wide(path).as_ptr(),
        1,
        DACL_SECURITY_INFORMATION,
        std::ptr::null_mut(),
        std::ptr::null_mut(),
        &mut p_dacl,
        std::ptr::null_mut(),
        &mut p_sd,
    );
    if code != ERROR_SUCCESS {
        if !p_sd.is_null() {
            LocalFree(p_sd as HLOCAL);
        }
        return acl_api_result(path, "GetNamedSecurityInfoW", code);
    }
    let result = (|| -> Result<()> {
        if p_dacl.is_null() {
            // A null DACL has no ACE to remove.
            return Ok(());
        }
        let mut info: ACL_SIZE_INFORMATION = std::mem::zeroed();
        if GetAclInformation(
            p_dacl as *const ACL,
            &mut info as *mut _ as *mut c_void,
            std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        ) == 0
        {
            return Err(anyhow!("GetAclInformation failed for {}", path.display()));
        }
        let mut kept: Vec<*mut c_void> = Vec::new();
        let mut removed = 0;
        for i in 0..info.AceCount {
            let mut p_ace: *mut c_void = std::ptr::null_mut();
            if GetAce(p_dacl as *const ACL, i, &mut p_ace) == 0 {
                return Err(anyhow!("GetAce failed for {}", path.display()));
            }
            let hdr = &*(p_ace as *const ACE_HEADER);
            let explicit = (hdr.AceFlags & INHERITED_ACE) == 0;
            let simple =
                hdr.AceType == ACCESS_ALLOWED_ACE_TYPE || hdr.AceType == ACCESS_DENIED_ACE_TYPE;
            if explicit && simple {
                let sid_ptr = (p_ace as usize
                    + std::mem::size_of::<ACE_HEADER>()
                    + std::mem::size_of::<u32>()) as *mut c_void;
                if EqualSid(sid_ptr, psid) != 0 {
                    removed += 1;
                    continue;
                }
            }
            kept.push(p_ace);
        }
        if removed == 0 {
            return Ok(());
        }
        let size = std::mem::size_of::<ACL>()
            + kept
                .iter()
                .map(|ace| (*(*ace as *const ACE_HEADER)).AceSize as usize)
                .sum::<usize>();
        // ACL buffers must be DWORD aligned.
        let mut buffer = vec![0u32; size.div_ceil(4)];
        let new_acl = buffer.as_mut_ptr() as *mut ACL;
        if InitializeAcl(new_acl, (buffer.len() * 4) as u32, ACL_REVISION) == 0 {
            return Err(anyhow!("InitializeAcl failed for {}", path.display()));
        }
        for ace in kept {
            let ace_size = (*(ace as *const ACE_HEADER)).AceSize as u32;
            if AddAce(new_acl, ACL_REVISION, u32::MAX, ace, ace_size) == 0 {
                return Err(anyhow!("AddAce failed for {}", path.display()));
            }
        }
        let code = SetNamedSecurityInfoW(
            to_wide(path).as_ptr() as *mut u16,
            1,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            new_acl,
            std::ptr::null_mut(),
        );
        acl_api_result(path, "SetNamedSecurityInfoW", code)
    })();
    if !p_sd.is_null() {
        LocalFree(p_sd as HLOCAL);
    }
    result
}
const CONTAINER_INHERIT_ACE: u32 = 0x2;
const OBJECT_INHERIT_ACE: u32 = 0x1;

// Read and run, nothing else.
const READ_ALLOW_MASK: u32 = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE;

/// Ensure all provided SIDs have a read allow ACE on the directory and
/// everything under it. Returns true if any ACE was added.
///
/// # Safety
/// Caller must pass valid SID pointers and an existing directory.
pub unsafe fn ensure_allow_read_aces(path: &Path, sids: &[*mut c_void]) -> Result<bool> {
    ensure_allow_mask_aces_with_inheritance_impl(
        path,
        sids,
        READ_ALLOW_MASK,
        FILE_DELETE_CHILD,
        SET_ACCESS,
        CONTAINER_INHERIT_ACE | OBJECT_INHERIT_ACE,
    )
}

/// Ensure the SID has a read allow ACE on a single file.
/// Returns true if an ACE was added.
///
/// # Safety
/// Caller must pass a valid SID pointer and an existing file path.
pub unsafe fn ensure_allow_read_ace_on_file(path: &Path, sid: *mut c_void) -> Result<bool> {
    ensure_allow_mask_aces_with_inheritance_impl(
        path,
        &[sid],
        READ_ALLOW_MASK,
        FILE_DELETE_CHILD,
        SET_ACCESS,
        0,
    )
}

/// Ensure the SID has a write-capable allow ACE on a single file.
/// Returns true if an ACE was added.
///
/// # Safety
/// Caller must pass a valid SID pointer and an existing file path.
pub unsafe fn ensure_allow_write_ace_on_file(path: &Path, sid: *mut c_void) -> Result<bool> {
    ensure_allow_mask_aces_with_inheritance_impl(
        path,
        &[sid],
        WRITE_ALLOW_MASK,
        FILE_DELETE_CHILD,
        SET_ACCESS,
        0,
    )
}

/// Grants read and write on the null device (`NUL`) to the given SID, so the
/// command can redirect output to it. The device's security descriptor lives
/// in memory, so the grant lasts until Windows restarts.
///
/// # Safety
/// Caller must ensure `psid` is a valid SID pointer.
pub unsafe fn allow_null_device(psid: *mut c_void) -> Result<()> {
    let h = CreateFileW(
        to_wide(r"\\.\NUL").as_ptr(),
        READ_CONTROL | WRITE_DAC,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        std::ptr::null_mut(),
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        std::ptr::null_mut(),
    );
    if h.is_null() || h == INVALID_HANDLE_VALUE {
        return Err(anyhow!(
            "open NUL for an ACL update: error {}",
            GetLastError()
        ));
    }
    let mut p_sd: *mut c_void = std::ptr::null_mut();
    let mut p_dacl: *mut ACL = std::ptr::null_mut();
    let mut p_new_dacl: *mut ACL = std::ptr::null_mut();
    let result = (|| -> Result<()> {
        let code = GetSecurityInfo(
            h,
            SE_KERNEL_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut p_dacl,
            std::ptr::null_mut(),
            &mut p_sd,
        );
        if code != ERROR_SUCCESS {
            return Err(anyhow!("read the ACL of NUL: {code}"));
        }
        if dacl_mask_allows(
            p_dacl,
            &[psid],
            FILE_GENERIC_READ | FILE_GENERIC_WRITE,
            /*require_all_bits*/ true,
        ) {
            return Ok(());
        }
        let mut explicit: EXPLICIT_ACCESS_W = std::mem::zeroed();
        explicit.grfAccessPermissions = FILE_GENERIC_READ | FILE_GENERIC_WRITE;
        explicit.grfAccessMode = SET_ACCESS;
        explicit.grfInheritance = 0;
        explicit.Trustee = TRUSTEE_W {
            pMultipleTrustee: std::ptr::null_mut(),
            MultipleTrusteeOperation: 0,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_UNKNOWN,
            ptstrName: psid as *mut u16,
        };
        let code = SetEntriesInAclW(1, &explicit, p_dacl, &mut p_new_dacl);
        if code != ERROR_SUCCESS {
            return Err(anyhow!("SetEntriesInAclW for NUL: {code}"));
        }
        let code = SetSecurityInfo(
            h,
            SE_KERNEL_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            p_new_dacl,
            std::ptr::null_mut(),
        );
        if code != ERROR_SUCCESS {
            return Err(anyhow!("update the ACL of NUL: {code}"));
        }
        Ok(())
    })();
    if !p_new_dacl.is_null() {
        LocalFree(p_new_dacl as HLOCAL);
    }
    if !p_sd.is_null() {
        LocalFree(p_sd as HLOCAL);
    }
    CloseHandle(h);
    result
}
