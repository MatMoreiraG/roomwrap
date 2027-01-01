// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Files and folders by identity rather than by name.
//!
//! A rule's path is resolved once, and the object it names is held open for
//! the whole run without letting anyone delete or rename it. NTFS refuses to
//! rename a folder while something inside it is open, so no part of the path
//! can be swapped for a link between the moment roomwrap resolves it and the
//! moment it changes the object's ACL or puts it back.

use anyhow::Context;
use anyhow::Result;
use anyhow::anyhow;
use std::fs::File;
use std::fs::OpenOptions;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::path::PathBuf;
use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS;
use windows_sys::Win32::Storage::FileSystem::FILE_ID_INFO;
use windows_sys::Win32::Storage::FileSystem::FILE_NAME_NORMALIZED;
use windows_sys::Win32::Storage::FileSystem::FILE_READ_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_DELETE;
use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ;
use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_WRITE;
use windows_sys::Win32::Storage::FileSystem::FileIdInfo;
use windows_sys::Win32::Storage::FileSystem::GetFileInformationByHandleEx;
use windows_sys::Win32::Storage::FileSystem::GetFinalPathNameByHandleW;

/// A file or folder's identity: its volume's serial number and its 128-bit
/// file ID. Stays the same across renames, changes when the object is
/// replaced.
pub type Id = [u8; 24];

pub fn hex(id: &Id) -> String {
    id.iter().map(|b| format!("{b:02x}")).collect()
}

/// Open `path`, following links. Callers check what they got by its ID or
/// its final path.
pub fn open(path: &Path, access: u32, share_delete: bool) -> Result<File> {
    let share =
        FILE_SHARE_READ | FILE_SHARE_WRITE | if share_delete { FILE_SHARE_DELETE } else { 0 };
    OpenOptions::new()
        .access_mode(access)
        .share_mode(share)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
        .with_context(|| format!("open {}", path.display()))
}

pub fn id(file: &File) -> Result<Id> {
    let mut info: FILE_ID_INFO = unsafe { std::mem::zeroed() };
    if unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle() as _,
            FileIdInfo,
            &mut info as *mut _ as *mut _,
            std::mem::size_of::<FILE_ID_INFO>() as u32,
        )
    } == 0
    {
        return Err(std::io::Error::last_os_error()).context("read file ID");
    }
    let mut out = [0u8; 24];
    out[..8].copy_from_slice(&info.VolumeSerialNumber.to_le_bytes());
    out[8..].copy_from_slice(&info.FileId.Identifier);
    Ok(out)
}

/// The path the system has for an open object, in its spelling on disk.
pub fn final_path(file: &File) -> Result<PathBuf> {
    let mut buf = vec![0u16; 1024];
    loop {
        let n = unsafe {
            GetFinalPathNameByHandleW(
                file.as_raw_handle() as _,
                buf.as_mut_ptr(),
                buf.len() as u32,
                FILE_NAME_NORMALIZED,
            )
        } as usize;
        if n == 0 {
            return Err(std::io::Error::last_os_error()).context("read the final path");
        }
        if n < buf.len() {
            buf.truncate(n);
            let path = PathBuf::from(String::from_utf16_lossy(&buf));
            return Ok(dunce::simplified(&path).to_path_buf());
        }
        buf.resize(n + 1, 0);
    }
}

/// A rule's object, held open so it can't be renamed, deleted or swapped for
/// another until the run is over.
pub struct Pinned {
    _file: File,
    pub id: Id,
}

/// Resolve `path` through any links and pin what it names. Returns the path
/// in its spelling on disk.
pub fn pin(path: &Path) -> Result<(PathBuf, Pinned)> {
    let resolved = dunce::canonicalize(path).with_context(|| format!("{}", path.display()))?;
    let file = open(&resolved, FILE_READ_ATTRIBUTES, false)?;
    // The path could have changed between resolving it and opening it.
    let now = final_path(&file)?;
    if now != resolved {
        return Err(anyhow!(
            "{} changed while roomwrap was resolving it",
            path.display()
        ));
    }
    let id = id(&file)?;
    Ok((resolved, Pinned { _file: file, id }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_path_of_any_length_is_read_whole() {
        let temp = std::fs::canonicalize(std::env::temp_dir()).unwrap();
        let top = temp.join(format!("roomwrap-long-{}", std::process::id()));
        for depth in [1, 4, 5, 6, 12] {
            let path = (0..depth).fold(top.clone(), |path, _| path.join("x".repeat(200)));
            std::fs::create_dir_all(&path).unwrap();
            let file = open(&path, FILE_READ_ATTRIBUTES, false).unwrap();
            assert_eq!(final_path(&file).unwrap(), dunce::simplified(&path));
        }
        std::fs::remove_dir_all(&top).unwrap();
    }
}
