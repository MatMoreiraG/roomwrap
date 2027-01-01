// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Loopback (`localhost`) for runs with the network on.
//!
//! Windows blocks loopback for every app container unless an administrator
//! exempts that container's SID. A container's SID comes from its name, so
//! runs with the network on use one of a fixed set of names, and
//! `allow_loopback` exempts all of them once. A run takes a free name, held
//! by a file lock for the length of the run; its profile is still made
//! fresh at the start and deleted at the end, so TEMP stays private to the
//! run. With every name taken, the run falls back to a name of its own,
//! without loopback.

use std::ffi::c_void;

use windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED;
use windows_sys::Win32::NetworkManagement::WindowsFirewall::NetworkIsolationGetAppContainerConfig;
use windows_sys::Win32::NetworkManagement::WindowsFirewall::NetworkIsolationSetAppContainerConfig;
use windows_sys::Win32::Security::EqualSid;
use windows_sys::Win32::Security::SID_AND_ATTRIBUTES;

use super::appcontainer::Sid;
use super::appcontainer::delete_container;
use super::winutil::format_last_error;
use crate::Error;

/// How many runs with loopback can go at once.
pub(crate) const SLOTS: usize = 16;

fn slot_name(i: usize) -> String {
    format!("rw.loopback.{i}")
}

/// A container name that `allow_loopback` exempts, held for one run by a
/// lock on a file of the user's, so runs in every Windows session of the
/// user see it taken, and the system lets go of it if the run dies.
pub(crate) struct Slot {
    _lock: std::fs::File,
    pub(crate) name: String,
}

fn slot_dir() -> std::path::PathBuf {
    super::state_dir().join("loopback")
}

/// Take a free name, or `None` when every one is in use or the locks can't
/// be made.
pub(crate) fn take_slot() -> Option<Slot> {
    let dir = slot_dir();
    std::fs::create_dir_all(&dir).ok()?;
    for i in 0..SLOTS {
        let name = slot_name(i);
        let Ok(file) = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(dir.join(format!("{name}.lock")))
        else {
            continue;
        };
        // A run that was killed leaves its profile. No other run uses it while
        // the lock is held; one that can't be removed is passed over.
        if file.try_lock().is_ok() && delete_container(&name).is_ok() {
            return Some(Slot { _lock: file, name });
        }
    }
    None
}

/// Add (or, with `allow` false, remove) the loopback exemption for every
/// slot's container. Needs an administrator.
pub(crate) fn set_exemption(allow: bool) -> Result<(), Error> {
    let slots: Vec<Sid> = (0..SLOTS)
        .map(|i| Sid::container_sid(&slot_name(i)))
        .collect::<Result<_, _>>()?;

    let mut count = 0u32;
    let mut current: *mut SID_AND_ATTRIBUTES = std::ptr::null_mut();
    let code = unsafe { NetworkIsolationGetAppContainerConfig(&mut count, &mut current) };
    if code != 0 {
        return Err(Error::Setup(format!(
            "read the loopback exemptions: {}",
            format_last_error(code as i32)
        )));
    }
    // The list is left to the process heap: this runs once, from the
    // command line.
    let current: &[SID_AND_ATTRIBUTES] = if current.is_null() {
        &[]
    } else {
        unsafe { std::slice::from_raw_parts(current, count as usize) }
    };
    let is_slot = |sid: *mut c_void| {
        slots
            .iter()
            .any(|s| unsafe { EqualSid(sid, s.as_ptr()) } != 0)
    };
    let mut next: Vec<SID_AND_ATTRIBUTES> = current
        .iter()
        .filter(|entry| !is_slot(entry.Sid))
        .map(|entry| SID_AND_ATTRIBUTES {
            Sid: entry.Sid,
            Attributes: entry.Attributes,
        })
        .collect();
    if allow {
        next.extend(slots.iter().map(|s| SID_AND_ATTRIBUTES {
            Sid: s.as_ptr(),
            Attributes: 0,
        }));
    }
    let code = unsafe { NetworkIsolationSetAppContainerConfig(next.len() as u32, next.as_ptr()) };
    match code {
        0 => Ok(()),
        ERROR_ACCESS_DENIED => Err(Error::Setup(
            "changing the loopback exemption needs an administrator: run this from an elevated prompt"
                .to_string(),
        )),
        _ => Err(Error::Setup(format!(
            "change the loopback exemptions: {}",
            format_last_error(code as i32)
        ))),
    }
}
