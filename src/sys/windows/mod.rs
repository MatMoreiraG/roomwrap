// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! App container backend.
//!
//! The command runs in an app container (a "lowbox" token). Windows checks
//! every access by such a process twice: once as the user, and once as the
//! container, where only ACEs for the container's own SIDs count. The
//! container holds no SID that the user's files grant anything to, so it
//! starts with access to none of them.
//!
//! Each rule gets its own capability, derived from the profile, the kind of
//! rule and the path, and an inheritable allow ACE for that capability on the
//! path. The container holds exactly the capabilities of this run's rules,
//! so ACEs left by runs with other rules have no effect on it.
//!
//! Windows ignores deny ACEs in the container check. So a hidden path, or a
//! read-only path inside a writable one, is cut out of the ACEs it inherits
//! for this run's capabilities while the run lasts (see `carve`). Every run
//! also gets a fresh container, so TEMP and TMP, which Windows points at the
//! container's own folder, are private to the run.
//!
//! The network is cut off by leaving out the network capabilities. With the
//! network on, the container takes one of a fixed set of names, which an
//! administrator can exempt from Windows' loopback block once (see
//! `loopback`). The command starts on a window station and desktop of the
//! run's own (see `desktop`) unless the policy shares the user's.

mod acl;
mod appcontainer;
mod carve;
mod desktop;
mod loopback;
mod proc_thread_attr;
mod spawn;
mod winutil;

use std::ffi::c_void;
use std::path::Path;
use std::path::PathBuf;

use crate::Access;
use crate::Command;
use crate::Desktop;
use crate::Error;
use crate::ExitCode;
use crate::Network;
use crate::Policy;
use crate::policy::CapKind;
use crate::policy::capability_name;
use crate::policy::path_key;
use appcontainer::Sid;
use sha2::Digest;

fn capability(profile: &str, kind: CapKind, path: &Path) -> Result<Sid, Error> {
    Sid::capability(&capability_name(profile, kind, &path_key(path)))
}

/// Canonicalize the rules' paths, refusing missing paths and filesystem
/// roots. A rule on the same path as a later one, or under it, is dropped.
fn resolve_rules(policy: &Policy) -> Result<Vec<(PathBuf, Access)>, Error> {
    let mut out: Vec<(PathBuf, Access)> = Vec::new();
    for rule in &policy.rules {
        let canonical = dunce::canonicalize(&rule.path)
            .map_err(|e| Error::InvalidPolicy(format!("{}: {e}", rule.path.display())))?;
        if canonical.parent().is_none() {
            return Err(Error::InvalidPolicy(format!(
                "{}: refusing a filesystem root",
                rule.path.display()
            )));
        }
        out.push((canonical, rule.access));
    }
    // A later rule wins over the ones it covers, as in bubblewrap.
    let mut out = crate::policy::drop_covered(out, contains);
    // Shallow paths first, so inherited ACEs are in place before the deeper
    // rules add their own.
    out.sort_by_key(|(path, _)| path.components().count());
    Ok(out)
}

fn contains(root: &Path, path: &Path) -> bool {
    let root = path_key(root);
    let path = path_key(path);
    path == root || path.starts_with(&format!("{root}/"))
}

/// The access the deepest rule covering `path` gives, if any.
fn access_at(rules: &[(PathBuf, Access)], path: &Path) -> Option<Access> {
    rules
        .iter()
        .filter(|(root, _)| contains(root, path))
        .max_by_key(|(root, _)| path_key(root).len())
        .map(|(_, access)| *access)
}

/// Whether a rule above `path` (not on it) lets the command write there.
fn writable_above(rules: &[(PathBuf, Access)], path: &Path) -> bool {
    let above: Vec<(PathBuf, Access)> = rules
        .iter()
        .filter(|(root, _)| path_key(root) != path_key(path))
        .cloned()
        .collect();
    access_at(&above, path) == Some(Access::ReadWrite)
}

fn setup_error(what: &str, path: &Path, e: anyhow::Error) -> Error {
    Error::Setup(format!("{what} on {}: {e:#}", path.display()))
}

/// ACL changes that last one run, undone when dropped.
#[derive(Default)]
struct RunAcls {
    carves: Vec<carve::Carve>,
}

impl Drop for RunAcls {
    fn drop(&mut self) {
        for c in self.carves.iter().rev() {
            if let Err(e) = c.restore() {
                eprintln!(
                    "roomwrap: warning: could not restore the ACL of {}: {e:#}",
                    c.path().display()
                );
            }
        }
    }
}

/// Cut hidden paths, and read-only paths under a writable rule, out of the
/// ACEs they inherit for the capabilities of the rules above them. A path's
/// own capability stays, so a read-only path can still be read.
fn run_acls(rules: &[(PathBuf, Access)], caps: &[(PathBuf, Sid)]) -> Result<RunAcls, Error> {
    let mut acls = RunAcls::default();
    for (path, access) in rules {
        let needed = match access {
            Access::Hidden => rules
                .iter()
                .any(|(root, _)| path_key(root) != path_key(path) && contains(root, path)),
            Access::ReadOnly => writable_above(rules, path),
            Access::ReadWrite => false,
        };
        if !needed {
            continue;
        }
        let sids: Vec<*mut c_void> = caps
            .iter()
            .filter(|(root, _)| path_key(root) != path_key(path) && contains(root, path))
            .map(|(_, sid)| sid.as_ptr())
            .collect();
        if let Some(c) =
            unsafe { carve::carve(path, &sids) }.map_err(|e| setup_error("cut off", path, e))?
        {
            acls.carves.push(c);
        }
    }
    Ok(acls)
}

/// Put each rule's allow ACE in place and return the capabilities the
/// container must hold. Hidden paths get no ACE and no capability.
fn prepare(profile: &str, rules: &[(PathBuf, Access)]) -> Result<Vec<(PathBuf, Sid)>, Error> {
    let mut caps = Vec::new();
    for (path, access) in rules {
        if *access == Access::Hidden {
            continue;
        }
        let sid = capability(profile, CapKind::of(*access), path)?;
        let is_dir = path.is_dir();
        let psid = sid.as_ptr();
        unsafe {
            if *access == Access::ReadWrite {
                if is_dir {
                    acl::ensure_allow_write_aces(path, &[psid])
                } else {
                    acl::ensure_allow_write_ace_on_file(path, psid)
                }
                .map_err(|e| setup_error("grant read-write", path, e))?;
            } else {
                if is_dir {
                    acl::ensure_allow_read_aces(path, &[psid])
                } else {
                    acl::ensure_allow_read_ace_on_file(path, psid)
                }
                .map_err(|e| setup_error("grant read", path, e))?;
            }
        }
        caps.push((path.clone(), sid));
    }
    Ok(caps)
}

/// A fresh app container for one run, deleted when dropped.
struct Container {
    name: String,
    run_id: String,
    sid: Sid,
    /// The loopback name the container uses, held until it is deleted.
    _slot: Option<loopback::Slot>,
}

impl Container {
    fn create(policy: &Policy) -> Result<Self, Error> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default();
        let seed = format!("{}-{nanos}", std::process::id());
        let digest = sha2::Sha256::digest(seed.as_bytes());
        let run_id: String = digest[..4].iter().map(|b| format!("{b:02x}")).collect();
        // With the network on, use a name `allow_loopback` may have exempted.
        let slot = match policy.network {
            Network::Allow => loopback::take_slot(),
            Network::Deny => None,
        };
        let name = match &slot {
            Some(slot) => {
                // A profile left by a run that was killed: start clean.
                appcontainer::delete_container(&slot.name)?;
                slot.name.clone()
            }
            None => policy.container_name(&run_id),
        };
        let sid = Sid::container(&name)?;
        Ok(Self {
            name,
            run_id,
            sid,
            _slot: slot,
        })
    }
}

impl Drop for Container {
    fn drop(&mut self) {
        // The slot, if any, is released after this, once the profile is gone.
        if let Err(e) = appcontainer::delete_container(&self.name) {
            eprintln!("roomwrap: warning: {e}");
        }
    }
}

/// Let runs with the network on reach `localhost`. Needs an administrator.
pub(crate) fn allow_loopback() -> Result<(), Error> {
    loopback::set_exemption(true)
}

/// Undo [`allow_loopback`]. Needs an administrator.
pub(crate) fn disallow_loopback() -> Result<(), Error> {
    loopback::set_exemption(false)
}

fn system_root() -> PathBuf {
    std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
}

/// The directory to start in. An explicit one must not be hidden. Without
/// one, the current directory is used when a rule lets the command in,
/// otherwise the Windows directory, the way bubblewrap falls back when the
/// current directory is not in the sandbox.
fn working_dir(command: &Command, rules: &[(PathBuf, Access)]) -> Result<PathBuf, Error> {
    if let Some(dir) = &command.cwd {
        let dir = dunce::canonicalize(dir)
            .map_err(|e| Error::InvalidPolicy(format!("--chdir {}: {e}", dir.display())))?;
        if access_at(rules, &dir) == Some(Access::Hidden) {
            return Err(Error::InvalidPolicy(format!(
                "--chdir {}: the directory is hidden from the command",
                dir.display()
            )));
        }
        return Ok(dir);
    }
    if let Ok(dir) = std::env::current_dir().and_then(dunce::canonicalize)
        && matches!(
            access_at(rules, &dir),
            Some(Access::ReadWrite | Access::ReadOnly)
        )
    {
        return Ok(dir);
    }
    Ok(system_root())
}

/// Capability that opens the null device to every roomwrap container.
const NUL_CAPABILITY: &str = "roomwrap.device.nul";

pub(crate) fn run(policy: &Policy, command: &Command) -> Result<ExitCode, Error> {
    let rules = resolve_rules(policy)?;
    let cwd = working_dir(command, &rules)?;
    let container = Container::create(policy)?;
    let rule_caps = prepare(&policy.profile, &rules)?;
    let acls = run_acls(&rules, &rule_caps)?;

    let nul = Sid::capability(NUL_CAPABILITY)?;
    unsafe { acl::allow_null_device(nul.as_ptr()) }.map_err(|e| Error::Setup(format!("{e:#}")))?;
    let network: Vec<Sid> = match policy.network {
        Network::Allow => appcontainer::NETWORK_CAPABILITIES
            .iter()
            .map(|sid| Sid::from_string(sid))
            .collect::<Result<_, _>>()?,
        Network::Deny => Vec::new(),
    };
    let mut caps: Vec<*mut c_void> = rule_caps.iter().map(|(_, sid)| sid.as_ptr()).collect();
    caps.push(nul.as_ptr());
    caps.extend(network.iter().map(Sid::as_ptr));

    let mut desktop = match policy.desktop {
        Desktop::Private => Some(desktop::PrivateDesktop::create(
            &container.run_id,
            container.sid.as_ptr(),
        )?),
        Desktop::Shared => None,
    };

    let env = command.environment(std::env::vars().collect());
    let code = unsafe {
        spawn::run_in_container(
            container.sid.as_ptr(),
            &caps,
            &command.argv,
            &cwd,
            &env,
            desktop.as_mut().map(desktop::PrivateDesktop::name),
        )
    };
    drop(desktop);
    drop(acls);
    drop(container);
    code
}

pub(crate) fn revoke(policy: &Policy) -> Result<(), Error> {
    let mut failures = Vec::new();
    for rule in &policy.rules {
        let path = dunce::canonicalize(&rule.path).unwrap_or_else(|_| rule.path.clone());
        if !path.exists() {
            continue;
        }
        let result = capability(&policy.profile, CapKind::of(rule.access), &path).and_then(|sid| {
            unsafe { acl::remove_explicit_aces(&path, sid.as_ptr()) }
                .map_err(|e| Error::Setup(format!("{}: {e:#}", path.display())))
        });
        if let Err(e) = result {
            failures.push(e.to_string());
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(Error::Setup(format!("revoke: {}", failures.join("; "))))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contains_matches_whole_components() {
        assert!(contains(Path::new(r"C:\repo"), Path::new(r"C:\repo")));
        assert!(contains(Path::new(r"C:\repo"), Path::new(r"C:\Repo\.git")));
        assert!(!contains(Path::new(r"C:\repo"), Path::new(r"C:\repo2")));
    }

    #[test]
    fn deepest_rule_wins() {
        let rules = vec![
            (PathBuf::from(r"C:\repo"), Access::ReadWrite),
            (PathBuf::from(r"C:\repo\.git"), Access::ReadOnly),
            (PathBuf::from(r"C:\repo\.git\hooks"), Access::Hidden),
        ];
        assert_eq!(
            access_at(&rules, Path::new(r"C:\repo\src")),
            Some(Access::ReadWrite)
        );
        assert_eq!(
            access_at(&rules, Path::new(r"C:\repo\.git\config")),
            Some(Access::ReadOnly)
        );
        assert_eq!(
            access_at(&rules, Path::new(r"C:\repo\.git\hooks\x")),
            Some(Access::Hidden)
        );
        assert_eq!(access_at(&rules, Path::new(r"C:\other")), None);
        assert!(writable_above(&rules, Path::new(r"C:\repo\.git")));
        assert!(!writable_above(&rules, Path::new(r"C:\repo")));
        assert!(!writable_above(&rules, Path::new(r"C:\repo\.git\hooks")));
    }
}
