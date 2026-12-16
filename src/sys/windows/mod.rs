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
//! rule and the path, and an ACE for that capability on the path: an
//! inheritable allow for `--bind` and `--ro-bind`, an inheritable deny for a
//! read-only path inside a writable one and for a hidden path. The container
//! holds exactly the capabilities of this run's rules, so ACEs left by runs
//! with other rules have no effect on it.
//!
//! The network is cut off by leaving out the network capabilities.

mod acl;
mod appcontainer;
mod proc_thread_attr;
mod spawn;
mod winutil;

use std::ffi::c_void;
use std::path::Path;
use std::path::PathBuf;

use crate::Access;
use crate::Command;
use crate::Error;
use crate::ExitCode;
use crate::Network;
use crate::Policy;
use crate::policy::CapKind;
use crate::policy::capability_name;
use crate::policy::path_key;
use appcontainer::Sid;

fn capability(profile: &str, kind: CapKind, path: &Path) -> Result<Sid, Error> {
    Sid::capability(&capability_name(profile, kind, &path_key(path)))
}

/// Canonicalize the rules' paths, refusing missing paths and filesystem
/// roots. For the same path the last rule wins.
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
        out.retain(|(seen, _)| path_key(seen) != path_key(&canonical));
        out.push((canonical, rule.access));
    }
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

/// Put each rule's ACEs in place and return the capabilities the container
/// must hold.
fn prepare(profile: &str, rules: &[(PathBuf, Access)]) -> Result<Vec<Sid>, Error> {
    let mut caps = Vec::new();
    for (path, access) in rules {
        let sid = capability(profile, CapKind::of(*access), path)?;
        let is_dir = path.is_dir();
        let psid = sid.as_ptr();
        unsafe {
            match access {
                Access::ReadWrite => {
                    if is_dir {
                        acl::ensure_allow_write_aces(path, &[psid])
                    } else {
                        acl::ensure_allow_write_ace_on_file(path, psid)
                    }
                    .map_err(|e| setup_error("grant read-write", path, e))?;
                }
                Access::ReadOnly => {
                    if is_dir {
                        acl::ensure_allow_read_aces(path, &[psid])
                    } else {
                        acl::ensure_allow_read_ace_on_file(path, psid)
                    }
                    .map_err(|e| setup_error("grant read", path, e))?;
                    if writable_above(rules, path) {
                        acl::add_deny_write_ace(path, psid)
                            .map_err(|e| setup_error("deny write", path, e))?;
                    }
                }
                Access::Hidden => {
                    acl::add_deny_all_ace(path, psid).map_err(|e| setup_error("hide", path, e))?;
                }
            }
        }
        caps.push(sid);
    }
    Ok(caps)
}

/// A temp directory for one run, removed when dropped.
struct PrivateTmp {
    path: PathBuf,
    sid: Sid,
}

impl PrivateTmp {
    fn create(profile: &str) -> Result<Self, Error> {
        let base = std::env::temp_dir().join("roomwrap");
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default();
        let dir = base.join(format!("{profile}-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir)
            .map_err(|e| Error::Setup(format!("create temp dir {}: {e}", dir.display())))?;
        let path = dunce::canonicalize(&dir)
            .map_err(|e| Error::Setup(format!("resolve temp dir {}: {e}", dir.display())))?;
        let sid = capability(profile, CapKind::Temp, &path)?;
        unsafe { acl::ensure_allow_write_aces(&path, &[sid.as_ptr()]) }
            .map_err(|e| setup_error("grant read-write", &path, e))?;
        Ok(Self { path, sid })
    }
}

impl Drop for PrivateTmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn system_root() -> PathBuf {
    std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
}

/// The directory to start in. An explicit one must not be hidden. Without
/// one, the current directory is used when a rule lets the command in,
/// otherwise the private temp directory or the Windows directory, the way
/// bubblewrap falls back when the current directory is not in the sandbox.
fn working_dir(
    command: &Command,
    rules: &[(PathBuf, Access)],
    tmp: Option<&PrivateTmp>,
) -> Result<PathBuf, Error> {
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
    Ok(match tmp {
        Some(tmp) => tmp.path.clone(),
        None => system_root(),
    })
}

pub(crate) fn run(policy: &Policy, command: &Command) -> Result<ExitCode, Error> {
    let rules = resolve_rules(policy)?;
    let rule_caps = prepare(&policy.profile, &rules)?;
    let tmp = if policy.private_tmp {
        Some(PrivateTmp::create(&policy.profile)?)
    } else {
        None
    };
    let cwd = working_dir(command, &rules, tmp.as_ref())?;

    let container = Sid::container(&policy.container_name())?;
    let network: Vec<Sid> = match policy.network {
        Network::Allow => appcontainer::NETWORK_CAPABILITIES
            .iter()
            .map(|sid| Sid::from_string(sid))
            .collect::<Result<_, _>>()?,
        Network::Deny => Vec::new(),
    };
    let mut caps: Vec<*mut c_void> = rule_caps.iter().map(Sid::as_ptr).collect();
    if let Some(tmp) = &tmp {
        caps.push(tmp.sid.as_ptr());
    }
    caps.extend(network.iter().map(Sid::as_ptr));

    let mut env = command.environment(std::env::vars().collect());
    if let Some(tmp) = &tmp {
        let dir = tmp.path.to_string_lossy().into_owned();
        env.retain(|(k, _)| !k.eq_ignore_ascii_case("TEMP") && !k.eq_ignore_ascii_case("TMP"));
        env.push(("TEMP".to_string(), dir.clone()));
        env.push(("TMP".to_string(), dir));
    }

    let code =
        unsafe { spawn::run_in_container(container.as_ptr(), &caps, &command.argv, &cwd, &env) };
    drop(tmp);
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
    if let Err(e) = appcontainer::delete_container(&policy.container_name()) {
        failures.push(e.to_string());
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
