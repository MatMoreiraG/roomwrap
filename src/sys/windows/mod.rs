// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Restricted-token backend, built on the unelevated sandbox of OpenAI Codex.
//!
//! Each writable path gets its own capability SID with a write-allow ACE,
//! and each read-only carve-out its own SID with a deny-write ACE. The
//! command runs with a write-restricted token whose restricting SIDs are
//! exactly the SIDs of this run (plus the logon SID and Everyone), so writes
//! only succeed where this run's rules allow them. Reads are not restricted.

mod acl;
mod proc_thread_attr;
mod spawn;
mod token;
mod winutil;

use std::ffi::c_void;
use std::path::Path;
use std::path::PathBuf;

use windows_sys::Win32::Foundation::CloseHandle;

use crate::Command;
use crate::Error;
use crate::ExitCode;
use crate::Network;
use crate::Policy;
use crate::policy::SidKind;
use crate::policy::capability_sid;
use crate::policy::path_key;
use token::LocalSid;

/// One path and the capability SID that stands for its grant.
struct Grant {
    path: PathBuf,
    sid: LocalSid,
}

impl Grant {
    fn new(profile: &str, kind: SidKind, path: PathBuf) -> Result<Self, Error> {
        let sid_string = capability_sid(profile, kind, &path_key(&path));
        let sid = LocalSid::from_string(&sid_string).map_err(|e| Error::Setup(format!("{e:#}")))?;
        Ok(Self { path, sid })
    }
}

/// Canonicalize the paths given for `flag`, refusing missing paths and
/// filesystem roots.
fn resolve_paths(paths: &[PathBuf], flag: &str) -> Result<Vec<PathBuf>, Error> {
    let mut out: Vec<PathBuf> = Vec::new();
    for path in paths {
        let canonical = dunce::canonicalize(path)
            .map_err(|e| Error::InvalidPolicy(format!("{flag} {}: {e}", path.display())))?;
        if canonical.parent().is_none() {
            return Err(Error::InvalidPolicy(format!(
                "{flag} {}: refusing a filesystem root",
                path.display()
            )));
        }
        if !out
            .iter()
            .any(|seen| path_key(seen) == path_key(&canonical))
        {
            out.push(canonical);
        }
    }
    Ok(out)
}

fn contains(root: &Path, path: &Path) -> bool {
    let root = path_key(root);
    let path = path_key(path);
    path == root || path.starts_with(&format!("{root}/"))
}

fn check_supported(policy: &Policy) -> Result<(), Error> {
    if !policy.hidden.is_empty() {
        return Err(Error::Unsupported(
            "hiding paths needs a backend roomwrap does not have yet: \
             the restricted-token backend can block writes but not reads"
                .to_string(),
        ));
    }
    if policy.network == Network::Deny {
        return Err(Error::Unsupported(
            "cutting network access needs a backend roomwrap does not have yet".to_string(),
        ));
    }
    Ok(())
}

/// The run's writable and read-only grants, with their ACEs in place.
struct Prepared {
    grants: Vec<Grant>,
}

fn prepare(policy: &Policy) -> Result<Prepared, Error> {
    let writable = resolve_paths(&policy.writable, "--rw")?;
    let read_only = resolve_paths(&policy.read_only, "--ro")?;
    let mut grants = Vec::new();
    for path in writable {
        let grant = Grant::new(&policy.profile, SidKind::Write, path)?;
        let result = unsafe {
            if grant.path.is_dir() {
                acl::ensure_allow_write_aces(&grant.path, &[grant.sid.as_ptr()])
            } else {
                acl::ensure_allow_write_ace_on_file(&grant.path, grant.sid.as_ptr())
            }
        };
        result
            .map_err(|e| Error::Setup(format!("grant write on {}: {e:#}", grant.path.display())))?;
        grants.push(grant);
    }
    let writable_roots: Vec<PathBuf> = grants.iter().map(|g| g.path.clone()).collect();
    for path in read_only {
        // Outside every writable path the command cannot write anyway.
        if !writable_roots.iter().any(|root| contains(root, &path)) {
            continue;
        }
        let grant = Grant::new(&policy.profile, SidKind::ReadOnly, path)?;
        unsafe { acl::add_deny_write_ace(&grant.path, grant.sid.as_ptr()) }
            .map_err(|e| Error::Setup(format!("deny write on {}: {e:#}", grant.path.display())))?;
        grants.push(grant);
    }
    Ok(Prepared { grants })
}

/// A temp directory for one run, removed when dropped.
struct PrivateTmp {
    grant: Grant,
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
        let dir = dunce::canonicalize(&dir)
            .map_err(|e| Error::Setup(format!("resolve temp dir {}: {e}", dir.display())))?;
        let grant = Grant::new(profile, SidKind::Temp, dir)?;
        unsafe { acl::ensure_allow_write_aces(&grant.path, &[grant.sid.as_ptr()]) }
            .map_err(|e| Error::Setup(format!("grant write on {}: {e:#}", grant.path.display())))?;
        Ok(Self { grant })
    }
}

impl Drop for PrivateTmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.grant.path);
    }
}

/// Closes the restricted token when dropped.
struct Token(windows_sys::Win32::Foundation::HANDLE);

impl Drop for Token {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}

fn restricted_token(caps: &[*mut c_void]) -> Result<Token, Error> {
    unsafe {
        let base = token::get_current_token_for_restriction()
            .map_err(|e| Error::Setup(format!("{e:#}")))?;
        let created = token::create_token_with_caps_from(base, caps, &[]);
        CloseHandle(base);
        created
            .map(Token)
            .map_err(|e| Error::Setup(format!("{e:#}")))
    }
}

pub(crate) fn run(policy: &Policy, command: &Command) -> Result<ExitCode, Error> {
    check_supported(policy)?;
    let cwd = match &command.cwd {
        Some(dir) => dunce::canonicalize(dir)
            .map_err(|e| Error::InvalidPolicy(format!("--chdir {}: {e}", dir.display())))?,
        None => std::env::current_dir()
            .map_err(|e| Error::InvalidPolicy(format!("current directory: {e}")))?,
    };
    let prepared = prepare(policy)?;
    let tmp = if policy.private_tmp {
        Some(PrivateTmp::create(&policy.profile)?)
    } else {
        None
    };

    let base = Grant::new(&policy.profile, SidKind::Base, PathBuf::new())?;
    let mut caps: Vec<*mut c_void> = vec![base.sid.as_ptr()];
    caps.extend(prepared.grants.iter().map(|g| g.sid.as_ptr()));
    if let Some(tmp) = &tmp {
        caps.push(tmp.grant.sid.as_ptr());
    }
    let token = restricted_token(&caps)?;

    let mut env = command.environment(std::env::vars().collect());
    if let Some(tmp) = &tmp {
        let dir = tmp.grant.path.to_string_lossy().into_owned();
        env.retain(|(k, _)| !k.eq_ignore_ascii_case("TEMP") && !k.eq_ignore_ascii_case("TMP"));
        env.push(("TEMP".to_string(), dir.clone()));
        env.push(("TMP".to_string(), dir));
    }

    let code = unsafe { spawn::run_with_token(token.0, &command.argv, &cwd, &env) };
    drop(token);
    drop(tmp);
    code
}

pub(crate) fn revoke(policy: &Policy) -> Result<(), Error> {
    let mut failures = Vec::new();
    let mut revoke_one = |kind: SidKind, path: PathBuf| {
        let canonical = dunce::canonicalize(&path).unwrap_or(path);
        let grant = match Grant::new(&policy.profile, kind, canonical) {
            Ok(grant) => grant,
            Err(e) => {
                failures.push(e.to_string());
                return;
            }
        };
        if !grant.path.exists() {
            return;
        }
        if let Err(e) = unsafe { acl::revoke_ace(&grant.path, grant.sid.as_ptr()) } {
            failures.push(format!("{}: {e:#}", grant.path.display()));
        }
    };
    for path in &policy.writable {
        revoke_one(SidKind::Write, path.clone());
    }
    for path in &policy.read_only {
        revoke_one(SidKind::ReadOnly, path.clone());
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(Error::Setup(format!("revoke: {}", failures.join("; "))))
    }
}

#[cfg(test)]
mod tests {
    use super::contains;
    use std::path::Path;

    #[test]
    fn contains_matches_whole_components() {
        assert!(contains(Path::new(r"C:\repo"), Path::new(r"C:\repo")));
        assert!(contains(Path::new(r"C:\repo"), Path::new(r"C:\Repo\.git")));
        assert!(!contains(Path::new(r"C:\repo"), Path::new(r"C:\repo2")));
    }
}
