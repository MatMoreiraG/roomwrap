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
#[cfg(test)]
mod failing;
mod loopback;
mod object;
mod proc_thread_attr;
mod realpath;
mod spawn;
mod winutil;

use std::ffi::c_void;
use std::path::Path;
use std::path::PathBuf;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;

use super::fault;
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

/// The capability for a rule: one per profile, kind of rule, path and
/// object, so the grant left on an object that was moved away, or on one
/// that was replaced, is never one a later run holds.
fn capability(profile: &str, kind: CapKind, path: &Path, id: &object::Id) -> Result<Sid, Error> {
    let key = format!("{}#{}", path_key(path), object::hex(id));
    Sid::capability(&capability_name(profile, kind, &key))
}

/// The objects a run's rules name, held open until the run is over.
#[derive(Default)]
struct Pins(std::collections::HashMap<PathBuf, object::Pinned>);

impl Pins {
    fn id(&self, path: &Path) -> &object::Id {
        &self.0[path].id
    }
}

/// Resolve the rules' paths to their spelling on disk, refusing missing
/// paths and filesystem roots, and pin what they name. A rule on the same
/// path as a later one, or under it, is dropped.
fn resolve_rules(policy: &Policy) -> Result<(Vec<(PathBuf, Access)>, Pins), Error> {
    let mut out: Vec<(PathBuf, Access)> = Vec::new();
    let mut pins = Pins::default();
    for rule in &policy.rules {
        let (canonical, pinned) = object::pin(&rule.path)
            .map_err(|e| Error::InvalidPolicy(format!("{}: {e:#}", rule.path.display())))?;
        if canonical.parent().is_none() {
            return Err(Error::InvalidPolicy(format!(
                "{}: refusing a filesystem root",
                rule.path.display()
            )));
        }
        refuse_unreachable(&rule.path, &canonical)?;
        pins.0.insert(canonical.clone(), pinned);
        out.push((canonical, rule.access));
    }
    let mut remounts = Vec::new();
    for (at, path) in &policy.remounts {
        let (canonical, pinned) = object::pin(path)
            .map_err(|e| Error::InvalidPolicy(format!("--remount-ro {}: {e:#}", path.display())))?;
        refuse_unreachable(path, &canonical)?;
        pins.0.insert(canonical.clone(), pinned);
        remounts.push((*at, canonical));
    }
    let mut out = crate::policy::apply_remounts(out, remounts, contains)?;
    // The command must not reach roomwrap's own state, where other runs keep
    // their holds and saved permissions: a write there could make another
    // run put a cut back early, and even a read handle could hold the lock
    // every run takes. Hide it under any rule that reaches it.
    let state = state_dir();
    if state == Path::new(NO_STATE) {
        return Err(Error::Setup(
            "Windows did not give the user's profile folder, where roomwrap keeps its state".into(),
        ));
    }
    if out
        .iter()
        .any(|(root, access)| *access != Access::Hidden && state_under(root, &state))
    {
        std::fs::create_dir_all(&state)
            .map_err(|e| Error::Setup(format!("create {}: {e}", state.display())))?;
        let (canonical, pinned) =
            object::pin(&state).map_err(|e| Error::Setup(format!("{}: {e:#}", state.display())))?;
        pins.0.insert(canonical.clone(), pinned);
        out.push((canonical, Access::Hidden));
    }
    // A later rule wins over the ones it covers, as in bubblewrap.
    let mut out = crate::policy::drop_covered(out, contains);
    // Shallow paths first, so inherited ACEs are in place before the deeper
    // rules add their own.
    out.sort_by_key(|(path, _)| path.components().count());
    Ok((out, pins))
}

/// Refuse a rule on a network path, which no app container can reach and
/// whose name roomwrap can't match with the local one of the same folder,
/// and a rule inside roomwrap's own state, where other runs keep their holds
/// and saved permissions.
fn refuse_unreachable(given: &Path, canonical: &Path) -> Result<(), Error> {
    let text = canonical.to_string_lossy();
    let local = text.starts_with(r"\\?\") && !text[4..].to_ascii_uppercase().starts_with(r"UNC\");
    if text.starts_with(r"\\") && !local {
        return Err(Error::InvalidPolicy(format!(
            "{}: network paths are not supported; the command could not reach them",
            given.display()
        )));
    }
    let state = state_dir();
    if state_under(&state, canonical) {
        return Err(Error::InvalidPolicy(format!(
            "{}: inside roomwrap's own state",
            given.display()
        )));
    }
    Ok(())
}

/// Where roomwrap keeps state shared between runs of this user: under the
/// profile folder Windows has for the account, found by the process's token
/// rather than the environment, so every run of the user finds the same one
/// whatever variables its caller set. If Windows can't say, a path nothing
/// can be made in, so every run fails rather than keeping state apart.
pub(crate) fn state_dir() -> PathBuf {
    static DIR: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    DIR.get_or_init(|| match winutil::profile_dir() {
        Some(profile) => profile.join("AppData").join("Local").join("roomwrap"),
        None => PathBuf::from(NO_STATE),
    })
    .clone()
}

/// `state_dir` when Windows can't give the user's profile folder.
const NO_STATE: &str = r"\\?\roomwrap-state-unavailable";

/// `path` in its spelling on disk; for a path not there yet, its parent's
/// spelling and its name.
fn on_disk(path: &Path) -> PathBuf {
    dunce::canonicalize(path)
        .or_else(|e| match (path.parent(), path.file_name()) {
            (Some(parent), Some(name)) => dunce::canonicalize(parent).map(|p| p.join(name)),
            _ => Err(e),
        })
        .unwrap_or_else(|_| path.to_path_buf())
}

/// Whether `path`, which may not exist yet, lies in `root`. Compared
/// regardless of case, so a doubt counts as inside.
fn state_under(root: &Path, path: &Path) -> bool {
    let lower = |p: &Path| PathBuf::from(p.to_string_lossy().to_lowercase());
    lower(&on_disk(path)).starts_with(lower(&on_disk(root)))
}

/// Whether `path` is `root` or under it. Both are spelled as on disk, so
/// names are compared exactly: a folder can be case-sensitive.
fn contains(root: &Path, path: &Path) -> bool {
    path.starts_with(root)
}

/// The access the deepest rule covering `path` gives, if any.
fn access_at(rules: &[(PathBuf, Access)], path: &Path) -> Option<Access> {
    rules
        .iter()
        .filter(|(root, _)| contains(root, path))
        .max_by_key(|(root, _)| root.components().count())
        .map(|(_, access)| *access)
}

/// Whether a rule above `path` (not on it) lets the command write there.
fn writable_above(rules: &[(PathBuf, Access)], path: &Path) -> bool {
    let above: Vec<(PathBuf, Access)> = rules
        .iter()
        .filter(|(root, _)| root != path)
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
        if self.carves.is_empty() {
            return;
        }
        let lock = carve::Lock::take();
        for c in self.carves.iter().rev() {
            if let Err(e) = c.restore(&lock) {
                eprintln!(
                    "roomwrap: warning: could not restore the ACL of {}: {e:#}",
                    c.path().display()
                );
            }
        }
    }
}

const ALL_APP_PACKAGES: &str = "S-1-15-2-1";
const ALL_RESTRICTED_APP_PACKAGES: &str = "S-1-15-2-2";

/// Cut hidden paths, and read-only paths under a writable rule, out of the
/// ACEs they inherit for the capabilities of the rules above them. A path's
/// own capability stays, so a read-only path can still be read.
fn run_acls(
    rules: &[(PathBuf, Access)],
    caps: &[(PathBuf, Sid)],
    held: &[*mut c_void],
    pins: &Pins,
) -> Result<RunAcls, Error> {
    // Grants to every app container would let this one in too, and so would
    // grants to the capabilities every run holds.
    let broad: Vec<Sid> = [ALL_APP_PACKAGES, ALL_RESTRICTED_APP_PACKAGES]
        .iter()
        .map(|sid| Sid::from_string(sid))
        .collect::<Result<_, _>>()?;
    let mut acls = RunAcls::default();
    for (path, access) in rules {
        let needed = match access {
            // Even with no rule above it: what every app container may read
            // must be cut too.
            Access::Hidden => true,
            Access::ReadOnly => writable_above(rules, path),
            Access::ReadWrite => false,
        };
        if !needed {
            continue;
        }
        let above: Vec<*mut c_void> = caps
            .iter()
            .filter(|(root, _)| root != path && contains(root, path))
            .map(|(_, sid)| sid.as_ptr())
            .collect();
        let sids: Vec<*mut c_void> = above
            .into_iter()
            .chain(broad.iter().map(Sid::as_ptr))
            .chain(held.iter().copied())
            .collect();
        let cut = unsafe { carve::carve(path, pins.id(path), &sids) };
        acls.carves
            .push(cut.map_err(|e| setup_error("cut off", path, e))?);
    }
    Ok(acls)
}

/// Put each rule's allow ACE in place and return the capabilities the
/// container must hold. Hidden paths get no ACE and no capability.
fn prepare(
    profile: &str,
    rules: &[(PathBuf, Access)],
    pins: &Pins,
) -> Result<Vec<(PathBuf, Sid)>, Error> {
    // Under the lock cuts are taken with, so a grant written here never
    // puts back an ACL another run is cutting.
    let _lock = carve::Lock::take().map_err(|e| Error::Setup(format!("lock: {e:#}")))?;
    let mut caps = Vec::new();
    for (path, access) in rules {
        if *access == Access::Hidden {
            continue;
        }
        let sid = capability(profile, CapKind::of(*access), path, pins.id(path))?;
        fault::step("grant").map_err(|e| setup_error("grant", path, e.into()))?;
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
        // With the network on, use a name `allow_loopback` may have exempted.
        let mut slot = match policy.network {
            Network::Allow => loopback::take_slot(),
            Network::Deny => None,
        };
        // A profile is only ever used by the run that made it: a name already
        // taken is never reused, and only this run's profile is deleted.
        for _ in 0..8 {
            // Runs on two threads can read the same time.
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let n = NEXT.fetch_add(1, Ordering::Relaxed);
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or_default();
            let seed = format!("{}-{nanos}-{n}", std::process::id());
            let digest = sha2::Sha256::digest(seed.as_bytes());
            let run_id: String = digest[..8].iter().map(|b| format!("{b:02x}")).collect();
            let slot = slot.take();
            let name = match &slot {
                Some(slot) => slot.name.clone(),
                None => policy.container_name(&run_id),
            };
            if let Some(sid) = Sid::new_container(&name)? {
                return Ok(Self {
                    name,
                    run_id,
                    sid,
                    _slot: slot,
                });
            }
        }
        Err(Error::Setup(
            "could not make an app container of the run's own".to_string(),
        ))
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

pub(crate) use realpath::set as set_realpath;

pub(crate) fn system_root() -> PathBuf {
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

pub(crate) fn run(policy: &Policy, command: &Command, realpath: bool) -> Result<ExitCode, Error> {
    let (rules, pins) = resolve_rules(policy)?;
    let cwd = working_dir(command, &rules)?;
    let container = Container::create(policy)?;
    let rule_caps = prepare(&policy.profile, &rules, &pins)?;
    let nul = Sid::capability(NUL_CAPABILITY)?;
    let mount_manager = match realpath {
        true => Some(Sid::capability(realpath::CAPABILITY)?),
        false => None,
    };
    let network: Vec<Sid> = match policy.network {
        Network::Allow => appcontainer::NETWORK_CAPABILITIES
            .iter()
            .map(|sid| Sid::from_string(sid))
            .collect::<Result<_, _>>()?,
        Network::Deny => Vec::new(),
    };
    let held: Vec<*mut c_void> = std::iter::once(nul.as_ptr())
        .chain(mount_manager.iter().map(Sid::as_ptr))
        .chain(network.iter().map(Sid::as_ptr))
        .chain(std::iter::once(container.sid.as_ptr()))
        .collect();
    let acls = run_acls(&rules, &rule_caps, &held, &pins)?;

    if let Err(e) = unsafe { acl::allow_null_device(nul.as_ptr()) } {
        eprintln!("roomwrap: warning: the command may not be able to use NUL: {e:#}");
    }
    let mut caps: Vec<*mut c_void> = rule_caps.iter().map(|(_, sid)| sid.as_ptr()).collect();
    caps.push(nul.as_ptr());
    caps.extend(mount_manager.iter().map(Sid::as_ptr));
    caps.extend(network.iter().map(Sid::as_ptr));

    let mut desktop = match policy.desktop {
        Desktop::Private => Some(desktop::PrivateDesktop::create(
            &container.run_id,
            container.sid.as_ptr(),
        )?),
        Desktop::Shared => None,
    };

    let env = command.environment(std::env::vars_os().collect());
    let code = unsafe {
        spawn::run_in_container(
            container.sid.as_ptr(),
            &caps,
            &command.argv,
            &cwd,
            &env,
            desktop.as_mut().map(desktop::PrivateDesktop::name),
            policy.new_session,
        )
    };
    drop(desktop);
    drop(acls);
    drop(container);
    drop(pins);
    code
}

pub(crate) fn revoke(policy: &Policy) -> Result<(), Error> {
    // Under the lock cuts are taken with, as in `prepare`.
    let _lock = carve::Lock::take().map_err(|e| Error::Setup(format!("lock: {e:#}")))?;
    let mut failures = Vec::new();
    // A remount leaves a read-only grant, as a read-only rule does.
    let rules = policy
        .rules
        .iter()
        .map(|rule| (&rule.path, rule.access))
        .chain(
            policy
                .remounts
                .iter()
                .map(|(_, path)| (path, Access::ReadOnly)),
        );
    for (rule_path, access) in rules {
        let (path, pinned) = match object::pin(rule_path) {
            Ok(pinned) => pinned,
            // Only a path that is really not there is skipped.
            Err(e)
                if e.downcast_ref::<std::io::Error>()
                    .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound) =>
            {
                continue;
            }
            Err(e) => {
                failures.push(format!("{}: {e:#}", rule_path.display()));
                continue;
            }
        };
        let result =
            capability(&policy.profile, CapKind::of(access), &path, &pinned.id).and_then(|sid| {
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
        assert!(contains(Path::new(r"C:\repo"), Path::new(r"C:\repo\.git")));
        // Paths are spelled as on disk by then, and a folder can be
        // case-sensitive, so other spellings are other paths.
        assert!(!contains(Path::new(r"C:\repo"), Path::new(r"C:\Repo\.git")));
        assert!(!contains(Path::new(r"C:\repo"), Path::new(r"C:\repo2")));
    }

    #[test]
    fn roomwraps_state_counts_as_under_any_spelling_of_its_parents() {
        let state = Path::new(r"C:\Users\Me\AppData\Local\roomwrap");
        assert!(state_under(Path::new(r"C:\Users\me"), state));
        assert!(state_under(Path::new(r"C:\Users\Me\AppData\Local"), state));
        assert!(!state_under(Path::new(r"C:\Users\Me\Documents"), state));
    }

    #[test]
    fn a_path_not_there_yet_is_spelled_as_its_parent_is_on_disk() {
        let temp = dunce::canonicalize(std::env::temp_dir()).unwrap();
        let shouted = PathBuf::from(temp.to_string_lossy().to_uppercase());
        assert_eq!(
            on_disk(&shouted.join("roomwrap-No")),
            temp.join("roomwrap-No")
        );
    }

    #[test]
    fn roomwraps_state_is_hidden_under_any_rule_that_reaches_it() {
        let state = state_dir();
        std::fs::create_dir_all(&state).unwrap();
        let state = dunce::canonicalize(state).unwrap();
        let above = state.parent().unwrap();
        let rules = |policy: Policy| resolve_rules(&policy).unwrap().0;
        for policy in [Policy::new().bind(above), Policy::new().ro_bind(above)] {
            assert_eq!(access_at(&rules(policy), &state), Some(Access::Hidden));
        }
        let elsewhere = rules(Policy::new().ro_bind(std::env::temp_dir()));
        assert_eq!(access_at(&elsewhere, &state), None);
        // Hidden already, so it takes no rule of its own.
        assert_eq!(rules(Policy::new().hide(above)).len(), 1);
    }

    #[test]
    fn network_paths_and_roomwraps_state_take_no_rule() {
        let refused = |path: &str| refuse_unreachable(Path::new("x"), Path::new(path)).is_err();
        assert!(refused(r"\\server\share\folder"));
        assert!(refused(r"\\?\UNC\server\share"));
        assert!(refused(r"\\?\unc\server\share"));
        assert!(!refused(r"\\?\C:\folder"));
        assert!(!refused(r"C:\folder"));
        assert!(refused(&state_dir().join("carves").to_string_lossy()));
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
