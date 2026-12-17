// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What a sandboxed command may touch, and the command itself.

use std::path::Path;
use std::path::PathBuf;

use sha2::Digest;
use sha2::Sha256;

/// Default profile name. Profiles keep the capability SIDs of different
/// callers apart, so two apps using roomwrap never share grants.
pub const DEFAULT_PROFILE: &str = "default";

/// Whether the sandboxed command may use the network.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Network {
    /// The command may reach the internet and the local network, as with
    /// bubblewrap's default (`--share-net`). Loopback (`localhost`) stays
    /// blocked: Windows only opens it to an AppContainer with an
    /// administrator's exemption.
    #[default]
    Allow,
    /// No network access at all (`--unshare-net`).
    Deny,
}

/// Which desktop the sandboxed command's windows go to.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Desktop {
    /// A window station and desktop of its own, made for the run: the
    /// command can't see or message your windows, read or set your
    /// clipboard, or show you a window. Like a bubblewrap sandbox without
    /// the X11 or Wayland socket bound.
    #[default]
    Private,
    /// Your own desktop: the command's windows show up, and it can see
    /// yours and use your clipboard (`--share-desktop`).
    Shared,
}

/// What a sandboxed command may do with one path and everything under it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    /// Read, write, create and delete (`--bind`).
    ReadWrite,
    /// Read only (`--ro-bind`).
    ReadOnly,
    /// No access at all, not even to read (`--tmpfs`, `--hide`).
    Hidden,
}

/// One path rule. Rules on a deeper path win over rules on the paths above
/// it, and for the same path the last rule wins, as with bubblewrap's mounts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    pub path: PathBuf,
    pub access: Access,
}

/// The confinement rules for one run.
///
/// Like a fresh bubblewrap sandbox, the command starts with access to
/// nothing of the user's: it can read and write only the paths a rule gives
/// it. Windows itself stays readable (Windows grants every app container
/// read access to its system folders), so programs such as `cmd.exe` or
/// `powershell.exe` still start.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    pub(crate) profile: String,
    pub(crate) rules: Vec<Rule>,
    pub(crate) network: Network,
    pub(crate) desktop: Desktop,
}

impl Default for Policy {
    fn default() -> Self {
        Self::new()
    }
}

/// Longest profile name, so the app container name (`rw.`, the profile, a
/// dot and 8 hex digits) stays within the 64 characters Windows allows.
pub const MAX_PROFILE_LEN: usize = 48;

impl Policy {
    /// A policy that gives access to nothing, with network access.
    pub fn new() -> Self {
        Self {
            profile: DEFAULT_PROFILE.to_string(),
            rules: Vec::new(),
            network: Network::Allow,
            desktop: Desktop::Private,
        }
    }

    /// Scope of the grants, and the start of the app container's name
    /// (letters, digits, `-`, `_`, `.`).
    pub fn profile(mut self, name: impl Into<String>) -> Self {
        self.profile = name.into();
        self
    }

    /// Add a rule for `path` (a directory or a single file).
    pub fn rule(mut self, path: impl Into<PathBuf>, access: Access) -> Self {
        self.rules.push(Rule {
            path: path.into(),
            access,
        });
        self
    }

    /// Let the command read and write `path`, like `--bind PATH PATH`.
    pub fn bind(self, path: impl Into<PathBuf>) -> Self {
        self.rule(path, Access::ReadWrite)
    }

    /// Let the command read `path`, like `--ro-bind PATH PATH`.
    pub fn ro_bind(self, path: impl Into<PathBuf>) -> Self {
        self.rule(path, Access::ReadOnly)
    }

    /// Keep the command out of `path`, even inside a bound path.
    pub fn hide(self, path: impl Into<PathBuf>) -> Self {
        self.rule(path, Access::Hidden)
    }

    /// Set the network rule.
    pub fn network(mut self, network: Network) -> Self {
        self.network = network;
        self
    }

    /// Set which desktop the command's windows go to.
    pub fn desktop(mut self, desktop: Desktop) -> Self {
        self.desktop = desktop;
        self
    }

    /// The rules in the order given.
    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    pub(crate) fn validate(&self) -> Result<(), crate::Error> {
        if self.profile.is_empty()
            || self.profile.len() > MAX_PROFILE_LEN
            || !self
                .profile
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            return Err(crate::Error::InvalidPolicy(format!(
                "invalid profile name {:?}: use 1 to {MAX_PROFILE_LEN} letters, digits, '-', '_' or '.'",
                self.profile
            )));
        }
        Ok(())
    }

    /// Name of a fresh app container for one run. Each run gets its own
    /// container, so its temp folder, registry and named objects start empty
    /// and are deleted after the run.
    pub(crate) fn container_name(&self, run_id: &str) -> String {
        format!("rw.{}.{run_id}", self.profile)
    }
}

/// A command to run inside the sandbox.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Command {
    pub(crate) argv: Vec<String>,
    pub(crate) cwd: Option<PathBuf>,
    pub(crate) clear_env: bool,
    pub(crate) set_env: Vec<(String, String)>,
    pub(crate) unset_env: Vec<String>,
}

impl Command {
    /// A command that runs `program` in the current directory with the
    /// current environment.
    pub fn new(program: impl Into<String>) -> Self {
        Self {
            argv: vec![program.into()],
            cwd: None,
            clear_env: false,
            set_env: Vec::new(),
            unset_env: Vec::new(),
        }
    }

    /// Append one argument.
    pub fn arg(mut self, arg: impl Into<String>) -> Self {
        self.argv.push(arg.into());
        self
    }

    /// Append several arguments.
    pub fn args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.argv.extend(args.into_iter().map(Into::into));
        self
    }

    /// Working directory of the command.
    pub fn current_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.cwd = Some(dir.into());
        self
    }

    /// Start from an empty environment instead of inheriting this process's.
    pub fn env_clear(mut self) -> Self {
        self.clear_env = true;
        self
    }

    /// Set an environment variable.
    pub fn env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.set_env.push((key.into(), value.into()));
        self
    }

    /// Remove an environment variable.
    pub fn env_remove(mut self, key: impl Into<String>) -> Self {
        self.unset_env.push(key.into());
        self
    }

    /// The program and its arguments.
    pub fn argv(&self) -> &[String] {
        &self.argv
    }

    /// Build the environment the command will see, starting from `base`.
    /// Keys compare case-insensitively, as on Windows.
    pub(crate) fn environment(&self, base: Vec<(String, String)>) -> Vec<(String, String)> {
        let mut env = if self.clear_env { Vec::new() } else { base };
        for key in &self.unset_env {
            env.retain(|(k, _)| !k.eq_ignore_ascii_case(key));
        }
        for (key, value) in &self.set_env {
            env.retain(|(k, _)| !k.eq_ignore_ascii_case(key));
            env.push((key.clone(), value.clone()));
        }
        env
    }
}

/// Kind of grant a capability stands for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CapKind {
    /// Read and write access to one path.
    ReadWrite,
    /// Read access to one path, and a write denial when it sits inside a
    /// writable path.
    ReadOnly,
    /// Denial of all access to one path.
    Hidden,
}

impl CapKind {
    pub(crate) fn of(access: Access) -> Self {
        match access {
            Access::ReadWrite => CapKind::ReadWrite,
            Access::ReadOnly => CapKind::ReadOnly,
            Access::Hidden => CapKind::Hidden,
        }
    }

    fn tag(self) -> &'static str {
        match self {
            CapKind::ReadWrite => "rw",
            CapKind::ReadOnly => "ro",
            CapKind::Hidden => "hide",
        }
    }
}

/// Lowercased, forward-slash spelling of a path, without a trailing slash,
/// so equivalent Windows spellings share one key.
pub(crate) fn path_key(path: &Path) -> String {
    let mut key = path.to_string_lossy().replace('\\', "/");
    if let Some(stripped) = key.strip_prefix("//?/") {
        key = stripped.to_string();
    }
    while key.len() > 1 && key.ends_with('/') && !key.ends_with(":/") {
        key.pop();
    }
    key.to_lowercase()
}

/// Drop the rules a later rule covers, as a later bubblewrap mount covers
/// what was mounted below it earlier: a rule is dropped when a rule after it
/// is on the same path or one above it (`covers(later, earlier)`). What is
/// left never depends on order again: a deeper rule always came after the
/// rules above it, so the deepest rule covering a path is the one that
/// applies there.
pub(crate) fn drop_covered<P: AsRef<Path>>(
    rules: Vec<(P, Access)>,
    covers: impl Fn(&Path, &Path) -> bool,
) -> Vec<(P, Access)> {
    let keep: Vec<bool> = (0..rules.len())
        .map(|i| {
            !rules[i + 1..]
                .iter()
                .any(|(later, _)| covers(later.as_ref(), rules[i].0.as_ref()))
        })
        .collect();
    rules
        .into_iter()
        .zip(keep)
        .filter_map(|(rule, keep)| keep.then_some(rule))
        .collect()
}

/// Capability name for one grant, derived from the profile, the kind of
/// grant and the path key. Windows turns the name into a capability SID
/// (`S-1-15-3-1024-...`). The same inputs always give the same capability,
/// so grants left on disk by an earlier run are reused instead of rewritten,
/// and a grant from another profile, kind or path never matches this run's
/// container: an ACE for a capability the container does not hold has no
/// effect on it.
pub(crate) fn capability_name(profile: &str, kind: CapKind, key: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"roomwrap/v1\0");
    hasher.update(profile.as_bytes());
    hasher.update(b"\0");
    hasher.update(kind.tag().as_bytes());
    hasher.update(b"\0");
    hasher.update(key.as_bytes());
    let digest = hasher.finalize();
    let hex: String = digest[..16].iter().map(|b| format!("{b:02x}")).collect();
    format!("roomwrap.{profile}.{}.{hex}", kind.tag())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_later_rule_covers_what_is_under_it() {
        let covers = |root: &Path, path: &Path| path.starts_with(root);
        let rules = vec![
            ("/a", Access::ReadWrite),
            ("/a/b/c", Access::ReadOnly),
            ("/a/b", Access::Hidden),
            ("/a/b/d", Access::ReadOnly),
            ("/x/y", Access::ReadOnly),
            ("/x/y", Access::Hidden),
        ];
        let kept: Vec<(&str, Access)> = drop_covered(rules, |l, e| covers(l, e))
            .into_iter()
            .collect();
        assert_eq!(
            kept,
            vec![
                ("/a", Access::ReadWrite),
                ("/a/b", Access::Hidden),
                ("/a/b/d", Access::ReadOnly),
                ("/x/y", Access::Hidden),
            ]
        );
    }

    #[test]
    fn path_key_normalizes_windows_spellings() {
        assert_eq!(path_key(Path::new(r"C:\Repo\Src\")), "c:/repo/src");
        assert_eq!(path_key(Path::new(r"\\?\C:\Repo")), "c:/repo");
        assert_eq!(path_key(Path::new(r"C:\")), "c:/");
        assert_eq!(path_key(Path::new("/")), "/");
    }

    #[test]
    fn capability_name_is_stable_and_scoped() {
        let a = capability_name("default", CapKind::ReadWrite, "c:/repo");
        assert_eq!(a, capability_name("default", CapKind::ReadWrite, "c:/repo"));
        assert_ne!(a, capability_name("other", CapKind::ReadWrite, "c:/repo"));
        assert_ne!(a, capability_name("default", CapKind::ReadOnly, "c:/repo"));
        assert_ne!(
            a,
            capability_name("default", CapKind::ReadWrite, "c:/repo2")
        );
        assert!(a.starts_with("roomwrap.default.rw."));
        assert_eq!(a.len(), "roomwrap.default.rw.".len() + 32);
    }

    #[test]
    fn rules_keep_their_order() {
        let policy = Policy::new().bind("a").ro_bind("a/b").hide("a/b/c");
        let access: Vec<Access> = policy.rules().iter().map(|r| r.access).collect();
        assert_eq!(
            access,
            vec![Access::ReadWrite, Access::ReadOnly, Access::Hidden]
        );
        assert_eq!(policy.container_name("0a1b2c3d"), "rw.default.0a1b2c3d");
        assert!(
            Policy::new()
                .profile("x".repeat(MAX_PROFILE_LEN))
                .container_name("0a1b2c3d")
                .len()
                <= 64
        );
    }

    #[test]
    fn profile_names_are_validated() {
        assert!(Policy::new().validate().is_ok());
        assert!(Policy::new().profile("roomia.agent-1").validate().is_ok());
        assert!(Policy::new().profile("").validate().is_err());
        assert!(Policy::new().profile("a b").validate().is_err());
        assert!(
            Policy::new()
                .profile("x".repeat(MAX_PROFILE_LEN + 1))
                .validate()
                .is_err()
        );
    }

    #[test]
    fn environment_applies_clear_unset_and_set() {
        let base = vec![
            ("Path".to_string(), "C:\\bin".to_string()),
            ("SECRET".to_string(), "1".to_string()),
            ("Keep".to_string(), "yes".to_string()),
        ];
        let cmd = Command::new("x")
            .env_remove("secret")
            .env("PATH", "D:\\bin");
        assert_eq!(
            cmd.environment(base.clone()),
            vec![
                ("Keep".to_string(), "yes".to_string()),
                ("PATH".to_string(), "D:\\bin".to_string()),
            ]
        );
        let cleared = Command::new("x").env_clear().env("A", "b");
        assert_eq!(
            cleared.environment(base),
            vec![("A".to_string(), "b".to_string())]
        );
    }
}
