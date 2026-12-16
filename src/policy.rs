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
    /// Network access is left as it is (the default).
    #[default]
    Allow,
    /// Network access must be cut off. Not supported by the current backend;
    /// asking for it makes [`crate::run`] fail instead of silently allowing it.
    Deny,
}

/// The confinement rules for one run.
///
/// Reads are not restricted by the current backend. Writes are refused
/// everywhere except the [`writable`](Policy::writable) paths, minus the
/// [`read_only`](Policy::read_only) carve-outs inside them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    pub(crate) profile: String,
    pub(crate) writable: Vec<PathBuf>,
    pub(crate) read_only: Vec<PathBuf>,
    pub(crate) hidden: Vec<PathBuf>,
    pub(crate) network: Network,
    pub(crate) private_tmp: bool,
}

impl Default for Policy {
    fn default() -> Self {
        Self::new()
    }
}

impl Policy {
    /// A policy that allows no writes at all, with a private temp directory.
    pub fn new() -> Self {
        Self {
            profile: DEFAULT_PROFILE.to_string(),
            writable: Vec::new(),
            read_only: Vec::new(),
            hidden: Vec::new(),
            network: Network::Allow,
            private_tmp: true,
        }
    }

    /// Name that scopes the capability SIDs (letters, digits, `-`, `_`, `.`).
    pub fn profile(mut self, name: impl Into<String>) -> Self {
        self.profile = name.into();
        self
    }

    /// Allow writes under `path` (a directory or a single file).
    pub fn writable(mut self, path: impl Into<PathBuf>) -> Self {
        self.writable.push(path.into());
        self
    }

    /// Keep `path` read-only even when it sits inside a writable path.
    pub fn read_only(mut self, path: impl Into<PathBuf>) -> Self {
        self.read_only.push(path.into());
        self
    }

    /// Hide `path` from the command. Not supported by the current backend;
    /// asking for it makes [`crate::run`] fail instead of silently exposing it.
    pub fn hidden(mut self, path: impl Into<PathBuf>) -> Self {
        self.hidden.push(path.into());
        self
    }

    /// Set the network rule.
    pub fn network(mut self, network: Network) -> Self {
        self.network = network;
        self
    }

    /// Give the command its own writable temp directory through `TEMP` and
    /// `TMP` (on by default). The directory is removed after the run.
    pub fn private_tmp(mut self, enabled: bool) -> Self {
        self.private_tmp = enabled;
        self
    }

    pub(crate) fn validate(&self) -> Result<(), crate::Error> {
        if self.profile.is_empty()
            || self.profile.len() > 64
            || !self
                .profile
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            return Err(crate::Error::InvalidPolicy(format!(
                "invalid profile name {:?}: use 1 to 64 letters, digits, '-', '_' or '.'",
                self.profile
            )));
        }
        Ok(())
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

/// Kind of grant a capability SID stands for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SidKind {
    /// Always present, so the token has at least one capability SID.
    Base,
    /// Write access to one writable path.
    Write,
    /// Write denial on one read-only carve-out.
    ReadOnly,
    /// Write access to one run's private temp directory.
    Temp,
}

impl SidKind {
    fn tag(self) -> &'static str {
        match self {
            SidKind::Base => "base",
            SidKind::Write => "rw",
            SidKind::ReadOnly => "ro",
            SidKind::Temp => "tmp",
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

/// Capability SID for one grant, derived from the profile, the kind of grant
/// and the path key. The same inputs always give the same SID, so grants left
/// on disk by an earlier run are reused instead of rewritten, and a grant from
/// another profile or path never matches this run's token.
///
/// The SID has the same shape Codex uses for its random capability SIDs
/// (`S-1-5-21-a-b-c-d`). It names no real account: it only ever appears as a
/// restricting SID in roomwrap's tokens and in the ACEs roomwrap writes.
pub(crate) fn capability_sid(profile: &str, kind: SidKind, key: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"roomwrap/v1\0");
    hasher.update(profile.as_bytes());
    hasher.update(b"\0");
    hasher.update(kind.tag().as_bytes());
    hasher.update(b"\0");
    hasher.update(key.as_bytes());
    let digest = hasher.finalize();
    let part = |i: usize| u32::from_le_bytes(digest[i * 4..i * 4 + 4].try_into().unwrap());
    format!("S-1-5-21-{}-{}-{}-{}", part(0), part(1), part(2), part(3))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_key_normalizes_windows_spellings() {
        assert_eq!(path_key(Path::new(r"C:\Repo\Src\")), "c:/repo/src");
        assert_eq!(path_key(Path::new(r"\\?\C:\Repo")), "c:/repo");
        assert_eq!(path_key(Path::new(r"C:\")), "c:/");
        assert_eq!(path_key(Path::new("/")), "/");
    }

    #[test]
    fn capability_sid_is_stable_and_scoped() {
        let a = capability_sid("default", SidKind::Write, "c:/repo");
        assert_eq!(a, capability_sid("default", SidKind::Write, "c:/repo"));
        assert_ne!(a, capability_sid("other", SidKind::Write, "c:/repo"));
        assert_ne!(a, capability_sid("default", SidKind::ReadOnly, "c:/repo"));
        assert_ne!(a, capability_sid("default", SidKind::Write, "c:/repo2"));
        let parts: Vec<&str> = a.split('-').collect();
        assert_eq!(&parts[..4], &["S", "1", "5", "21"]);
        assert_eq!(parts.len(), 8);
        assert!(parts[4..].iter().all(|p| p.parse::<u32>().is_ok()));
    }

    #[test]
    fn profile_names_are_validated() {
        assert!(Policy::new().validate().is_ok());
        assert!(Policy::new().profile("roomia.agent-1").validate().is_ok());
        assert!(Policy::new().profile("").validate().is_err());
        assert!(Policy::new().profile("a b").validate().is_err());
        assert!(Policy::new().profile("x".repeat(65)).validate().is_err());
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
