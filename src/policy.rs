// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What a sandboxed command may touch, and the command itself.

use std::ffi::OsString;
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
    /// A desktop of its own, made for the run and off your screen: the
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
    /// `--remount-ro` paths, each with the number of rules given before it.
    pub(crate) remounts: Vec<(usize, PathBuf)>,
    pub(crate) network: Network,
    pub(crate) desktop: Desktop,
    pub(crate) new_session: bool,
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
            remounts: Vec::new(),
            network: Network::Allow,
            desktop: Desktop::Private,
            new_session: false,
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

    /// Make what the rules so far let the command write at `path` read-only,
    /// like bubblewrap's `--remount-ro`: a hidden or read-only path stays as
    /// it is, deeper rules keep what they give, and a path no rule gives is
    /// refused when the run starts. Applied to the paths as they are on
    /// disk, so another spelling of a hidden path can't show it.
    pub fn remount_ro(mut self, path: impl Into<PathBuf>) -> Self {
        self.remounts.push((self.rules.len(), path.into()));
        self
    }

    /// Set the network rule.
    pub fn network(mut self, network: Network) -> Self {
        self.network = network;
        self
    }

    /// Keep the command away from roomwrap's terminal, as bubblewrap's
    /// `--new-session`: on Windows it gets a console of its own, on macOS a
    /// session of its own, even when roomwrap runs in a terminal. Without
    /// it, that happens only when roomwrap's input and output are not a
    /// terminal.
    pub fn new_session(mut self, new_session: bool) -> Self {
        self.new_session = new_session;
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
    /// Changes to the environment, applied in order.
    pub(crate) env_ops: Vec<EnvOp>,
}

/// One change to the command's environment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum EnvOp {
    Clear,
    Set(String, String),
    Unset(String),
}

/// Whether two variable names are the same one: regardless of case on
/// Windows, exactly elsewhere.
pub(crate) fn same_var(a: &std::ffi::OsStr, b: &std::ffi::OsStr) -> bool {
    if cfg!(windows) {
        a.to_string_lossy().to_uppercase() == b.to_string_lossy().to_uppercase()
    } else {
        a == b
    }
}

impl Command {
    /// A command that runs `program` in the current directory with the
    /// current environment.
    pub fn new(program: impl Into<String>) -> Self {
        Self {
            argv: vec![program.into()],
            cwd: None,
            env_ops: Vec::new(),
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

    /// Drop every variable set so far, this process's included. Changes
    /// apply in the order they are made, as bubblewrap's `--clearenv`.
    pub fn env_clear(mut self) -> Self {
        self.env_ops.push(EnvOp::Clear);
        self
    }

    /// Set an environment variable.
    pub fn env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.env_ops.push(EnvOp::Set(key.into(), value.into()));
        self
    }

    /// Remove an environment variable.
    pub fn env_remove(mut self, key: impl Into<String>) -> Self {
        self.env_ops.push(EnvOp::Unset(key.into()));
        self
    }

    /// Refuse what can't be passed on as given: an empty command, a NUL in
    /// an argument, the folder or a variable, and a variable name that is
    /// empty or holds `=`, which would add or cut variables.
    pub(crate) fn validate(&self) -> Result<(), crate::Error> {
        let bad = |what: &str| Err(crate::Error::InvalidPolicy(what.to_string()));
        if self.argv.first().is_none_or(String::is_empty) {
            return bad("no command given");
        }
        if self.argv.iter().any(|a| a.contains('\0')) {
            return bad("an argument holds a NUL character");
        }
        if self
            .cwd
            .as_ref()
            .is_some_and(|d| d.as_os_str().to_string_lossy().contains('\0'))
        {
            return bad("the working folder holds a NUL character");
        }
        for op in &self.env_ops {
            let (key, value) = match op {
                EnvOp::Clear => continue,
                EnvOp::Set(key, value) => (key, Some(value)),
                EnvOp::Unset(key) => (key, None),
            };
            if key.is_empty() || key.contains(['=', '\0']) {
                return bad(&format!("bad environment variable name {key:?}"));
            }
            if value.is_some_and(|v| v.contains('\0')) {
                return bad(&format!("the value of {key} holds a NUL character"));
            }
        }
        Ok(())
    }

    /// Whether the command removes `key` at some point.
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub(crate) fn unsets(&self, key: &str) -> bool {
        self.env_ops
            .iter()
            .any(|op| matches!(op, EnvOp::Unset(k) if same_var(k.as_ref(), key.as_ref())))
    }

    /// The program and its arguments.
    pub fn argv(&self) -> &[String] {
        &self.argv
    }

    /// Build the environment the command will see, starting from `base`,
    /// which may hold names and values that are not valid Unicode.
    pub(crate) fn environment(&self, base: Vec<(OsString, OsString)>) -> Vec<(OsString, OsString)> {
        let mut env = base;
        for op in &self.env_ops {
            match op {
                EnvOp::Clear => env.clear(),
                EnvOp::Unset(key) => env.retain(|(k, _)| !same_var(k, key.as_ref())),
                EnvOp::Set(key, value) => {
                    env.retain(|(k, _)| !same_var(k, key.as_ref()));
                    env.push((key.into(), value.into()));
                }
            }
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

/// Apply the `--remount-ro` paths to resolved rules. Each one at `path`,
/// given after the first `at` rules, looks at what the rules before it leave
/// in effect: when the one covering `path` is writable, a read-only rule for
/// `path` goes in there, followed by a copy of each deeper rule, so those
/// keep what they give, as bubblewrap's remount, which leaves the mounts
/// below alone. A hidden or read-only path is left as it is.
pub(crate) fn apply_remounts(
    rules: Vec<(PathBuf, Access)>,
    remounts: Vec<(usize, PathBuf)>,
    covers: impl Fn(&Path, &Path) -> bool,
) -> Result<Vec<(PathBuf, Access)>, crate::Error> {
    let mut out: Vec<(PathBuf, Access)> = Vec::new();
    let mut remounts = remounts.into_iter().peekable();
    let count = rules.len();
    let mut rules = rules.into_iter();
    for index in 0..=count {
        while let Some((_, path)) = remounts.next_if(|(at, _)| *at <= index) {
            // A rule covered by now is gone: copied, it would come back.
            out = drop_covered(out, &covers);
            let covering = out.iter().rev().find(|(root, _)| covers(root, &path));
            match covering.map(|(_, access)| *access) {
                None => {
                    return Err(crate::Error::InvalidPolicy(format!(
                        "--remount-ro {}: no rule gives this path",
                        path.display()
                    )));
                }
                Some(Access::ReadWrite) => {
                    let deeper: Vec<(PathBuf, Access)> = out
                        .iter()
                        .filter(|(inner, _)| *inner != path && covers(&path, inner))
                        .cloned()
                        .collect();
                    out.push((path, Access::ReadOnly));
                    out.extend(deeper);
                }
                Some(_) => {}
            }
        }
        if let Some(rule) = rules.next() {
            out.push(rule);
        }
    }
    Ok(out)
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
#[path = "../tests/common/mounts.rs"]
mod mounts;

#[cfg(test)]
mod tests {
    use super::mounts::Step;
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
    fn a_remount_makes_only_what_is_writable_read_only() {
        let covers = |root: &Path, path: &Path| path.starts_with(root);
        let p = PathBuf::from;
        let rules = vec![
            (p("/w"), Access::ReadWrite),
            (p("/w/secret"), Access::Hidden),
            (p("/w/ro"), Access::ReadOnly),
            (p("/w/deep/rw"), Access::ReadWrite),
        ];
        let out = apply_remounts(
            rules.clone(),
            vec![(4, p("/w")), (4, p("/w/secret")), (4, p("/w/ro"))],
            covers,
        )
        .unwrap();
        let out = drop_covered(out, covers);
        assert_eq!(
            out,
            vec![
                (p("/w"), Access::ReadOnly),
                (p("/w/secret"), Access::Hidden),
                (p("/w/ro"), Access::ReadOnly),
                (p("/w/deep/rw"), Access::ReadWrite),
            ]
        );
        // A rule after the remount still wins.
        let out = apply_remounts(
            vec![(p("/w"), Access::ReadWrite), (p("/w"), Access::ReadWrite)],
            vec![(1, p("/w"))],
            covers,
        )
        .unwrap();
        assert_eq!(
            drop_covered(out, covers),
            vec![(p("/w"), Access::ReadWrite)]
        );
        assert!(apply_remounts(rules, vec![(0, p("/w"))], covers).is_err());
    }

    #[test]
    fn a_remount_does_not_bring_back_a_covered_rule() {
        let covers = |root: &Path, path: &Path| path.starts_with(root);
        let p = PathBuf::from;
        let rules = vec![
            (p("/work/out"), Access::ReadWrite),
            (p("/work"), Access::ReadWrite),
        ];
        let out = apply_remounts(rules, vec![(2, p("/work"))], covers).unwrap();
        assert_eq!(
            drop_covered(out, covers),
            vec![(p("/work"), Access::ReadOnly)]
        );
    }

    /// Every sequence of up to four options over three nested folders and one
    /// beside them gives what bubblewrap's mounts would.
    #[test]
    fn every_order_of_rules_gives_what_the_mounts_would() {
        const FOLDERS: [&str; 4] = ["/w", "/w/a", "/w/a/b", "/w/c"];
        let covers = |root: &Path, path: &Path| path.starts_with(root);
        let choices = 4 * FOLDERS.len();
        for len in 1..=4u32 {
            for code in 0..choices.pow(len) {
                let steps: Vec<Step> = (0..len)
                    .map(|i| Step::nth(code / choices.pow(i), FOLDERS.len()))
                    .collect();
                let mut rules = Vec::new();
                let mut remounts = Vec::new();
                for step in &steps {
                    let (at, access) = match *step {
                        Step::Bind(at) => (at, Access::ReadWrite),
                        Step::RoBind(at) => (at, Access::ReadOnly),
                        Step::Tmpfs(at) => (at, Access::Hidden),
                        Step::RemountRo(at) => {
                            remounts.push((rules.len(), PathBuf::from(FOLDERS[at])));
                            continue;
                        }
                    };
                    rules.push((PathBuf::from(FOLDERS[at]), access));
                }
                let given = apply_remounts(rules, remounts, covers).ok().map(|rules| {
                    let rules = drop_covered(rules, covers);
                    FOLDERS
                        .iter()
                        .map(|folder| {
                            let deepest = rules
                                .iter()
                                .filter(|(root, _)| covers(root, Path::new(folder)))
                                .max_by_key(|(root, _)| root.components().count());
                            match deepest {
                                Some((_, Access::ReadWrite)) => 'w',
                                Some((_, Access::ReadOnly)) => 'r',
                                Some((_, Access::Hidden)) | None => '-',
                            }
                        })
                        .collect::<Vec<char>>()
                });
                assert_eq!(
                    given,
                    mounts::shown(&FOLDERS, &steps, &mut true),
                    "{steps:?}"
                );
            }
        }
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
    fn each_setting_leaves_the_others_as_they_were() {
        let policy = Policy::new()
            .profile("p")
            .bind("a")
            .network(Network::Deny)
            .remount_ro("a")
            .desktop(Desktop::Shared)
            .new_session(true)
            .hide("b");
        let expected = Policy {
            profile: "p".into(),
            rules: vec![
                Rule {
                    path: "a".into(),
                    access: Access::ReadWrite,
                },
                Rule {
                    path: "b".into(),
                    access: Access::Hidden,
                },
            ],
            remounts: vec![(1, "a".into())],
            network: Network::Deny,
            desktop: Desktop::Shared,
            new_session: true,
        };
        assert_eq!(policy, expected);
        let command = Command::new("x").env("A", "1").env_remove("B");
        assert!(command.unsets("B") && !command.unsets("A"));
    }

    #[test]
    fn profile_names_are_validated() {
        assert!(Policy::new().validate().is_ok());
        let longest = Policy::new().profile("x".repeat(MAX_PROFILE_LEN));
        assert!(longest.validate().is_ok());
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
    fn environment_applies_changes_in_order() {
        let os = |pairs: &[(&str, &str)]| -> Vec<(OsString, OsString)> {
            pairs.iter().map(|(k, v)| (k.into(), v.into())).collect()
        };
        let base = os(&[("PATH", "/bin"), ("SECRET", "1"), ("Keep", "yes")]);
        let cmd = Command::new("x")
            .env_remove("SECRET")
            .env("PATH", "/usr/bin");
        assert_eq!(
            cmd.environment(base.clone()),
            os(&[("Keep", "yes"), ("PATH", "/usr/bin")])
        );
        let cleared = Command::new("x").env("Z", "1").env_clear().env("A", "b");
        assert_eq!(cleared.environment(base.clone()), os(&[("A", "b")]));
        // A later removal cancels an earlier setting.
        let undone = Command::new("x").env("A", "1").env_remove("A");
        assert_eq!(undone.environment(Vec::new()), os(&[]));
        // Names are case-sensitive except on Windows.
        let other_case = Command::new("x").env_remove("secret");
        assert_eq!(
            other_case.environment(base.clone()).len(),
            if cfg!(windows) { 2 } else { 3 }
        );
        // Names and values that are not Unicode pass through.
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            let odd = vec![(OsString::from("ODD"), OsString::from_vec(vec![0xff]))];
            assert_eq!(Command::new("x").environment(odd.clone()), odd);
        }
    }

    #[test]
    fn commands_that_cannot_be_passed_on_are_refused() {
        assert!(Command::new("x").validate().is_ok());
        assert!(Command::new("").validate().is_err());
        assert!(Command::new("x").arg("a\0b").validate().is_err());
        assert!(Command::new("x").env("A=B", "1").validate().is_err());
        assert!(Command::new("x").env("", "1").validate().is_err());
        assert!(Command::new("x").env("A", "1\0B=2").validate().is_err());
        assert!(Command::new("x").env_remove("A\0").validate().is_err());
    }
}
