// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The Seatbelt profile for one run on macOS, built from the policy's rules.
//!
//! The profile denies everything by default. Each read or read-write rule
//! allows its subtree minus the subtrees of the deeper rules inside it, so a
//! deeper rule always wins without relying on the order of the profile's
//! rules. Paths go in as parameters, never spliced into the profile text, so
//! no path can change the profile.
//!
//! Seatbelt checks the real path a lookup ends at, so every path here must be
//! canonical (`/private/tmp`, not `/tmp`).

use std::path::Path;
use std::path::PathBuf;

use crate::Access;
use crate::Desktop;
use crate::Network;

/// macOS' own folders, read-only, as Windows lets every app container read
/// its system folders: enough to start the usual programs and their
/// libraries. Missing ones are skipped. The user's home is not among them.
pub(crate) const SYSTEM_READ_ONLY: &[&str] = &[
    "/System",
    "/usr",
    "/bin",
    "/sbin",
    "/Library",
    "/Applications",
    "/opt",
    "/private/etc",
    "/private/var/select",
    "/private/var/db/timezone",
    "/private/var/db/dyld",
    "/private/var/run/resolv.conf",
];

/// The fixed part: what any process needs to start and run, nothing of the
/// user's.
const BASE: &str = r#"(version 1)
(deny default)

(allow process-fork)
(allow signal (target same-sandbox))
(allow process-info* (target same-sandbox))
(allow sysctl-read)
(allow ipc-posix-sem)
(allow ipc-posix-shm-read* (ipc-posix-name "apple.shm.notification_center"))

; System services every program may use: user and group lookups, logging,
; notifications.
(allow mach-lookup
  (global-name "com.apple.system.opendirectoryd.libinfo")
  (global-name "com.apple.system.opendirectoryd.membership")
  (global-name "com.apple.system.logger")
  (global-name "com.apple.logd")
  (global-name "com.apple.diagnosticd")
  (global-name "com.apple.system.notification_center"))

; The terminal and the usual devices.
(allow pseudo-tty)
(allow file-read* file-write* file-ioctl
  (literal "/dev/null")
  (literal "/dev/zero")
  (literal "/dev/tty")
  (literal "/dev/ptmx")
  (literal "/dev/dtracehelper")
  (subpath "/dev/fd"))
(allow file-read*
  (literal "/dev/random")
  (literal "/dev/urandom"))
; dyld opens the root folder itself at start; that shows the names at the
; top of the disk, nothing below them.
(allow file-read* (literal "/"))
(allow file-read-metadata
  (literal "/dev")
  (literal "/etc")
  (literal "/tmp")
  (literal "/var"))
"#;

/// Network access, without Unix sockets: TCP and UDP out and in, and the
/// services and the one socket that name lookups and TLS certificate checks
/// go through.
const NETWORK: &str = r#"
(allow system-socket)
(allow network-outbound (remote ip))
(allow network-outbound
  (control-name "com.apple.netsrc")
  (control-name "com.apple.network.statistics"))
(allow network-outbound (remote unix-socket (path-literal "/private/var/run/mDNSResponder")))
(allow network-inbound (local ip))
(allow network-bind (local ip))
(allow mach-lookup
  (global-name "com.apple.dnssd.service")
  (global-name "com.apple.SystemConfiguration.configd")
  (global-name "com.apple.SystemConfiguration.DNSConfiguration")
  (global-name "com.apple.networkd")
  (global-name "com.apple.trustd")
  (global-name "com.apple.trustd.agent")
  (global-name "com.apple.TrustEvaluationAgent")
  (global-name "com.apple.SystemConfiguration.SCNetworkReachability")
  (global-name "com.apple.ocspd"))
"#;

/// With the user's desktop shared, every system service, the window server
/// and the pasteboard among them.
const SHARED_DESKTOP: &str = r#"
(allow mach-lookup)
"#;

/// A profile and the parameters it reads its paths from.
#[derive(Debug)]
pub(crate) struct Profile {
    pub(crate) text: String,
    pub(crate) params: Vec<(String, String)>,
}

fn under(root: &Path, path: &Path) -> bool {
    path != root && path.starts_with(root)
}

fn quote(text: &str) -> String {
    format!("{text:?}")
}

/// The access the deepest rule covering `path` gives.
fn access_at(rules: &[(PathBuf, Access)], path: &Path) -> Option<Access> {
    rules
        .iter()
        .filter(|(root, _)| path.starts_with(root))
        .max_by_key(|(root, _)| root.components().count())
        .map(|(_, access)| *access)
}

/// The folders the command may write in but must not rename, delete or
/// replace: each writable folder a rule is on, and each writable folder
/// above a deeper rule. Seatbelt checks names, so a hidden or read-only path
/// moved out from under its name would be free; a mount point can't be
/// moved either.
pub(crate) fn write_locks(
    rules: &[(PathBuf, Access)],
    is_dir: impl Fn(&Path) -> bool,
) -> Vec<PathBuf> {
    let mut locks: Vec<PathBuf> = Vec::new();
    for (root, _) in rules {
        let candidates = std::iter::once(root.as_path())
            .filter(|path| is_dir(path))
            .chain(root.ancestors().skip(1));
        for path in candidates {
            if access_at(rules, path) == Some(Access::ReadWrite)
                && !locks.iter().any(|seen| seen == path)
            {
                locks.push(path.to_path_buf());
            }
        }
    }
    locks
}

/// Build the profile. `rules` are canonical, one per path, and say for each
/// path what its subtree allows; a deeper rule wins over the ones above it.
/// `locked` are the folders from [`write_locks`].
pub(crate) fn profile(
    rules: &[(PathBuf, Access)],
    locked: &[PathBuf],
    network: Network,
    desktop: Desktop,
    ttys: &[PathBuf],
) -> Profile {
    let mut text = String::from(BASE);
    let mut params: Vec<(String, String)> = Vec::new();
    let mut param = |prefix: &str, path: &Path| -> String {
        let name = format!("{prefix}_{}", params.len());
        params.push((name.clone(), path.to_string_lossy().into_owned()));
        format!("(param {})", quote(&name))
    };

    // Only the terminals roomwrap's own input and output are on, never the
    // user's other terminals, whose keys the command could read.
    if !ttys.is_empty() {
        let literals: Vec<String> = ttys
            .iter()
            .map(|tty| format!("(literal {})", param("TTY", tty)))
            .collect();
        text.push_str(&format!(
            "(allow file-read* file-write* file-ioctl {})\n",
            literals.join(" ")
        ));
    }

    for (path, access) in rules {
        let ops = match access {
            Access::ReadWrite => "file-read* file-write* file-map-executable process-exec",
            Access::ReadOnly => "file-read* file-map-executable process-exec",
            Access::Hidden => continue,
        };
        let root = param("PATH", path);
        let carved: Vec<String> = rules
            .iter()
            .filter(|(inner, _)| under(path, inner))
            .map(|(inner, _)| format!("(require-not (subpath {}))", param("PATH", inner)))
            .collect();
        let filter = if carved.is_empty() {
            format!("(subpath {root})")
        } else {
            format!("(require-all (subpath {root}) {})", carved.join(" "))
        };
        text.push_str(&format!("(allow {ops} {filter})\n"));
    }

    // Programs look up each folder on the way to a path they were given, so
    // let them see that the folders above a readable path exist, and no more.
    let mut ancestors: Vec<&Path> = Vec::new();
    for (path, access) in rules {
        if *access == Access::Hidden {
            continue;
        }
        for ancestor in path.ancestors().skip(1) {
            if ancestor.parent().is_some() && !ancestors.contains(&ancestor) {
                ancestors.push(ancestor);
            }
        }
    }
    if !ancestors.is_empty() {
        let literals: Vec<String> = ancestors
            .iter()
            .map(|dir| format!("(literal {})", param("ABOVE", dir)))
            .collect();
        text.push_str(&format!(
            "(allow file-read-metadata {})\n",
            literals.join(" ")
        ));
    }

    if network == Network::Allow {
        text.push_str(NETWORK);
    }
    // A hidden path stays hidden even where the fixed part allows a path in
    // it, a device or the root folder: these denies come after every allow.
    // Only the deeper rules inside it, and the lookups on the way to them,
    // are left out.
    for (path, access) in rules {
        if *access != Access::Hidden {
            continue;
        }
        let deeper: Vec<&Path> = rules
            .iter()
            .filter(|(inner, a)| *a != Access::Hidden && under(path, inner))
            .map(|(inner, _)| inner.as_path())
            .collect();
        let mut except: Vec<String> = Vec::new();
        for inner in &deeper {
            except.push(format!("(require-not (subpath {}))", param("SHOWN", inner)));
        }
        let mut on_the_way: Vec<&Path> = Vec::new();
        for inner in &deeper {
            for dir in inner.ancestors().skip(1) {
                if dir.starts_with(path) && !on_the_way.contains(&dir) {
                    on_the_way.push(dir);
                }
            }
        }
        let root = param("HIDDEN", path);
        let look_ups: Vec<String> = on_the_way
            .into_iter()
            .map(|dir| format!("(literal {})", param("SHOWN", dir)))
            .collect();
        except.extend(look_ups.iter().map(|l| format!("(require-not {l})")));
        let filter = if except.is_empty() {
            format!("(subpath {root})")
        } else {
            format!("(require-all (subpath {root}) {})", except.join(" "))
        };
        text.push_str(&format!(
            "(deny file-read* file-write* file-ioctl file-map-executable process-exec {filter})\n"
        ));
        // The folders on the way may still be looked up, nothing more.
        if !look_ups.is_empty() {
            text.push_str(&format!(
                "(deny file-read-data file-read-xattr file-write* file-ioctl \
                 file-map-executable process-exec {})\n",
                look_ups.join(" ")
            ));
        }
    }
    // Last, so it wins over the allows above.
    if !locked.is_empty() {
        let literals: Vec<String> = locked
            .iter()
            .map(|dir| format!("(literal {})", param("LOCK", dir)))
            .collect();
        text.push_str(&format!("(deny file-write* {})\n", literals.join(" ")));
    }
    if desktop == Desktop::Shared {
        text.push_str(SHARED_DESKTOP);
    }
    Profile { text, params }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(list: &[(&str, Access)]) -> Vec<(PathBuf, Access)> {
        list.iter().map(|(p, a)| (PathBuf::from(p), *a)).collect()
    }

    fn param_of(profile: &Profile, value: &str) -> String {
        profile
            .params
            .iter()
            .find(|(_, v)| v == value)
            .map(|(k, _)| k.clone())
            .unwrap_or_else(|| panic!("no parameter for {value}"))
    }

    #[test]
    fn deeper_rules_are_carved_out_of_the_ones_above() {
        let p = profile(
            &rules(&[
                ("/w", Access::ReadWrite),
                ("/w/locked", Access::ReadOnly),
                ("/w/secret", Access::Hidden),
            ]),
            &[],
            Network::Deny,
            Desktop::Private,
            &[],
        );
        let rw = p
            .text
            .lines()
            .find(|l| l.contains("file-write*") && l.contains("require-all"))
            .expect("a read-write rule with carve-outs");
        assert_eq!(rw.matches("require-not").count(), 2, "{rw}");
        let ro = p
            .text
            .lines()
            .find(|l| l.starts_with("(allow file-read* file-map-executable"))
            .expect("a read-only rule");
        assert!(!ro.contains("require-not"), "{ro}");
        // The hidden path gets no allow of its own, and a deny after every
        // allow.
        let secret = param_of(&p, "/w/secret");
        let mentions: Vec<&str> = p.text.lines().filter(|l| l.contains(&secret)).collect();
        assert_eq!(mentions.len(), 1, "{mentions:?}");
        assert!(mentions[0].contains(&format!("(require-not (subpath (param \"{secret}\")))")));
        let hidden = p
            .params
            .iter()
            .find(|(k, v)| k.starts_with("HIDDEN_") && v == "/w/secret")
            .map(|(k, _)| k.clone())
            .expect("a deny for the hidden path");
        let lines: Vec<&str> = p.text.lines().collect();
        let deny = lines
            .iter()
            .position(|l| l.starts_with("(deny file-read*") && l.contains(&hidden))
            .unwrap();
        let last_allow = lines.iter().rposition(|l| l.starts_with("(allow")).unwrap();
        assert!(deny > last_allow, "{}", p.text);
    }

    #[test]
    fn folders_above_a_deeper_rule_cannot_be_moved() {
        let r = rules(&[
            ("/w", Access::ReadWrite),
            ("/w/a/b/secret", Access::Hidden),
            ("/w/c/ro.txt", Access::ReadOnly),
            ("/r", Access::ReadOnly),
            ("/r/deep", Access::Hidden),
        ]);
        let is_dir = |p: &Path| !p.to_string_lossy().ends_with(".txt");
        let locks = write_locks(&r, is_dir);
        let names: Vec<&str> = locks.iter().map(|p| p.to_str().unwrap()).collect();
        for dir in ["/w", "/w/a", "/w/a/b", "/w/c"] {
            assert!(names.contains(&dir), "{dir} in {names:?}");
        }
        // Not writable anyway, or not a folder.
        for path in ["/r", "/", "/w/c/ro.txt", "/w/a/b/secret"] {
            assert!(!names.contains(&path), "{path} in {names:?}");
        }
        let p = profile(&r, &locks, Network::Deny, Desktop::Private, &[]);
        let last = p.text.lines().last().unwrap();
        assert!(last.starts_with("(deny file-write* (literal"), "{last}");
    }

    #[test]
    fn a_hide_spares_only_the_deeper_rules_and_the_way_to_them() {
        let p = profile(
            &rules(&[
                ("/w", Access::ReadWrite),
                ("/w/h", Access::Hidden),
                ("/w/h/a/shown", Access::ReadOnly),
            ]),
            &[],
            Network::Deny,
            Desktop::Private,
            &[],
        );
        let deny = p
            .text
            .lines()
            .find(|l| l.starts_with("(deny file-read* file-write*"))
            .expect("a deny for the hidden path");
        let shown: Vec<&str> = p
            .params
            .iter()
            .filter(|(k, _)| k.starts_with("SHOWN_"))
            .map(|(_, v)| v.as_str())
            .collect();
        assert!(shown.contains(&"/w/h/a/shown"), "{shown:?}");
        assert!(shown.contains(&"/w/h/a"), "{shown:?}");
        assert!(shown.contains(&"/w/h"), "{shown:?}");
        assert!(!shown.contains(&"/w"), "{shown:?}");
        assert_eq!(deny.matches("require-not").count(), 3, "{deny}");
        assert!(
            p.text
                .lines()
                .any(|l| l.starts_with("(deny file-read-data file-read-xattr"))
        );
    }

    #[test]
    fn paths_are_parameters_not_profile_text() {
        let odd = "/w/\") (allow default) (\"";
        let p = profile(
            &rules(&[(odd, Access::ReadWrite)]),
            &[],
            Network::Deny,
            Desktop::Private,
            &[],
        );
        assert!(!p.text.contains("(allow default)"), "{}", p.text);
        assert!(p.params.iter().any(|(_, v)| v == odd));
    }

    #[test]
    fn only_the_folders_above_readable_paths_can_be_looked_up() {
        let p = profile(
            &rules(&[("/a/b/c", Access::ReadOnly), ("/x/y", Access::Hidden)]),
            &[],
            Network::Deny,
            Desktop::Private,
            &[],
        );
        let above: Vec<&str> = p
            .params
            .iter()
            .filter(|(k, _)| k.starts_with("ABOVE_"))
            .map(|(_, v)| v.as_str())
            .collect();
        assert_eq!(above, ["/a/b", "/a"]);
    }

    #[test]
    fn network_and_desktop_are_off_unless_allowed() {
        let off = profile(&[], &[], Network::Deny, Desktop::Private, &[]);
        assert!(!off.text.contains("network-outbound"));
        assert!(!off.text.contains("(allow mach-lookup)\n"));
        let on = profile(&[], &[], Network::Allow, Desktop::Shared, &[]);
        assert!(on.text.contains("(allow network-outbound (remote ip))"));
        assert!(on.text.contains("(allow mach-lookup)\n"));
    }
}
