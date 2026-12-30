// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The `roomwrap` command line. It takes bubblewrap's options, with native
//! paths, so a `bwrap` command line moves over with as few changes as
//! possible. The README lists what each bubblewrap option does here.

use std::path::Path;
use std::path::PathBuf;
use std::process::ExitCode;

use roomwrap::Access;
use roomwrap::Command;
use roomwrap::Desktop;
use roomwrap::Network;
use roomwrap::Policy;

/// Exit code for roomwrap's own failures, so callers can tell them apart
/// from the command's exit code.
const ROOMWRAP_FAILURE: u8 = 125;

#[cfg(not(target_os = "macos"))]
const INTRO: &str = "\
Run COMMAND in a fresh Windows app container. Like a new bwrap sandbox, it
starts with access to none of your files (Windows itself stays readable)
and uses only what the options below give it. TEMP and TMP point to the
container's own folder, deleted after the run, its windows go to a desktop
of its own, and everything the command starts is killed when it exits. No
administrator rights needed.";

#[cfg(target_os = "macos")]
const INTRO: &str = "\
Run COMMAND under a Seatbelt profile made for the run. Like a new bwrap
sandbox, it starts with access to none of your files (macOS' own folders
stay readable) and uses only what the options below give it. TMPDIR, TMP
and TEMP point to a folder of the run's own, deleted after the run. No
administrator rights needed.";

fn usage() -> String {
    format!("usage: roomwrap [OPTIONS...] [--] COMMAND [ARGS...]\n\n{INTRO}\n\n{OPTIONS}")
}

const OPTIONS: &str = "\
bubblewrap options (SRC and DEST must be the same path; there is no remapping):
  --bind SRC DEST          read and write SRC
  --bind-try SRC DEST      same, skipped if SRC does not exist
  --dev-bind[-try] SRC DEST   same as --bind
  --ro-bind SRC DEST       read SRC
  --ro-bind-try SRC DEST   same, skipped if SRC does not exist
  --remount-ro DEST        make a writable DEST read-only
  --tmpfs DEST             make DEST inaccessible (its contents are hidden)
  --unshare-net            no network access
  --share-net              network access (default; undoes --unshare-net)
  --unshare-all            no network access; the other namespaces are
                           covered by the app container or have no equivalent
  --chdir DIR              run COMMAND in DIR
  --setenv VAR VALUE       set an environment variable
  --unsetenv VAR           remove an environment variable
  --clearenv               start from an empty environment
  --die-with-parent        always on: COMMAND dies when roomwrap dies
  Other bubblewrap options are accepted with a warning or refused; see the
  README for each one.

roomwrap options:
  --hide PATH              same as --tmpfs PATH
  --share-desktop          use your desktop: COMMAND's windows show up, and it
                           can see your windows and use your clipboard (on
                           macOS: every system service)
  --profile NAME           Windows: app container and grants to use
                           (default: default)
  --revoke                 Windows: with the same path options and no
                           COMMAND, remove the ACL entries runs left on those
                           paths, then exit
  --allow-loopback         Windows: alone, as an administrator, once (an
                           installer does it): let runs with network reach
                           localhost. Nothing to do on macOS
  --disallow-loopback      Windows: alone, as an administrator: undo
                           --allow-loopback
  --realpath               Windows: let COMMAND resolve paths, which some
                           programs need to start. Needs --allow-realpath once
  --allow-realpath         Windows: alone, as an administrator, once (an
                           installer does it): let runs with --realpath
                           resolve paths. Nothing to do on macOS
  --disallow-realpath      Windows: alone, as an administrator: undo
                           --allow-realpath
  -h, --help               show this help
  --version                show the version

roomwrap exits with COMMAND's exit code, or 125 when it fails itself.";

#[derive(Debug, PartialEq, Eq)]
enum Action {
    Help,
    Version,
    Run(Policy, Command),
    /// With `--realpath`.
    RunWithRealpath(Policy, Command),
    Revoke(Policy),
    /// `true` for `--allow-loopback`, `false` for `--disallow-loopback`.
    Loopback(bool),
    /// `true` for `--allow-realpath`, `false` for `--disallow-realpath`.
    Realpath(bool),
}

/// What roomwrap does with a bubblewrap option it cannot honor.
enum Fallback {
    /// Accept it silently: the app container already gives the same effect.
    Covered,
    /// Accept it and warn on stderr: the effect is missing here.
    Warn(&'static str),
    /// Refuse to run: ignoring it could change what the command can touch.
    Refuse(&'static str),
}

/// bubblewrap options roomwrap does not implement, with the number of values
/// each takes.
fn fallback(flag: &str) -> Option<(usize, Fallback)> {
    use Fallback::*;
    Some(match flag {
        "--unshare-user" | "--unshare-user-try" | "--unshare-ipc" => (0, Covered),
        "--disable-userns" | "--assert-userns-disabled" | "--level-prefix" => (0, Covered),
        "--cap-drop" => (1, Covered),
        "--unshare-pid" => (
            0,
            Warn("no process namespace here; the command can still see other processes"),
        ),
        "--unshare-uts" => (0, Warn("no hostname namespace here")),
        "--unshare-cgroup" | "--unshare-cgroup-try" => (0, Warn("no cgroups here")),
        "--as-pid-1" => (0, Warn("no process namespace here")),
        "--proc" | "--dev" | "--mqueue" => (1, Warn("no such filesystem to mount here")),
        "--hostname" => (1, Warn("no hostname namespace here")),
        "--argv0" => (1, Warn("not supported yet; the command gets its own name")),
        "--exec-label" | "--file-label" => (1, Warn("no SELinux labels here")),
        "--perms" | "--size" => (1, Warn("only applies to files roomwrap would create")),
        "--cap-add" => (1, Refuse("the sandbox holds no privileges to add")),
        "--uid" | "--gid" => (1, Refuse("no user namespace to map IDs in here")),
        "--seccomp" | "--add-seccomp-fd" => (1, Refuse("no seccomp filter here")),
        "--dir" | "--chmod" | "--symlink" => (
            if flag == "--dir" { 1 } else { 2 },
            Refuse("without a private mount namespace this would change your real files"),
        ),
        "--file" | "--bind-data" | "--ro-bind-data" | "--bind-fd" | "--ro-bind-fd" => {
            (2, Refuse("roomwrap does not take file descriptors"))
        }
        "--args" | "--info-fd" | "--json-status-fd" | "--sync-fd" | "--block-fd"
        | "--userns-block-fd" | "--userns" | "--userns2" | "--pidns" => {
            (1, Refuse("roomwrap does not take file descriptors"))
        }
        "--overlay-src" | "--tmp-overlay" => (1, Refuse("no overlay mounts here")),
        "--ro-overlay" => (1, Refuse("no overlay mounts here")),
        "--overlay" => (2, Refuse("no overlay mounts here")),
        _ => return None,
    })
}

/// Lowercased, forward-slash spelling without a trailing slash.
fn lexical_key(path: &str) -> String {
    let mut key = path.replace('\\', "/");
    while key.len() > 1 && key.ends_with('/') && !key.ends_with(":/") {
        key.pop();
    }
    // Windows names are mostly case-insensitive; elsewhere a volume can be
    // case-sensitive, so spellings must match exactly, or name one file.
    if cfg!(windows) {
        key.to_lowercase()
    } else {
        key
    }
}

/// Whether two paths name the same file: the same volume and file number,
/// where there is one.
#[cfg(unix)]
fn same_file(a: &str, b: &str) -> bool {
    use std::os::unix::fs::MetadataExt;
    match (std::fs::metadata(a), std::fs::metadata(b)) {
        (Ok(a), Ok(b)) => a.dev() == b.dev() && a.ino() == b.ino(),
        _ => false,
    }
}

#[cfg(not(unix))]
fn same_file(a: &str, b: &str) -> bool {
    matches!(
        (dunce::canonicalize(a), dunce::canonicalize(b)),
        (Ok(a), Ok(b)) if a == b
    )
}

/// bubblewrap mounts SRC at DEST. Windows and macOS have no mount namespace here, so the
/// command sees each path where it really is: SRC and DEST must match.
fn same_path(flag: &str, src: &str, dest: &str) -> Result<(), String> {
    if lexical_key(src) == lexical_key(dest) {
        return Ok(());
    }
    if same_file(src, dest) {
        return Ok(());
    }
    Err(format!(
        "{flag} {src} {dest}: roomwrap can't put a path somewhere else, \
         so SRC and DEST must be the same path"
    ))
}

type Parsed = (Action, Vec<String>);

enum EnvChange {
    Clear,
    Set(String, String),
    Unset(String),
}

fn parse(args: Vec<String>) -> Result<Parsed, String> {
    let mut policy = Policy::new();
    let mut warnings: Vec<String> = Vec::new();
    let mut chdir: Option<PathBuf> = None;
    // Environment changes, kept in the order given, as bubblewrap applies them.
    let mut env_ops: Vec<EnvChange> = Vec::new();
    let mut revoke = false;
    let mut realpath = false;
    let first = args.first().cloned().unwrap_or_default();
    let mut iter = args.into_iter();
    let mut argv: Vec<String> = Vec::new();

    fn value(iter: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, String> {
        iter.next().ok_or_else(|| format!("{flag} needs a value"))
    }

    while let Some(arg) = iter.next() {
        let flag = arg.as_str();
        match flag {
            "--" => {
                argv.extend(iter.by_ref());
                break;
            }
            "-h" | "--help" => return Ok((Action::Help, warnings)),
            "--allow-loopback"
            | "--disallow-loopback"
            | "--allow-realpath"
            | "--disallow-realpath" => {
                if iter.next().is_some() || !argv.is_empty() || flag != first {
                    return Err(format!("{flag} takes no other options"));
                }
                let allow = flag.starts_with("--allow-");
                let action = if flag.ends_with("loopback") {
                    Action::Loopback(allow)
                } else {
                    Action::Realpath(allow)
                };
                return Ok((action, warnings));
            }
            "--version" => return Ok((Action::Version, warnings)),
            "--bind" | "--bind-try" | "--dev-bind" | "--dev-bind-try" | "--ro-bind"
            | "--ro-bind-try" => {
                let src = value(&mut iter, flag)?;
                let dest = value(&mut iter, flag)?;
                // Skip a missing source as bubblewrap does, but only when it
                // is surely missing: a source that can't be checked is kept,
                // so a read-only rule inside a writable one is never dropped.
                if flag.ends_with("-try") && matches!(Path::new(&src).try_exists(), Ok(false)) {
                    continue;
                }
                same_path(flag, &src, &dest)?;
                let access = if flag.starts_with("--ro-") {
                    Access::ReadOnly
                } else {
                    Access::ReadWrite
                };
                policy = policy.rule(src, access);
            }
            "--remount-ro" => policy = policy.remount_ro(value(&mut iter, flag)?),
            "--tmpfs" | "--hide" => policy = policy.hide(value(&mut iter, flag)?),
            "--unshare-net" | "--unshare-all" => policy = policy.network(Network::Deny),
            "--share-net" => policy = policy.network(Network::Allow),
            "--share-desktop" => policy = policy.desktop(Desktop::Shared),
            "--realpath" => realpath = true,
            "--new-session" => policy = policy.new_session(true),
            "--chdir" => chdir = Some(PathBuf::from(value(&mut iter, flag)?)),
            "--setenv" => {
                let key = value(&mut iter, flag)?;
                let val = value(&mut iter, flag)?;
                env_ops.push(EnvChange::Set(key, val));
            }
            "--unsetenv" => env_ops.push(EnvChange::Unset(value(&mut iter, flag)?)),
            "--clearenv" => env_ops.push(EnvChange::Clear),
            "--die-with-parent" => {}
            "--profile" => policy = policy.profile(value(&mut iter, flag)?),
            "--revoke" => revoke = true,
            _ if flag.starts_with("--") => {
                let Some((values, how)) = fallback(flag) else {
                    return Err(format!("unknown option {flag}"));
                };
                for _ in 0..values {
                    value(&mut iter, flag)?;
                }
                match how {
                    Fallback::Covered => {}
                    Fallback::Warn(why) => warnings.push(format!("{flag} ignored: {why}")),
                    Fallback::Refuse(why) => {
                        return Err(format!("{flag} is not supported: {why}"));
                    }
                }
            }
            _ => {
                argv.push(arg);
                argv.extend(iter.by_ref());
                break;
            }
        }
    }

    if revoke {
        if !argv.is_empty() {
            return Err("--revoke takes no command".to_string());
        }
        return Ok((Action::Revoke(policy), warnings));
    }
    let mut parts = argv.into_iter();
    let Some(program) = parts.next() else {
        return Err("no command given".to_string());
    };
    let mut command = Command::new(program).args(parts);
    if let Some(dir) = chdir {
        command = command.current_dir(dir);
    }
    for change in env_ops {
        command = match change {
            EnvChange::Clear => command.env_clear(),
            EnvChange::Set(key, val) => command.env(key, val),
            EnvChange::Unset(key) => command.env_remove(key),
        };
    }
    let run = if realpath {
        Action::RunWithRealpath
    } else {
        Action::Run
    };
    Ok((run(policy, command), warnings))
}

/// The exit code for `result`, with its error on stderr.
fn finish(result: Result<(), roomwrap::Error>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("roomwrap: {e}");
            ExitCode::from(ROOMWRAP_FAILURE)
        }
    }
}

/// Ends roomwrap the way the command ended.
fn ran(result: Result<roomwrap::ExitCode, roomwrap::Error>) -> ExitCode {
    match result {
        // Windows exit codes are 32-bit; std::process::exit keeps them whole.
        Ok(code) => std::process::exit(code as i32),
        Err(e) => finish(Err(e)),
    }
}

fn main() -> ExitCode {
    // A caller that ignores SIGCHLD passes that on; roomwrap waits for the
    // command itself, so it takes the default back.
    #[cfg(target_os = "macos")]
    // SAFETY: setting a standard action before any thread starts.
    unsafe {
        libc::signal(libc::SIGCHLD, libc::SIG_DFL);
    }
    let action = match parse(std::env::args().skip(1).collect()) {
        Ok((action, warnings)) => {
            for warning in warnings {
                eprintln!("roomwrap: warning: {warning}");
            }
            action
        }
        Err(message) => {
            eprintln!("roomwrap: {message}\n\n{}", usage());
            return ExitCode::from(ROOMWRAP_FAILURE);
        }
    };
    match action {
        Action::Help => {
            println!("{}", usage());
            ExitCode::SUCCESS
        }
        Action::Version => {
            println!("roomwrap {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Action::Revoke(policy) => finish(roomwrap::revoke(&policy)),
        Action::Loopback(true) => finish(roomwrap::allow_loopback()),
        Action::Loopback(false) => finish(roomwrap::disallow_loopback()),
        Action::Realpath(true) => finish(roomwrap::allow_realpath()),
        Action::Realpath(false) => finish(roomwrap::disallow_realpath()),
        Action::Run(policy, command) => ran(roomwrap::run(&policy, &command)),
        Action::RunWithRealpath(policy, command) => {
            ran(roomwrap::run_with_realpath(&policy, &command))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    fn action(list: &[&str]) -> Action {
        parse(args(list)).unwrap().0
    }

    #[test]
    fn source_and_destination_compare_by_case_only_on_windows() {
        let parsed = parse(args(&["--bind", "/no/Such", "/no/such", "true"]));
        assert_eq!(parsed.is_ok(), cfg!(windows));
    }

    #[test]
    fn parses_bwrap_rules_and_command() {
        let parsed = action(&[
            "--bind",
            r"C:\repo",
            r"C:\repo\",
            "--ro-bind",
            r"C:\repo\.git",
            "C:/repo/.git",
            "--tmpfs",
            r"C:\repo\.env",
            "--unshare-net",
            "--setenv",
            "A",
            "b",
            "--unsetenv",
            "SECRET",
            "--chdir",
            r"C:\repo",
            "--die-with-parent",
            "--profile",
            "roomia",
            "cmd",
            "/c",
            "echo",
            "hi",
        ]);
        let expected_policy = Policy::new()
            .bind(r"C:\repo")
            .ro_bind(r"C:\repo\.git")
            .hide(r"C:\repo\.env")
            .network(Network::Deny)
            .profile("roomia");
        let expected_command = Command::new("cmd")
            .args(["/c", "echo", "hi"])
            .current_dir(r"C:\repo")
            .env("A", "b")
            .env_remove("SECRET");
        assert_eq!(parsed, Action::Run(expected_policy, expected_command));
    }

    #[test]
    fn refuses_to_remap_paths() {
        let err = parse(args(&["--bind", r"C:\a", r"C:\b", "cmd"])).unwrap_err();
        assert!(err.contains("SRC and DEST must be the same path"), "{err}");
    }

    #[test]
    fn try_variants_skip_missing_sources() {
        let missing = r"Z:\roomwrap-does-not-exist\x";
        assert_eq!(
            action(&["--ro-bind-try", missing, missing, "c"]),
            Action::Run(Policy::new(), Command::new("c"))
        );
        assert_eq!(
            action(&["--ro-bind", missing, missing, "c"]),
            Action::Run(Policy::new().ro_bind(missing), Command::new("c"))
        );
    }

    #[test]
    fn environment_changes_keep_their_order() {
        assert_eq!(
            action(&["--setenv", "A", "1", "--unsetenv", "A", "c"]),
            Action::Run(
                Policy::new(),
                Command::new("c").env("A", "1").env_remove("A")
            )
        );
        assert_eq!(
            action(&[
                "--setenv",
                "A",
                "1",
                "--clearenv",
                "--setenv",
                "B",
                "2",
                "c"
            ]),
            Action::Run(
                Policy::new(),
                Command::new("c").env("A", "1").env_clear().env("B", "2")
            )
        );
    }

    #[test]
    fn realpath_is_asked_for() {
        assert_eq!(
            action(&["--realpath", "c"]),
            Action::RunWithRealpath(Policy::new(), Command::new("c"))
        );
    }

    #[test]
    fn share_desktop_opts_out_of_the_private_desktop() {
        assert_eq!(
            action(&["--share-desktop", "c"]),
            Action::Run(Policy::new().desktop(Desktop::Shared), Command::new("c"))
        );
    }

    #[test]
    fn share_net_undoes_unshare_all() {
        assert_eq!(
            action(&["--unshare-all", "--share-net", "c"]),
            Action::Run(Policy::new().network(Network::Allow), Command::new("c"))
        );
    }

    #[test]
    fn unsupported_bwrap_options_warn_or_refuse() {
        let (parsed, warnings) = parse(args(&[
            "--unshare-user",
            "--unshare-pid",
            "--proc",
            "/proc",
            "--cap-drop",
            "ALL",
            "c",
        ]))
        .unwrap();
        assert_eq!(parsed, Action::Run(Policy::new(), Command::new("c")));
        assert_eq!(warnings.len(), 2, "{warnings:?}");
        assert!(warnings[0].starts_with("--unshare-pid ignored"));
        assert!(warnings[1].starts_with("--proc ignored"));

        let err = parse(args(&["--symlink", "a", "b", "c"])).unwrap_err();
        assert!(err.starts_with("--symlink is not supported"), "{err}");
        let err = parse(args(&["--seccomp", "3", "c"])).unwrap_err();
        assert!(err.starts_with("--seccomp is not supported"), "{err}");
    }

    #[test]
    fn double_dash_ends_options() {
        assert_eq!(
            action(&["--", "--bind", "x"]),
            Action::Run(Policy::new(), Command::new("--bind").arg("x"))
        );
    }

    #[test]
    fn options_after_the_command_belong_to_it() {
        assert_eq!(
            action(&["git", "--bind"]),
            Action::Run(Policy::new(), Command::new("git").arg("--bind"))
        );
    }

    #[test]
    fn reports_usage_errors() {
        assert_eq!(parse(args(&[])).unwrap_err(), "no command given");
        assert_eq!(
            parse(args(&["--bind", "x"])).unwrap_err(),
            "--bind needs a value"
        );
        assert_eq!(
            parse(args(&["--bogus", "x"])).unwrap_err(),
            "unknown option --bogus"
        );
        assert_eq!(
            parse(args(&["--revoke", "cmd"])).unwrap_err(),
            "--revoke takes no command"
        );
    }

    #[test]
    fn setup_flags_stand_alone() {
        assert_eq!(action(&["--allow-loopback"]), Action::Loopback(true));
        assert_eq!(action(&["--disallow-loopback"]), Action::Loopback(false));
        assert_eq!(action(&["--allow-realpath"]), Action::Realpath(true));
        assert_eq!(action(&["--disallow-realpath"]), Action::Realpath(false));
        assert_eq!(
            parse(args(&["--allow-loopback", "cmd"])).unwrap_err(),
            "--allow-loopback takes no other options"
        );
        assert_eq!(
            parse(args(&["--unshare-net", "--disallow-loopback"])).unwrap_err(),
            "--disallow-loopback takes no other options"
        );
        for rest in ["cmd", "--allow-loopback", "--realpath"] {
            assert_eq!(
                parse(args(&["--allow-realpath", rest])).unwrap_err(),
                "--allow-realpath takes no other options"
            );
            assert_eq!(
                parse(args(&[rest, "--disallow-realpath"])).is_err(),
                rest != "cmd"
            );
        }
    }

    #[test]
    fn revoke_takes_the_same_rules() {
        assert_eq!(
            action(&["--revoke", "--bind", "x", "x"]),
            Action::Revoke(Policy::new().bind("x"))
        );
    }

    #[test]
    fn run_is_unsupported_off_windows_and_macos() {
        if cfg!(any(windows, target_os = "macos")) {
            return;
        }
        let (policy, command) = (Policy::new(), Command::new("true"));
        for err in [
            roomwrap::run(&policy, &command).unwrap_err(),
            roomwrap::run_with_realpath(&policy, &command).unwrap_err(),
            roomwrap::allow_realpath().unwrap_err(),
            roomwrap::disallow_realpath().unwrap_err(),
        ] {
            assert!(matches!(err, roomwrap::Error::Unsupported(_)));
        }
    }
}
