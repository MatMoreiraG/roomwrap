// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use std::path::PathBuf;
use std::process::ExitCode;

use roomwrap::Command;
use roomwrap::Network;
use roomwrap::Policy;

/// Exit code for roomwrap's own failures, so callers can tell them apart
/// from the command's exit code.
const ROOMWRAP_FAILURE: u8 = 125;

const USAGE: &str = "\
usage: roomwrap [OPTIONS] [--] COMMAND [ARGS...]

Run COMMAND confined: it can read what you can read, but it can only write
inside the --rw paths, and everything it starts is killed when it exits.

Options:
  --rw PATH            allow writes under PATH (repeatable)
  --ro PATH            keep PATH read-only even inside a --rw path (repeatable)
  --chdir DIR          run COMMAND in DIR (default: the current directory)
  --setenv VAR VALUE   set an environment variable
  --unsetenv VAR       remove an environment variable
  --clearenv           start from an empty environment
  --profile NAME       keep this caller's grants apart from others (default: default)
  --no-private-tmp     keep TEMP/TMP as they are instead of a private temp dir
  --die-with-parent    accepted for bwrap compatibility; always on
  --share-net          leave network access on (default)
  --unshare-net        cut network access (not supported yet: fails)
  --hide PATH          make PATH unreadable (not supported yet: fails)
  --revoke             remove the ACL entries runs with these --rw/--ro paths
                       left behind, then exit (no COMMAND)
  -h, --help           show this help
  -V, --version        show the version

roomwrap exits with COMMAND's exit code, or 125 when it fails itself.";

#[derive(Debug, PartialEq, Eq)]
enum Action {
    Help,
    Version,
    Run(Policy, Command),
    Revoke(Policy),
}

fn parse(args: Vec<String>) -> Result<Action, String> {
    let mut policy = Policy::new();
    let mut chdir: Option<PathBuf> = None;
    let mut clear_env = false;
    let mut set_env: Vec<(String, String)> = Vec::new();
    let mut unset_env: Vec<String> = Vec::new();
    let mut revoke = false;
    let mut iter = args.into_iter();
    let mut argv: Vec<String> = Vec::new();

    fn value(iter: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, String> {
        iter.next().ok_or_else(|| format!("{flag} needs a value"))
    }

    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--" => {
                argv.extend(iter.by_ref());
                break;
            }
            "-h" | "--help" => return Ok(Action::Help),
            "-V" | "--version" => return Ok(Action::Version),
            "--rw" => policy = policy.writable(value(&mut iter, "--rw")?),
            "--ro" => policy = policy.read_only(value(&mut iter, "--ro")?),
            "--hide" => policy = policy.hidden(value(&mut iter, "--hide")?),
            "--chdir" => chdir = Some(PathBuf::from(value(&mut iter, "--chdir")?)),
            "--setenv" => {
                let key = value(&mut iter, "--setenv")?;
                let val = value(&mut iter, "--setenv")?;
                set_env.push((key, val));
            }
            "--unsetenv" => unset_env.push(value(&mut iter, "--unsetenv")?),
            "--clearenv" => clear_env = true,
            "--profile" => policy = policy.profile(value(&mut iter, "--profile")?),
            "--no-private-tmp" => policy = policy.private_tmp(false),
            "--die-with-parent" => {}
            "--share-net" => policy = policy.network(Network::Allow),
            "--unshare-net" => policy = policy.network(Network::Deny),
            "--revoke" => revoke = true,
            flag if flag.starts_with("--") => return Err(format!("unknown option {flag}")),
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
        return Ok(Action::Revoke(policy));
    }
    let mut parts = argv.into_iter();
    let Some(program) = parts.next() else {
        return Err("no command given".to_string());
    };
    let mut command = Command::new(program).args(parts);
    if let Some(dir) = chdir {
        command = command.current_dir(dir);
    }
    if clear_env {
        command = command.env_clear();
    }
    for key in unset_env {
        command = command.env_remove(key);
    }
    for (key, val) in set_env {
        command = command.env(key, val);
    }
    Ok(Action::Run(policy, command))
}

fn main() -> ExitCode {
    let action = match parse(std::env::args().skip(1).collect()) {
        Ok(action) => action,
        Err(message) => {
            eprintln!("roomwrap: {message}\n\n{USAGE}");
            return ExitCode::from(ROOMWRAP_FAILURE);
        }
    };
    match action {
        Action::Help => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        Action::Version => {
            println!("roomwrap {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Action::Revoke(policy) => match roomwrap::revoke(&policy) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("roomwrap: {e}");
                ExitCode::from(ROOMWRAP_FAILURE)
            }
        },
        Action::Run(policy, command) => match roomwrap::run(&policy, &command) {
            // Windows exit codes are 32-bit; std::process::exit keeps them whole.
            Ok(code) => std::process::exit(code as i32),
            Err(e) => {
                eprintln!("roomwrap: {e}");
                ExitCode::from(ROOMWRAP_FAILURE)
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn parses_bwrap_style_rules_and_command() {
        let action = parse(args(&[
            "--rw",
            r"C:\repo",
            "--ro",
            r"C:\repo\.git",
            "--setenv",
            "A",
            "b",
            "--unsetenv",
            "SECRET",
            "--chdir",
            r"C:\repo",
            "--profile",
            "roomia",
            "cmd",
            "/c",
            "echo",
            "hi",
        ]))
        .unwrap();
        let expected_policy = Policy::new()
            .writable(r"C:\repo")
            .read_only(r"C:\repo\.git")
            .profile("roomia");
        let expected_command = Command::new("cmd")
            .args(["/c", "echo", "hi"])
            .current_dir(r"C:\repo")
            .env_remove("SECRET")
            .env("A", "b");
        assert_eq!(action, Action::Run(expected_policy, expected_command));
    }

    #[test]
    fn double_dash_ends_options() {
        let action = parse(args(&["--", "--rw", "x"])).unwrap();
        assert_eq!(
            action,
            Action::Run(Policy::new(), Command::new("--rw").arg("x"))
        );
    }

    #[test]
    fn options_after_the_command_belong_to_it() {
        let action = parse(args(&["git", "--rw"])).unwrap();
        assert_eq!(
            action,
            Action::Run(Policy::new(), Command::new("git").arg("--rw"))
        );
    }

    #[test]
    fn reports_usage_errors() {
        assert_eq!(parse(args(&[])).unwrap_err(), "no command given");
        assert_eq!(parse(args(&["--rw"])).unwrap_err(), "--rw needs a value");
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
    fn revoke_and_unsupported_flags_parse() {
        assert_eq!(
            parse(args(&["--revoke", "--rw", "x"])).unwrap(),
            Action::Revoke(Policy::new().writable("x"))
        );
        assert_eq!(
            parse(args(&[
                "--unshare-net",
                "--hide",
                "s",
                "--no-private-tmp",
                "c"
            ]))
            .unwrap(),
            Action::Run(
                Policy::new()
                    .network(Network::Deny)
                    .hidden("s")
                    .private_tmp(false),
                Command::new("c")
            )
        );
    }

    #[test]
    fn run_is_unsupported_off_windows() {
        if cfg!(windows) {
            return;
        }
        let err = roomwrap::run(&Policy::new(), &Command::new("true")).unwrap_err();
        assert!(matches!(err, roomwrap::Error::Unsupported(_)));
    }
}
