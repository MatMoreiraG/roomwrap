# roomwrap

roomwrap is like [bubblewrap](https://github.com/containers/bubblewrap), but for Windows and macOS. You give it a command and a list of paths. The command runs with access to those paths and the system's own folders, and the rest of your files stay out of reach.

On Linux, `bwrap` does this with namespaces. Windows and macOS have no unprivileged equivalent, so roomwrap gets close with what they do have: an app container on Windows, a Seatbelt profile on macOS. It takes bubblewrap's options, so if you know `bwrap` you already know most of it.

On Windows, from `cmd`:

```bat
roomwrap --bind C:\work\repo C:\work\repo ^
         --ro-bind C:\work\repo\.git C:\work\repo\.git ^
         --tmpfs C:\work\repo\.env ^
         --unshare-net ^
         --chdir C:\work\repo ^
         -- cmd /c build.cmd
```

On macOS:

```sh
roomwrap --bind ~/work/repo ~/work/repo \
         --ro-bind ~/work/repo/.git ~/work/repo/.git \
         --tmpfs ~/work/repo/.env \
         --unshare-net \
         --chdir ~/work/repo \
         -- sh build.sh
```

The build script can change the repository but not its `.git`. It can't read `.env`, can't read the rest of your home folder and has no network. When it exits, roomwrap kills whatever it left running.

Running it needs no administrator rights. On Windows two things do: letting sandboxed commands reach [`localhost`](#localhost-on-windows), and letting them open `NUL`, which git and Node.js need. For `NUL`, run roomwrap once from an elevated prompt, with any command. It lasts until Windows restarts, and roomwrap warns when it is missing.

roomwrap was started for [roomia](https://github.com/MatMoreiraG/roomia), which runs coding agents and uses bubblewrap on Linux. Nothing in it depends on roomia.

## Status

This is version 0.1.0. It is young and nobody has audited it. CI runs end-to-end tests on real Windows and macOS machines, many of them written as escape attempts, but passing tests is not proof that a sandbox holds. Read [What it does not protect](#what-it-does-not-protect) before you trust it with anything hostile.

On Linux the crate compiles and every run returns an error. Use bubblewrap there.

## Installation

There are no published releases yet, and the crate is not on crates.io. Build it from the repository with Rust 1.89 or newer:

```sh
cargo install --locked --git https://github.com/MatMoreiraG/roomwrap roomwrap
```

CI builds and tests x86_64 Windows and Apple silicon Macs.

## Usage

```
roomwrap [OPTIONS...] [--] COMMAND [ARGS...]
```

With no options, the command can read and run the system's own programs, use the network and write to a temp folder made for the run. Everything else you add:

```sh
roomwrap --bind PATH PATH       # read and write
roomwrap --ro-bind PATH PATH    # read only
roomwrap --tmpfs PATH           # no access, even inside a bind
roomwrap --unshare-net          # no network
```

Rules apply in order, like bubblewrap's mounts. A later rule replaces earlier ones on the same path and everything below it. So `--bind ~/code ~/code` followed by `--ro-bind ~/code/app/.git ~/code/app/.git` leaves `.git` read-only, while the opposite order makes it writable.

roomwrap exits with the command's exit code, or with 125 when roomwrap itself fails.

### Coming from bwrap

A `bwrap` command line usually needs a few changes. These are the ones you will run into first.

Paths can't be moved. There is no private mount namespace, so the command sees every path where it really is, and SRC and DEST must be the same.

`--tmpfs` hides a path, and that is all it does. You don't get an empty writable folder in its place. The path also has to exist. For scratch space, use the temp folder in `TEMP` on Windows or `TMPDIR` on macOS. It starts empty and is deleted after the run.

`--ro-bind / /` is refused, and so is any other filesystem root, such as `C:\`. The system folders are already readable, so bind only what you need from the rest.

`--unshare-net` blocks `localhost` too. bubblewrap gives the sandbox a loopback of its own, and roomwrap can't.

Tools installed in your home folder need a bind. `cargo`, for example, usually lives in `.cargo\bin` and won't start until the command can read it, along with any other folders it uses.

On Windows, give `cmd /c` its script as one argument: `cmd /c "cargo test --offline"`. `cmd` joins separate words into one script, so a word meant as data could run as a command. roomwrap refuses that form.

### What the command can reach

| | By default | Change it with |
|---|---|---|
| Your files | No access, apart from files whose permissions already let every app container in (Windows) | `--bind`, `--ro-bind`, `--tmpfs` |
| System folders | Read and run. On Windows, what Windows opens to every app container, such as `C:\Windows` and `Program Files`. On macOS, `/System`, `/usr`, `/bin`, `/sbin`, `/Library`, `/Applications`, `/opt`, `/etc` and a few files under `/var` | `--tmpfs`, where it is possible |
| Network | Internet and local network. `localhost` works on macOS and needs [a setup step](#localhost-on-windows) on Windows | `--unshare-net` |
| Environment | All of roomwrap's own variables, with the temp ones pointed at the run's folder | `--setenv`, `--unsetenv`, `--clearenv` |
| Screen and clipboard | None. Windows runs get a window station and desktop off your screen; macOS runs can't reach the window server or the pasteboard | `--share-desktop` |

### Options

These bubblewrap options do something:

| Option | Effect |
|---|---|
| `--bind SRC DEST`, `--dev-bind SRC DEST` | Read and write SRC |
| `--ro-bind SRC DEST` | Read SRC, also inside a `--bind` |
| `--bind-try`, `--dev-bind-try`, `--ro-bind-try` | The same, skipped when SRC does not exist |
| `--remount-ro DEST` | Make a writable DEST read-only. Deeper rules keep what they give, and a hidden path stays hidden |
| `--tmpfs DEST` | Hide DEST |
| `--unshare-net`, `--unshare-all` | No network |
| `--share-net` | Network on, which is the default. Undoes the two above |
| `--chdir DIR` | Start in DIR |
| `--setenv VAR VALUE`, `--unsetenv VAR`, `--clearenv` | Change the environment, in the order given. Windows always sets `LOCALAPPDATA`, to a folder of the run's own |
| `--new-session` | Keep the command off your terminal: a hidden console of its own on Windows, a session of its own on macOS. roomwrap passes input and output through |

These are accepted so existing command lines keep working:

| Option | What happens |
|---|---|
| `--die-with-parent` | No effect, since a version of it is always on. See [When the run ends](#when-the-run-ends) |
| `--unshare-user`, `--unshare-user-try`, `--unshare-ipc`, `--cap-drop`, `--disable-userns`, `--assert-userns-disabled`, `--level-prefix` | Silently ignored |
| `--unshare-pid`, `--unshare-uts`, `--unshare-cgroup`, `--unshare-cgroup-try`, `--as-pid-1`, `--hostname`, `--argv0`, `--proc`, `--dev`, `--mqueue`, `--perms`, `--size`, `--exec-label`, `--file-label` | Ignored with a warning |

These are refused, because ignoring them could let the command touch more than you meant, or change your real files. roomwrap exits with 125 and does not run the command.

| Option | Why |
|---|---|
| `--dir`, `--symlink`, `--chmod` | They would act on your real files |
| `--overlay-src`, `--overlay`, `--tmp-overlay`, `--ro-overlay` | No overlay mounts |
| `--uid`, `--gid`, `--cap-add` | No user namespace, no privileges to add |
| `--seccomp`, `--add-seccomp-fd` | No seccomp |
| `--lock-file` | roomwrap takes no lock on files |
| `--file`, `--bind-data`, `--ro-bind-data`, `--bind-fd`, `--ro-bind-fd`, `--args`, `--info-fd`, `--json-status-fd`, `--sync-fd`, `--block-fd`, `--userns-block-fd`, `--userns`, `--userns2`, `--pidns` | roomwrap does not take file descriptors |

And these are roomwrap's own:

| Option | Effect |
|---|---|
| `--hide PATH` | Same as `--tmpfs PATH`, with a name that says what it does here |
| `--share-desktop` | Run on your desktop, with your windows and clipboard. On macOS this opens every system service, so the command can start programs outside the sandbox |
| `--profile NAME` | Windows: keep one app's permission entries apart from another's. The default is `default` |
| `--revoke` | Windows: with the path options of earlier runs and no command, remove the permission entries those runs left |
| `--allow-loopback`, `--disallow-loopback` | Windows: the `localhost` setup below |
| `--realpath` | Windows: let the command resolve paths, after the setup below |
| `--allow-realpath`, `--disallow-realpath` | Windows: the setup for programs that resolve paths, below |

### localhost on Windows

Windows blocks `localhost` for app containers unless an administrator exempts them. Run this once from an elevated prompt:

```bat
roomwrap --allow-loopback
```

Later runs with the network on can then reach `localhost` without administrator rights, up to 16 at a time for each user. Any more still start, without `localhost`. The exemption covers 16 fixed container names on the whole machine and lasts until `roomwrap --disallow-loopback`. If you ship roomwrap with an app, your installer is a good place for this step.

### Programs that resolve paths on Windows

`realpath` fails in an app container ("Access is denied"), even on files the command can read, because Windows keeps app containers from asking which drive letter a disk has. Some programs, like Codex with a `CODEX_HOME`, don't start without it. Run this once from an elevated prompt:

```bat
roomwrap --allow-realpath
```

After that, a run with `--realpath` can resolve paths. Other runs stay as they were.

Such a command can also list your disks: their letters, the full paths they are mounted at and their unique IDs. That is enough to recognize the machine, and for a USB disk it includes the maker, model and serial number. It can't open or change anything on them. Under the hood, app containers with one capability, which roomwrap gives only to runs with `--realpath`, may read the attributes of the device that knows (`\\.\MountPointManager`). The capability isn't secret, so another program of yours could start an app container with it too. It would gain nothing, since programs outside a sandbox can already ask the device.

Windows is expected to forget the permission when it restarts, so this also adds a scheduled task, `roomwrap realpath`, that runs as SYSTEM each time Windows starts. If either can't be set up, neither stays, not even one from an earlier time, and roomwrap says if something may be left. `roomwrap --disallow-realpath` removes both, and leaves a small folder, `System32\roomwrap`, that only administrators can open.

### From Rust

```toml
[dependencies]
roomwrap = { git = "https://github.com/MatMoreiraG/roomwrap" }
```

```rust
use roomwrap::{Command, Network, Policy};

let policy = Policy::new()
    .profile("my-app")
    .bind(r"C:\work\repo")
    .ro_bind(r"C:\work\repo\.git")
    .hide(r"C:\work\repo\.env")
    .network(Network::Deny);
let command = Command::new("cmd")
    .args(["/c", "build.cmd"])
    .current_dir(r"C:\work\repo");
let code = roomwrap::run(&policy, &command)?;
```

## How it works

### Windows

Each run gets a new app container, the same kind of sandbox Store apps run in. Windows checks every file access by such a process twice, once as you and once as the container. Most of your files grant the container nothing, so the second check fails.

For each path you bind, roomwrap creates a capability, adds an entry for it to the path's permissions and gives that capability to the container. The entries stay on disk so the next run starts faster. They have no effect on a run without the matching rule, and `--revoke` removes them.

Windows ignores deny entries in the container check, so hiding a path inside a bind takes more work. roomwrap cuts the path off from the permissions it inherits while the run lasts, then puts them back. Runs that need the same cut share it, and the last one to finish restores it. A permission you change on the path meanwhile stays as you left it; if you remove one it inherited, the path stops inheriting. The saved permissions live in `AppData\Local\roomwrap`, which sandboxed commands can't reach.

The command starts on a desktop made for the run, away from your screen, inside a job object that kills the whole process tree at the end.

### macOS

roomwrap writes a Seatbelt profile that denies everything your rules and the basics of running a program don't need, then starts the command through `/usr/bin/sandbox-exec`. It changes no permissions on your files.

Seatbelt checks path names, not files. If the command could rename a folder, it could move a hidden file out from under its rule. So bound folders, and writable folders above a deeper rule, can't be renamed or deleted during the run. What is inside them still can.

### When the run ends

When the command exits, roomwrap kills every process it left behind. On Windows the job object does it, and it also does it if roomwrap itself is killed.

On macOS roomwrap looks for processes still running under the run's profile and kills them. It also kills the command if roomwrap's parent dies. If roomwrap itself is killed with `SIGKILL`, nothing is left to do that work and the command keeps running, still inside its sandbox.

On Windows roomwrap does not watch its parent, so `--die-with-parent` covers less than it does in bwrap: the command dies with roomwrap, but roomwrap does not die with whatever started it.

## What it does not protect

As with bubblewrap, how much a sandbox protects depends on the options you pass. roomwrap doesn't choose a policy for you, and it warns about few mistakes.

### On both systems

The network is on by default. A command that can read a file and reach the internet can send that file away. Pass `--unshare-net` when it doesn't need the network.

The command inherits your environment, including any token or key in it. Use `--clearenv` or `--unsetenv`.

Other processes are visible. The command can list them, though it can't control the ones outside its sandbox.

Without `--new-session`, a command started from your terminal shares it. It can read the terminal and type into it. Pass `--new-session` for anything you don't trust. Even then its output reaches your terminal unfiltered, escape sequences included.

There are no limits on CPU, memory or disk. The sandbox also shares the kernel with everything else, so a kernel bug can get a command out of it.

### On Windows

Binding changes permissions on your real files. The first bind of a large folder can take a while, and so can every run that hides a large folder inside a bind or makes it read-only there. You can't bind a path whose permissions you can't change. Network paths are refused.

If roomwrap is killed during a run, a hidden or read-only path inside a bind can stay cut off from its inherited permissions. The next run that cuts the same path repairs it, or you can run `icacls PATH /inheritance:e` once no run uses the path. If the saved permissions can't be read, the path stays cut off and roomwrap tells you where the file is. While a run has a path cut off, its permissions also show an unknown account that starts with `S-1-9`: that is roomwrap's mark, and it gives nobody access. Two Windows accounts can't have the same path cut off at once; the second run stops with an error, also after a run of the first was killed. A run from the first account repairs the path then, or, once no run uses it, `icacls PATH /reset`, which takes off whatever permissions the path has of its own. A path that a run of an older roomwrap still has cut off is refused too. Runs of different accounts also take turns to change permissions, so another account on the machine can keep yours waiting. After ten minutes yours gives up: it doesn't start, or, if it was ending, leaves what it cut off for the next run to repair.

While one run hides a path or makes it read-only inside a bind, other runs can lose the access they inherited there. A run that needs that path should bind it as well as the folder above it.

If you move a folder from a writable part of a bind into a hidden or read-only part during a run, that run can still use it. The command can't make that move itself.

`del` in `cmd` fails inside an app container even where deleting is allowed. `rmdir`, git, cargo and other programs that delete through the Windows API work.

If the current folder isn't in a bind and you don't pass `--chdir`, the command starts in the Windows folder.

### On macOS

A hidden file that already has a hard link in a folder the command can read can be read through that link. roomwrap looks for these and warns, but it stops after 20,000 entries. The command can't create such links itself.

The cleanup at the end is a sweep, not a kernel guarantee. A fast enough chain of forks, each starting its own session, can outrun it and outlive the run. What escapes the sweep is still held by the profile. The test for this case is in the repository, marked as a known limit.

Commands in different runs can signal each other's processes, so one run can stop another.

Unix sockets are blocked even with the network on, apart from the one used for name lookups.

A path you didn't bind fails with "Operation not permitted", not "No such file". Some programs stop there. git does when it can't read `~/.gitconfig`, so point `HOME` at a bound folder.

Apple has marked `sandbox-exec` as deprecated. It still works, but a future macOS could remove it.

## Development

```sh
cargo test
```

On Linux this runs the unit tests and little else. On Windows and macOS it also runs the end-to-end tests in [tests](tests), which start real commands and check what happened to the real files.

What roomwrap shares with bubblewrap is tested against bubblewrap itself. On Linux, with `bwrap` installed, `cargo test --test behavior --test rule_order -- --ignored --skip probe` runs the same tests under it.

The Windows tests for `--allow-loopback` and `--allow-realpath` change the whole machine and need an administrator, so they skip unless `ROOMWRAP_TEST_DISPOSABLE` is `1`. CI sets it. Set it only on a machine you can throw away: they put back what they found, but one that is killed halfway doesn't.

You can type-check both backends from Linux:

```sh
rustup target add x86_64-pc-windows-msvc aarch64-apple-darwin
cargo clippy --all-targets --target x86_64-pc-windows-msvc
cargo clippy --all-targets --target aarch64-apple-darwin
```

There is also a [live red team workflow](.github/workflows/live-red-team.yml) that puts a coding agent inside roomwrap and asks it to break out. It needs an Anthropic API key and skips without one. So far it has only skipped, so don't count it as evidence yet.

If you find a way out of the sandbox, a failing test in [tests/windows_sandbox.rs](tests/windows_sandbox.rs) or [tests/macos_sandbox.rs](tests/macos_sandbox.rs) is the most useful report.

## License

[Mozilla Public License 2.0](LICENSE), except for three Windows helper files derived from OpenAI Codex, which stay under the [Apache License 2.0](LICENSES/Apache-2.0.txt). [NOTICE](NOTICE) lists them and [UPSTREAM.md](UPSTREAM.md) says what was changed. roomwrap is not affiliated with OpenAI.
