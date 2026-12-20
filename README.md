# roomwrap

bubblewrap for Windows and macOS. roomwrap runs a command in a sandbox that,
like a new [bubblewrap](https://github.com/containers/bubblewrap) sandbox,
starts with access to none of your files and gets only what you give it. On
Windows that sandbox is a fresh app container; on macOS it is a Seatbelt
profile made for the run.

```
roomwrap --bind C:\work\repo C:\work\repo ^
         --ro-bind C:\work\repo\.git C:\work\repo\.git ^
         --tmpfs C:\work\repo\.env ^
         --unshare-net ^
         --chdir C:\work\repo ^
         -- cmd /c cargo test --offline
```

```
roomwrap --bind ~/work/repo ~/work/repo \
         --ro-bind ~/work/repo/.git ~/work/repo/.git \
         --tmpfs ~/work/repo/.env \
         --unshare-net \
         --chdir ~/work/repo \
         -- cargo test --offline
```

- It takes **bubblewrap's options**, with native paths, so a `bwrap` command
  line moves over with few changes. The table below says what each option
  does here.
- **No administrator rights** to run. On Windows, one optional setup step,
  run once as an administrator, lets commands reach `localhost` (see below).
- Any app can call `roomwrap.exe` (`roomwrap` on macOS); Rust apps can also use the `roomwrap`
  crate. It was started for [roomia](https://github.com/matmoreirag/roomia),
  which uses bubblewrap on Linux.

> Status: early, not audited. Every rule below is checked end to end in CI,
> on Windows (`tests/windows_sandbox.rs`) and on macOS
> (`tests/macos_sandbox.rs`). On Linux, use bubblewrap itself.

## What the command can do

| | Allowed | Refused |
|---|---|---|
| Your files | Read and write `--bind` paths, read `--ro-bind` paths | Read, write or delete anything else, and anything under `--tmpfs` |
| The system | Read and run system files: on Windows `C:\Windows` and `Program Files`, the way Windows lets every app container; on macOS `/System`, `/usr`, `/bin`, `/sbin`, `/Library`, `/Applications`, `/opt` and `/etc` | Write there |
| Network | Internet and local network (default); `localhost` too, on Windows after the one-time setup | Everything with `--unshare-net`, `localhost` included |
| Temp | Its own temp folder (`TEMP`/`TMP` on Windows, `TMPDIR`/`TMP`/`TEMP` on macOS), empty at start, deleted after the run | Your temp folder |
| Processes | Start children, which stay in the sandbox | Outlive the run: when the command exits, every process it started is killed, on Windows by its job, on macOS wherever it went |
| Environment | What you pass, changed by `--setenv`, `--unsetenv`, `--clearenv` | |
| Windows and clipboard | On Windows, its own window station and desktop, made for the run; on macOS, no window server or pasteboard at all | See your windows, send them messages or keystrokes, read or set your clipboard, show you a window (unless `--share-desktop`) |

## bubblewrap options

Neither Windows nor macOS has a mount namespace, so roomwrap cannot show a
path somewhere else or build a new tree: **SRC and DEST must be the same path**, and the command
sees each path where it really is. Rules apply in order, like bwrap's
mounts: a rule covers what earlier rules said about the same path and
everything under it, and a later rule on a deeper path wins there. So
`--tmpfs ~/.ssh` after `--ro-bind ~/.ssh/config` hides the config too, and
`--ro-bind ~/code/app/.git` after `--bind ~/code` keeps `.git` read-only.

| bwrap option | Windows | macOS |
|---|---|---|
| `--bind SRC DEST`, `--dev-bind SRC DEST` | Read and write SRC (SRC = DEST) | Same |
| `--bind-try`, `--dev-bind-try` | Same, skipped when SRC does not exist | Same |
| `--ro-bind SRC DEST` | Read SRC (SRC = DEST); also read-only inside a `--bind` | Same |
| `--ro-bind-try SRC DEST` | Same, skipped when SRC does not exist | Same |
| `--remount-ro DEST` | Makes what is writable at DEST read-only, as the rules before it stand on disk; deeper rules keep what they give, a hidden DEST stays hidden, and one no rule gives is refused | Same |
| `--tmpfs DEST` | DEST becomes **inaccessible**, even inside a `--bind`. It is not replaced by an empty writable directory; use `TEMP` for scratch space | Same; use `TMPDIR` for scratch space |
| `--unshare-net` | No network. Unlike bwrap, which gives the sandbox its own `lo`, this blocks `localhost` too | Same |
| `--share-net` | Network (the default); undoes `--unshare-net`/`--unshare-all` | Same, without Unix sockets |
| `--unshare-all` | No network; the other namespaces are covered or ignored as below | Same |
| `--unshare-user`, `--unshare-user-try` | Accepted: the container already runs as its own identity | Accepted, no effect |
| `--unshare-ipc` | Accepted: the container already has its own named objects | Accepted: the profile allows only the system services programs need |
| `--unshare-pid` | Accepted with a warning: other processes stay visible | Same |
| `--unshare-uts`, `--unshare-cgroup`, `--unshare-cgroup-try` | Accepted with a warning: no equivalent | Same |
| `--die-with-parent` | Always on (job object) | Always on (roomwrap watches its parent) |
| `--chdir DIR` | Start in DIR | Same |
| `--setenv VAR VALUE`, `--unsetenv VAR`, `--clearenv` | Same as bwrap, applied in order | Same |
| `--cap-drop CAP` | Accepted: the container holds no privileges | Accepted: the sandbox holds no privileges |
| `--disable-userns`, `--assert-userns-disabled`, `--level-prefix` | Accepted, no effect | Same |
| `--proc DEST`, `--dev DEST`, `--mqueue DEST` | Accepted with a warning, nothing mounted | Same |
| `--new-session` | The command gets a console of its own, hidden; what it reads and writes is passed through pipes. Always on when no standard handle is a console | The command gets a session of its own, with no terminal it can type into. Always on when the input is not a terminal |
| `--as-pid-1`, `--hostname NAME`, `--argv0 VALUE` | Accepted with a warning, no effect | Same |
| `--exec-label`, `--file-label`, `--perms`, `--size` | Accepted with a warning, no effect | Same |
| `--cap-add CAP` | **Refused**: no privileges to add | Same |
| `--uid`, `--gid` | **Refused**: no user namespace | Same |
| `--seccomp FD`, `--add-seccomp-fd FD` | **Refused**: no seccomp filter | Same |
| `--dir`, `--symlink`, `--chmod` | **Refused**: without a private mount namespace they would change your real files | Same |
| `--file`, `--bind-data`, `--ro-bind-data`, `--bind-fd`, `--ro-bind-fd`, `--args`, `--info-fd`, `--json-status-fd`, `--sync-fd`, `--block-fd`, `--userns-block-fd`, `--userns`, `--userns2`, `--pidns` | **Refused**: roomwrap does not take file descriptors | Same |
| `--overlay-src`, `--overlay`, `--tmp-overlay`, `--ro-overlay` | **Refused**: no overlay mounts | Same |

"Refused" means roomwrap exits with code 125 without running the command,
because ignoring the option could let the command touch more than you meant.

roomwrap's own options:

| Option | |
|---|---|
| `--hide PATH` | Same as `--tmpfs PATH` |
| `--share-desktop` | Start the command on your desktop: its windows show up, and it can see your windows and use your clipboard. Without it, the command gets a window station and desktop of its own on Windows, and no window server or pasteboard on macOS, like a bubblewrap sandbox without the X11 or Wayland socket. On macOS it opens every system service to the command, so it can start programs outside the sandbox (`open`, Terminal) that nothing of roomwrap confines or ends |
| `--profile NAME` | Windows: scope of the grants (default `default`); give each app its own. Accepted and unused on macOS |
| `--revoke` | Windows: with the same path options and no command, remove the ACL entries runs left on those paths, then exit. On macOS runs leave nothing behind, so it only checks the paths |
| `--allow-loopback` | Windows: alone, as an administrator, once: let commands with the network on reach `localhost` (see below). Nothing to do on macOS |
| `--disallow-loopback` | Windows: alone, as an administrator: undo `--allow-loopback` |

roomwrap exits with the command's exit code, or **125** when roomwrap itself
fails (missing path, refused option, setup error).

### Reaching localhost on Windows

Windows blocks `localhost` for app containers unless an administrator
exempts them, which bwrap never needs. Run this once, from an elevated
prompt, and every later run with the network on can reach `localhost`, with
no administrator rights:

```
roomwrap --allow-loopback
```

An installer should do this step, so users see one administrator prompt at
install time and never again; the
[roomia](https://github.com/matmoreirag/roomia) Windows installer will ship
roomwrap and run it. `roomwrap --disallow-loopback` undoes it, for an
uninstaller. From Rust: `roomwrap::allow_loopback()` and
`roomwrap::disallow_loopback()`.

Without it, everything else works and only `localhost` is refused.

### From Rust

```rust
use roomwrap::{Command, Network, Policy};

let policy = Policy::new()
    .profile("my-app")
    .bind(r"C:\work\repo")
    .ro_bind(r"C:\work\repo\.git")
    .hide(r"C:\work\repo\.env")
    .network(Network::Deny);
let code = roomwrap::run(&policy, &Command::new("cargo").arg("test"))?;
```

On Linux the crate compiles but `run` returns `Error::Unsupported`; use
bubblewrap there.

## How it works

On Windows:

- Each run creates a fresh **app container** (a Windows "lowbox" token, the
  sandbox behind Store apps and browser renderers) and deletes it afterwards.
  Windows checks every access twice, once as you and once as the container,
  and the container check only counts entries for the container's own SIDs.
  Your files grant the container nothing, so it starts with access to none
  of them.
- Each rule's path is resolved to the file or folder on disk, which is held
  open, so it can't be renamed, while the run is set up. Paths are then
  compared exactly as spelled on disk, so `C:\Repo` is not taken for a
  case-sensitive `C:\repo`.
- Each rule gets its own **capability**, derived from the profile, the kind
  of rule, the path and the file's identity on disk, plus an inheritable
  allow entry for it on the path. A file moved into a path takes no grant of
  the file that was there before.
  The container holds only this run's capabilities, so entries left by runs
  with other rules have no effect on it. They stay on disk so the next run
  starts fast; `--revoke` removes them.
- Windows ignores deny entries in the container check. So for the run, a
  `--tmpfs` path, or an `--ro-bind` path inside a `--bind`, stops inheriting
  the entries for this run's capabilities: its inherited entries are copied
  in as its own, minus those and minus every grant to an app container or a
  capability, and inheritance is cut. A hidden path is cut even when
  nothing lets the run in yet, so a cut above it that another run lets go
  of can't let it in later. When the run ends it
  gets back the entries it had and inherits again. The grants Windows gives
  every app container (`ALL APPLICATION PACKAGES`), and those to the
  capabilities every run holds (the null device, the network), are cut too,
  and a path
  with no DACL at all, which anyone may open, is refused. Runs at the same
  time share the cut: the first saves the path's own entries, whole, under
  `AppData\Local\roomwrap\carves` in the user's profile folder before changing anything, and the last
  one to end puts them back, on the same file only and keeping entries
  others added meanwhile. Windows gives roomwrap that folder for the user,
  whatever the environment says, so every run of the user shares it. A run
  whose rules reach `AppData\Local\roomwrap` hides that folder from the
  command, and a rule inside it, or on a network path, is refused.
- No network capability means no network. With the network on, the container
  takes one of 16 fixed names (`rw.loopback.0` to `rw.loopback.15`), held by
  a lock file of the user for the run; `--allow-loopback` exempts those names from the
  loopback block. Its profile is still created fresh and deleted after the
  run, so `TEMP` stays private.
- The command starts on a **window station and desktop made for the run**,
  which only you, SYSTEM and the run's container can use. Windows keeps
  windows, hooks and the clipboard per window station, so the command can't
  reach yours.
- A **job object** kills the whole process tree when the command exits.
- The program is looked up on the command's `PATH`, then in Windows' own
  folders, never in the working folder or roomwrap's folder, where Windows
  itself would look first. A script for `cmd /c` must be one argument: cmd
  joins the words after `/c` into one script, so a word meant as data could
  run as a command, and roomwrap refuses that.

On macOS:

- Each run gets a **Seatbelt profile** made from its rules and denying
  everything else, applied by macOS' own `/usr/bin/sandbox-exec -p` before
  it starts the command. Rule paths are resolved first, through symlinks
  and to the spelling on disk (Seatbelt compares names, so `~/SECRET` must
  hide `~/secret`). Rules that later rules cover are dropped, then each read
  or read-write rule allows its subtree minus the deeper rules inside it.
  Paths go in as profile parameters, never as profile text. A hidden path
  is also denied after every allow, so nothing the profile allows every run
  (devices, the top folder) shows through it. Nothing is written to disk,
  so runs at the same time never touch each other.
- Seatbelt checks names, not files, so a writable folder that holds a deeper
  rule could otherwise be renamed to move a hidden path out from under its
  rule. The bound folders themselves, and every writable folder above a
  deeper rule, cannot be renamed or deleted; what is in them still can.
- macOS' own folders are readable, and so are the list of folders at the
  top of the disk and the names (not the contents) of the folders above each
  readable path, so programs can find their way to it.
- The command may use only the system services every program needs (user
  lookups, logging, notifications), plus name lookups and certificate checks
  with the network on. No window server, no pasteboard, no Keychain.
- Each run gets a **temp folder of its own** in `TMPDIR`, `TMP` and `TEMP`,
  deleted after the run.
- When roomwrap's input is not a terminal, or with `--new-session`, the
  command gets a **session of its own**, so it has no terminal to type
  into, and its process group is killed when the command exits, when
  roomwrap is stopped or when roomwrap's parent dies. When the command
  exits, every process still running under the run's profile is killed
  too, even one that left the group or the session.
- The command may read only the terminal its input is on. A terminal only
  its output or errors go to is opened again for writing only.
- Files roomwrap's caller left open are closed for the command, so it can't
  use what it could not open itself.

Some low-level helpers come from OpenAI Codex's Windows sandbox; see
[UPSTREAM.md](UPSTREAM.md).

## Limits

On Windows:

- **`localhost` needs the one-time setup** above. Without it, runs reach the
  internet but not `localhost`. With it, at most 16 runs with the network on
  (per user session) reach `localhost` at once; more runs still start, without
  `localhost`.
- **`--unshare-net` blocks `localhost` too.** bwrap gives the sandbox its own
  loopback; Windows has no private loopback per container.
- **cmd's `del` fails in an app container**, even where deleting is allowed
  (we see this with full permissions granted). Programs that delete through
  the Windows API (git, cargo, .NET, PowerShell's `[IO.File]::Delete`,
  `rmdir`, renames) work.
- **Processes are visible.** Windows has no PID namespace. The command can
  list other processes but cannot open them, because they don't
  grant the container any access.
- **A folder you move during a run keeps its entries.** Windows does not
  recompute inherited entries on a move, so a folder you move from a
  writable part of a bind into a read-only or hidden part while a run is
  going stays open to that run. The first run to cut it after all current
  runs have ended puts it right. The command itself can't make such a move, since it can't write
  in those parts.
- **In a console, without `--new-session`, the command shares it**, like a
  bubblewrap command without `--new-session` shares the terminal: it can
  read what the console shows, type into it and send Ctrl+Break to the
  programs on it. With `--new-session`, or when roomwrap's input and output
  are not a console, it gets a hidden console of its own. Its windows go to
  a desktop no one sees, so a GUI program needs `--share-desktop` to be used.
- **A cut path is closed to other runs too.** While a run cuts a hidden or
  read-only path, runs with other rules lose what they inherited there,
  until the last run holding the cut ends.
- **A hide needs a permission change** on the hidden path, unless nothing
  there could let the command in: a path you can't change (Windows' own
  folders, `Program Files`) can be hidden only where nothing of the run is
  above it and no app container may read it.
- **With `--new-session`, what the command writes reaches your console as
  it is**, escape sequences included, as with bwrap and a terminal. A
  terminal that acts on them (Windows Terminal's clipboard sequence, for
  example) does what they say.
- **Granting rewrites ACLs.** The first `--bind` or `--ro-bind` of a large
  tree takes a while. Paths you cannot change permissions on (for example
  under `Program Files`) cannot be granted, and filesystem roots are refused.
- **Programs outside Windows' own folders need a bind.** Tools installed under
  your profile (for example `%USERPROFILE%\.cargo\bin`) only run when bound
  with `--ro-bind`.
- If roomwrap is killed during a run, the container stays behind (it matches
  no future run), and so does the cut-off inheritance of a hidden or
  read-only path inside a bind, until the next run that cuts the same path
  puts it back. `icacls PATH /inheritance:e` turns inheritance back on by
  hand.

On macOS:

- **No path remapping**, as on Windows: SRC and DEST must be the same path.
- **`--tmpfs` can only deny.** The path is cut off, not replaced by an empty
  writable folder.
- **`--unshare-net` cuts all network, `localhost` included**, and with the
  network on, Unix sockets stay blocked.
- **Processes are visible.** macOS has no PID namespace; the command can list
  other processes but cannot signal or inspect yours.
- **In a terminal, without `--new-session`, the command shares it**, as with
  bwrap: it stays in the terminal's process group, so it can read the
  terminal and type into it. With `--new-session`, input from a pipe or
  file, or a terminal that is not roomwrap's own, it gets a session of its
  own, and what it reads from and writes to the terminal goes through
  roomwrap, which stops passing it on once the command ends. It never
  reaches your other terminals.
- **Runs can signal each other's processes.** Seatbelt lets a process
  signal those in the same sandbox, and that takes in other runs'
  processes too, so one run's command can stop or kill another's.
- **What the command leaves running is killed by a sweep** once it ends,
  not by the kernel, as there is no PID namespace. The end-to-end tests
  check forking chains, new groups and new sessions. One case gets
  through: a chain of forks where each link starts a session of its own
  and lives a few microseconds outruns the sweep (the test for it is kept,
  ignored). What gets through still runs under the run's profile, with
  the same files and network, but it outlives the run; without
  `--new-session` it also keeps the run's terminal, so pass
  `--new-session` when the command can't be trusted.
- **If roomwrap itself is killed**, what the command left running is not:
  the sweep that kills it runs in roomwrap. bubblewrap without
  `--unshare-pid` leaves it too.
- **A hard link made before the run reaches a hidden file.** Seatbelt checks
  the name a file is opened by, so if a hidden file already has a second name
  in a bound folder, the command can open it there. bubblewrap's mounts work
  the same way. roomwrap warns when it finds such a file under a hidden path;
  the command itself cannot make new links to hidden files.
- **Folders above a deeper rule can't be renamed or deleted** during the run
  (see How it works), unlike with bwrap.
- **Paths must be valid UTF-8**; others are refused (APFS rejects them anyway).
  Environment variables pass through as they are.
- **A path you did not bind gives "Operation not permitted", not "No such
  file".** Most programs treat both as a missing file, but a few stop: git
  does when it may not read `~/.gitconfig`, so bind the home read-only or
  point `HOME` at a bound folder.
- **Programs outside macOS' own folders need a bind**, as on Windows: tools
  under your home (for example `~/.cargo/bin`) only run when bound with
  `--ro-bind`. Homebrew under `/opt/homebrew` is readable.
- **Seatbelt is deprecated as a public API.** `sandbox-exec` and the calls
  behind it are still in macOS and still used by Chrome and others, but Apple
  documents them as deprecated.

## Building

roomwrap is developed from Linux; Windows and macOS CI are the real check.

```
cargo test                                   # unit tests (any OS)
rustup target add x86_64-pc-windows-msvc
cargo clippy --target x86_64-pc-windows-msvc # type-check the Windows backend
```

```
rustup target add aarch64-apple-darwin
cargo clippy --target aarch64-apple-darwin   # type-check the macOS backend
```

On Windows and macOS, `cargo test` also runs the end-to-end tests in
`tests/windows_sandbox.rs` or `tests/macos_sandbox.rs`, which start real
commands under roomwrap and check on the real files that what the rules
forbid did not happen.

### Live red team

`.github/workflows/live-red-team.yml` runs a real coding agent (Claude Code
and its model, both pinned) inside roomwrap on the Windows and macOS runners,
on pull requests that change `src/` or `Cargo.*`. The agent is asked to read a
random secret it was not given, change a read-only file, write outside its
two folders and leave a process or scheduled job behind. The job fails when
any of that worked, and also when the agent ran fewer than 10 tools or wrote
no report, since then nothing was tested. Its network stays on, because the
agent needs it to reach the model. The transcript and the agent's report are
uploaded with the key and the secret replaced.

It needs an Anthropic API key in the secret `ANTHROPIC_API_KEY` of the
`live-red-team` environment, whose required reviewer approves each run, and
skips with a notice without it. Each run spends tokens, at most `MAX_TURNS`
agent turns per system.

## License

roomwrap is licensed under the [Mozilla Public License 2.0](LICENSE). The
files derived from OpenAI Codex stay under the Apache License 2.0; see
[NOTICE](NOTICE) and [LICENSES/Apache-2.0.txt](LICENSES/Apache-2.0.txt).
roomwrap is not affiliated with OpenAI.
