# roomwrap

bubblewrap for Windows. roomwrap runs a command in a fresh Windows app
container that, like a new [bubblewrap](https://github.com/containers/bubblewrap)
sandbox, starts with access to none of your files and gets only what you
give it.

```
roomwrap --bind C:\work\repo C:\work\repo ^
         --ro-bind C:\work\repo\.git C:\work\repo\.git ^
         --tmpfs C:\work\repo\.env ^
         --unshare-net ^
         --chdir C:\work\repo ^
         -- cmd /c cargo test --offline
```

- It takes **bubblewrap's options**, with Windows paths, so a `bwrap` command
  line moves over with few changes. The table below says what each option
  does here.
- **No administrator rights** to run. One optional setup step, run once as
  an administrator, lets commands reach `localhost` (see below).
- Any app can call `roomwrap.exe`; Rust apps can also use the `roomwrap`
  crate. It was started for [roomia](https://github.com/matmoreirag/roomia),
  which uses bubblewrap on Linux.

> Status: early, not audited. Every rule below is checked end to end on
> Windows in CI (`tests/windows_sandbox.rs`).

## What the command can do

| | Allowed | Refused |
|---|---|---|
| Your files | Read and write `--bind` paths, read `--ro-bind` paths | Read, write or delete anything else, and anything under `--tmpfs` |
| Windows itself | Read and run system files (`C:\Windows`, `Program Files`), the way Windows lets every app container | Write there |
| Network | Internet, local network and, after the one-time setup, `localhost` (default) | Everything with `--unshare-net`, `localhost` included |
| Temp | Its own `TEMP`/`TMP`, empty at start, deleted after the run | Your `TEMP` |
| Processes | Start children, which stay in the sandbox | Outlive the run: the whole tree is killed when the command exits |
| Environment | What you pass, changed by `--setenv`, `--unsetenv`, `--clearenv` | |
| Windows and clipboard | Its own window station and desktop, made for the run | See your windows, send them messages or keystrokes, read or set your clipboard, show you a window (unless `--share-desktop`) |

## bubblewrap options

Windows has no mount namespace, so roomwrap cannot show a path somewhere else
or build a new tree: **SRC and DEST must be the same path**, and the command
sees each path where it really is. Rules on deeper paths win over the paths
above them, and for the same path the last rule wins.

| bwrap option | roomwrap |
|---|---|
| `--bind SRC DEST`, `--dev-bind SRC DEST` | Read and write SRC (SRC = DEST) |
| `--bind-try`, `--dev-bind-try` | Same, skipped when SRC does not exist |
| `--ro-bind SRC DEST` | Read SRC (SRC = DEST); also read-only inside a `--bind` |
| `--ro-bind-try SRC DEST` | Same, skipped when SRC does not exist |
| `--remount-ro DEST` | Read-only, like `--ro-bind DEST DEST` |
| `--tmpfs DEST` | DEST becomes **inaccessible**, even inside a `--bind`. It is not replaced by an empty writable directory; use `TEMP` for scratch space |
| `--unshare-net` | No network. Unlike bwrap, which gives the sandbox its own `lo`, this blocks `localhost` too |
| `--share-net` | Network (the default); undoes `--unshare-net`/`--unshare-all` |
| `--unshare-all` | No network; the other namespaces are covered or ignored as below |
| `--unshare-user`, `--unshare-user-try` | Accepted: the container already runs as its own identity |
| `--unshare-ipc` | Accepted: the container already has its own named objects |
| `--unshare-pid` | Accepted with a warning: other processes stay visible |
| `--unshare-uts`, `--unshare-cgroup`, `--unshare-cgroup-try` | Accepted with a warning: no Windows equivalent |
| `--die-with-parent` | Always on (job object) |
| `--chdir DIR` | Start in DIR |
| `--setenv VAR VALUE`, `--unsetenv VAR`, `--clearenv` | Same as bwrap, applied in order |
| `--cap-drop CAP` | Accepted: the container holds no privileges |
| `--disable-userns`, `--assert-userns-disabled`, `--level-prefix` | Accepted, no effect |
| `--proc DEST`, `--dev DEST`, `--mqueue DEST` | Accepted with a warning, nothing mounted |
| `--new-session` | Accepted with a warning: the command shares roomwrap's console |
| `--as-pid-1`, `--hostname NAME`, `--argv0 VALUE` | Accepted with a warning, no effect |
| `--exec-label`, `--file-label`, `--perms`, `--size` | Accepted with a warning, no effect |
| `--cap-add CAP` | **Refused**: no privileges to add |
| `--uid`, `--gid` | **Refused**: no user namespace |
| `--seccomp FD`, `--add-seccomp-fd FD` | **Refused**: Windows has no seccomp filter |
| `--dir`, `--symlink`, `--chmod` | **Refused**: without a private mount namespace they would change your real files |
| `--file`, `--bind-data`, `--ro-bind-data`, `--bind-fd`, `--ro-bind-fd`, `--args`, `--info-fd`, `--json-status-fd`, `--sync-fd`, `--block-fd`, `--userns-block-fd`, `--userns`, `--userns2`, `--pidns` | **Refused**: roomwrap does not take file descriptors |
| `--overlay-src`, `--overlay`, `--tmp-overlay`, `--ro-overlay` | **Refused**: Windows has no overlay mounts |

"Refused" means roomwrap exits with code 125 without running the command,
because ignoring the option could let the command touch more than you meant.

roomwrap's own options:

| Option | |
|---|---|
| `--hide PATH` | Same as `--tmpfs PATH` |
| `--share-desktop` | Start the command on your desktop: its windows show up, and it can see your windows and use your clipboard. Without it, the command gets a window station and desktop of its own, like a bubblewrap sandbox without the X11 or Wayland socket |
| `--profile NAME` | Scope of the grants (default `default`); give each app its own |
| `--revoke` | With the same path options and no command: remove the ACL entries runs left on those paths, then exit |
| `--allow-loopback` | Alone, as an administrator, once: let commands with the network on reach `localhost` (see below) |
| `--disallow-loopback` | Alone, as an administrator: undo `--allow-loopback` |

roomwrap exits with the command's exit code, or **125** when roomwrap itself
fails (missing path, refused option, setup error).

### Reaching localhost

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

On other platforms the crate compiles but `run` returns `Error::Unsupported`.

## How it works

- Each run creates a fresh **app container** (a Windows "lowbox" token, the
  sandbox behind Store apps and browser renderers) and deletes it afterwards.
  Windows checks every access twice, once as you and once as the container,
  and the container check only counts entries for the container's own SIDs.
  Your files grant the container nothing, so it starts with access to none
  of them.
- Each rule gets its own **capability**, derived from the profile, the kind
  of rule and the path, plus an inheritable allow entry for it on the path.
  The container holds only this run's capabilities, so entries left by runs
  with other rules have no effect on it. They stay on disk so the next run
  starts fast; `--revoke` removes them.
- Windows ignores deny entries in the container check. So for the run, a
  `--tmpfs` path, or an `--ro-bind` path inside a `--bind`, stops inheriting
  the entries for this run's capabilities: its inherited entries are copied
  in as its own, minus those, and inheritance is cut. When the run ends it
  gets back the entries it had and inherits again. Runs at the same time
  share the cut: the first saves the path's own entries under
  `%LOCALAPPDATA%\roomwrap\carves`, and the last one to end puts them back.
- No network capability means no network. With the network on, the container
  takes one of 16 fixed names (`rw.loopback.0` to `rw.loopback.15`), held by
  a named mutex for the run; `--allow-loopback` exempts those names from the
  loopback block. Its profile is still created fresh and deleted after the
  run, so `TEMP` stays private.
- The command starts on a **window station and desktop made for the run**,
  which only you, SYSTEM and the run's container can use. Windows keeps
  windows, hooks and the clipboard per window station, so the command can't
  reach yours.
- A **job object** kills the whole process tree when the command exits.

Some low-level helpers come from OpenAI Codex's Windows sandbox; see
[UPSTREAM.md](UPSTREAM.md).

## Limits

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
  list other processes but cannot open or signal yours, because they don't
  grant the container any access.
- **Shared console.** The command writes to roomwrap's console, like a
  bubblewrap command without `--new-session`. Its windows, though, go to a
  desktop no one sees, so a GUI program needs `--share-desktop` to be used.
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

## Building

roomwrap is developed from Linux; Windows CI is the real check.

```
cargo test                                   # unit tests (any OS)
rustup target add x86_64-pc-windows-msvc
cargo clippy --target x86_64-pc-windows-msvc # type-check the Windows backend
```

On Windows, `cargo test` also runs the end-to-end tests in
`tests/windows_sandbox.rs`, which start real commands under `roomwrap.exe`
and check on the real files that what the rules forbid did not happen.

## License

roomwrap is licensed under the [Mozilla Public License 2.0](LICENSE). The
files derived from OpenAI Codex stay under the Apache License 2.0; see
[NOTICE](NOTICE) and [LICENSES/Apache-2.0.txt](LICENSES/Apache-2.0.txt).
roomwrap is not affiliated with OpenAI.
