# roomwrap

Run a command confined on Windows, in the spirit of
[bubblewrap](https://github.com/containers/bubblewrap) on Linux.

```
roomwrap --rw C:\work\repo --ro C:\work\repo\.git -- cargo test
```

The command can still read what you can read, but it can only write inside
the `--rw` paths (minus the `--ro` carve-outs), and every process it starts is
killed when it exits. No administrator rights and no setup are needed.

roomwrap is a standalone tool: any app can call `roomwrap.exe`, and Rust apps
can use the `roomwrap` crate directly. It was started for
[roomia](https://github.com/matmoreirag/roomia), which uses bubblewrap on Linux.

> Status: early. The first backend confines writes. Hiding paths and cutting
> the network are on the roadmap and fail loudly today instead of being
> silently ignored.

## Usage

```
roomwrap [OPTIONS] [--] COMMAND [ARGS...]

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
```

roomwrap exits with the command's exit code, or **125** when roomwrap itself
fails (bad path, unsupported rule, setup error).

### From Rust

```rust
use roomwrap::{Command, Policy};

let policy = Policy::new()
    .profile("my-app")
    .writable(r"C:\work\repo")
    .read_only(r"C:\work\repo\.git");
let code = roomwrap::run(&policy, &Command::new("cargo").arg("test"))?;
```

On other platforms the crate compiles but `run` returns `Error::Unsupported`.

## How it works

- Each `--rw` path gets its own **capability SID** with a write-allow ACE, and
  each `--ro` carve-out its own SID with a deny-write ACE.
- The command runs with a **write-restricted token** whose restricting SIDs
  are exactly this run's SIDs (plus the logon SID and Everyone). Windows only
  allows a write when the normal check *and* the restricted check pass, so the
  command can only write where this run's rules say. Privileges are dropped.
- The SIDs are derived from the profile, the kind of rule and the path. The
  ACEs stay on disk so the next run starts fast, and a leftover ACE from
  another run or profile never matches the current token. `--revoke` removes
  them.
- A **job object** kills the whole process tree when the command exits.
- A **private temp directory** (writable) is created per run and removed
  afterwards; `TEMP` and `TMP` point to it.

This is the approach of the unelevated sandbox in OpenAI Codex, which
roomwrap's low-level code is derived from. See [UPSTREAM.md](UPSTREAM.md).

## Compared with bubblewrap

Windows has no mount or PID namespaces, so roomwrap cannot do everything bwrap
does:

| bwrap | roomwrap today |
|---|---|
| Builds a new filesystem view (`--bind`, `--ro-bind`, `--tmpfs`) | Leaves paths where they are; only decides where writes are allowed |
| Unbound paths are invisible | Reads are **not** restricted |
| `--unshare-net` | Not supported yet (fails with exit code 125) |
| `--unshare-pid`, private `/proc` | The command sees every process the user can see |
| Private `/tmp` | Private `TEMP`/`TMP` directory (other temp paths still visible) |
| `--die-with-parent` | Always on (job object) |

Other limits:

- Anything **Everyone** can write to stays writable (rare on a normal system).
- Granting `--rw` rewrites the ACL of that tree the first time, which can take
  a while on very large trees. Paths you don't own (for example under
  `Program Files`) cannot be granted.
- Filesystem roots (`C:\`) are refused as `--rw`.
- The command shares your console and desktop; a GUI program could still
  interact with other windows.
- Batch files need `cmd /c script.bat`.

## Roadmap

1. **Hide paths (`--hide`) and cut the network (`--unshare-net`).** A
   write-restricted token cannot deny reads. Options: an AppContainer backend
   (no admin; the command only reads what it is granted, network off unless
   allowed) or Codex's elevated backend (a dedicated local sandbox user, needs
   a one-time admin setup).
2. Private desktop, like Codex, so GUI programs cannot reach your windows.
3. Publish `roomwrap.exe` releases.

## Building

roomwrap is developed from Linux; Windows CI is the real check.

```
cargo test                                   # unit tests (any OS)
rustup target add x86_64-pc-windows-msvc
cargo clippy --target x86_64-pc-windows-msvc # type-check the Windows backend
```

On Windows, `cargo test` also runs the end-to-end tests in
`tests/windows_sandbox.rs`, which start real commands under `roomwrap.exe`
and check that forbidden writes are refused.

## License

roomwrap is licensed under the [Mozilla Public License 2.0](LICENSE). The
files derived from OpenAI Codex stay under the Apache License 2.0; see
[NOTICE](NOTICE) and [LICENSES/Apache-2.0.txt](LICENSES/Apache-2.0.txt).
roomwrap is not affiliated with OpenAI.
