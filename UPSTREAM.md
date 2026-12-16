# Upstream

roomwrap started from the Windows sandbox in
[OpenAI Codex](https://github.com/openai/codex). The first backend was a
port of Codex's unelevated (write-restricted token) mode; roomwrap has since
moved to its own app container backend, and keeps from Codex only the
low-level helpers listed below.

| | |
|---|---|
| Repository | https://github.com/openai/codex |
| Path | `codex-rs/windows-sandbox-rs` |
| Pinned commit | `03236f1db794b3780121c3ac5701f697858fb5c5` (2026-12-16) |
| License | Apache-2.0 (kept for the derived files, see `NOTICE`) |

## Why a copy and not a dependency

`codex-windows-sandbox` is not published as a standalone crate and depends on
internal Codex crates (`codex-protocol`, `codex-otel`, `codex-utils-pty`,
`codex-utils-process`, `codex-utils-absolute-path`, `codex-utils-string`).
roomwrap copies the low-level pieces it needs and replaces the rest with small
local code, so it builds with no Codex crate at all.

## What was taken

| roomwrap file | Upstream file | Changes |
|---|---|---|
| `src/sys/windows/acl.rs` | `src/acl.rs` | Kept the write grants; dropped the deny ACEs (Windows ignores them in the app container check) and the owner and standard-user helpers; added read grants, single-file grants, a revocation that removes a capability's explicit ACEs, and an error-reporting null-device grant. |
| `src/sys/windows/proc_thread_attr.rs` | `src/proc_thread_attr.rs` | Kept handle-list and job-list attributes; dropped pseudoconsole and desktop app policy; added the app container (security capabilities) attribute. |
| `src/sys/windows/winutil.rs` | `src/winutil.rs`, `src/cmd_script.rs` | Kept wide strings, argument quoting and error text; extended the `cmd /c SCRIPT` rule to accept switches before `/c`; dropped the account helpers. |

Everything else (the app container backend, the policy model, capability
derivation, private temp directory, process spawning and the bubblewrap-style
CLI) is roomwrap's own code under MPL-2.0.

## What was left out on purpose

- Codex's **write-restricted token** mode. Windows only checks a
  write-restricted token's restricting SIDs for write access, not for
  `DELETE` or `WRITE_DAC`, so a command could delete or re-permission files
  it was not allowed to write. roomwrap's CI caught deletes going through;
  the app container backend replaced it.
- The **elevated backend** (dedicated local sandbox users, firewall rules,
  setup helper and service). It needs a one-time administrator setup;
  roomwrap gets read and network confinement from app containers instead.
- ConPTY, private desktops, the IPC runner, telemetry and logging.

## Updating

1. Diff the files above against the new upstream commit:
   `git diff 03236f1..<new> -- codex-rs/windows-sandbox-rs/src/{acl,proc_thread_attr,winutil,cmd_script}.rs`
2. Port the fixes that matter (security fixes first).
3. Update the commit in this file, in `NOTICE` and in each derived file's header.
