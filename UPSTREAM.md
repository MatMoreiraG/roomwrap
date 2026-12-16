# Upstream

roomwrap's Windows backend starts from the unelevated sandbox in
[OpenAI Codex](https://github.com/openai/codex).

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
| `src/sys/windows/token.rs` | `src/token.rs` | Kept the write-restricted token builder; dropped the read-only and sandbox-user variants. |
| `src/sys/windows/acl.rs` | `src/acl.rs` | Kept write grants, deny-write ACEs and revocation; dropped deny-read, owner and null-device helpers; added a single-file grant. |
| `src/sys/windows/proc_thread_attr.rs` | `src/proc_thread_attr.rs` | Kept handle-list and job-list attributes; dropped pseudoconsole and desktop app policy. |
| `src/sys/windows/winutil.rs` | `src/winutil.rs`, `src/cmd_script.rs` | Kept wide strings, argument quoting and error text; extended the `cmd /c SCRIPT` rule to accept switches before `/c`; dropped the account helpers. |

Everything else (the policy model, capability SID derivation, private temp
directory, process spawning and the CLI) is roomwrap's own code under MPL-2.0.

## What was left out on purpose

- The **elevated backend** (dedicated local sandbox users, firewall rules,
  setup helper and service). It is what lets Codex deny reads and network
  access, but it needs a one-time administrator setup.
- ConPTY, private desktops, the IPC runner, telemetry and logging.

## Updating

1. Diff the files above against the new upstream commit:
   `git diff 03236f1..<new> -- codex-rs/windows-sandbox-rs/src/{token,acl,proc_thread_attr,winutil,cmd_script}.rs`
2. Port the fixes that matter (security fixes first).
3. Update the commit in this file, in `NOTICE` and in each derived file's header.
