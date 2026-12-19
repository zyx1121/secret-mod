<div align="center">

<h1>secret-mod</h1>

<p><strong>Credentials that Claude Code can use but never sees: a form above the prompt, the macOS keychain, masked output.</strong></p>

[![CI](https://img.shields.io/github/actions/workflow/status/zyx1121/secret-mod/ci.yml?branch=main&style=flat-square&label=CI)](https://github.com/zyx1121/secret-mod/actions)
[![Claude Code](https://img.shields.io/badge/Claude%20Code-mod-d97757?style=flat-square)](https://github.com/anthropics/claude-code/tree/main/mods)
[![macOS](https://img.shields.io/badge/macOS%20%2B%20Linux-000000?style=flat-square&logo=apple)](hooks)
[![License](https://img.shields.io/github/license/zyx1121/secret-mod?style=flat-square)](LICENSE)

**English** | [繁體中文](README.zh-TW.md) | [简体中文](README.zh-CN.md)

</div>

When Claude needs a password or a token, it asks for it with a tool. You type the value into a form above the prompt.

```
╔═[ WinFra GitLab personal access token ]═══════════════ NEW ═╗
║ account : [_______________________________________________] ║
║ token   : [_______________________________________________] ║
╟─────────────────────────────────────────────────────────────╢
║                    < Save >    < Cancel >                   ║
╚═════════════════════════════════════════════════════════════╝
```
 The value goes to the login keychain, and Claude gets only the name.

## Features

- **Form above the prompt**: a retro dialog with a double frame, the purpose as its title, one line per field and `< Save >` `< Cancel >`. Enter moves to the next field.
- **Keychain storage**: each secret is a generic password `kilo/<name>`. The value goes to `security` through stdin, never through argv.
- **Index without values**: `list` reads names, accounts and comments from the keychain.
- **Use without seeing**: `run` starts a command with the secrets as env vars and masks every value in the output.
- **Guard every tool**: Bash cannot print a keychain value (`security find-generic-password -w`, `dump-keychain -d`, `security -i`). Any tool result that holds a `kilo/` value, raw or as base64, URL encoding, hex or a JSON string, is masked before Claude sees it, failed calls included. In a multi-field secret, the fields `host`, `hostname`, `domain`, `port`, `region`, `user`, `username` and `email` are masked only in `run` output, and an `account` field is never masked, like the keychain account.
- **Mask by shape**: a token that no `kilo/` item holds is still masked when its shape is known: a `Bearer` value of 20 or more characters, `sk_<hex>`, `sk-ant-`, `sk-`, `ghp_` and the other GitHub prefixes, `github_pat_` and `glpat-`. A service env file read with a filter on variable names no longer leaks the header that carries the token.
- **Update and delete**: `ask` with the same name updates an item and keeps its account. `delete` asks you first on macOS.

## Quick start

Function hooks are in early access. Turn them on in your shell profile:

```sh
export CLAUDE_CODE_ENABLE_FUNCTION_HOOKS=1
```

Then install the mod in Claude Code:

```
/plugin marketplace add zyx1121/secret-mod
/plugin install secret-mod@secret-mod
```

## Usage

The mod adds 4 tools, listed as `mcp__secret-mod__<name>`:

| Tool | Does |
|------|------|
| `ask` | Shows the form for `kilo/<name>`. It returns at once, and a message starts the next turn when you save or cancel |
| `run` | Runs `zsh -c <command>` with the secrets as env vars, output masked |
| `list` | Lists the `kilo/` items with their env var names |
| `delete` | Deletes `kilo/<name>`: after you confirm on macOS, or when `confirm` repeats the name elsewhere |

The form takes the keyboard after a click or `ctrl+x tab`.

For the secret `nycu-portal`, `run` sets:

| Env var | Value |
|---------|-------|
| `NYCU_PORTAL` | the stored value |
| `NYCU_PORTAL_ACCOUNT` | the account |
| `NYCU_PORTAL_<FIELD>` | each field, when the item holds several (stored as JSON) |

## Limits

- Another PostToolUse hook later in the chain can rewrite a result after masking.
- Non-secret fields (host, url, user, ...) are masked only inside `run`, not in other tool results. Base64 of a `user:token` pair is masked.
- Masking stops the value itself, not what a command derives from it. A hash or a length still reaches Claude.
- Outside `run`, values shorter than 8 characters are not masked, so common words stay readable.
- A value stored elsewhere (another machine, another session) is masked from the next tool result after the keychain or the encrypted file changes. A rewrite that keeps the file's size and modification time is caught within 15 s.
- A value you paste into the prompt yourself is not masked.
- The Bash guard judges the command line. It also judges a command that git or a container runs from the line: `git -c alias.x='!…'` and aliases that lead to one, `rebase -x` alone or in a flag cluster, `bisect run`, `docker run img …`, `--entrypoint` as a JSON array, `--health-cmd` and `--health-startup-cmd` as text or a JSON array, and `GIT_CONFIG_KEY_<n>` aliases set on the line. It denies a git line that sets `GIT_CONFIG_PARAMETERS`, nesting deeper than 4 levels, and any command when the guard itself fails.
- The guard reads and judges each script file the line runs, and the scripts those run. That covers `bash f`, `sh < f`, `sh<f`, `<f sh`, `cat f | sh`, `source f`, `. f` and `./f`, also inside `if`, `for`, `while`, `{ }` or a function, and through `git bisect run`, `git submodule foreach`, `find -exec` and `watch`. It also covers a file whose text reaches a shell through a substitution or xargs: `eval "$(cat f)"`, `bash -c "$(< f)"`, an unquoted heredoc to a shell, `cat f | xargs -0 sh -c` and `xargs -a f -I{} sh -c {}`. Comments (a `#` that starts a word, such as a `#!` line) are ignored.
- On the line, the guard denies a script file that is missing, over 4 MiB, named through a variable or a glob, named by a relative path after a `cd`, or named again by the line or another script outside a comment (which may rewrite it first).
- Inside a script file, the guard skips a path it cannot resolve, so build scripts such as `./configure` and `./gradlew` run. Such a path is a variable, a substitution, a glob, a missing file, a relative path after a `cd` in the script or the line, a name the script repeats, nesting past the limit, files past a budget of 64 reads, a file next to a shell on stdin that cannot be read, or a file named by such a file's text.
- The guard judges a file with its NULs removed. A file that starts with an ELF, Mach-O or fat magic is a binary and is not judged.
- Text that may be remote or data is judged by its words only, without reading local files. That is a quoted word with spaces such as `ssh host "…"`, a git `-c`, `config` or environment value, and a container command or health check. So `env -S "bash f"` does not read `f`.
- The guard does not judge a program found on PATH by its bare name, a shell started through another tool (`busybox sh f`, `parallel bash ::: f`), a script an interpreter runs (`python f.py`, or `./f` whose `#!` line names one), a git hook, a Dockerfile, an alias saved by an earlier command, or a script a background command changes after the check. Masking still covers values of 8 or more characters.
- When the keychain cannot be read (locked, or over ssh), tool results are withheld until it can.
- The form shows what you type in plain text.
- The keychain needs macOS. On another system the secrets live in the sops file, through a `kilo-secrets` command on the PATH: `list`, `run` and the masking read it (`meta`, `dump`, `get`). There is no form there: `ask` says how to store a value with `kilo-secrets set`, and `delete` runs `kilo-secrets remove` once `confirm` repeats the name, since no dialog reaches you there. The file keeps a tombstone, the Mac's next `restore` deletes its keychain copy, and the old value stays in the history of the file.
- `kilo-secrets set` and `sync` may run, in Bash and in `run`: they print no value, so a value a command produced (a token an API returns) can be piped into `set` without entering the conversation. They must stand alone: an assignment or a wrapper in front (`GIT_…=… kilo-secrets sync`, `env … kilo-secrets set`) is stopped, since git and sops take commands and keys from their environment.

## For AI agents

- **Summary**: Claude Code function-hooks mod that collects credentials in a form, keeps them in the macOS login keychain and runs commands with them without returning the values to the model.
- **Type**: plugin
- **Interfaces**: tools `mcp__secret-mod__ask`, `run`, `list`, `delete`; `AbovePrompt` form
- **Install**: `/plugin marketplace add zyx1121/secret-mod`, then `/plugin install secret-mod@secret-mod`
- **Run**: `CLAUDE_CODE_ENABLE_FUNCTION_HOOKS=1 claude --plugin-dir .`
- **Verify**: `bunx -p typescript tsc -p tsconfig.json && CLAUDE_CODE_ENABLE_FUNCTION_HOOKS=1 claude plugin test .`
- **Config**: none
- **Secrets**: stored by the mod in the login keychain under `kilo/<name>`
- **Limits**: macOS. Masking does not cover derived output.

## Development

```sh
bunx -p typescript tsc -p tsconfig.json                    # typecheck
CLAUDE_CODE_ENABLE_FUNCTION_HOOKS=1 claude plugin test .   # the engine's test harness
```

`types/claude-code.d.ts` is the engine contract that Claude Code writes for mods. When the engine changes, copy the new version and let the typecheck show what moved.

## License

[MIT](LICENSE)
