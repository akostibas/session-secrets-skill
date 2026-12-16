![1Password access prompts popping up one after another until they bury the screen](docs/banner.gif)

# session-secrets

Lets a Claude Code session use secrets from your password manager after
**one** unlock, without the values ever landing in the transcript. Secrets are
held in memory for that session only, and wiped at an expiry of at most 24h,
or when the session ends, whichever comes first.

Why it exists: [docs/product-intent.md](docs/product-intent.md). The key design
decision: [docs/adr/0001-in-memory-session-agent.md](docs/adr/0001-in-memory-session-agent.md).

## Install

macOS only. Needs Go and, for 1Password, the `op` CLI with desktop-app
integration.

```
make install   # skill -> ~/.claude/skills/session-secrets, binary -> ~/bin
```

To keep sessions from calling `op` directly, deny it in
`~/.claude/settings.json`:

```json
{ "permissions": { "deny": ["Bash(op:*)", "Bash(op *)"] } }
```

## Use

```
session-secrets search cloudflare
session-secrets add --ttl 2h CF_API_TOKEN=op://Infra/Cloudflare/credential
session-secrets run CF_API_TOKEN -- terraform plan
session-secrets revoke
```

`session-secrets help` lists every command. [skill/SKILL.md](skill/SKILL.md)
is what Claude reads.

## Caveats

- **Claude itself can still read a granted secret** if it tries. This keeps
  values out of the transcript by accident and away from other sessions and
  processes. It doesn't hide them from the session you granted.
- **While a `run` command runs, other processes of yours can read its
  secrets** (`ps eww` shows a program's environment; only Apple's own
  binaries are exempt). This is a macOS limit shared by `op run`, direnv
  and anything that passes secrets as environment variables. Fetching and
  holding secrets doesn't have this exposure; only `run` does.
- **The boundary is the session's process tree.** Anything that can run a
  command inside it (another tool typing into its tmux pane, or a debugger
  attached to one of its child processes) is inside the boundary.
- A session's window is set by its first grant: `revoke` then `add` can't
  push it out. After it passes, a new grant (and unlock) starts a new one.
- A resumed session (`claude --resume`) is a new process, so it needs a new grant.
- Output scrubbing covers the command's stdout and stderr only, and only
  values of 4 characters or more.
- "Wiped" means the agent exits and macOS reclaims its memory; Go can't
  reliably zero every copy before that.

## Develop

`make test` runs unit tests and integration tests against a real agent with a
fake `op`. `make build` builds `./session-secrets`, signed with macOS's
hardened runtime; a plain `go build` skips that protection.
