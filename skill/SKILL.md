---
name: session-secrets
description: Get secrets (API tokens, passwords, keys) for this Claude Code session without repeated password-manager prompts and without seeing their values. Search the user's secret stores for references, grant the ones the task needs once with an expiry (max 24h), then run commands with them injected and their values scrubbed from output. Use whenever a task needs a credential from 1Password or another secret store, instead of calling `op` directly.
---

# session-secrets

`session-secrets` holds secrets in memory for **this session only**. Other
sessions and outside processes are refused. Everything is wiped at expiry or
when this session ends, whichever comes first.

**Never call `op` (or any store's CLI) directly for secrets.** Go through this
tool. Its whole point is that values never appear in the transcript.

## Workflow

1. **Find the reference** (one password-manager prompt for the user):
   ```
   session-secrets search cloudflare
   ```
   Prints item, vault, field, type and a reference. Never values.
   Pick the field whose type is `CONCEALED` unless the task says otherwise.

2. **Grant it** with an expiry that matches the work, not the maximum:
   ```
   session-secrets add --ttl 2h CF_API_TOKEN=op://Infra/Cloudflare/credential
   ```
   - Gather everything the task will need and add it in **one** call: each
     `add` costs the user one prompt.
   - `--ttl` is required on the first add (at most `24h`) and refused after.
     Later adds share the first grant's expiry. When it runs out, add again
     with a new `--ttl`.
   - Tell the user, in one line, what you are about to request and why, just
     before running `add`. Their prompt is their consent.

3. **Use it**:
   ```
   session-secrets run CF_API_TOKEN -- terraform plan
   session-secrets run GH_TOKEN DB_URL -- ./bin/deploy
   ```
   The named secrets are set as environment variables for that command only.
   Any granted value that shows up in its output becomes `<redacted:NAME>`.

4. **Clean up** when finished early: `session-secrets revoke`.

`session-secrets list` shows granted names, their references and the expiry.

## Rules

- Never print, echo, `cat` or log a secret value, or write it to a file,
  even to "check it works". To check, run the real command, or test for presence:
  `session-secrets run X -- sh -c 'test -n "$X" && echo set'`.
- Never run `ps` with `e`/`-E` (e.g. `ps eww`): it prints other processes'
  environments, including secrets other sessions are using.
- While a `run` command runs, its secrets are readable by other processes
  of the same user. Prefer short commands over long-running servers.
- Output scrubbing is a safety net, not permission. It only covers the
  command's stdout/stderr. Files it writes and network calls are not
  scrubbed, and transformed values (base64, URL-encoded) are not caught.
- Reference secrets inside a command as `"$NAME"` in a `sh -c '...'` with
  single quotes. A bare `$NAME` on the command line is expanded by your own
  shell before `run` sets it, so it would be empty.

## Stores and accounts

- `op://` is 1Password. `search` covers every signed-in account (or only
  `OP_ACCOUNT`, if set) and each reference it prints ends in
  `?account=…`. Copy references into `add` exactly as printed: the account
  tag tells `add` where to look, so you never need to know or guess it.
- Search matches item titles, subtitles and tags, not field names. If an
  item is found but the field you want isn't obvious, its fields are all
  listed: pick by label and type.
- `search --store NAME` limits a search to one store.

## Errors

- `not running inside a Claude Code session`: run it from Claude Code's
  shell, not a detached process.
- `refused: caller is not part of the Claude Code session…`: something
  outside this session tried to read the secrets. That is working as intended.
- `no secrets granted for this session`: expired, revoked, the session was
  resumed (a resumed session is a new process), or never added. Add again.
