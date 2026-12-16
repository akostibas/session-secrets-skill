# ADR 0001: In-memory agent, scoped by process ancestry

Status: Accepted (2026-12-16)

## Context

Claude Code sessions need repeated access to the same secrets. Each `op` call
can prompt the user. The user wants one unlock per batch, an expiry of at most
24h that holds even if the session dies, and no access for other sessions or
processes.

## Decision

A per-session background agent holds the secrets **in memory only**. It is
started by the first `add`, which fetches values with one `op run` and passes
them over a pipe. The agent:

- serves a unix socket in the user's private temp dir;
- answers a caller only if the kernel-reported peer process descends from the
  Claude Code process (pid plus start time) that made the grant;
- exits, zeroing its copies, at the wall-clock deadline or when that Claude
  Code process ends;
- disables core dumps and debugger attachment, and is signed with the
  hardened runtime so the OS enforces that from launch;
- keeps the session's deadline across a revoke, so a session can't extend
  its window by revoking and re-granting while 1Password's unlock is cached.

Secrets reach commands only through `run`, which sets environment variables
for one child process and scrubs the values from its output.

## Alternatives considered

- **macOS Keychain items plus a cleanup job.** Pros: survives reboot, no
  daemon. Cons: secrets on disk; expiry depends on a job running on time (not
  while asleep or powered off); any same-user process can read the items once
  unlocked.
- **A socket protected by a shared token.** Pros: simple. Cons: the token has
  to live somewhere the session can read, such as the transcript, which other
  sessions can read too.
- **Let the agent call `op` lazily.** Pros: nothing is held. Cons: prompts at
  unpredictable times, which is the problem being solved.

## Consequences

- A reboot, a crash or a resumed session needs a new grant.
- Anything the granted session starts, including long-running background
  processes, can read the secrets. That is accepted: the session is trusted.
- macOS-specific (peer pid via `LOCAL_PEERPID`, process info via sysctl).
- `run` delivers secrets as environment variables, which macOS exposes to
  same-user processes (`KERN_PROCARGS2`) for any non-Apple binary while it
  runs. Fetching uses `op inject` over a pipe so nothing else does.
