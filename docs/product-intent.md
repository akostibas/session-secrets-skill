# Product intent: session-secrets

## Purpose

An agent working for the user often needs the same few credentials again and
again. Today every use costs the user a password-manager unlock, and the agent
handles the raw value, which sometimes ends up printed in its output. This
tool should make credential use **cheap for the user and blind for the agent**.

## What "better" means

- **Fewer interruptions:** the user approves access once per batch of work,
  not once per command.
- **Less exposure:** secret values appear in fewer places: not in
  transcripts, logs, files, command lines or other processes.
- **Bounded lifetime:** access always ends on a deadline the user can rely on,
  whether or not the agent is still running, and never later than 24 hours.
- **Narrow reach:** only the session that was granted access can use it.
- **Store-agnostic:** the secret's home (1Password today) is a detail. Adding
  another store shouldn't change how the agent works.

## Floors

- Values are never written to disk by this tool.
- No grant outlives its deadline or its session.
- Granting always involves the user's own unlock. The tool never stores the
  user's password-manager credentials.

## Non-goals

- Hiding secrets from the session they were granted to. The agent is trusted
  with them; the aim is to stop leaks by accident, not by intent.
- Defending against malware running as the user with debugger or root rights.
- Sharing secrets across sessions or machines, or surviving reboots.
