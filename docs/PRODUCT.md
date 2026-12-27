# Product principles

A client sends a repository and instructions. Software Factory runs a coding agent on a fresh machine, runs the check command an administrator chose, and opens a pull request only if it passes and something changed.

These principles describe Codex mode. The default `hello` mode only tests that a machine can start and receive its credentials: it runs no checks and opens no pull request.

## Principles

1. **A person merges.** The service opens a pull request and never merges it.
2. **Passing means the exact code passed.** The files are frozen before the checks run, and only that version is pushed.
3. **Administrators choose the check command.** A task cannot change the command. The agent can still edit the tests, scripts and settings that the command uses, so a pass is evidence for the reviewer, not proof.
4. **Postgres is the truth.** The reconciler makes the cloud match the database, so a restart at any moment is safe.
5. **Every machine ends.** Each task has a time limit. The reconciler removes the machine however the task finishes, and the machine also schedules its own shutdown in case the reconciler is not running. That shutdown is rounded up to a whole minute, so it can come up to about a minute after the limit.
6. **Retries are safe.** For one tenant, the same idempotency key with the same repository and instructions returns the same task. With different ones it returns `409`.
7. **Clients are kept apart.** Another tenant's task looks like it does not exist, and limits on waiting and active tasks are per tenant. Launch capacity is shared: each round claims up to a set number of waiting tasks, oldest first among tenants under their limit, so a busy tenant can delay another's start.
8. **Stop when unsure.** A missing check, credential or heartbeat fails the task. It never counts as a pass.

Cancelling stops a task, but one that is already publishing can still push its branch or open its pull request.

## Not goals

A user interface, automatic merging, long-lived machines, or incoming connections to task machines.

## Speed targets

| What | Target | Last measured | How to check |
| --- | --- | --- | --- |
| Pull request checks | 90% of passing runs under 5 minutes | 4.4 minutes on a pull request, 5.8 on `main` (few runs) | GitHub Actions run times |

Time from submitting a task to a running agent has not been measured on real AWS. Measure before setting a target.
