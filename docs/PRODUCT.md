# Product principles

A client sends a repository and instructions. Software Factory runs a coding agent on a fresh machine, runs the checks an administrator chose, and opens a pull request only if they pass.

## Principles

1. **A person merges.** The service opens a pull request and never merges it.
2. **Passing means the exact code passed.** The files are frozen before the checks run, and only that version is pushed.
3. **Administrators choose the checks.** A task cannot pick or weaken them.
4. **Postgres is the truth.** The reconciler makes the cloud match the database, so a restart at any moment is safe.
5. **Every machine ends.** Each task has a time limit, and its machine is removed however the task finishes.
6. **Retries are safe.** The same idempotency key returns the same task.
7. **One client cannot affect another.** Limits are per tenant, and another tenant's task looks like it does not exist.
8. **Stop when unsure.** A missing check, credential or heartbeat fails the task. It never counts as a pass.

## Not goals

A user interface, automatic merging, long-lived machines, or incoming connections to task machines.

## Speed targets

| What | Target | Last measured | How to check |
| --- | --- | --- | --- |
| Pull request checks | 90% of passing runs under 5 minutes | 4.4 minutes on a pull request, 5.8 on `main` (few runs) | GitHub Actions run times |

Time from submitting a task to a running agent has not been measured on real AWS. Measure before setting a target.
