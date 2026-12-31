---
name: project-goals
description: What Software Factory is for, what it is not for, and how to tell whether a change helps. Read before deciding what to build.
---

# Project goals

A client sends a repository and instructions. Software Factory runs a coding agent on a fresh machine, runs the check command an administrator chose, and opens a pull request only if it passes and something changed.

This file restates `docs/PRODUCT.md` for decisions. If the two disagree, `docs/PRODUCT.md` wins, and the disagreement gets fixed in the same change.

## Priorities

1. A person merges. Opening a pull request is the finish line. Merging it is not the factory's job.
2. A pass means the exact code passed. Freeze the files before the checks run, and push only that version.
3. Administrators choose the check command. A task cannot change it.
4. Postgres is the truth. A restart at any moment must be safe.
5. Every machine ends, including when the reconciler is not running.
6. Retries are safe. The same tenant, idempotency key, repository, and instructions return the same task.
7. Clients stay apart. Another tenant's task looks like it does not exist.
8. Stop when unsure. A missing check, credential, or heartbeat fails the task.

## Not goals

A user interface, automatic merging, long-lived machines, or incoming connections to task machines.

## How to measure

| What | Target | Last measured |
| --- | --- | --- |
| Pull request checks | 90% of passing runs under 5 minutes | 4.4 minutes on a pull request, 5.8 on `main` (few runs) |

Time from submitting a task to a running agent has not been measured on real AWS. Measure before setting a target.

A change is worth doing when it serves one of the priorities above without breaking a rule in `design-principles`. If it only adds a non-goal, do not build it.
