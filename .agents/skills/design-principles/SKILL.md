---
name: design-principles
description: How to choose between two workable designs in Software Factory. Read before picking a design, a library, or a behavior change.
---

# Design principles

Use this when two designs both work and you have to pick one.

## Default

Start from the safer option.

Safer means the choice that is harder to misuse, easier to undo, and less likely to leak a credential, cross a tenant boundary, land unchecked code, or treat a missing check as a pass.

## Prove it

Do not pick the safer option only because it is safer. Try to show why it is the most worthy option: what it protects, what it costs, and what would go wrong with the other choice.

If you cannot make that case, and the other option has stronger reasoning, choose the other option. Say which evidence decided it.

If neither side has enough reasoning, stop and ask Shawn. Do not guess.

## Must never happen

These come from `docs/SECURITY.md` and `docs/PRODUCT.md`. A design that breaks one of them is not a candidate, however strong its other reasoning is.

- Never put a credential in a task's instructions, a command line, a log, or an error.
- Never widen a token, an IAM policy, network access, or the agent's environment without asking Shawn.
- Never merge automatically. The service opens a pull request and a person merges it.
- Never treat a missing check, credential, or heartbeat as a pass.
- Never let a task choose or change its own check command.
- Never describe the AWS controls as proven on a live account. They have been tested against fakes only.
