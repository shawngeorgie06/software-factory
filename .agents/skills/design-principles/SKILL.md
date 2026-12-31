---
name: design-principles
description: How to choose between two workable designs in Software Factory. Read before picking a design, a library, or a behavior change.
---

# Design principles

Use this when two designs both work and you have to pick one.

## Default

Start from the safer option.

Safer means the choice that is harder to misuse, easier to undo, and less likely to leak a credential or treat a missing check as a pass.

## Prove it

Do not pick the safer option only because it is safer. Try to show why it is the most worthy option: what it protects, what it costs, and what would go wrong with the other choice.

If you cannot make that case, and the other option has stronger reasoning, choose the other option. Say which evidence decided it.

If neither side has enough reasoning, stop and ask Shawn. Do not guess.

## Must never happen

A design that breaks one of these is not a candidate, however strong its other reasoning is.

- Never put a credential, account id, or key in a file, a command line, a log, or an error.
- Never merge automatically. Open a pull request. A person merges it.
- Never treat a missing check as a pass.
