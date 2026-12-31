---
name: land
description: How a change reaches main in Software Factory. Read before treating a pull request as ready to land, and before merging.
---

# Land

A change reaches `main` only through a pull request. A person merges it.

## One person

This setup is for one person, not a fleet of agents.

1. Open a pull request. Do not push the change straight to `main`.
2. `python3 scripts/check_decision_setup.py` must pass on that pull request.
3. The Split review must have happened.
4. A person merges. An agent must never merge.

Do not add a merge bot. The only writer to `main` is the person who merges.

Do not claim that checks run on Linux, macOS, and Windows unless those checks actually ran. This repository's CI currently runs the decision-setup check on Ubuntu.

## Several changes waiting

If several pull requests are waiting, a person lands them one at a time. Batching or bisecting is optional when more than one change is waiting. It is not required machinery.

## What the check does not prove

`python3 scripts/check_decision_setup.py` can show that this file exists and that `AGENTS.md` points at it. It cannot show that a person merged, or that a review happened.
