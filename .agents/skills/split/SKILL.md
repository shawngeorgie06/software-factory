---
name: split
description: How to review a change in Software Factory. Read after writing a change, and before opening a pull request.
---

# Split

The agent that wrote the code does not review it.

## One person

This setup is for one person, not a fleet of agents.

1. The writer does not review their own change.
2. A separate reviewer checks it. Use another agent, another model, or Shawn.
3. Block only on a bug you can reproduce. Style, taste, and a suspicion you cannot reproduce do not block.
4. Stop after 2 rounds.

A round is one review of the current change, then the writer's response to any blocking bugs. After the second round, stop.

Do not require a service that is not installed. If no separate reviewer is available, ask Shawn.

## Preferred form

When more than one agent is available, prefer this form:

Give the task to 2 builders who cannot see each other's work. Then give both results to 2 reviewers on different models, without names. Block only on a bug you can reproduce. 2 rounds max.

If that form is unavailable, still keep the one-person rule: the writer does not review their own change.

## What the check does not prove

`python3 scripts/check_decision_setup.py` can show that this file exists and that `AGENTS.md` points at it. It cannot show that a review happened.
