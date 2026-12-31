---
name: improve
description: How a skill edit is kept in Software Factory. Read before changing a skill, and before keeping a new rule.
---

# Improve

Every new rule has to prove it helps.

## One person

This setup is for one person, not a fleet of agents.

1. Turn today's biggest annoyance into one skill edit. Do not invent an annoyance.
2. Run the old version and the new version on the same tasks.
3. Do not tell the agents or the judge which version is which.
4. Keep the edit only if the new version wins. If it does not win, drop it.

An edit is kept only after the old and new versions are tried on the same tasks, with the judge not told which is which. An edit that does not win is dropped.

Do not require a tool that is not installed. If the old and new versions cannot be tried that way with what is already available, do not keep the edit. Ask Shawn.

## What the check does not prove

`python3 scripts/check_decision_setup.py` can show that this file exists and that `AGENTS.md` points at it. It cannot show that a comparison happened, or that the new version won.
