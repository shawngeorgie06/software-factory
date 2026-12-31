---
name: project-goals
description: What this repository is for, what it is not for, and how to tell whether a change helps. Read before deciding what to build.
---

# Project goals

This repository holds the decision setup agents read before choosing and building.

## Priorities

1. A person merges. Opening a pull request is the finish line. Merging it is not the agent's job.
2. Agents read the decision skills before a design choice or a decision about what to build, read the review skill before reviewing a change or opening a pull request, read the landing skill before treating a pull request as ready to land, and read the improvement skill before changing a skill or keeping a new rule.
3. If those files do not answer the choice, ask Shawn once, and record the answer in the file it belongs to.
4. Keep the decision files present, and keep `AGENTS.md` pointing at them.
5. This repository is public. Keep account ids and keys out of it.

## Not goals

Automatic merging, or restoring the removed orchestrator in this tree.

## How to measure

A change is worth doing when it serves one of the priorities above without breaking a rule in `design-principles`. If it only adds a non-goal, do not build it.
