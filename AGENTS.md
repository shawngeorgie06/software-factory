# Software Factory

This repository holds the decision setup for agents. The previous Rust orchestrator is not in this tree.

Before a design choice, or before deciding what to build, read:

- `.agents/skills/design-principles/SKILL.md`
- `.agents/skills/project-goals/SKILL.md`
- `.agents/skills/empirical-research/SKILL.md`

Before reviewing a change, or before opening a pull request, read:

- `.agents/skills/split/SKILL.md`

Before treating a pull request as ready to land, read:

- `.agents/skills/land/SKILL.md`

Before changing a skill, or before keeping a new rule, read:

- `.agents/skills/improve/SKILL.md`

If those files do not answer the choice, ask Shawn once, and record the answer in the file it belongs to.

Before a pull request, run:

```bash
python3 scripts/check_decision_setup.py
```

This repository is public, so keep account ids and keys out of it.
