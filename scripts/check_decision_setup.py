#!/usr/bin/env python3
"""Check the remaining decision-setup rules that a script can enforce.

This does not check whether an agent actually read the skill files, asked
Shawn, followed a design principle, had a change reviewed, whether a
person merged, or whether a comparison of an old and new skill was run.
Those stay in prose.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

SKILL_FILES = (
    ".agents/skills/design-principles/SKILL.md",
    ".agents/skills/project-goals/SKILL.md",
    ".agents/skills/empirical-research/SKILL.md",
    ".agents/skills/split/SKILL.md",
    ".agents/skills/land/SKILL.md",
    ".agents/skills/improve/SKILL.md",
)

AGENTS_PATH = ROOT / "AGENTS.md"
CLAUDE_PATH = ROOT / "CLAUDE.md"


def fail(message: str) -> None:
    print(f"FAIL: {message}", file=sys.stderr)


def check_skill_files() -> list[str]:
    errors: list[str] = []
    for relative in SKILL_FILES:
        path = ROOT / relative
        if not path.is_file():
            errors.append(f"missing skill file: {relative}")
            continue
        if path.stat().st_size == 0:
            errors.append(f"empty skill file: {relative}")
    return errors


def check_agents_points_at_skills() -> list[str]:
    errors: list[str] = []
    if not AGENTS_PATH.is_file():
        return ["missing AGENTS.md"]
    text = AGENTS_PATH.read_text(encoding="utf-8")
    for relative in SKILL_FILES:
        if relative not in text:
            errors.append(f"AGENTS.md does not point at {relative}")
    return errors


def check_claude_imports_agents() -> list[str]:
    if not CLAUDE_PATH.is_file():
        return ["missing CLAUDE.md"]
    text = CLAUDE_PATH.read_text(encoding="utf-8").strip()
    if text != "@AGENTS.md":
        return ["CLAUDE.md must import AGENTS.md with the single line @AGENTS.md"]
    return []


def main() -> int:
    errors = (
        check_skill_files()
        + check_agents_points_at_skills()
        + check_claude_imports_agents()
    )
    if errors:
        for error in errors:
            fail(error)
        return 1
    print("OK: decision setup files exist, AGENTS.md points at them, CLAUDE.md imports AGENTS.md")
    return 0


if __name__ == "__main__":
    sys.exit(main())
