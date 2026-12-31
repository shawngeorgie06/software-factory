---
name: empirical-research
description: How to test an idea before building it in Software Factory. Read before building a feature, a speed change, or a design whose benefit is unproven.
---

# Empirical research

Test an idea before you build it when the choice depends on behavior, speed, or safety, and the docs and tests do not already answer it.

## How

1. Write the question so a check can fail it. "Make it faster" is not a question. "The decision-setup check still passes" is.
2. Build the smallest prototype that can answer it, or run the existing test if one already covers it.
3. Compare the options the same way. Record the command, the result, and what was not tested.
4. Keep a change only if the measurement supports it. If the results are the same, keep the current behavior.
5. Do not call an unrun check a pass. Record what was not tested.

## When to skip

Skip a prototype when the behavior is already specified and covered by a test. Still run what CI runs before a pull request:

```bash
python3 scripts/check_decision_setup.py
```
