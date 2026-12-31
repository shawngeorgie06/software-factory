---
name: empirical-research
description: How to test an idea before building it in Software Factory. Read before building a feature, a speed change, or a design whose benefit is unproven.
---

# Empirical research

Test an idea before you build it when the choice depends on behavior, speed, or safety, and the docs and tests do not already answer it.

## How

1. Write the question so a check can fail it. "Make it faster" is not a question. "Pull request checks stay under 5 minutes" is.
2. Build the smallest prototype that can answer it, or run the existing test if one already covers it.
3. Compare the options the same way. Record the command, the result, and what was not tested.
4. Keep a change only if the measurement supports it. If the results are the same, keep the current behavior.
5. Do not call a fake a live result. Local tests use FakeCloud, local HTTP servers, and temporary Git repositories. They do not call AWS, GitHub, or a model API.

## When to skip

Skip a prototype when the behavior is already specified and covered by a test. Still run what CI runs before a pull request:

```bash
python3 -m unittest discover -s vm -p 'test_*.py'
cargo test --locked
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
```
