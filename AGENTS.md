# Software Factory

A Rust service that runs coding tasks on throwaway EC2 machines and opens a pull request when the checks pass.

Read before changing:

- the API, task states, limits or results: [docs/PRODUCT.md](docs/PRODUCT.md)
- credentials, VM code, permissions or anything a task can influence: [docs/SECURITY.md](docs/SECURITY.md)

These say what must stay true. If one disagrees with the code, find out which is wrong and fix it in the same change.

Before a pull request, run what CI runs. The [README](README.md#test-locally) explains the test database.

```bash
python3 -m unittest discover -s vm -p 'test_*.py'
cargo test --locked
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
```

Tests must never call AWS, GitHub or a model provider. Use the existing fakes. This repository is public, so keep account ids and keys out of it.

Before a design choice, or before deciding what to build, read:

- `.agents/skills/design-principles/SKILL.md`
- `.agents/skills/project-goals/SKILL.md`
- `.agents/skills/empirical-research/SKILL.md`

If those files do not answer the choice, ask Shawn once, and record the answer in the file it belongs to.
