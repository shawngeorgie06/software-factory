# Threat model

This service runs code written by a model, in repositories it does not control, near real credentials. Assume the agent and the repository are hostile.

## What we protect

- The GitHub App private key and the tokens made from it
- The AWS account
- One tenant's tasks and code from another
- The target repository from unchecked changes

## Trust levels

| Part | Trusted with |
| --- | --- |
| Orchestrator | The App private key, the database and the cloud account |
| Root runner on the task machine | That task's one-repository token and callback credential |
| Agent user on the task machine | `CODEX_API_KEY` only |
| Checks | No credentials and no network |

Nothing may move down this table. The App private key never leaves the orchestrator.

## Defences that must stay

- API keys are stored as hashes, shown once, and stop working as soon as they are revoked.
- A task's token covers one repository, with Contents and Pull requests write only.
- A machine can read only its own secret bundle.
- The agent cannot reach the machine's metadata service.
- Symlinks, submodules and repository `.codex` settings are rejected, because they can redirect trusted steps.
- Work is pushed only to `factory/task-<id>`, and only after the frozen version passes.
- Losing the heartbeat stops the task.
- Machines are managed through SSM, with no open inbound ports.

## Accepted risks

- Kernel or sandbox escapes. Someone with root on a task machine can read that task's credentials, which is why they are narrow and short-lived.
- The agent can use its own model key while it runs. Set a spending limit on it.
- A pull request can still be wrong or harmful after passing. A person must review it.

The AWS controls have been tested against fakes only. Do not describe them as proven on a live account.

## Rules

- Never put a credential in a task's instructions, a command line, a log or an error.
- Ask the owner before widening a token, an IAM policy, network access or the agent's environment.
