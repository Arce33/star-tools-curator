# Star audit report (example)

A real run on 68 starred repos, with repo names replaced by placeholders. Three batches: the first reviewed by hand, the other two by two read-only agents in parallel.

## Summary

| Verdict | Repos |
|---|---|
| clean | 18 |
| review | 15 |
| no action (does not fit, or is a list or a game) | 22 |
| already covered | 4 |
| not reviewed in depth (frameworks outside the user's projects) | 9 |

Applied after approval: 2 plugins installed per project, 15 skills copied into the projects that needed them, 6 subagents, 5 commands recorded in the global catalog. Nothing installed globally without being asked.

## Findings worth a closer look

| Repo | What the review found | Decision |
|---|---|---|
| example-org/finance-platform | The old repo now belongs to an account created 77 days ago; the old name redirects there; the PyPI package still links to the old name. | Do not use until the project confirms the move. |
| example-org/scraper-cli | Copies cookies from the user's real browser into a headless one; installs from a release zip, not from the repo; the PyPI package with the same name belongs to another author. | Do not record. |
| example-org/memory-plugin | Hooks on every tool call, reads the agent's login token from the keychain, sends telemetry, syncs to a cloud service. | Do not install. |
| example-org/agent-harness | 327 skills and 28 hooks that log all activity; the installer merges hooks into `~/.claude/settings.json`. | No plugin; 7 skills copied by hand after reading them. |
| example-org/free-proxy | Listens on `0.0.0.0` with no authentication and forwards all code to third parties. | Ignore. |
| example-org/spec-tool | The PyPI package does not link to the repo, but the repo's docs name it as official and the version matches the latest release. | Accepted, version pinned. |

## What was not reviewed

Third-party dependencies, binaries and release artifacts, runtime behavior, and, in the largest repos, every skill line by line.
