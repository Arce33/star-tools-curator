# Changelog

## 0.1.0

First public version.

- Skill that turns GitHub stars into installed plugins, copied skills and documented commands, after a static security review and your approval.
- Sources: your stars, one of your Star Lists, another user's stars, the repos linked from an awesome list, or a single repo.
- `provenance.py`: repo renames and transfers, owner account age, npm and PyPI packages that do not point back to the repo.
- `safe_clone.py`: shallow clone with git hooks, LFS, submodules and binaries disabled, and a size limit.
- `scan.py`: hooks, MCP servers, lifecycle scripts, installers and skills; risky patterns; hits in tests and docs counted apart as noise.
- Re-review when a starred repo changes after it was reviewed.
- Undo log for everything it installs.
- `.plugin` package for Cowork on every release.
