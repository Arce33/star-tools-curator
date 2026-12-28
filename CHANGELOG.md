# Changelog

## Unreleased

- The sample repos in `tests/fixtures/` are stored with a `.fixture` suffix on every file, because a skill directory had listed three of them as real skills. The tests restore the real names in a temporary folder before scanning, and a new test fails if a `SKILL.md` appears outside `skills/star-tools-curator/`. The scanner itself does not change.

## 0.5.0

Thanks to @Sakibpedia and @JayDev-27.

- `scan.py` reads `setup.py`, which pip runs when it installs a package, without running it. Under lifecycle scripts it reports custom `cmdclass` commands such as `install`, `develop` and `egg_info` (also a non-literal `cmdclass`, or one passed to `setup()` from a helper function), and every module-level statement that can run code at install time. Reading the README or the version, `os.path`, `find_packages()` and similar read-only steps are not reported. (#10, @Sakibpedia; #13, @JayDev-27)
- A call in `setup.py` counts as read-only only when it resolves, through the file's own imports, to a known read-only function; a name the file defines or rebinds is not trusted. Arguments to `setup()`, class bodies, decorators, default values and imports of modules shipped next to `setup.py` are checked too.

## 0.4.0

Thanks to @yogeshchoudhary555.

- `scan.py` flags MCP servers that run a Docker image not pinned by digest (`docker run`, `docker create` and their `docker container` forms). No tag or `:latest` is medium; a version tag without a digest is low, because a tag can be pushed again. Only an `@sha256:` digest counts as pinned. (#11, @yogeshchoudhary555)
- The sample plugin in the live demo now includes a Docker MCP server, so the new check shows up there.
- Security reports can now be sent privately from the repo's Security tab, as `SECURITY.md` describes.
- Fixed the audit totals in the README so they add up to 68.

## 0.3.0

The first release with contributions from the community. Thanks to @henrivalle and @Sakibpedia.

- `scan.py` reports `allowed-tools` (low) and `hooks` (medium) declared in a skill's `SKILL.md` YAML frontmatter: a skill can widen its own permissions or register hooks just by being loaded. (#9, @Sakibpedia)
- `fetch_stars.py --topic NAME` collects the most-starred public repos with a GitHub topic, such as `mcp-server` or `claude-skills`. (#8, @henrivalle)
- `scan.py --quiet` writes only the JSON report, for agents that run many scans. (#7, @henrivalle)

## 0.2.0

Works with any coding agent, not only Claude.

- Install with `npx skills add Arce33/star-tools-curator` in Codex, Claude Code, Cursor, OpenCode, Gemini CLI, Antigravity, GitHub Copilot and the other agents `npx skills` supports. The Claude Code plugin and the Cowork package are still there.
- The skill identifies the agent it runs in and installs approved skills there with `npx skills add <repo>@<reviewed commit> -a <agent>`, using that agent's instructions file (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`...) and MCP config.
- `scan.py` reads the formats of other agents: Codex plugins, hooks and `config.toml` MCP servers; Cursor hooks, MCP and rules; OpenCode MCP servers and code plugins; Gemini CLI extensions; VS Code `mcp.json`; and instruction files such as `AGENTS.md`, `GEMINI.md` and `.cursorrules`, which are now checked for hidden instructions.
- The cache and catalog move to `~/.agents/star-tools-curator/`. An older cache in `~/.claude/star-catalog/` is read and left untouched.
- Removed the Spanish README.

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
