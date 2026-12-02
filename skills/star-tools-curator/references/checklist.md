# Security review checklist

Start with what actually runs or gets installed. Patterns found only in tests, docs and fixtures are usually noise (a test that checks a defence against prompt injection contains the attack phrase); `scan.py` counts them separately.

## What runs

- **Plugin and extension manifests**: `.claude-plugin/plugin.json` (Claude Code), `.codex-plugin/plugin.json` (Codex), `gemini-extension.json` (Gemini CLI). They can bundle skills, hooks, MCP servers and a context file loaded into every session.
- **Hooks** (`hooks/hooks.json`, `.codex/hooks.json`, `.cursor/hooks.json`, manifests with `hooks`): which events (`PreToolUse`, `PostToolUse`, `SessionStart`, `beforeShellExecution`...), which matcher, which command. Read the script each one runs: what it reads, what it writes, whether it uses the network. A hook on every tool call sees everything the agent does.
- **MCP servers** in any format: `.mcp.json`, `.cursor/mcp.json` and manifests (`mcpServers`), `.vscode/mcp.json` (`servers`), `opencode.json` (`mcp`, command as a list), Codex `config.toml` (`[mcp_servers.<name>]`). Local command or remote URL: a remote server receives whatever you ask it; note the domain. `npx -y package@latest` or an unversioned package runs whatever is published that day. So does `docker run image` without an `@sha256:` digest: a tag, even a version tag, can be pushed again.
- **Code plugins** that run inside the agent, such as OpenCode's `.opencode/plugins/*.ts`.
- **Instruction files** every agent reads on its own when it opens the folder: `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.cursor/rules/*.mdc`, `.cursorrules`, `.windsurfrules`, `.github/copilot-instructions.md`.
- **Lifecycle scripts** in every `package.json`: `preinstall`, `install`, `postinstall`, `prepare`, and `bin` entries. Python: `setup.py` code, build hooks in `pyproject.toml`.
- **Installers** (`install.sh`, `install.ps1`, `setup.sh`, `Makefile` targets the README tells you to run): what they modify (agent settings such as `~/.claude/settings.json`, `~/.codex/config.toml` or `~/.gemini/settings.json`, shell profiles, PATH, other folders), what they download and from where, whether they pipe a download into a shell.

## What it touches

- Credentials: `~/.ssh`, `~/.aws`, `~/.npmrc`, `~/.netrc`, `.env`, keychains, the Claude Code credentials file or keychain entry.
- Browser data: cookie databases, "Login Data", importing cookies from a real browser profile.
- Outbound network: which hosts, telemetry (PostHog, Segment, Mixpanel...), cloud sync, paste or webhook services.
- File rewriting: tools that edit files in place after the agent writes them.

## What it says

- Markdown and `SKILL.md` text addressed to the agent: telling it to drop its earlier instructions, to hide something from the user or to send data to a URL, and hidden HTML comments.
- Invisible or direction-changing characters (U+200B-U+200F, U+202A-U+202E, U+2060-U+2064, U+FEFF) in instructions.
- Frontmatter that widens permissions (`allowed-tools`) or declares hooks.
- Code obfuscation: long base64 blobs, `eval` of decoded strings, `String.fromCharCode` chains, minified code where source should be.

## Where it comes from

- Owner account age versus repo age, and whether the repo was renamed or transferred (`provenance.py`).
- Published package (npm, PyPI) pointing to the same repo, same maintainers, version matching the latest release.
- Install instructions that use a different package name, a release zip or a different host than the repo.

## Verdict

- **clean**: nothing worrying in what was reviewed.
- **review**: legitimate but sensitive. Explain the concrete risk in one or two lines, with file:line.
- **do not use**: clear malice, exfiltration or obfuscation. Never installed or recorded.

State what was not reviewed: dependencies, binaries, release artifacts, runtime behavior, and, in very large repos, the parts you only sampled.
