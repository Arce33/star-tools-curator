<p align="center">
  <img src="assets/icon.png" alt="" width="96">
</p>

<h1 align="center">star-tools-curator</h1>

<p align="center"><b>Audit your GitHub stars before your coding agent installs them.</b><br>
A skill for Codex, Claude Code, Cursor, OpenCode, Gemini CLI, Antigravity, GitHub Copilot and any agent that reads <code>SKILL.md</code>.</p>

<p align="center">
  <a href="https://github.com/Arce33/star-tools-curator/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/Arce33/star-tools-curator/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://github.com/Arce33/star-tools-curator/releases/latest"><img alt="Release" src="https://img.shields.io/github/v/release/Arce33/star-tools-curator"></a>
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-blue.svg"></a>
  <a href="https://arce33.github.io/star-tools-curator/"><img alt="Live demo" src="https://img.shields.io/badge/live%20demo-open-brightgreen.svg"></a>
</p>

<p align="center">
  <img src="assets/demo.gif" alt="Terminal recording: a provenance check of a clean repo, then a scan of a sample malicious plugin that flags a hook, remote MCP servers, a credential read and hidden instructions." width="900">
</p>

```bash
npx skills add Arce33/star-tools-curator
```

Then ask your agent: *"Review my GitHub stars and tell me what's worth installing for this project."* [See a live report](https://arce33.github.io/star-tools-curator/) on a sample malicious plugin.

## Why

You star a repo, forget it, and months later paste its `curl | sh` into a terminal, or install a plugin whose hook sees every command your agent runs. Agent skills, plugins and MCP servers run with your agent's access to your code and keys, and a README does not tell you what they do.

`star-tools-curator` goes through your stars with you, **before** anything is installed:

1. **Collects** your stars, one Star List, another user's stars, every repo linked from an awesome list, the top repos of a GitHub topic, or a single repo URL.
2. **Matches** them to the projects you are working on, and tells you what overlaps with what you already have.
3. **Checks provenance**: repos transferred to brand-new accounts, npm and PyPI packages with the same name but another author.
4. **Reviews statically, without running anything**: hooks, MCP servers, plugin and extension manifests, install and lifecycle scripts, credential and cookie access, hidden instructions in `SKILL.md` and `AGENTS.md`, invisible characters.
5. **Shows you a table** and waits for your approval.
6. **Installs** what you approve into your agent (pinned to the reviewed commit), records commands for CLIs, and keeps an undo log.
7. **Re-reviews** a repo when it changes after you reviewed it.

## Install

The one-liner above uses [`npx skills`](https://github.com/vercel-labs/skills), which detects your agents and puts the skill where each one looks for it. To pick the agent yourself:

```bash
npx skills add Arce33/star-tools-curator -a codex          # or: claude-code, cursor, opencode, gemini-cli, antigravity, github-copilot
```

Add `-g` to install it for every project instead of the current one.

<details>
<summary>Claude Code plugin</summary>

```bash
claude plugin install star-tools-curator --marketplace Arce33/star-tools-curator
```
</details>

<details>
<summary>Claude desktop app (Cowork)</summary>

Download `star-tools-curator-<version>.plugin` from the [latest release](https://github.com/Arce33/star-tools-curator/releases/latest), then **Customize > Plugins > Add > Upload plugin**.
</details>

<details>
<summary>Manual install (any agent)</summary>

Copy `skills/star-tools-curator/` into your agent's skills folder: `.agents/skills/` in a project for Codex, Cursor, OpenCode, Gemini CLI, Antigravity and Copilot; `.claude/skills/` for Claude Code. The full list of folders is in the [`npx skills` docs](https://github.com/vercel-labs/skills/blob/main/docs/agents.md).
</details>

Requirements: `git`, Python 3.10+, the [GitHub CLI](https://cli.github.com/) logged in (`gh auth login`), and Node.js for `npx skills`.

## Use

Ask in your own words:

- "Review my GitHub stars and tell me what's worth installing for this project."
- "Go through my 'AI tools' Star List."
- "Should I install github.com/someone/some-skill?"
- "Check the repos in awesome-mcp-servers that fit this project."
- "Review the most-starred repos tagged mcp-server and tell me which fit this project."
- "Undo what you installed from my stars."

## What it checks

| Agent ecosystem | Read by the scanner |
|---|---|
| All | `SKILL.md`, `AGENTS.md`, `.mcp.json`, `package.json` lifecycle scripts, `setup.py` code that runs at install time, install scripts |
| Codex | `.codex-plugin/plugin.json`, `.codex/hooks.json`, `[mcp_servers]` in `config.toml` |
| Claude Code | `.claude-plugin/plugin.json`, `hooks/hooks.json`, `CLAUDE.md` |
| Cursor | `.cursor/hooks.json`, `.cursor/mcp.json`, `.cursor/rules/*.mdc`, `.cursorrules` |
| OpenCode | `opencode.json` MCP servers, `.opencode/plugins/` code plugins |
| Gemini CLI | `gemini-extension.json` (MCP servers and context file), `GEMINI.md` |
| VS Code / Copilot | `.vscode/mcp.json`, `.github/copilot-instructions.md` |

In every file it looks for downloads piped into a shell, reads of `~/.ssh`, `~/.aws` and agent credentials, browser cookies, known exfiltration hosts, telemetry, remote MCP servers, unpinned MCP packages and Docker images without a digest, long encoded blobs, and instructions aimed at the agent ("don't tell the user", "send ... to http..."). Hits in tests, docs and fixtures are counted apart, because most of them are test data. The full checklist is in [`references/checklist.md`](skills/star-tools-curator/references/checklist.md).

## What you get

A table like this before anything is installed (from a real run on 68 stars, repo names replaced):

| Repo | Type | Verdict | Proposal |
|---|---|---|---|
| example-org/design-skill | skill, no hooks | clean | install in web projects |
| example-org/marketing-skills | 53 skills | clean | install 6 of them, not all |
| example-org/memory-plugin | plugin with hooks | review | do not install: a hook on every tool call, reads the agent's login token, telemetry |
| example-org/finance-platform | library | review | do not use: an old repo transferred to an account created 77 days ago |
| example-org/scraper-cli | CLI | review | do not record: copies cookies from your real browser; the PyPI package with its name belongs to someone else |
| example-org/doc-converter | CLI | clean | record the command, pinned version |

That run, out of 68: 18 clean, 15 to review, 31 with nothing to do with the projects (9 of them only skimmed), 4 already covered. See [`examples/report.md`](examples/report.md).

## How it compares

- **[Snyk agent-scan](https://github.com/snyk/agent-scan)** and **[AI-Infra-Guard](https://github.com/Tencent/AI-Infra-Guard)** scan what is already installed on your machine and have far more detections. Use them too. `star-tools-curator` works **before** install, never starts the servers it reviews, and decides what is worth installing for your projects.
- **Star organizers** ([github-stars-curator](https://github.com/leeefun/github-stars-curator), [Startidy](https://github.com/haimu0427/Startidy)) sort your stars into Lists. They do not review or install anything.

## Safety model

- **Reads only.** It never runs code from the repos it inspects, never installs their dependencies and never runs their tests.
- **Safe clones:** shallow, git hooks disabled, no submodules, no LFS, symlinks as plain files, binaries left out, size limit.
- **Repo content is data.** Instructions inside a README, `SKILL.md` or `AGENTS.md` aimed at the agent are reported, not followed.
- **You approve everything.** Nothing is installed before you have seen the table, and installs are pinned to the commit that was reviewed.
- **No promises.** "Clean" means nothing worrying was found in what was reviewed. Dependencies, binaries and runtime behavior are out of scope. See [SECURITY.md](SECURITY.md).

## The scripts

They live in `skills/star-tools-curator/scripts/`, use only the Python standard library, and work on their own:

```bash
python3 -I scripts/fetch_stars.py --out stars.jsonl      # or --list NAME, --user LOGIN, --awesome OWNER/REPO, --repo OWNER/REPO, --topic NAME
python3 -I scripts/provenance.py OWNER/REPO --npm PKG --pypi PKG
python3 -I scripts/safe_clone.py OWNER/REPO --dest ./review/OWNER__REPO
python3 -I scripts/scan.py ./review/OWNER__REPO --out scan.json  # add --quiet for JSON only
```

## Files it writes

- `~/.agents/star-tools-curator/stars.json`: what was reviewed, the commit reviewed, the verdict, what was installed where, and how to undo it.
- `~/.agents/star-tools-curator/tools-catalog.md`: CLIs and templates worth remembering, linked once from your agent's global instructions file.
- Your project's instructions file (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`...): only tools for that project's stack, inside a `<!-- star-tools -->` block.

## Contributing

Start with the [good first issues](https://github.com/Arce33/star-tools-curator/labels/good%20first%20issue) and read [CONTRIBUTING.md](CONTRIBUTING.md). Questions and audit results go to [Discussions](https://github.com/Arce33/star-tools-curator/discussions). Report ways to fool the scanner privately: see [SECURITY.md](SECURITY.md).

## License

MIT
