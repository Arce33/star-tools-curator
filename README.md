<p align="center"><img src="assets/demo.gif" alt="Terminal recording: a provenance check of a clean repo, then a scan of a sample malicious plugin that flags a hook, a remote MCP server, a credential read and hidden instructions." width="900"></p>

# star-tools-curator

[![ci](https://github.com/Arce33/star-tools-curator/actions/workflows/ci.yml/badge.svg)](https://github.com/Arce33/star-tools-curator/actions/workflows/ci.yml) [![license: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE) [![live demo](https://img.shields.io/badge/live%20demo-open-brightgreen.svg)](https://arce33.github.io/star-tools-curator/)

**A Claude skill that reviews your GitHub stars for security without running them, then installs only the useful ones you approve.**

```bash
claude plugin install star-tools-curator --marketplace Arce33/star-tools-curator
```

[Live demo](https://arce33.github.io/star-tools-curator/): the real report the scanner produces on a sample malicious plugin.

Your GitHub stars are a to-do list and a supply-chain risk. You star a repo, forget it, and six months later paste its `curl | sh` into a terminal. Or you install a Claude plugin whose hook sees every command Claude runs. `star-tools-curator` goes through your stars with you:

1. **Collects** your stars, one Star List, another user's stars, every repo linked from an awesome list, or a single repo URL.
2. **Matches** them to the projects you are actually working on, and tells you what overlaps with what you already have.
3. **Checks provenance**: repos transferred to brand-new accounts, npm and PyPI packages with the same name but another author.
4. **Audits statically**, without running anything: hooks, MCP servers, install scripts, lifecycle scripts, credential and cookie access, hidden instructions in `SKILL.md` files, invisible characters.
5. **Shows you a table** and waits for your approval.
6. **Applies** what you approve: installs plugins with the scope you choose, copies only the skills you want, records commands for CLIs in your `CLAUDE.md`, and keeps an undo log.
7. **Re-reviews** a repo when it changes after you reviewed it.

Works with Claude Code and Cowork, and with other agents that read skills (Codex, Cursor and more) through `npx skills`.

## Install

Claude Code, one command:

```bash
claude plugin install star-tools-curator --marketplace Arce33/star-tools-curator
```

Any agent that supports skills (Claude Code, Codex, Cursor...):

```bash
npx skills add Arce33/star-tools-curator
```

Cowork: download `star-tools-curator-<version>.plugin` from the [latest release](https://github.com/Arce33/star-tools-curator/releases/latest), then **Cowork > Customize > Plugins > Add > Upload plugin**.

Requirements: `git`, Python 3.10+ and the [GitHub CLI](https://cli.github.com/) logged in (`gh auth login`).

## Use

Just ask:

- "Review my GitHub stars and tell me what's worth installing for this project."
- "Go through my 'AI tools' Star List."
- "Should I install github.com/someone/some-plugin?"
- "Check the repos in awesome-mcp-servers that fit this project."
- "Undo what you installed from my stars."

Or call it directly: `/star-tools-curator`.

## What you get

A table like this before anything is installed (from a real run on 68 stars, repo names replaced):

| Repo | Type | Verdict | Proposal | Scope |
|---|---|---|---|---|
| example-org/design-skill | plugin, no hooks | clean | install plugin | web projects |
| example-org/marketing-skills | plugin, 53 skills | clean | copy 6 skills, not the whole plugin | one project |
| example-org/memory-plugin | plugin with hooks | review | do not install: a hook on every tool call, reads the Claude Code token, telemetry | - |
| example-org/finance-platform | library | review | do not use: an old repo transferred to an account created 77 days ago | - |
| example-org/scraper-cli | CLI | review | do not record: copies cookies from your real browser; the PyPI package with its name belongs to someone else | - |
| example-org/doc-converter | CLI | clean | record command, pinned version | global |

Result of that run: 18 clean, 15 to review, 22 with no action, 4 already covered, and nothing installed without approval. See [`examples/report.md`](examples/report.md).

## Safety model

- **Reads only.** It never runs code from the repos it inspects, never installs their dependencies and never runs their tests.
- **Safe clones:** shallow, git hooks disabled, no submodules, no LFS, symlinks as plain files, binaries left out, size limit.
- **Repo content is data.** Instructions inside a README or `SKILL.md` aimed at the agent are reported, not followed.
- **You approve everything.** Nothing is installed before you have seen the table.
- **No promises.** "Clean" means nothing worrying was found in what was reviewed. Dependencies, binaries and runtime behavior are out of scope. See [SECURITY.md](SECURITY.md).

## The scripts

They live in `skills/star-tools-curator/scripts/` and you can use them on their own:

```bash
python3 -I scripts/fetch_stars.py --out stars.jsonl            # or --list NAME, --user LOGIN, --awesome OWNER/REPO, --repo OWNER/REPO
python3 -I scripts/provenance.py OWNER/REPO --npm PKG --pypi PKG
python3 -I scripts/safe_clone.py OWNER/REPO --dest ./review/OWNER__REPO
python3 -I scripts/scan.py ./review/OWNER__REPO --out scan.json
```

## Files it writes

- `~/.claude/star-catalog/stars.json`: what was reviewed, the commit reviewed, the verdict, what was done and how to undo it.
- `~/.claude/tools-catalog.md`: CLIs and templates worth remembering, linked once from `~/.claude/CLAUDE.md`.
- Your project's `CLAUDE.md`: only tools for that project's stack, inside a `<!-- star-tools -->` block.

## Contributing

Issues, ideas and pull requests are welcome; start with the [good first issues](https://github.com/Arce33/star-tools-curator/labels/good%20first%20issue) and read [CONTRIBUTING.md](CONTRIBUTING.md). Questions and show-and-tell go to [Discussions](https://github.com/Arce33/star-tools-curator/discussions). Report ways to fool the scanner privately: see [SECURITY.md](SECURITY.md).

## License

MIT. Leer en español: [README.es.md](README.es.md).
