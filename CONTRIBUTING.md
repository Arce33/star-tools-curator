# Contributing

Thanks for helping. This project reviews other people's code for risk, so the bar is: no false sense of safety, and nothing that runs untrusted code.

## Ground rules

- The scripts **only read**. A change that executes code from a reviewed repo, installs its dependencies or runs its tests will not be merged.
- Standard library only. The scripts must run with `python3 -I` on Windows, macOS and Linux, Python 3.10 or newer.
- Wording matters: never call anything "safe". Say what was reviewed and what was not.

## Setting up

```bash
git clone https://github.com/Arce33/star-tools-curator
cd star-tools-curator
python3 -m unittest discover -s tests -v
```

You need `git` and, for `fetch_stars.py`, `provenance.py` and `safe_clone.py`, the GitHub CLI logged in (`gh auth login`).

To try the skill itself from your checkout, in the agent you use:

```bash
npx skills add ./ -a codex          # or claude-code, cursor, opencode, gemini-cli...
```

If you touch `.claude-plugin/`, also run `claude plugin validate .`.

## Where things live

| Path | What |
|---|---|
| `skills/star-tools-curator/SKILL.md` | The instructions the agent follows |
| `skills/star-tools-curator/references/checklist.md` | The manual review checklist |
| `skills/star-tools-curator/scripts/` | `fetch_stars.py`, `provenance.py`, `safe_clone.py`, `scan.py` |
| `tests/fixtures/` | Inert sample repos: `evil-plugin` imitates a malicious plugin, `multi-agent` holds Codex, Cursor, OpenCode and Gemini formats. Every file name ends in `.fixture` |
| `tools/` | `build_plugin.py` (Cowork package) and `render_media.py` (demo GIF and images) |
| `docs/` | The live demo page (GitHub Pages) |

## Adding a detection

1. Add an inert sample to `tests/fixtures/` that shows the pattern. Use placeholder hosts (`.invalid`, `example.com`) and make sure nothing in it can run by accident (start scripts with `exit 0`). Add `.fixture` to every file name (`SKILL.md.fixture`), so that skill directories do not import the sample as a real skill; the tests restore the real names in a temporary folder with `materialize()`. To scan a sample by hand, run `python3 tests/fixture_files.py evil-plugin DEST` and scan the folder it prints.
2. Add the pattern in `scan.py` with a severity: `high` for clear danger, `medium` for sensitive but legitimate, `low` for things worth a look.
3. Add a test in `tests/test_scan.py` that fails without your change.
4. Check it does not flood real repos with noise: run `scan.py` on two or three popular plugins and mention the result in the pull request.

## Pull requests

- One change per pull request, with a test when it touches the scripts.
- Update `CHANGELOG.md` under an "Unreleased" heading.
- CI must pass on the three operating systems.

## Releases

Maintainers bump the version in `.claude-plugin/plugin.json` and `.claude-plugin/marketplace.json` (the CI checks they agree), update `CHANGELOG.md`, and push a `vX.Y.Z` tag. The release workflow builds the `.plugin` file for Cowork and publishes it.

## Conduct

Be kind and assume good faith. Criticism of a reviewed project stays factual: what the code does, with file and line, never guesses about intent.
