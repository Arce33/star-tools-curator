# Security

## What this tool does and does not do

- It **reads**. The scripts query GitHub, npm and PyPI, shallow-clone repos into a folder you choose, and scan text files. They never run code from the repos they inspect, never install their dependencies and never run their tests.
- Clones are made with git hooks disabled, no submodules, no LFS objects, symlinks checked out as plain files and binaries left out.
- Only package and repo names are sent to npm, PyPI and GitHub.
- Nothing is installed without your approval: the skill shows a table first.

## What a "clean" verdict means

"Clean" means nothing worrying was found **in what was reviewed**. It is not a guarantee. The review is static: it does not cover third-party dependencies, binaries, release artifacts or runtime behavior, and in very large repos it samples. Keep reviewing what you install, and prefer the smallest scope (one project, not your whole account).

## Reporting a vulnerability

If you find a way to make the scanner miss something dangerous, or a way for a reviewed repo to make the skill act on its behalf (prompt injection through a README or `SKILL.md`), please open a [private security advisory](https://github.com/Arce33/star-tools-curator/security/advisories/new) instead of a public issue. Include a minimal inert sample, like the ones in `tests/fixtures/`.

## Test fixtures

`tests/fixtures/evil-plugin/` imitates a malicious plugin so the tests can check that the scanner flags it. Every file in it is inert: it is never installed or executed, and its URLs point to reserved or placeholder hosts. Its files are stored with a `.fixture` suffix so that skill directories do not list them as real skills or plugins.
