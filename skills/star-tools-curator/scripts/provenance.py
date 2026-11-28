#!/usr/bin/env python3
"""Check where a repo and its published packages come from.

Read-only. Uses `gh` for GitHub and the public npm and PyPI JSON APIs
(only the package name is sent).

  provenance.py OWNER/REPO [--npm PACKAGE] [--pypi PACKAGE]

Prints a JSON report with `signals`: things a human should look at.
"""
import argparse
import json
import re
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

LIFECYCLE = ("preinstall", "install", "postinstall", "prepare")


def gh_json(path):
    proc = subprocess.run(["gh", "api", path], capture_output=True, text=True, encoding="utf-8")
    if proc.returncode != 0:
        return None
    return json.loads(proc.stdout)


def http_json(url):
    request = urllib.request.Request(url, headers={"User-Agent": "star-tools-curator", "Accept": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return json.loads(response.read().decode("utf-8"))
    except (urllib.error.URLError, ValueError):
        return None


def when(text):
    return datetime.fromisoformat(text.replace("Z", "+00:00")) if text else None


def github_slug(url):
    match = re.search(r"github\.com[/:]([^/\s]+)/([^/\s#?]+)", url or "")
    if not match:
        return None
    repo = re.sub(r"\.git$", "", match.group(2))
    return f"{match.group(1)}/{repo}".lower()


def check_repo(name, report):
    repo = gh_json(f"repos/{name}")
    if not repo:
        report["signals"].append(f"repo {name} not found or not readable")
        return None
    now = datetime.now(timezone.utc)
    owner = gh_json(f"users/{repo['owner']['login']}") or {}
    created, owner_created = when(repo.get("created_at")), when(owner.get("created_at"))
    report["repo"] = {
        "full_name": repo["full_name"],
        "created_at": repo.get("created_at"),
        "pushed_at": repo.get("pushed_at"),
        "archived": repo.get("archived"),
        "fork": repo.get("fork"),
        "stars": repo.get("stargazers_count"),
        "size_kb": repo.get("size"),
        "license": (repo.get("license") or {}).get("spdx_id"),
        "default_branch": repo.get("default_branch"),
    }
    report["owner"] = {
        "login": repo["owner"]["login"],
        "type": repo["owner"].get("type"),
        "created_at": owner.get("created_at"),
        "public_repos": owner.get("public_repos"),
        "followers": owner.get("followers"),
    }
    if repo["full_name"].lower() != name.lower():
        report["signals"].append(
            f"{name} redirects to {repo['full_name']}: the repo was renamed or transferred; check the official site")
    if created and owner_created and owner_created > created:
        age = (now - owner_created).days
        report["signals"].append(
            f"owner account ({owner_created.date()}) is newer than the repo ({created.date()}): "
            f"the repo was transferred to an account {age} days old")
    if repo.get("fork"):
        report["signals"].append(f"it is a fork of {(repo.get('parent') or {}).get('full_name')}")
    head = gh_json(f"repos/{repo['full_name']}/commits/{repo.get('default_branch')}")
    report["head_sha"] = (head or {}).get("sha")
    release = gh_json(f"repos/{repo['full_name']}/releases/latest")
    report["latest_release"] = (release or {}).get("tag_name")
    return repo["full_name"].lower()


def check_npm(package, slug, report):
    data = http_json("https://registry.npmjs.org/" + urllib.parse.quote(package, safe="@"))
    if not data:
        report["signals"].append(f"npm package {package} not found")
        return
    latest = data.get("dist-tags", {}).get("latest")
    version = data.get("versions", {}).get(latest, {})
    repository = version.get("repository") or data.get("repository") or {}
    repo_url = repository.get("url") if isinstance(repository, dict) else repository
    scripts = {k: v for k, v in (version.get("scripts") or {}).items() if k in LIFECYCLE}
    entry = {
        "latest": latest,
        "published": data.get("time", {}).get(latest),
        "repository": repo_url,
        "maintainers": [m.get("name") for m in data.get("maintainers", [])],
        "lifecycle_scripts": scripts,
    }
    report["npm"] = entry
    if slug and github_slug(repo_url) != slug:
        report["signals"].append(f"npm {package} points to {repo_url or 'no repository'}, not {slug}")
    for key, value in scripts.items():
        if key != "prepare":
            report["signals"].append(f"npm {package} runs `{key}` on install: {value}")


def check_pypi(package, slug, report):
    data = http_json(f"https://pypi.org/pypi/{urllib.parse.quote(package)}/json")
    if not data:
        report["signals"].append(f"PyPI package {package} not found")
        return
    info = data.get("info", {})
    urls = list((info.get("project_urls") or {}).values()) + [info.get("home_page") or ""]
    slugs = {github_slug(u) for u in urls if github_slug(u)}
    files = data.get("urls") or []
    report["pypi"] = {
        "latest": info.get("version"),
        "uploaded": files[0].get("upload_time") if files else None,
        "author": " ".join(x for x in (info.get("author"), info.get("author_email")) if x),
        "linked_repos": sorted(slugs),
    }
    if slug and slug not in slugs:
        where = ", ".join(sorted(slugs)) or "no GitHub repo"
        report["signals"].append(
            f"PyPI {package} links to {where}, not {slug}. If the repo's own docs name it as official "
            "and the version matches the latest release, pin that version; otherwise treat it as another project")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("repo", help="OWNER/REPO")
    parser.add_argument("--npm", action="append", default=[], help="npm package to check (repeatable)")
    parser.add_argument("--pypi", action="append", default=[], help="PyPI package to check (repeatable)")
    args = parser.parse_args()
    report = {"checked_at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "signals": []}
    slug = check_repo(args.repo, report)
    for package in args.npm:
        check_npm(package, slug, report)
    for package in args.pypi:
        check_pypi(package, slug, report)
    json.dump(report, sys.stdout, indent=2, ensure_ascii=False)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
