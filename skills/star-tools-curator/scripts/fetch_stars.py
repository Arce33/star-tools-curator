#!/usr/bin/env python3
"""Collect candidate repos as JSON Lines, one repo per line.

Read-only. Needs an authenticated GitHub CLI (`gh auth status`).

Sources (pick one; default is your own stars):
  --list NAME        one of your GitHub Star Lists (by name or slug)
  --user LOGIN       another user's public stars
  --awesome OWNER/R  every GitHub repo linked from that repo's README
  --repo OWNER/R     a single repo
  --topic NAME       public repos with this topic, most-starred first
"""
import argparse
import base64
import json
import re
import subprocess
import sys

REST_FIELDS = (
    "{full_name: .full_name, description: .description, language: .language, "
    "topics: .topics, pushed_at: .pushed_at, archived: .archived, "
    "stars: .stargazers_count, size_kb: .size, default_branch: .default_branch}"
)
NON_REPO_OWNERS = {
    "sponsors", "topics", "orgs", "features", "marketplace", "settings", "apps",
    "about", "pricing", "login", "join", "collections", "trending", "site", "contact",
}


def gh(args):
    proc = subprocess.run(["gh", *args], capture_output=True, text=True, encoding="utf-8")
    if proc.returncode != 0:
        sys.exit(f"gh failed: gh {' '.join(args)}\n{proc.stderr.strip()}")
    return proc.stdout


def json_lines(text):
    return [json.loads(line) for line in text.splitlines() if line.strip()]


def own_or_user_stars(user):
    path = f"users/{user}/starred?per_page=100" if user else "user/starred?per_page=100"
    jq = ".[] | (.repo | " + REST_FIELDS + ") + {starred_at: .starred_at}"
    out = gh(["api", "--paginate", "-H", "Accept: application/vnd.github.star+json", path, "--jq", jq])
    return json_lines(out)


LIST_QUERY = """
query($cursor: String) {
  viewer {
    lists(first: 100) {
      nodes {
        name
        slug
        items(first: 100, after: $cursor) {
          pageInfo { hasNextPage endCursor }
          nodes {
            ... on Repository {
              nameWithOwner description isArchived pushedAt stargazerCount diskUsage
              primaryLanguage { name }
              defaultBranchRef { name }
              repositoryTopics(first: 20) { nodes { topic { name } } }
            }
          }
        }
      }
    }
  }
}
"""


def star_list(name):
    wanted = name.strip().lower()
    repos, cursor, found = [], None, None
    while True:
        args = ["api", "graphql", "-f", f"query={LIST_QUERY}"]
        if cursor:
            args += ["-f", f"cursor={cursor}"]
        data = json.loads(gh(args))
        lists = data["data"]["viewer"]["lists"]["nodes"]
        match = [l for l in lists if l["name"].lower() == wanted or l["slug"].lower() == wanted]
        if not match:
            names = ", ".join(l["name"] for l in lists) or "(none)"
            sys.exit(f"No Star List called {name!r}. Your lists: {names}")
        found = match[0]
        for node in found["items"]["nodes"]:
            if not node:
                continue
            repos.append({
                "full_name": node["nameWithOwner"],
                "description": node.get("description"),
                "language": (node.get("primaryLanguage") or {}).get("name"),
                "topics": [t["topic"]["name"] for t in node["repositoryTopics"]["nodes"]],
                "pushed_at": node.get("pushedAt"),
                "archived": node.get("isArchived"),
                "stars": node.get("stargazerCount"),
                "size_kb": node.get("diskUsage"),
                "default_branch": (node.get("defaultBranchRef") or {}).get("name"),
                "list": found["name"],
            })
        page = found["items"]["pageInfo"]
        if not page["hasNextPage"]:
            return repos
        cursor = page["endCursor"]


def one_repo(full_name):
    return json.loads(gh(["api", f"repos/{full_name}", "--jq", REST_FIELDS]))


def awesome(full_name, limit):
    content = gh(["api", f"repos/{full_name}/readme", "--jq", ".content"])
    readme = base64.b64decode(content).decode("utf-8", errors="replace")
    seen, names = set(), []
    for owner, repo in re.findall(r"github\.com/([A-Za-z0-9-]+)/([A-Za-z0-9_.-]+)", readme):
        repo = re.sub(r"\.git$", "", repo).rstrip(".")
        key = f"{owner}/{repo}".lower()
        if owner.lower() in NON_REPO_OWNERS or key == full_name.lower() or key in seen or not repo:
            continue
        seen.add(key)
        names.append(f"{owner}/{repo}")
    if len(names) > limit:
        print(f"{len(names)} repos linked; keeping the first {limit} (use --limit).", file=sys.stderr)
    out = []
    for name in names[:limit]:
        try:
            out.append(one_repo(name))
        except SystemExit as error:
            print(f"skipped {name}: {str(error).splitlines()[0]}", file=sys.stderr)
    return out


def topic_repos(name, limit):
    if limit == 0:
        return []
    per_page = min(limit, 100)
    repos = []
    for offset in range(0, limit, per_page):
        page = offset // per_page + 1
        result = gh([
            "api", "search/repositories", "-X", "GET",
            "-f", f"q=topic:{name} is:public", "-f", "sort=stars",
            "-F", f"per_page={per_page}", "-F", f"page={page}",
            "--jq", ".items[] | " + REST_FIELDS,
        ])
        batch = json_lines(result)
        repos.extend(batch)
        if len(batch) < per_page:
            break
    return repos[:limit]


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--list", help="one of your Star Lists, by name or slug")
    source.add_argument("--user", help="another user's public stars")
    source.add_argument("--awesome", help="OWNER/REPO whose README links the candidates")
    source.add_argument("--repo", help="a single OWNER/REPO")
    source.add_argument("--topic", help="public repos with this topic, most-starred first")
    parser.add_argument("--limit", type=int, default=50, help="max repos for --awesome or --topic (default 50)")
    parser.add_argument("--out", help="write JSON Lines here instead of stdout")
    args = parser.parse_args()

    if args.list:
        repos = star_list(args.list)
    elif args.awesome:
        repos = awesome(args.awesome, args.limit)
    elif args.repo:
        repos = [one_repo(args.repo)]
    elif args.topic is not None:
        name = args.topic.strip().lower()
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,49}", name):
            parser.error("--topic must be a GitHub topic name")
        if not 0 <= args.limit <= 1000:
            parser.error("--topic requires a limit from 0 to 1000")
        repos = topic_repos(name, args.limit)
    else:
        repos = own_or_user_stars(args.user)

    text = "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in repos)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as handle:
            handle.write(text)
        print(f"{len(repos)} repos -> {args.out}", file=sys.stderr)
    else:
        sys.stdout.write(text)


if __name__ == "__main__":
    main()
