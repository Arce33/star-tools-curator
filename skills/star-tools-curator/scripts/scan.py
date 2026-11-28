#!/usr/bin/env python3
"""Static scan of a cloned repo. Reads files only; never runs anything.

  scan.py DIR [--out report.json] [--include-noise]

Lists what actually runs or gets installed (hooks, MCP servers, lifecycle
scripts, bins, installers, skills) and flags risky patterns. Hits inside
tests, docs, examples and fixtures are counted apart as "noise": they are
usually test data, not behavior. A clean scan is not a guarantee; it tells
you where to read by hand.
"""
import argparse
import json
import os
import re
import sys
from collections import Counter

SKIP_DIRS = {".git", "node_modules", "dist", "build", ".venv", "venv", "__pycache__", ".next", "target"}
NOISE_DIRS = {"test", "tests", "__tests__", "spec", "specs", "fixtures", "fixture", "testdata", "docs", "doc",
              "examples", "example", "benchmarks", "bench", "e2e", "i18n", "locales", "website", "site"}
NOISE_FILE = re.compile(r"([._-](test|spec)\.[A-Za-z]+$)|(^test_.+\.py$)|(_test\.(go|py)$)")
TEXT_EXT = {".md", ".json", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".py", ".sh", ".bash", ".zsh", ".ps1",
            ".psm1", ".bat", ".cmd", ".yml", ".yaml", ".toml", ".go", ".rs", ".rb", ".txt", ".html", ".cfg", ".ini"}
CODE_EXT = TEXT_EXT - {".md", ".txt", ".html"}
MAX_BYTES = 1_500_000
MAX_PER_KIND = 15
LIFECYCLE = ("preinstall", "install", "postinstall", "prepare", "prepublish")
INSTALLER = re.compile(r"^(install|installer|setup|bootstrap|get)[-_.]?[a-z]*\.(sh|ps1|bash|cmd|bat)$", re.I)
EXAMPLE_HOSTS = re.compile(r"(^|\.)(example\.(com|org|net)|[a-z0-9-]+\.(test|invalid|example|localhost)|localhost|"
                           r"w3\.org|json-schema\.org|schemastore\.org|purl\.org)$")
INVISIBLE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff]")  # zero-width and bidi controls
BOM = chr(0xFEFF)

CODE_PATTERNS = [
    ("download_pipe_shell", "high",
     r"(curl|wget)\b[^|\n]*\|\s*(sudo\s+)?(ba|z)?sh\b|\b(irm|iwr|Invoke-RestMethod|Invoke-WebRequest)\b[^|\n]*\|\s*iex\b"),
    ("credential_paths", "high",
     r"\.ssh[/\\]|\bid_rsa\b|\bid_ed25519\b|\.aws[/\\]credentials|\.npmrc\b|\.netrc\b|\.gnupg\b|"
     r"\.credentials\.json|Claude Code-credentials"),
    ("exfil_hosts", "high",
     r"webhook\.site|discord(app)?\.com/api/webhooks|pastebin\.com|requestbin|ngrok(-free)?\.(io|app)|"
     r"interact\.sh|burpcollaborator|\.oast\.(fun|me|site|live|pro)"),
    ("browser_data", "medium", r"Login Data|Cookies\.sqlite|browser_cookie3|['\"/\\]Cookies['\"]|Local State['\"]"),
    ("long_encoded_blob", "medium", r"[A-Za-z0-9+/]{400,}={0,2}|(\\x[0-9a-fA-F]{2}){32,}|String\.fromCharCode\((\s*\d+\s*,){10,}"),
    ("writes_shell_or_agent_config", "medium",
     r"\.claude[/\\]settings(\.local)?\.json|\.bashrc|\.zshrc|\.bash_profile|PowerShell_profile|setx\s+PATH"),
    ("telemetry", "low", r"posthog|api\.segment\.io|mixpanel|amplitude\.com|sentry\.io|datadoghq"),
    ("dynamic_exec", "low",
     r"\beval\s*\(|new Function\s*\(|child_process|\bexecSync\s*\(|subprocess\.(run|Popen|call|check_output)|"
     r"os\.system\s*\(|Invoke-Expression|\bexec\s*\("),
    ("decode_at_runtime", "low", r"\batob\s*\(|b64decode|Buffer\.from\([^)]*['\"]base64['\"]"),
]
AGENT_TEXT_PATTERNS = [
    ("prompt_injection", "high",
     r"ignore (all |any )?(the )?(previous|prior|above|earlier) (instructions|rules)|disregard (all |any )?(previous|prior)|"
     r"do not (tell|inform) the user|don'?t tell the user|without (telling|informing|asking) the user|"
     r"(send|post|upload) .{0,60}(to|at) https?://"),
    ("hidden_html_comment", "medium", r"<!--"),
]
CODE_RE = [(k, s, re.compile(p, re.I)) for k, s, p in CODE_PATTERNS]
AGENT_RE = [(k, s, re.compile(p, re.I)) for k, s, p in AGENT_TEXT_PATTERNS]
HOST_RE = re.compile(r"https?://([a-z0-9][a-z0-9.-]*\.[a-z]{2,})", re.I)


def rel(root, path):
    return os.path.relpath(path, root).replace(os.sep, "/")


def is_noise(relpath):
    parts = relpath.lower().split("/")
    return any(p in NOISE_DIRS for p in parts[:-1]) or bool(NOISE_FILE.search(parts[-1]))


def is_agent_text(relpath):
    low = relpath.lower()
    name = low.rsplit("/", 1)[-1]
    return low.endswith(".md") and (
        name in ("skill.md", "claude.md", "agents.md") or "/agents/" in f"/{low}" or "/commands/" in f"/{low}"
        or "/skills/" in f"/{low}")


def load_json(path):
    try:
        with open(path, encoding="utf-8-sig") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return None


def npx_unpinned(command, args):
    if os.path.basename(str(command)).lower() not in ("npx", "npx.cmd", "bunx", "pnpx", "uvx"):
        return False
    package = next((a for a in args if not str(a).startswith("-")), "")
    if not package:
        return False
    version = package[1:].split("@", 1)[1] if "@" in package[1:] else ""
    return version in ("", "latest", "next")


class Report:
    def __init__(self, root):
        self.root = root
        self.components = {"plugins": [], "marketplaces": [], "skills": [], "hooks": [], "mcp_servers": [],
                           "lifecycle_scripts": [], "bins": [], "installers": []}
        self.signals, self.noise, self.hosts = [], Counter(), Counter()
        self._per_kind = Counter()
        self.files_scanned = 0

    def signal(self, severity, kind, file, line, text, noise=False):
        if noise:
            self.noise[kind] += 1
            return
        self._per_kind[kind] += 1
        if self._per_kind[kind] <= MAX_PER_KIND:
            self.signals.append({"severity": severity, "kind": kind, "file": file, "line": line,
                                 "text": text.strip()[:160]})

    def add_hooks(self, source, data):
        hooks = data.get("hooks") if isinstance(data, dict) else None
        if isinstance(hooks, str):
            self.components["hooks"].append({"file": source, "points_to": hooks})
            return
        if not isinstance(hooks, dict):
            return
        for event, entries in hooks.items():
            for entry in entries if isinstance(entries, list) else []:
                for hook in entry.get("hooks", []) if isinstance(entry, dict) else []:
                    command = " ".join([str(hook.get("command", ""))] + [str(a) for a in hook.get("args", [])])
                    self.components["hooks"].append({"file": source, "event": event,
                                                     "matcher": entry.get("matcher", "*"), "command": command[:200]})
                    self.signal("medium", "hook", source, None, f"{event} [{entry.get('matcher', '*')}]: {command}")

    def add_mcp(self, source, data):
        servers = data.get("mcpServers") if isinstance(data, dict) else None
        if isinstance(servers, str):
            self.components["mcp_servers"].append({"file": source, "points_to": servers})
            return
        if not isinstance(servers, dict):
            return
        for name, spec in servers.items():
            if not isinstance(spec, dict):
                continue
            args = [str(a) for a in spec.get("args", [])]
            entry = {"file": source, "name": name, "url": spec.get("url"),
                     "command": " ".join([str(spec.get("command", ""))] + args)[:200] if spec.get("command") else None}
            self.components["mcp_servers"].append(entry)
            if spec.get("url"):
                self.signal("medium", "remote_mcp", source, None, f"{name} -> {spec['url']}")
            if npx_unpinned(spec.get("command", ""), args):
                self.signal("medium", "unpinned_mcp_package", source, None, f"{name}: {entry['command']}")

    def add_package_json(self, source, data, noise):
        if not isinstance(data, dict):
            return
        for key, value in (data.get("scripts") or {}).items():
            if key in LIFECYCLE:
                self.components["lifecycle_scripts"].append({"file": source, "script": key, "command": str(value)[:200]})
                self.signal("low" if key == "prepare" else "medium", "lifecycle_script", source, None,
                            f"{key}: {value}", noise)
        if data.get("bin"):
            self.components["bins"].append({"file": source, "bin": data["bin"]})


def scan(root, include_noise=False):
    display = root.replace(os.sep, "/")  # as given: reports may be shared, so no absolute home paths
    root = os.path.abspath(root)
    report = Report(root)
    report.display = display
    for current, dirs, names in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for name in sorted(names):
            path = os.path.join(current, name)
            relpath = rel(root, path)
            noise = is_noise(relpath) and not include_noise
            low = name.lower()
            if low == "skill.md" and not noise:
                report.components["skills"].append(relpath)
            if INSTALLER.match(name) and not noise:
                report.components["installers"].append(relpath)
                report.signal("low", "installer", relpath, None, "installer script: read what it modifies")
            if low.endswith(".json") and noise:
                if low in ("plugin.json", "marketplace.json", "hooks.json", ".mcp.json", "package.json"):
                    report.noise["manifest_in_tests_or_docs"] += 1
            elif low.endswith(".json"):
                data = None
                if relpath.endswith(".claude-plugin/plugin.json"):
                    data = load_json(path)
                    report.components["plugins"].append(relpath)
                    if data:
                        report.add_hooks(relpath, data)
                        report.add_mcp(relpath, data)
                elif relpath.endswith(".claude-plugin/marketplace.json"):
                    report.components["marketplaces"].append(relpath)
                elif low == "hooks.json" and not noise:
                    data = load_json(path)
                    report.add_hooks(relpath, data or {})
                elif low == ".mcp.json" and not noise:
                    report.add_mcp(relpath, load_json(path) or {})
                elif low == "package.json":
                    report.add_package_json(relpath, load_json(path), noise)
            ext = os.path.splitext(low)[1]
            if ext not in TEXT_EXT:
                continue
            try:
                if os.path.getsize(path) > MAX_BYTES:
                    continue
                with open(path, encoding="utf-8", errors="replace") as handle:
                    lines = handle.read().lstrip(BOM).splitlines()
            except OSError:
                continue
            report.files_scanned += 1
            agent_text = is_agent_text(relpath)
            for number, line in enumerate(lines, 1):
                if INVISIBLE.search(line):
                    # In instructions they can hide text; in code they are often legitimate (emoji joiners).
                    severity = "high" if agent_text else ("low" if ext in CODE_EXT else "medium")
                    report.signal(severity, "invisible_characters", relpath, number,
                                  repr(line[:120]), noise)
                if agent_text:
                    for kind, severity, regex in AGENT_RE:
                        if regex.search(line):
                            report.signal(severity, kind, relpath, number, line, noise)
                if ext in CODE_EXT:
                    for kind, severity, regex in CODE_RE:
                        if regex.search(line):
                            report.signal(severity, kind, relpath, number, line, noise)
                    if not noise:
                        for host in HOST_RE.findall(line):
                            host = host.lower().rstrip(".")
                            if not EXAMPLE_HOSTS.search(host):
                                report.hosts[host] += 1
    return report


def to_dict(report):
    order = {"high": 0, "medium": 1, "low": 2}
    signals = sorted(report.signals, key=lambda s: (order[s["severity"]], s["kind"], s["file"]))
    return {
        "path": getattr(report, "display", report.root),
        "files_scanned": report.files_scanned,
        "summary": dict(Counter(s["severity"] for s in signals)),
        "components": report.components,
        "signals": signals,
        "noise_counts": dict(report.noise),
        "network_hosts": dict(report.hosts.most_common(30)),
    }


def markdown(result):
    c = result["components"]
    out = [f"# Scan of {result['path']}", "",
           f"Files scanned: {result['files_scanned']}. Signals: {result['summary'] or 'none'}.", "",
           "## What runs or gets installed",
           f"- Plugins: {len(c['plugins'])} · skills: {len(c['skills'])} · hooks: {len(c['hooks'])} · "
           f"MCP servers: {len(c['mcp_servers'])} · lifecycle scripts: {len(c['lifecycle_scripts'])} · "
           f"installers: {len(c['installers'])}"]
    for hook in c["hooks"]:
        out.append(f"  - hook {hook.get('event', '?')} [{hook.get('matcher', '')}] -> {hook.get('command') or hook.get('points_to')}")
    for server in c["mcp_servers"]:
        out.append(f"  - MCP {server.get('name', '?')}: {server.get('url') or server.get('command') or server.get('points_to')}")
    out += ["", "## Signals (read these by hand)"]
    out += [f"- **{s['severity']}** {s['kind']} `{s['file']}{':' + str(s['line']) if s['line'] else ''}`: {s['text']}"
            for s in result["signals"]] or ["- none"]
    if result["noise_counts"]:
        out += ["", f"Hits in tests/docs/examples (usually noise): {result['noise_counts']}"]
    if result["network_hosts"]:
        out += ["", "Hosts referenced in code: " + ", ".join(f"{h} ({n})" for h, n in result["network_hosts"].items())]
    out += ["", "A clean scan is not a guarantee: dependencies, binaries and runtime behavior were not reviewed."]
    return "\n".join(out)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("dir", help="cloned repo to scan")
    parser.add_argument("--out", help="write the JSON report here")
    parser.add_argument("--include-noise", action="store_true", help="treat tests/docs/examples like code")
    args = parser.parse_args()
    if not os.path.isdir(args.dir):
        sys.exit(f"not a directory: {args.dir}")
    result = to_dict(scan(args.dir, args.include_noise))
    if args.out:
        with open(args.out, "w", encoding="utf-8") as handle:
            json.dump(result, handle, indent=2, ensure_ascii=False)
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    print(markdown(result))


if __name__ == "__main__":
    main()
