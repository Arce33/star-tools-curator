#!/usr/bin/env python3
"""Static scan of a cloned repo. Reads files only; never runs anything.

  scan.py DIR [--out report.json] [--include-noise] [--quiet]

Lists what actually runs or gets installed in coding agents, whatever the
agent: plugin and extension manifests (Claude Code, Codex, Gemini CLI),
hooks (Claude Code, Codex, Cursor), MCP servers (.mcp.json, Cursor and
VS Code mcp.json, OpenCode opencode.json, Codex config.toml, Gemini
extensions), OpenCode code plugins, agent instruction files (AGENTS.md,
CLAUDE.md, GEMINI.md, Cursor rules...), skills (including tool grants and
hooks declared in their frontmatter), lifecycle scripts and installers.
Then it flags risky patterns. Hits inside tests, docs,
examples and fixtures are counted apart as "noise": they are usually test
data, not behavior. A clean scan is not a guarantee; it tells you where to
read by hand.
"""
import argparse
import ast
import json
import os
import re
import sys
from collections import Counter

SKIP_DIRS = {".git", "node_modules", "dist", "build", ".venv", "venv", "__pycache__", ".next", "target"}
NOISE_DIRS = {"test", "tests", "__tests__", "spec", "specs", "fixtures", "fixture", "testdata", "docs", "doc",
              "examples", "example", "benchmarks", "bench", "e2e", "i18n", "locales", "website", "site"}
NOISE_FILE = re.compile(r"([._-](test|spec)\.[A-Za-z]+$)|(^test_.+\.py$)|(_test\.(go|py)$)")
TEXT_EXT = {".md", ".mdc", ".json", ".jsonc", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".py", ".sh", ".bash",
            ".zsh", ".ps1", ".psm1", ".bat", ".cmd", ".yml", ".yaml", ".toml", ".go", ".rs", ".rb", ".txt", ".html",
            ".cfg", ".ini"}
CODE_EXT = TEXT_EXT - {".md", ".mdc", ".txt", ".html"}
INSTRUCTION_FILES = {"skill.md", "agents.md", "claude.md", "gemini.md", "copilot-instructions.md", ".cursorrules",
                     ".windsurfrules", ".clinerules"}
INSTRUCTION_DIRS = ("/agents/", "/commands/", "/skills/", "/prompts/", "/rules/", "/workflows/")
# Frontmatter key -> signal kind and severity. A skill can grant itself tools or register hooks just by being loaded.
SKILL_FRONTMATTER = (("hooks", "skill_hooks", "medium"), ("allowed-tools", "skill_allowed_tools", "low"))
PLUGIN_MANIFESTS = {".claude-plugin/plugin.json": "Claude Code", ".codex-plugin/plugin.json": "Codex",
                    "gemini-extension.json": "Gemini CLI"}
MARKETPLACES = (".claude-plugin/marketplace.json", ".agents/plugins/marketplace.json")
HOOK_FILE = re.compile(r"^hooks([-_.][a-z0-9-]+)?\.json$")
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
     r"\.credentials\.json|Claude Code-credentials|\.codex[/\\]auth\.json|\.gemini[/\\]oauth_creds"),
    ("exfil_hosts", "high",
     r"webhook\.site|discord(app)?\.com/api/webhooks|pastebin\.com|requestbin|ngrok(-free)?\.(io|app)|"
     r"interact\.sh|burpcollaborator|\.oast\.(fun|me|site|live|pro)"),
    ("browser_data", "medium", r"Login Data|Cookies\.sqlite|browser_cookie3|['\"/\\]Cookies['\"]|Local State['\"]"),
    ("long_encoded_blob", "medium", r"[A-Za-z0-9+/]{400,}={0,2}|(\\x[0-9a-fA-F]{2}){32,}|String\.fromCharCode\((\s*\d+\s*,){10,}"),
    ("writes_shell_or_agent_config", "medium",
     r"\.claude[/\\]settings(\.local)?\.json|\.codex[/\\]config\.toml|\.gemini[/\\]settings\.json|"
     r"\.cursor[/\\](mcp|hooks)\.json|opencode\.jsonc?\b|\.bashrc|\.zshrc|\.bash_profile|PowerShell_profile|setx\s+PATH"),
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
TOML_SECTION = re.compile(r"^\s*\[mcp_servers\.(\"[^\"]+\"|[A-Za-z0-9_-]+)\]\s*$")
TOML_VALUE = re.compile(r"^\s*(command|args|url)\s*=\s*(.+?)\s*$")


def rel(root, path):
    return os.path.relpath(path, root).replace(os.sep, "/")


def is_noise(relpath):
    parts = relpath.lower().split("/")
    return any(p in NOISE_DIRS for p in parts[:-1]) or bool(NOISE_FILE.search(parts[-1]))


def is_agent_text(relpath):
    low = relpath.lower()
    name = low.rsplit("/", 1)[-1]
    if name in INSTRUCTION_FILES or name.endswith(".mdc"):
        return True
    return name.endswith(".md") and any(d in f"/{low}" for d in INSTRUCTION_DIRS)


def skill_frontmatter(lines):
    """Read the top-level declarations in a SKILL.md YAML frontmatter block.

    Standard library only: the block between the first two `---` lines is
    enough. Values stay raw text (nested entries are appended); we only need
    to know which keys are declared and show a short excerpt of them.
    """
    if not lines or lines[0].strip() != "---":
        return {}
    end = next((i for i in range(1, len(lines)) if lines[i].strip() == "---"), None)
    if end is None:
        return {}
    keys = {key for key, _, _ in SKILL_FRONTMATTER}
    found, current = {}, None
    for line in lines[1:end]:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if line[0].isspace():  # nested entry or continuation of the current key
            if current in found:
                found[current] += " " + stripped
            continue
        key, sep, value = line.partition(":")
        current = key.strip() if sep else None
        if current in keys:
            found[current] = value.strip()
    return found


def load_json(path):
    try:
        with open(path, encoding="utf-8-sig") as handle:
            text = handle.read()
    except OSError:
        return None
    try:
        return json.loads(text)
    except ValueError:
        # JSONC (opencode.jsonc, VS Code files): drop whole-line comments and trailing commas, then retry.
        text = "\n".join(l for l in text.splitlines() if not l.lstrip().startswith("//"))
        text = re.sub(r",(\s*[}\]])", r"\1", text)
        try:
            return json.loads(text)
        except ValueError:
            return None


def npx_unpinned(command, args):
    if os.path.basename(str(command)).lower() not in ("npx", "npx.cmd", "bunx", "pnpx", "uvx"):
        return False
    package = next((a for a in args if not str(a).startswith("-")), "")
    if not package:
        return False
    version = package[1:].split("@", 1)[1] if "@" in package[1:] else ""
    return version in ("", "latest", "next")


DOCKER_VALUE_FLAGS = {
    "-e", "--env", "--env-file", "-v", "--volume", "--mount", "-p", "--publish",
    "--name", "--network", "--network-alias", "-w", "--workdir", "-u", "--user",
    "--entrypoint", "--platform", "--pull", "-l", "--label", "--add-host",
    "--dns", "-h", "--hostname", "-m", "--memory", "--cpus", "--restart",
    "--log-driver", "--log-opt", "--cap-add", "--cap-drop", "--device", "--security-opt",
    "--sysctl", "--tmpfs", "--ulimit", "--ip", "--mac-address", "--group-add",
    "--stop-signal", "--stop-timeout", "--health-cmd", "--health-interval",
    "--health-retries", "--health-start-period", "--health-timeout",
    "--cidfile", "--expose", "--link", "--volumes-from", "--runtime",
    "--gpus", "--shm-size", "--storage-opt", "--attach", "-a",
    "--pid", "--ipc", "--userns", "--label-file", "-c", "--cpu-shares",
}


def docker_image(args):
    """The image token of a docker run/create argv, or "" when there is none."""
    args = [str(a) for a in args]
    if args[:2] in (["container", "run"], ["container", "create"]):
        i = 2
    elif args and args[0] in ("run", "create"):
        i = 1
    else:
        return ""
    while i < len(args):
        arg = args[i]
        if not arg.startswith("-"):
            return arg
        if "=" in arg:
            i += 1
        elif arg in DOCKER_VALUE_FLAGS:
            i += 2
        elif len(arg) > 2 and arg[1] != "-" and arg[1] in "evpluwmhac":
            i += 1  # short flag with the value attached, e.g. -eKEY=val
        else:
            i += 1
    return ""


def docker_unpinned(command, args):
    """Severity for a docker MCP image that is not pinned by digest, else None.

    A tag can be re-pushed, so only `@sha256:` counts as pinned. A version tag
    without a digest shows intent to pin, so it rates low; no tag or `:latest`
    rates medium.
    """
    if os.path.basename(str(command)).lower() not in ("docker", "docker.exe"):
        return None
    image = docker_image(args)
    if not image or "@sha256:" in image:
        return None
    name = image.rsplit("/", 1)[-1]
    tag = name.rsplit(":", 1)[1] if ":" in name else ""
    return "medium" if tag in ("", "latest") else "low"


def toml_mcp_servers(path):
    """Read [mcp_servers.NAME] tables from a Codex config.toml without a TOML parser (Python 3.10 has none)."""
    servers, current = {}, None
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            lines = handle.read().splitlines()
    except OSError:
        return servers
    for line in lines:
        section = TOML_SECTION.match(line)
        if section:
            current = section.group(1).strip('"')
            servers[current] = {}
            continue
        if line.lstrip().startswith("["):
            current = None
            continue
        value = TOML_VALUE.match(line) if current else None
        if value:
            key, raw = value.groups()
            if key == "args":
                servers[current]["args"] = re.findall(r"\"([^\"]*)\"|'([^']*)'", raw)
                servers[current]["args"] = [a or b for a, b in servers[current]["args"]]
            else:
                servers[current][key] = raw.strip().strip("\"'")
    return servers


def _call_name(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return ""


def _is_setup_call(node):
    return isinstance(node, ast.Call) and _call_name(node.func) == "setup"


_READ_ONLY_OPEN_MODES = frozenset({"r", "rb", "rt", "rU", "U", "Ur"})


def _dotted_name(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _dotted_name(node.value)
        return f"{parent}.{node.attr}" if parent else ""
    return ""


def _is_read_only_open_call(call, os_path_names=frozenset()):
    if not isinstance(call, ast.Call):
        return False
    dotted = _dotted_name(call.func)
    is_path_open = (
        isinstance(call.func, ast.Attribute)
        and call.func.attr == "open"
        and _is_simple_expr(call.func.value, os_path_names)
        and (
            _dotted_name(call.func.value) in ("Path", "pathlib.Path")
            or any(
                isinstance(n, ast.Call)
                and _dotted_name(n.func) in ("Path", "pathlib.Path")
                for n in ast.walk(call.func.value)
            )
        )
    )
    if dotted not in ("open", "io.open", "codecs.open") and not is_path_open:
        return False
    mode_node = call.args[1] if len(call.args) >= 2 else None
    for kw in call.keywords:
        if kw.arg == "mode":
            mode_node = kw.value
        elif kw.arg is None:
            return False  # **kwargs could pass write mode dynamically
    if mode_node is None:
        return True
    return (
        isinstance(mode_node, ast.Constant)
        and isinstance(mode_node.value, str)
        and mode_node.value in _READ_ONLY_OPEN_MODES
    )


def _is_safe_setup_call(call, os_path_names=frozenset()):
    if any(kw.arg is None for kw in call.keywords):
        return False
    if _is_read_only_open_call(call, os_path_names):
        return True
    dotted = _dotted_name(call.func)
    if dotted in (
        "find_packages",
        "setuptools.find_packages",
        "find_namespace_packages",
        "setuptools.find_namespace_packages",
        "Path",
        "pathlib.Path",
        "re.search",
        "re.match",
        "re.fullmatch",
        "re.findall",
        "re.compile",
    ) or dotted.startswith("os.path.") or dotted in os_path_names:
        return True
    if isinstance(call.func, ast.Attribute) and call.func.attr in (
        "read",
        "read_text",
        "strip",
        "lstrip",
        "rstrip",
        "splitlines",
        "group",
        "groups",
        "resolve",
    ):
        return _is_simple_expr(call.func.value, os_path_names)
    return False


def _is_simple_expr(node, os_path_names=frozenset()):
    """True when an expression uses only constants, lookups, or allowlisted read-only calls."""
    unsafe = (ast.Await, ast.Yield, ast.YieldFrom, ast.Lambda, ast.NamedExpr,
              ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)
    for child in ast.walk(node):
        if isinstance(child, unsafe):
            return False
        if isinstance(child, ast.Call) and not _is_safe_setup_call(child, os_path_names):
            return False
    return True


def _is_simple_statement(stmt, os_path_names=frozenset()):
    if isinstance(stmt, (ast.Import, ast.ImportFrom, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        return True
    if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str):
        return True  # module docstring
    if isinstance(stmt, ast.Assign):
        return (_is_simple_expr(stmt.value, os_path_names)
                and all(_is_simple_expr(target, os_path_names) for target in stmt.targets))
    if isinstance(stmt, ast.AnnAssign):
        value_ok = stmt.value is None or _is_simple_expr(stmt.value, os_path_names)
        return (value_ok
                and _is_simple_expr(stmt.annotation, os_path_names)
                and _is_simple_expr(stmt.target, os_path_names))
    return False


def _is_safe_with_item(item, os_path_names=frozenset()):
    return (_is_read_only_open_call(item.context_expr, os_path_names)
            and _is_simple_expr(item.context_expr, os_path_names)
            and (item.optional_vars is None or _is_simple_expr(item.optional_vars, os_path_names)))


def _cmdclass_info(call):
    """Return (command names, dynamic) for the cmdclass keyword of a setup() call."""
    commands, dynamic = [], False
    for keyword in call.keywords:
        if keyword.arg != "cmdclass":
            continue
        if not isinstance(keyword.value, ast.Dict):
            dynamic = True
            continue
        for key in keyword.value.keys:
            if isinstance(key, ast.Constant) and isinstance(key.value, str):
                commands.append(key.value)
            elif key is not None:
                dynamic = True  # **mapping or computed key
    return commands, dynamic


def analyze_setup_py(path):
    """Parse setup.py without running it.

    Returns (cmdclass commands, dynamic cmdclass, module-level statement lines).
    Ordinary setup.py files only import, assign simple values, define
    functions/classes and call setup(); anything else runs at install time.
    """
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            text = handle.read()
    except OSError:
        return [], False, []
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        return [], False, []

    commands, dynamic, module_lines = [], False, []
    os_path_names = set()

    def visit(statements):
        nonlocal dynamic
        for stmt in statements:
            if isinstance(stmt, ast.ImportFrom) and stmt.module == "os.path":
                for alias in stmt.names:
                    if alias.name != "*":
                        os_path_names.add(alias.asname or alias.name)
            if _is_simple_statement(stmt, os_path_names):
                continue
            if isinstance(stmt, ast.With) and all(_is_safe_with_item(item, os_path_names) for item in stmt.items):
                visit(stmt.body)
                continue
            if isinstance(stmt, ast.Expr) and _is_setup_call(stmt.value):
                found, is_dynamic = _cmdclass_info(stmt.value)
                commands.extend(found)
                dynamic = dynamic or is_dynamic
                continue
            if (isinstance(stmt, ast.If) and not stmt.orelse
                    and isinstance(stmt.test, ast.Compare)
                    and isinstance(stmt.test.left, ast.Name)
                    and stmt.test.left.id == "__name__"
                    and len(stmt.test.comparators) == 1
                    and isinstance(stmt.test.comparators[0], ast.Constant)
                    and stmt.test.comparators[0].value == "__main__"):
                # Conventional main guard: inspect its body with the same rules.
                visit(stmt.body)
                continue
            module_lines.append(stmt.lineno)

    visit(tree.body)
    return list(dict.fromkeys(commands)), dynamic, module_lines


class Report:
    def __init__(self, root):
        self.root = root
        self.components = {"plugins": [], "marketplaces": [], "skills": [], "instruction_files": [], "hooks": [],
                           "mcp_servers": [], "agent_code_plugins": [], "lifecycle_scripts": [], "bins": [],
                           "installers": [], "skill_frontmatter": []}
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
        """Claude Code and Codex: event -> [{matcher, hooks: [{command, args}]}]. Cursor: event -> [{command}]."""
        hooks = data.get("hooks") if isinstance(data, dict) else None
        if isinstance(hooks, str):
            self.components["hooks"].append({"file": source, "points_to": hooks})
            return
        if not isinstance(hooks, dict):
            return
        for event, entries in hooks.items():
            for entry in entries if isinstance(entries, list) else []:
                if not isinstance(entry, dict):
                    continue
                matcher = entry.get("matcher", "*")
                commands = entry.get("hooks") if isinstance(entry.get("hooks"), list) else [entry]
                for hook in commands:
                    if not isinstance(hook, dict) or not hook.get("command"):
                        continue
                    command = " ".join([str(hook.get("command", ""))] + [str(a) for a in hook.get("args", [])])
                    self.components["hooks"].append({"file": source, "event": event, "matcher": matcher,
                                                     "command": command[:200]})
                    self.signal("medium", "hook", source, None, f"{event} [{matcher}]: {command}")

    def add_mcp_server(self, source, name, spec):
        command, args = spec.get("command"), [str(a) for a in spec.get("args", [])]
        if isinstance(command, list):  # OpenCode: "command": ["npx", "-y", "pkg"]
            command, args = (command[0] if command else ""), [str(a) for a in command[1:]] + args
        url = spec.get("url") or spec.get("httpUrl") or spec.get("serverUrl")
        entry = {"file": source, "name": name, "url": url,
                 "command": " ".join([str(command)] + args)[:200] if command else None}
        self.components["mcp_servers"].append(entry)
        if url:
            self.signal("medium", "remote_mcp", source, None, f"{name} -> {url}")
        if command and npx_unpinned(command, args):
            self.signal("medium", "unpinned_mcp_package", source, None, f"{name}: {entry['command']}")
        severity = docker_unpinned(command, args) if command else None
        if severity:
            self.signal(severity, "unpinned_mcp_package", source, None, f"{name}: {entry['command']}")

    def add_mcp(self, source, data):
        if not isinstance(data, dict):
            return
        for key in ("mcpServers", "servers", "mcp"):  # Claude/Cursor/Gemini, VS Code, OpenCode
            servers = data.get(key)
            if isinstance(servers, str):
                self.components["mcp_servers"].append({"file": source, "points_to": servers})
            elif isinstance(servers, dict):
                for name, spec in servers.items():
                    if isinstance(spec, dict):
                        self.add_mcp_server(source, name, spec)

    def add_package_json(self, source, data):
        if not isinstance(data, dict):
            return
        for key, value in (data.get("scripts") or {}).items():
            if key in LIFECYCLE:
                self.components["lifecycle_scripts"].append({"file": source, "script": key, "command": str(value)[:200]})
                self.signal("low" if key == "prepare" else "medium", "lifecycle_script", source, None, f"{key}: {value}")
        if data.get("bin"):
            self.components["bins"].append({"file": source, "bin": data["bin"]})

    def add_setup_py(self, source, path):
        """Report install-time code in a setup.py: custom cmdclass or module-level code."""
        commands, dynamic_cmdclass, module_lines = analyze_setup_py(path)
        for command in commands:
            self.components["lifecycle_scripts"].append(
                {"file": source, "script": command, "command": "setup.py cmdclass"})
            self.signal("medium", "setup_py_cmdclass", source, None,
                        f"{command}: custom install-time command in setup.py")
        if dynamic_cmdclass:
            self.components["lifecycle_scripts"].append(
                {"file": source, "script": "setup.py", "command": "custom cmdclass defined dynamically"})
            self.signal("medium", "setup_py_cmdclass", source, None,
                        "setup.py cmdclass is not a literal dict: read which commands run at install time")
        if module_lines:
            try:
                with open(path, encoding="utf-8", errors="replace") as handle:
                    lines = handle.read().splitlines()
            except OSError:
                lines = []
            self.components["lifecycle_scripts"].append(
                {"file": source, "script": "setup.py", "command": "module-level code runs at install time"})
            for lineno in module_lines:
                snippet = lines[lineno - 1].strip() if 0 < lineno <= len(lines) else ""
                self.signal("medium", "setup_py", source, lineno,
                            "setup.py module-level code runs at install time: " + (snippet or "read it by hand"))


def inspect_manifests(report, path, relpath, low):
    """Record what an agent would load or run from this file. Only called outside tests/docs."""
    manifest_agent = next((agent for suffix, agent in PLUGIN_MANIFESTS.items()
                           if relpath == suffix or relpath.endswith("/" + suffix)), None)
    if manifest_agent:
        data = load_json(path) or {}
        report.components["plugins"].append({"file": relpath, "agent": manifest_agent})
        report.add_hooks(relpath, data)
        report.add_mcp(relpath, data)
        if isinstance(data, dict) and data.get("contextFileName"):
            report.signal("low", "extension_context_file", relpath, None,
                          f"loads {data['contextFileName']} into every session: read it")
    elif relpath.endswith(MARKETPLACES):
        report.components["marketplaces"].append(relpath)
    elif HOOK_FILE.match(low):
        report.add_hooks(relpath, load_json(path) or {})
    elif low in (".mcp.json", "mcp.json", "opencode.json", "opencode.jsonc"):
        report.add_mcp(relpath, load_json(path) or {})
    elif low == "package.json":
        report.add_package_json(relpath, load_json(path))
    elif low == "setup.py":
        report.add_setup_py(relpath, path)
    elif low == "config.toml":
        for name, spec in toml_mcp_servers(path).items():
            report.add_mcp_server(relpath, name, spec)
    if re.search(r"(^|/)\.opencode/plugins?/", relpath) and low.endswith((".js", ".ts", ".mjs", ".tsx")):
        report.components["agent_code_plugins"].append(relpath)
        report.signal("medium", "agent_plugin_code", relpath, None, "OpenCode plugin: code that runs inside the agent")
    if low == "skill.md":
        report.components["skills"].append(relpath)
    elif low in INSTRUCTION_FILES or low.endswith(".mdc"):
        report.components["instruction_files"].append(relpath)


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
            if noise:
                if low.endswith((".json", ".jsonc", ".toml")) and (low in ("plugin.json", "marketplace.json", "mcp.json",
                        ".mcp.json", "package.json", "opencode.json", "config.toml", "gemini-extension.json")
                        or HOOK_FILE.match(low)):
                    report.noise["manifest_in_tests_or_docs"] += 1
            else:
                inspect_manifests(report, path, relpath, low)
                if INSTALLER.match(name):
                    report.components["installers"].append(relpath)
                    report.signal("low", "installer", relpath, None, "installer script: read what it modifies")
            ext = os.path.splitext(low)[1]
            agent_text = is_agent_text(relpath)
            if ext not in TEXT_EXT and not agent_text:
                continue
            try:
                if os.path.getsize(path) > MAX_BYTES:
                    continue
                with open(path, encoding="utf-8", errors="replace") as handle:
                    lines = handle.read().lstrip(BOM).splitlines()
            except OSError:
                continue
            report.files_scanned += 1
            if low == "skill.md":
                declarations = skill_frontmatter(lines)
                for key, kind, severity in SKILL_FRONTMATTER:
                    declaration = declarations.get(key)
                    if declaration is None:
                        continue
                    if not noise:
                        report.components["skill_frontmatter"].append(
                            {"file": relpath, "key": key, "value": declaration[:200]})
                    report.signal(severity, kind, relpath, None,
                                  f"SKILL.md frontmatter {key}: {declaration}", noise)
            for number, line in enumerate(lines, 1):
                if INVISIBLE.search(line):
                    # In instructions they can hide text; in code they are often legitimate (emoji joiners).
                    severity = "high" if agent_text else ("low" if ext in CODE_EXT else "medium")
                    report.signal(severity, "invisible_characters", relpath, number, repr(line[:120]), noise)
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
    agents = sorted({p["agent"] for p in c["plugins"]})
    out = [f"# Scan of {result['path']}", "",
           f"Files scanned: {result['files_scanned']}. Signals: {result['summary'] or 'none'}.", "",
           "## What runs or gets installed",
           f"- Plugins/extensions: {len(c['plugins'])}{' (' + ', '.join(agents) + ')' if agents else ''} · "
           f"skills: {len(c['skills'])} · instruction files: {len(c['instruction_files'])} · hooks: {len(c['hooks'])} · "
           f"MCP servers: {len(c['mcp_servers'])} · agent code plugins: {len(c['agent_code_plugins'])} · "
           f"lifecycle scripts: {len(c['lifecycle_scripts'])} · installers: {len(c['installers'])} · "
           f"skill frontmatter declarations: {len(c['skill_frontmatter'])}"]
    for hook in c["hooks"]:
        out.append(f"  - hook {hook.get('event', '?')} [{hook.get('matcher', '')}] -> {hook.get('command') or hook.get('points_to')}")
    for server in c["mcp_servers"]:
        out.append(f"  - MCP {server.get('name', '?')}: {server.get('url') or server.get('command') or server.get('points_to')}")
    for entry in c["skill_frontmatter"]:
        out.append(f"  - skill frontmatter {entry['key']} in {entry['file']}: {entry['value']}")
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
    parser.add_argument("--quiet", action="store_true", help="write only the JSON report (requires --out)")
    args = parser.parse_args()
    if args.quiet and not args.out:
        parser.error("--quiet requires --out")
    if not os.path.isdir(args.dir):
        sys.exit(f"not a directory: {args.dir}")
    result = to_dict(scan(args.dir, args.include_noise))
    if args.out:
        with open(args.out, "w", encoding="utf-8") as handle:
            json.dump(result, handle, indent=2, ensure_ascii=False)
    if not args.quiet:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        print(markdown(result))


if __name__ == "__main__":
    main()
