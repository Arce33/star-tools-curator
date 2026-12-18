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


# setup.py runs when pip installs a package. The analysis below never runs it: it parses it
# and accepts only statements that read files or compute values, through calls that resolve
# (via the file's own imports) to a short list of functions that cannot run other code.
# A name that the file defines or rebinds is never trusted for its usual meaning.

_READ_ONLY_OPEN_MODES = frozenset({"r", "rb", "rt", "rU", "U", "Ur"})
_OPEN_CALLS = frozenset({"open", "io.open", "codecs.open"})
# Calls whose result is a path, file contents, a file listing or a match: methods may be called on it.
_TRUSTED_RESULTS = frozenset({
    "pathlib.Path", "setuptools.find_packages", "setuptools.find_namespace_packages",
    "re.search", "re.match", "re.fullmatch", "re.findall", "re.compile", "str", "glob.glob", "os.listdir",
})
# Calls that cannot run other code, but whose result may hold any object passed to them.
_SAFE_CALLS = _TRUSTED_RESULTS | frozenset({
    "print", "list", "dict", "tuple", "set", "len", "int", "bool", "isinstance", "hasattr",
    "os.environ.get", "os.getenv", "sys.exit", "sys.stderr.write", "sys.stdout.write",
    "platform.system", "platform.machine", "platform.python_implementation", "sysconfig.get_config_var",
    "setuptools.Extension", "distutils.core.Extension", "distutils.extension.Extension",
    "RuntimeError", "SystemExit", "ImportError", "ValueError",
})
# Methods of strings, paths, files, regex patterns and matches that only read.
_SAFE_METHODS = frozenset({
    "read", "read_text", "readline", "readlines", "strip", "lstrip", "rstrip", "splitlines", "split",
    "rsplit", "replace", "lower", "upper", "startswith", "endswith", "partition", "rpartition", "join",
    "format", "encode", "decode", "search", "match", "fullmatch", "findall", "group", "groups",
    "resolve", "joinpath", "exists", "is_file", "is_dir", "glob", "rglob", "iterdir", "as_posix",
})
# List methods allowed on a trusted list when what they add is trusted too.
_GROW_METHODS = frozenset({"append", "extend"})
_SETUP_CALLS = frozenset({"setuptools.setup", "distutils.core.setup", "numpy.distutils.core.setup",
                          "skbuild.setup"})
_SAFE_DECORATORS = frozenset({"staticmethod", "classmethod", "property"})
# Methods that run when a class is subclassed, subscripted or used as an attribute, not when called.
_CLASS_HOOKS = frozenset({"__init_subclass__", "__set_name__", "__class_getitem__"})
_UNSAFE_NODES = (ast.Await, ast.Yield, ast.YieldFrom, ast.Lambda, ast.NamedExpr)
_COMPREHENSIONS = (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)


def _scope_bindings(statements, params=()):
    """Map each name bound in one scope to how it is bound: an import gives the qualified name it
    brings in (``os.path.join``), a def or class gives its node, anything else gives None.
    Function and class bodies are their own scopes and are not entered."""
    bindings, star = {}, False

    def add(name, origin):
        bindings.setdefault(name, []).append(origin)

    for name in params:
        add(name, None)
    stack = list(statements)
    while stack:
        node = stack.pop()
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.asname:
                    add(alias.asname, alias.name)
                else:
                    top = alias.name.split(".")[0]
                    add(top, top)
        elif isinstance(node, ast.ImportFrom):
            module = "." * node.level + (node.module or "")
            for alias in node.names:
                if alias.name == "*":
                    star = True
                else:
                    add(alias.asname or alias.name, f"{module}.{alias.name}")
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            add(node.name, node)
            # Decorators, defaults and bases are evaluated in this scope; the body is not.
            stack.extend(node.decorator_list)
            if isinstance(node, ast.ClassDef):
                stack.extend(node.bases)
                stack.extend(keyword.value for keyword in node.keywords)
            else:
                stack.extend(d for d in node.args.defaults + node.args.kw_defaults if d is not None)
            continue
        elif isinstance(node, ast.Lambda):
            continue
        elif isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            add(node.id, None)
        elif isinstance(node, ast.ExceptHandler) and node.name:
            add(node.name, None)
        elif isinstance(node, (ast.MatchAs, ast.MatchStar)) and node.name:
            add(node.name, None)
        elif isinstance(node, ast.MatchMapping) and node.rest:
            add(node.rest, None)
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            for name in node.names:
                add(name, None)
        stack.extend(ast.iter_child_nodes(node))
    return bindings, star


def _stored_names(node):
    return {n.id for n in ast.walk(node) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)}


def _handler_start(before, try_stmt, handler):
    """Trusted names when an except block starts: the try block may have stopped anywhere, so
    nothing it assigned can be counted on."""
    assigned = set().union(*(_stored_names(s) for s in try_stmt.body)) if try_stmt.body else set()
    return before - assigned - {handler.name}


class _Scope:
    """Names bound in one scope (bindings None: the module) and which of them hold trusted values:
    paths, file contents, matches, or containers of those."""

    def __init__(self, bindings=None, parent=None, safe=()):
        self.bindings, self.parent, self.safe = bindings, parent, set(safe)
        self.returns_trusted = True  # in a function: every `return` gives a trusted value

    def child(self, bindings):
        return _Scope(bindings, self)

    def is_safe(self, name):
        scope = self
        while scope is not None:
            if scope.bindings is None or name in scope.bindings:
                return name in scope.safe
            scope = scope.parent
        return False


class _SetupPyAnalyzer:
    def __init__(self, tree, base_dir):
        self.bindings, self.star_import = _scope_bindings(tree.body)
        for node in ast.walk(tree):  # `global x` inside a function rebinds the module's x
            if isinstance(node, (ast.Global, ast.Nonlocal)):
                for name in node.names:
                    self.bindings.setdefault(name, []).append(None)
        self.base_dir = base_dir
        self.safe_functions = set()
        self.trusted_functions = set()  # safe functions whose every `return` gives a trusted value
        self.module_constants = set()  # bound once, to a trusted value: usable inside functions
        self.commands, self.dynamic, self.lines, self.recorded = [], False, [], set()
        self._calls = {}  # (call node, scope) -> safe: each call is judged once

    # Names --------------------------------------------------------------------------------

    def resolve(self, name, scope):
        """The qualified names a name can refer to, or None when the file binds it to anything else."""
        while scope is not None and scope.bindings is not None:
            if name in scope.bindings:
                return self._imports_only(scope.bindings[name])
            scope = scope.parent
        if self.star_import:
            return None
        origins = self.bindings.get(name)
        if not origins:
            return frozenset({name})  # a builtin, or undefined
        return self._imports_only(origins)

    @staticmethod
    def _imports_only(origins):
        return frozenset(origins) if all(isinstance(origin, str) for origin in origins) else None

    def qualified(self, node, scope):
        if isinstance(node, ast.Name):
            return self.resolve(node.id, scope)
        if isinstance(node, ast.Attribute):
            base = self.qualified(node.value, scope)
            return frozenset(f"{name}.{node.attr}" for name in base) if base else None
        return None

    def is_local_variable(self, name, scope):
        """A name this file only ever assigns to: not an import, a def or a class."""
        origins = None
        while scope is not None and scope.bindings is not None:
            if name in scope.bindings:
                origins = scope.bindings[name]
                break
            scope = scope.parent
        if origins is None:
            origins = self.bindings.get(name)
        return bool(origins) and all(origin is None for origin in origins)

    def is_local_function(self, node, scope):
        """A module-level function of this file whose body only reads files."""
        if not isinstance(node, ast.Name):
            return False
        while scope is not None and scope.bindings is not None:
            if node.id in scope.bindings:
                return False
            scope = scope.parent
        origins = self.bindings.get(node.id) or []
        return not self.star_import and len(origins) == 1 and origins[0] in self.safe_functions

    def imports_local_module(self, stmt):
        """Importing a module that ships next to setup.py runs its code at install time."""
        if isinstance(stmt, ast.ImportFrom):
            if stmt.level:
                return True
            modules = [stmt.module or ""]
        else:
            modules = [alias.name for alias in stmt.names]
        for module in modules:
            top = module.split(".")[0]
            if top and (os.path.isfile(os.path.join(self.base_dir, top + ".py"))
                        or os.path.isdir(os.path.join(self.base_dir, top))):
                return True
        return False

    # Expressions --------------------------------------------------------------------------

    @staticmethod
    def read_only(call, mode_index):
        if any(isinstance(arg, ast.Starred) for arg in call.args) or any(k.arg is None for k in call.keywords):
            return False  # the mode could come through *args or **kwargs
        mode = call.args[mode_index] if len(call.args) > mode_index else None
        for keyword in call.keywords:
            if keyword.arg == "mode":
                mode = keyword.value
        if mode is None:
            return True
        return isinstance(mode, ast.Constant) and isinstance(mode.value, str) and mode.value in _READ_ONLY_OPEN_MODES

    def is_read_only_open(self, call, scope):
        if not isinstance(call, ast.Call):
            return False
        names = self.qualified(call.func, scope)
        if names and names <= _OPEN_CALLS:
            # open() calls `opener` (8th argument), a function of the caller's choice.
            if len(call.args) > 7 or any(keyword.arg == "opener" for keyword in call.keywords):
                return False
            return self.read_only(call, 1) and self.safe_arguments(call, scope)
        if isinstance(call.func, ast.Attribute) and call.func.attr == "open":  # Path(...).open(mode)
            return (self.safe_value(call.func.value, scope) and self.read_only(call, 0)
                    and self.safe_arguments(call, scope))
        return False

    def safe_arguments(self, call, scope):
        values = [arg.value if isinstance(arg, ast.Starred) else arg for arg in call.args]
        return all(self.safe_expr(value, scope) for value in values + [k.value for k in call.keywords])

    def safe_call(self, call, scope):
        """True when the callee and every argument are safe; judged once per call and scope."""
        key = (call, scope)
        if key not in self._calls:
            self._calls[key] = self._safe_call(call, scope)
        return self._calls[key]

    def _safe_call(self, call, scope):
        if self.is_read_only_open(call, scope):
            return True
        names = self.qualified(call.func, scope)
        if names and names <= _SETUP_CALLS:  # setup() inside a helper function
            self.record_setup(call)
            return all(self.safe_expr(value, scope) for value in _setup_values(call))
        if names and all(name in _SAFE_CALLS or name.startswith("os.path.") for name in names):
            if "print" in names:  # print() calls file.write(): only on the real stdout or stderr
                for keyword in call.keywords:
                    if keyword.arg in ("file", None):
                        target = self.qualified(keyword.value, scope)
                        if not target or not target <= {"sys.stdout", "sys.stderr"}:
                            return False
            return self.safe_arguments(call, scope)
        if self.is_local_function(call.func, scope):
            return self.safe_arguments(call, scope)
        func = call.func
        if isinstance(func, ast.Attribute) and self.safe_value(func.value, scope):
            if func.attr in _SAFE_METHODS:
                return self.safe_arguments(call, scope)
            if func.attr in _GROW_METHODS:  # the list stays trusted only if what it gets is trusted
                return not call.keywords and all(self.safe_value(arg, scope) for arg in call.args)
        return False

    def trusted_result(self, call, scope):
        """Calls that return a path, file contents or a match, never an object passed to them."""
        if not self.safe_call(call, scope):
            return False
        if self.is_read_only_open(call, scope):
            return True
        names = self.qualified(call.func, scope)
        if names and all(name in _TRUSTED_RESULTS or name.startswith("os.path.") for name in names):
            return True
        if self.is_local_function(call.func, scope):
            return self.bindings[call.func.id][0] in self.trusted_functions
        func = call.func
        return isinstance(func, ast.Attribute) and func.attr in _SAFE_METHODS and self.safe_value(func.value, scope)

    def safe_value(self, node, scope):
        """Trusted values: paths, file contents and matches, and containers of those. Only these
        may receive method calls, since any other object could run code in its methods."""
        if isinstance(node, ast.Constant):
            return True
        if isinstance(node, ast.Name):
            if node.id == "__file__":
                return self.resolve(node.id, scope) == frozenset({"__file__"})
            return scope.is_safe(node.id)
        if isinstance(node, ast.Call):
            return self.trusted_result(node, scope)
        if isinstance(node, ast.Attribute):
            return self.safe_value(node.value, scope)
        if isinstance(node, ast.Subscript):
            return self.safe_value(node.value, scope) and self.safe_expr(node.slice, scope)
        if isinstance(node, ast.BinOp):
            return self.safe_value(node.left, scope) and self.safe_value(node.right, scope)
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return all(self.safe_value(e.value if isinstance(e, ast.Starred) else e, scope) for e in node.elts)
        if isinstance(node, ast.Dict):
            return all((k is None or self.safe_value(k, scope)) and self.safe_value(v, scope)
                       for k, v in zip(node.keys, node.values))
        if isinstance(node, ast.JoinedStr):
            return self.safe_expr(node, scope)
        return False

    def safe_expr(self, node, scope):
        """True when evaluating the expression only reads files or computes values."""
        if isinstance(node, _COMPREHENSIONS):
            return self.safe_comprehension(node, scope)
        if isinstance(node, _UNSAFE_NODES):
            return False
        if isinstance(node, ast.Call):
            return self.safe_call(node, scope)  # checks the callee and every argument
        return all(self.safe_expr(child, scope) for child in ast.iter_child_nodes(node))

    def safe_comprehension(self, node, scope):
        names = {name for generator in node.generators for name in _stored_names(generator.target)}
        inner = scope.child({name: [None] for name in names})
        for generator in node.generators:
            if generator.is_async or not self.safe_expr(generator.iter, inner):
                return False
            if self.safe_value(generator.iter, inner):
                inner.safe |= _stored_names(generator.target)
            if not all(self.safe_expr(condition, inner) for condition in generator.ifs):
                return False
        parts = [node.key, node.value] if isinstance(node, ast.DictComp) else [node.elt]
        return all(self.safe_expr(part, inner) for part in parts)

    # Statements ---------------------------------------------------------------------------

    def safe_definition(self, node, scope):
        """Decorators, default values and annotations run when a function is defined."""
        for decorator in node.decorator_list:
            names = self.qualified(decorator, scope)
            if not names or not names <= _SAFE_DECORATORS:
                return False
        args = node.args
        evaluated = [d for d in args.defaults + args.kw_defaults if d is not None]
        evaluated += [a.annotation for a in args.posonlyargs + args.args + args.kwonlyargs if a.annotation]
        evaluated += [a.annotation for a in (args.vararg, args.kwarg) if a is not None and a.annotation]
        if node.returns:
            evaluated.append(node.returns)
        return all(self.safe_expr(value, scope) for value in evaluated)

    def safe_class(self, node, scope):
        """A class body runs when the class is defined; decorators, metaclasses and class hooks run too."""
        if node.decorator_list or node.keywords:
            return False
        if not all(self.safe_expr(base, scope) for base in node.bases):
            return False
        if any(isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)) and stmt.name in _CLASS_HOOKS
               for stmt in node.body):
            return False
        inner = scope.child(_scope_bindings(node.body)[0])
        return all(self.safe_statement(stmt, inner) for stmt in node.body)

    def safe_function_body(self, node):
        """True when calling this module-level function only reads files."""
        if not isinstance(node, ast.FunctionDef) or node.decorator_list:
            return False
        if any(isinstance(n, (ast.Global, ast.Nonlocal, ast.Yield, ast.YieldFrom)) for n in ast.walk(node)):
            return False
        args = node.args
        params = [a.arg for a in args.posonlyargs + args.args + args.kwonlyargs]
        params += [a.arg for a in (args.vararg, args.kwarg) if a is not None]
        module = _Scope(safe=self.module_constants)
        scope = _Scope(_scope_bindings(node.body, params)[0], module)
        if not all(self.safe_statement(stmt, scope) for stmt in node.body):
            return False
        if scope.returns_trusted:
            self.trusted_functions.add(node)
        return True

    def item_targets(self, targets, scope):
        """For assignment or `del` targets: the local lists and dicts whose items they set, or None
        when a target sets an attribute or an item of anything else (sys.stderr = ..., os.environ[...])."""
        containers = set()
        for target in targets:
            for node in ast.walk(target):
                if isinstance(node, ast.Attribute):
                    return None
                if isinstance(node, ast.Subscript) and isinstance(node.ctx, (ast.Store, ast.Del)):
                    if not (isinstance(node.value, ast.Name) and self.is_local_variable(node.value.id, scope)
                            and self.safe_expr(node.slice, scope)):
                        return None
                    containers.add(node.value.id)
        return containers

    def safe_with(self, stmt, scope):
        """A `with` that only opens files for reading; its file handles become trusted values."""
        if not isinstance(stmt, ast.With):
            return False
        for item in stmt.items:
            if not self.is_read_only_open(item.context_expr, scope):
                return False
            if item.optional_vars is not None and not isinstance(item.optional_vars, ast.Name):
                return False
        scope.safe |= {item.optional_vars.id for item in stmt.items if item.optional_vars is not None}
        return True

    def safe_statement(self, stmt, scope):
        """True when running the statement only reads files or computes values. Tracks trusted values."""
        ok = self._safe_statement(stmt, scope)
        if not ok:
            scope.safe -= _stored_names(stmt)
        return ok

    def _safe_statement(self, stmt, scope):
        if isinstance(stmt, ast.Pass):
            return True
        if isinstance(stmt, ast.Expr):
            return self.safe_expr(stmt.value, scope)
        if isinstance(stmt, (ast.Import, ast.ImportFrom)):
            scope.safe -= {alias.asname or alias.name.split(".")[0] for alias in stmt.names}
            return not self.imports_local_module(stmt)
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            scope.safe.discard(stmt.name)
            return self.safe_definition(stmt, scope)
        if isinstance(stmt, ast.ClassDef):
            scope.safe.discard(stmt.name)
            return self.safe_class(stmt, scope)
        if isinstance(stmt, (ast.Assign, ast.AnnAssign)):
            targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
            names = set().union(*(_stored_names(target) for target in targets))
            containers = self.item_targets(targets, scope)
            evaluated = [stmt.value] if stmt.value is not None else []
            if isinstance(stmt, ast.AnnAssign):
                evaluated.append(stmt.annotation)
            ok = containers is not None and all(self.safe_expr(node, scope) for node in evaluated)
            trusted = ok and stmt.value is not None and self.safe_value(stmt.value, scope)
            if trusted and all(isinstance(target, ast.Name) for target in targets):
                scope.safe |= names
            else:
                scope.safe -= names
            if not trusted:
                scope.safe -= containers or set()  # a list or dict now holding an untrusted object
            return ok
        if isinstance(stmt, ast.Delete):
            containers = self.item_targets(stmt.targets, scope)
            scope.safe -= set().union(*(_stored_names(target) for target in stmt.targets))
            scope.safe -= {t.id for t in stmt.targets if isinstance(t, ast.Name)}
            return containers is not None
        if isinstance(stmt, ast.For):
            if not self.safe_expr(stmt.iter, scope) or self.item_targets([stmt.target], scope) != set():
                return False
            before = set(scope.safe)
            loop_trusted = self.safe_value(stmt.iter, scope)
            assigned = _stored_names(stmt)
            scope.safe = before - assigned
            if loop_trusted:
                scope.safe |= _stored_names(stmt.target)
            if not all(self.safe_statement(s, scope) for s in stmt.body):
                return False
            scope.safe = before - assigned  # the body may run any number of times, or stop at a break
            return all(self.safe_statement(s, scope) for s in stmt.orelse)
        if isinstance(stmt, (ast.Break, ast.Continue)):
            return True
        if isinstance(stmt, ast.AugAssign):
            if not isinstance(stmt.target, ast.Name):
                return False
            ok = self.safe_expr(stmt.value, scope)
            if not (ok and scope.is_safe(stmt.target.id) and self.safe_value(stmt.value, scope)):
                scope.safe.discard(stmt.target.id)
            return ok
        if isinstance(stmt, ast.With):
            return self.safe_with(stmt, scope) and all(self.safe_statement(s, scope) for s in stmt.body)
        if isinstance(stmt, ast.If):
            if not self.safe_expr(stmt.test, scope):
                return False
            before = set(scope.safe)
            if not all(self.safe_statement(s, scope) for s in stmt.body):
                return False
            after_body, scope.safe = scope.safe, before
            if not all(self.safe_statement(s, scope) for s in stmt.orelse):
                return False
            scope.safe = after_body & scope.safe  # trusted only if trusted on both branches
            return True
        if isinstance(stmt, ast.Try):
            if not all(handler.type is None or self.safe_expr(handler.type, scope) for handler in stmt.handlers):
                return False
            before = set(scope.safe)
            if not all(self.safe_statement(s, scope) for s in stmt.body + stmt.orelse):
                return False
            ends = [scope.safe]
            for handler in stmt.handlers:
                scope.safe = _handler_start(before, stmt, handler)
                if not all(self.safe_statement(s, scope) for s in handler.body):
                    return False
                ends.append(scope.safe)
            scope.safe = set.intersection(*ends)
            return all(self.safe_statement(s, scope) for s in stmt.finalbody)
        if isinstance(stmt, ast.Raise):
            return all(part is None or self.safe_expr(part, scope) for part in (stmt.exc, stmt.cause))
        if isinstance(stmt, ast.Assert):
            return all(part is None or self.safe_expr(part, scope) for part in (stmt.test, stmt.msg))
        if isinstance(stmt, ast.Return):
            if stmt.value is not None and not self.safe_value(stmt.value, scope):
                scope.returns_trusted = False
            return stmt.value is None or self.safe_expr(stmt.value, scope)
        return False

    # Module -------------------------------------------------------------------------------

    def is_setup_call(self, node, scope):
        if not isinstance(node, ast.Call):
            return False
        names = self.qualified(node.func, scope)
        return bool(names) and names <= _SETUP_CALLS

    def record_setup(self, call):
        """Report the cmdclass of every setup() call once, wherever it is in the file."""
        if call in self.recorded:
            return
        self.recorded.add(call)
        found, is_dynamic = _cmdclass_info(call)
        self.commands.extend(found)
        self.dynamic = self.dynamic or is_dynamic

    def check_setup(self, call, scope):
        self.record_setup(call)
        for value in _setup_values(call):
            if not self.safe_expr(value, scope):
                self.lines.append(value.lineno)

    def visit(self, statements, scope):
        """Record the line of every module-level statement that can run code at install time."""
        for stmt in statements:
            if isinstance(stmt, ast.Expr) and self.is_setup_call(stmt.value, scope):
                self.check_setup(stmt.value, scope)
            elif isinstance(stmt, ast.Assign) and self.is_setup_call(stmt.value, scope):
                self.check_setup(stmt.value, scope)
                scope.safe -= _stored_names(stmt)
            elif isinstance(stmt, ast.With) and self.safe_with(stmt, scope):
                self.visit(stmt.body, scope)
            elif isinstance(stmt, ast.If):
                if not self.safe_expr(stmt.test, scope):
                    self.lines.append(stmt.lineno)
                before = set(scope.safe)
                self.visit(stmt.body, scope)
                after_body, scope.safe = scope.safe, before
                self.visit(stmt.orelse, scope)
                scope.safe = after_body & scope.safe  # trusted only if trusted on both branches
            elif isinstance(stmt, ast.For):
                if not self.safe_expr(stmt.iter, scope) or self.item_targets([stmt.target], scope) != set():
                    self.lines.append(stmt.lineno)
                before = set(scope.safe)
                loop_trusted = self.safe_value(stmt.iter, scope)
                assigned = _stored_names(stmt)
                scope.safe = before - assigned
                if loop_trusted:
                    scope.safe |= _stored_names(stmt.target)
                self.visit(stmt.body, scope)
                scope.safe = before - assigned  # the body may run any number of times, or stop at a break
                self.visit(stmt.orelse, scope)
            elif isinstance(stmt, ast.Try):
                if not all(h.type is None or self.safe_expr(h.type, scope) for h in stmt.handlers):
                    self.lines.append(stmt.lineno)
                before = set(scope.safe)
                self.visit(stmt.body, scope)
                self.visit(stmt.orelse, scope)
                ends = [scope.safe]
                for handler in stmt.handlers:
                    scope.safe = _handler_start(before, stmt, handler)
                    self.visit(handler.body, scope)
                    ends.append(scope.safe)
                scope.safe = set.intersection(*ends)
                self.visit(stmt.finalbody, scope)
            elif self.safe_statement(stmt, scope):
                if isinstance(stmt, ast.FunctionDef) and self.safe_function_body(stmt):
                    self.safe_functions.add(stmt)
                for name in _stored_names(stmt) & scope.safe:
                    if len(self.bindings.get(name, ())) == 1:
                        self.module_constants.add(name)
            else:
                self.lines.append(stmt.lineno)


def _setup_values(call):
    """The expressions a setup() call evaluates, except a non-literal cmdclass (reported on its own)."""
    values = [arg.value if isinstance(arg, ast.Starred) else arg for arg in call.args]
    for keyword in call.keywords:
        if keyword.arg != "cmdclass":
            values.append(keyword.value)
        elif isinstance(keyword.value, ast.Dict):
            values.extend(keyword.value.values)
    return values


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
            else:
                dynamic = True  # computed key or **mapping
    return commands, dynamic


def analyze_setup_py(path):
    """Parse setup.py without running it.

    Returns (cmdclass commands, dynamic cmdclass, lines of module-level code that runs at
    install time). Ordinary setup.py files import, read their README and version, define
    functions and classes and call setup(); anything else is reported.
    """
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            text = handle.read()
    except OSError:
        return [], False, []
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return [], False, []
    analyzer = _SetupPyAnalyzer(tree, os.path.dirname(path))
    try:
        module = _Scope()
        analyzer.visit(tree.body, module)
        for node in ast.walk(tree):  # setup() calls in code the visit did not reach, such as helpers
            if analyzer.is_setup_call(node, module):
                analyzer.record_setup(node)
    except RecursionError:
        return [], False, [1]  # too deeply nested to analyze: read it by hand
    return list(dict.fromkeys(analyzer.commands)), analyzer.dynamic, list(dict.fromkeys(analyzer.lines))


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
