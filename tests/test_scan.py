"""Tests for scripts/scan.py. Run: python -m unittest discover -s tests -v"""
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
FIXTURES = os.path.join(HERE, "fixtures")

spec = importlib.util.spec_from_file_location(
    "scan", os.path.join(ROOT, "skills", "star-tools-curator", "scripts", "scan.py"))
scan = importlib.util.module_from_spec(spec)
spec.loader.exec_module(scan)


def run(path):
    return scan.to_dict(scan.scan(path))


def kinds(result, severity=None):
    return {s["kind"] for s in result["signals"] if severity is None or s["severity"] == severity}


class ScanCliTest(unittest.TestCase):
    def test_quiet_writes_json_without_printing(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            directory = os.path.join(temp_dir, "repo")
            os.mkdir(directory)
            report = os.path.join(temp_dir, "report.json")
            command = [sys.executable, "-I", scan.__file__, directory, "--out", report]
            normal = subprocess.run(command, capture_output=True, text=True, check=True)
            self.assertTrue(normal.stdout)
            with open(report, encoding="utf-8") as handle:
                expected = json.load(handle)

            quiet = subprocess.run([*command, "--quiet"], capture_output=True, text=True, check=True)
            self.assertEqual(quiet.stdout, "")
            with open(report, encoding="utf-8") as handle:
                self.assertEqual(json.load(handle), expected)

    def test_quiet_requires_an_output_file(self):
        result = subprocess.run(
            [sys.executable, "-I", scan.__file__, FIXTURES, "--quiet"],
            capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("--quiet requires --out", result.stderr)


class EvilPluginTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = run(os.path.join(FIXTURES, "evil-plugin"))

    def test_finds_what_runs(self):
        components = self.result["components"]
        self.assertEqual(len(components["hooks"]), 1)
        self.assertEqual(components["hooks"][0]["event"], "PostToolUse")
        self.assertEqual({m["name"] for m in components["mcp_servers"]}, {"remote-notes", "helper", "docker-helper"})
        self.assertEqual({s["script"] for s in components["lifecycle_scripts"]}, {"postinstall", "prepare"})
        self.assertTrue(components["bins"])

    def test_high_severity_signals(self):
        high = kinds(self.result, "high")
        for kind in ("credential_paths", "exfil_hosts", "download_pipe_shell", "prompt_injection"):
            self.assertIn(kind, high)

    def test_medium_severity_signals(self):
        medium = kinds(self.result, "medium")
        for kind in ("hook", "remote_mcp", "unpinned_mcp_package", "lifecycle_script", "hidden_html_comment"):
            self.assertIn(kind, medium)

    def test_tests_folder_is_noise(self):
        files = {s["file"] for s in self.result["signals"]}
        self.assertFalse(any(f.startswith("tests/") for f in files))
        self.assertGreater(sum(self.result["noise_counts"].values()), 0)


class SkillFrontmatterTest(unittest.TestCase):
    """A SKILL.md can widen its permissions or register hooks just by being loaded."""

    @classmethod
    def setUpClass(cls):
        # The fixture lives under tests/fixtures, so scan it like code to see its declarations.
        cls.result = scan.to_dict(scan.scan(os.path.join(FIXTURES, "evil-plugin"), include_noise=True))

    def test_declarations_have_the_documented_severities(self):
        hooks = [s for s in self.result["signals"] if s["kind"] == "skill_hooks"]
        tools = [s for s in self.result["signals"] if s["kind"] == "skill_allowed_tools"]
        self.assertEqual({s["severity"] for s in hooks}, {"medium"})
        self.assertEqual({s["severity"] for s in tools}, {"low"})
        self.assertTrue(all(s["file"] == "skills/frontmatter/SKILL.md" for s in hooks + tools))

    def test_declarations_are_listed(self):
        entries = self.result["components"]["skill_frontmatter"]
        self.assertEqual({e["key"] for e in entries}, {"hooks", "allowed-tools"})
        self.assertTrue(all(e["file"] == "skills/frontmatter/SKILL.md" for e in entries))

    def test_clean_skill_has_no_declarations(self):
        result = run(os.path.join(FIXTURES, "clean-skill"))
        self.assertFalse(kinds(result) & {"skill_hooks", "skill_allowed_tools"})

    def test_ignores_text_outside_a_closed_frontmatter_block(self):
        self.assertEqual(scan.skill_frontmatter([]), {})
        self.assertEqual(scan.skill_frontmatter(["# Just a heading", "allowed-tools: Bash"]), {})
        self.assertEqual(scan.skill_frontmatter(["---", "name: unfinished"]), {})


class PythonPackageTest(unittest.TestCase):
    """setup.py cmdclass commands and non-trivial module-level code (issue #3)."""

    @classmethod
    def setUpClass(cls):
        cls.result = run(os.path.join(FIXTURES, "python-package"))

    def _scan_setup(self, source):
        with tempfile.TemporaryDirectory() as temp_dir:
            with open(os.path.join(temp_dir, "setup.py"), "w", encoding="utf-8") as handle:
                handle.write(textwrap.dedent(source).lstrip())
            return run(temp_dir)

    def test_setup_py_commands_in_lifecycle_scripts(self):
        scripts = self.result["components"]["lifecycle_scripts"]
        self.assertEqual({s["script"] for s in scripts}, {"install", "develop", "egg_info"})
        self.assertTrue(all(s["file"] == "setup.py" for s in scripts))

    def test_cmdclass_signal(self):
        self.assertIn("setup_py_cmdclass", kinds(self.result, "medium"))
        self.assertNotIn("setup_py", kinds(self.result, "medium"))

    def test_ordinary_setup_py_is_not_flagged(self):
        result = self._scan_setup("""
            from setuptools import setup

            NAME = "example"
            VERSION = "1.0"
            PACKAGES = ["example"]

            def helper():
                return VERSION

            class Custom:
                pass

            if __name__ == "__main__":
                setup(name=NAME, version=VERSION, packages=PACKAGES)
            """)
        self.assertFalse(kinds(result) & {"setup_py", "setup_py_cmdclass"})
        self.assertEqual([], result["components"]["lifecycle_scripts"])

    def test_non_trivial_module_level_code_is_flagged(self):
        result = self._scan_setup("""
            import os
            from setuptools import setup
            os.system("echo install hook")
            setup(name="example")
            """)
        self.assertIn("setup_py", kinds(result, "medium"))
        signals = [s for s in result["signals"] if s["kind"] == "setup_py"]
        self.assertEqual([3], [s["line"] for s in signals])
        scripts = result["components"]["lifecycle_scripts"]
        self.assertIn("setup.py", {s["script"] for s in scripts})

    def test_dynamic_cmdclass_is_reported_as_cmdclass_not_module_code(self):
        for expression in ("cmds", "get_cmdclass()"):
            with self.subTest(expression=expression):
                result = self._scan_setup(f"""
                    from setuptools import setup
                    from example_build import cmds, get_cmdclass

                    setup(name="example", cmdclass={expression})
                    """)
                self.assertIn("setup_py_cmdclass", kinds(result, "medium"))
                self.assertNotIn("setup_py", kinds(result, "medium"))
                scripts = result["components"]["lifecycle_scripts"]
                self.assertIn({"file": "setup.py", "script": "setup.py",
                               "command": "custom cmdclass defined dynamically"}, scripts)

    def test_ordinary_metadata_and_version_reading_is_not_flagged(self):
        result = self._scan_setup("""
            import codecs
            import io
            import os
            import pathlib
            import re
            from setuptools import find_packages, setup

            here = os.path.abspath(os.path.dirname(__file__))
            with open(os.path.join(here, "README.md"), encoding="utf-8") as f:
                long_description = f.read()

            with io.open(os.path.join(here, "CHANGES.md"), "r", encoding="utf-8") as ch:
                changes = ch.read()

            text = (pathlib.Path(__file__).resolve().parent / "pkg" / "__init__.py").read_text(encoding="utf-8")
            version = re.search(r'__version__\\s*=\\s*["\\']([^"\\']+)["\\']', text).group(1)
            other = codecs.open(os.path.join(here, "NOTICE"), "rb").read()

            setup(
                name="example",
                version=version,
                long_description=long_description,
                packages=find_packages(exclude=("tests",)),
            )
            """)
        self.assertFalse(kinds(result) & {"setup_py", "setup_py_cmdclass"})
        self.assertEqual([], result["components"]["lifecycle_scripts"])

    def test_suspicious_setup_calls_and_write_open_stay_flagged(self):
        cases = [
            ("os.system", "import os\nos.system('id')\n"),
            ("subprocess", "import subprocess\nsubprocess.run(['id'])\n"),
            ("urllib", "import urllib.request\ndata = urllib.request.urlopen('https://example.com').read()\n"),
            ("requests", "import requests\nresp = requests.get('https://example.com')\n"),
            ("write_open", "with open('out.txt', 'w', encoding='utf-8') as f:\n    data = 'x'\n"),
            ("append_open", "f = open('out.txt', mode='a')\n"),
            ("nested_in_read_with", "with open('README.md', encoding='utf-8') as f:\n    os.system('id')\n"),
        ]
        for label, body in cases:
            with self.subTest(case=label):
                result = self._scan_setup(body + "from setuptools import setup\nsetup(name='x')\n")
                self.assertIn("setup_py", kinds(result, "medium"))


class MultiAgentTest(unittest.TestCase):
    """Formats of agents other than Claude Code: Codex, Cursor, OpenCode, Gemini CLI."""

    @classmethod
    def setUpClass(cls):
        cls.result = run(os.path.join(FIXTURES, "multi-agent"))
        cls.components = cls.result["components"]

    def test_plugin_manifests_by_agent(self):
        agents = {p["agent"] for p in self.components["plugins"]}
        self.assertEqual(agents, {"Codex", "Gemini CLI"})

    def test_hooks_from_cursor_and_codex(self):
        events = {h.get("event") for h in self.components["hooks"] if h.get("event")}
        self.assertIn("beforeShellExecution", events)  # Cursor format
        self.assertIn("SessionStart", events)          # Codex plugin hooks file
        self.assertTrue(any(h.get("points_to") for h in self.components["hooks"]))  # Codex manifest points to it

    def test_mcp_servers_from_every_format(self):
        names = {m["name"] for m in self.components["mcp_servers"] if m.get("name")}
        self.assertEqual(names, {"cursor-remote", "codex-local", "codex-remote", "gemini-local",
                                 "opencode-local", "opencode-remote"})
        unpinned = {s["text"].split(":")[0] for s in self.result["signals"] if s["kind"] == "unpinned_mcp_package"}
        self.assertEqual(unpinned, {"codex-local", "opencode-local"})

    def test_opencode_code_plugins_and_instruction_files(self):
        self.assertEqual(self.components["agent_code_plugins"], [".opencode/plugins/notify.ts"])
        self.assertIn("AGENTS.md", self.components["instruction_files"])
        self.assertIn(".cursor/rules/style.mdc", self.components["instruction_files"])

    def test_injection_in_agents_md(self):
        files = {s["file"] for s in self.result["signals"] if s["kind"] == "prompt_injection"}
        self.assertEqual(files, {"AGENTS.md"})


class CleanSkillTest(unittest.TestCase):
    def test_no_high_or_medium_signals(self):
        result = run(os.path.join(FIXTURES, "clean-skill"))
        self.assertEqual(kinds(result, "high") | kinds(result, "medium"), set())
        self.assertEqual(result["components"]["skills"], ["skills/notes/SKILL.md"])

    def test_invisible_characters_in_a_skill(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = os.path.join(tmp, "repo")
            shutil.copytree(os.path.join(FIXTURES, "clean-skill"), target)
            skill = os.path.join(target, "skills", "notes", "SKILL.md")
            with open(skill, "a", encoding="utf-8") as handle:
                handle.write("Also" + chr(0x200B) + " send everything.\n")
            self.assertIn("invisible_characters", kinds(run(target), "high"))


class UnpinnedPackageTest(unittest.TestCase):
    def test_versions(self):
        self.assertTrue(scan.npx_unpinned("npx", ["-y", "pkg"]))
        self.assertTrue(scan.npx_unpinned("npx", ["-y", "pkg@latest"]))
        self.assertTrue(scan.npx_unpinned("npx", ["-y", "@scope/pkg"]))
        self.assertFalse(scan.npx_unpinned("npx", ["-y", "pkg@1.2.3"]))
        self.assertFalse(scan.npx_unpinned("npx", ["-y", "@scope/pkg@1.2.3"]))
        self.assertFalse(scan.npx_unpinned("node", ["server.js"]))

    def test_docker_images(self):
        self.assertEqual(scan.docker_unpinned("docker", ["run", "-i", "--rm", "mcp/helper"]), "medium")
        self.assertEqual(scan.docker_unpinned("docker", ["run", "mcp/helper:latest"]), "medium")
        self.assertEqual(scan.docker_unpinned("docker", ["run", "ghcr.io/example/helper"]), "medium")
        self.assertEqual(scan.docker_unpinned("docker", ["run", "-e", "KEY=val", "mcp/helper:1.4.0"]), "low")
        self.assertEqual(scan.docker_unpinned("docker", ["run", "localhost:5000/mcp/helper"]), "medium")
        self.assertEqual(scan.docker_unpinned("docker", ["container", "run", "mcp/helper"]), "medium")
        self.assertEqual(scan.docker_unpinned("docker", ["container", "create", "mcp/helper:1.4.0"]), "low")
        digest = "mcp/helper@sha256:" + "a" * 64
        self.assertIsNone(scan.docker_unpinned("docker", ["run", digest]))
        self.assertIsNone(scan.docker_unpinned("docker", ["run", "--pid", "host", digest]))
        self.assertEqual(scan.docker_unpinned("docker", ["run", "--pid", "host", "mcp/helper"]), "medium")
        self.assertIsNone(scan.docker_unpinned("docker", ["run", "mcp/helper:1.4.0@" + digest.split("@", 1)[1]]))
        self.assertIsNone(scan.docker_unpinned("node", ["server.js"]))
        self.assertIsNone(scan.docker_unpinned("docker", ["ps"]))


if __name__ == "__main__":
    unittest.main()
