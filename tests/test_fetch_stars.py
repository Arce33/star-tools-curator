"""Tests for collecting GitHub topic repositories without network calls."""
import importlib.util
import io
import json
from pathlib import Path
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "skills" / "star-tools-curator" / "scripts" / "fetch_stars.py"
SPEC = importlib.util.spec_from_file_location("fetch_stars", SCRIPT)
fetch_stars = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(fetch_stars)


def json_lines(repos):
    return "\n".join(json.dumps(repo) for repo in repos)


class TopicReposTest(unittest.TestCase):
    def test_uses_the_topic_source_and_default_limit(self):
        repo = {"full_name": "example/tool", "stars": 12}
        with patch("sys.argv", [str(SCRIPT), "--topic", "Python"]), \
             patch("sys.stdout", new_callable=io.StringIO) as output, \
             patch.object(fetch_stars, "gh", return_value=json_lines([repo])) as search:
            fetch_stars.main()

        self.assertEqual(json.loads(output.getvalue()), repo)
        search.assert_called_once_with([
            "api", "search/repositories", "-X", "GET",
            "-f", "q=topic:python is:public", "-f", "sort=stars",
            "-F", "per_page=50", "-F", "page=1",
            "--jq", ".items[] | " + fetch_stars.REST_FIELDS,
        ])

    def test_truncates_the_last_page_and_stops_at_the_limit(self):
        rows = [{"full_name": f"example/tool-{index}"} for index in range(200)]
        with patch.object(fetch_stars, "gh", side_effect=[json_lines(rows[:100]), json_lines(rows[100:])]) as search:
            self.assertEqual(fetch_stars.topic_repos("python", 101), rows[:101])
        self.assertEqual(search.call_count, 2)
        self.assertIn("page=2", search.call_args.args[0])

    def test_invalid_topic_does_not_call_github(self):
        with patch("sys.argv", [str(SCRIPT), "--topic", "python is:private"]), \
             patch("sys.stderr", new_callable=io.StringIO), \
             patch.object(fetch_stars, "gh") as search:
            with self.assertRaises(SystemExit) as error:
                fetch_stars.main()
        self.assertEqual(error.exception.code, 2)
        search.assert_not_called()
