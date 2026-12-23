import subprocess
import tempfile
import unittest
from pathlib import Path

import secret_scanner as ss

AWS_EXAMPLE = "AKIA" + "J7KQ2M9PX5RT8WZN"  # фейковый ключ (собран из частей, чтобы не светиться литерой)


class TestRules(unittest.TestCase):
    def test_detects_aws_key_and_redacts(self):
        findings = ss.scan_text(f'key = "{AWS_EXAMPLE}"', "a.py", [])
        self.assertTrue(findings)
        self.assertEqual(findings[0].rule_id, "aws-access-key")
        self.assertNotIn(AWS_EXAMPLE, findings[0].match_redacted)

    def test_generic_assignment(self):
        findings = ss.scan_text('api_key = "x9Kq2mP7vL4sT8wZ1nR5"', "a.py", [])
        self.assertTrue(any(f.rule_id == "generic-assignment" for f in findings))

    def test_placeholder_ignored(self):
        findings = ss.scan_text('password = "changeme123"', "a.py", [])
        self.assertEqual(findings, [])

    def test_pragma_allowlist(self):
        line = f'key = "{AWS_EXAMPLE}"  # pragma: allowlist secret'
        self.assertEqual(ss.scan_line(line, "a.py", 1, []), [])

    def test_allowlist_substring(self):
        findings = ss.scan_line(f'key = "{AWS_EXAMPLE}"', "a.py", 1, [AWS_EXAMPLE])
        self.assertEqual(findings, [])

    def test_entropy(self):
        self.assertGreater(ss.shannon_entropy("x9Kq2mP7vL4sT8wZ1nR5tY3"), 4.0)
        self.assertLess(ss.shannon_entropy("aaaaaaaaaaaa"), 0.5)


class TestScanPathAndHistory(unittest.TestCase):
    def test_scan_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, ".env").write_text(f'SECRET="{AWS_EXAMPLE}"\n', encoding="utf-8")
            Path(tmp, "ok.py").write_text("print('hello')\n", encoding="utf-8")
            findings = ss.scan_path(Path(tmp), [])
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].path, ".env")

    def test_scan_git_history(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
            (repo / "cfg.py").write_text(f'token = "{AWS_EXAMPLE}"\n', encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=repo, check=True)
            subprocess.run(["git", "-c", "user.email=t@t.t", "-c", "user.name=t",
                            "commit", "-qm", "init"], cwd=repo, check=True)
            findings = ss.scan_git_history(repo, [])
            self.assertTrue(any(f.path == "cfg.py" for f in findings))


if __name__ == "__main__":
    unittest.main()
