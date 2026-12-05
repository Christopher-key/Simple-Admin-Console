"""Exercise the operator helper with fake clients only; never contact Azure or GitHub."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).with_name("finish-account-review.sh")
SHA = "72ad594401b79dc7f0f10de034a296bb4b8c5654"
SUBSCRIPTION = "70620dac-9725-46a9-b2c6-f02a9c1e31df"
CLIENT = r'''
import json
import os
from pathlib import Path
import sys

name = Path(sys.argv[0]).name
args = sys.argv[1:]
with open(os.environ["FINISH_TEST_CALLS"], "a") as output:
    output.write(json.dumps([name, args]) + "\n")
stage = os.environ.get("FAIL_STAGE", "")
if name == "git" and "clone" in args:
    if stage == "clone":
        raise SystemExit(13)
    root = Path(args[-1])
    (root / "infra").mkdir(parents=True)
    (root / "infra" / "publish-github-build.sh").write_text("#!/bin/bash\nexit 99\n")
elif name == "git" and args[-2:] == ["rev-parse", "HEAD"]:
    print(os.environ["CLONE_SHA"])
elif name == "bash":
    raise SystemExit(17 if stage == "publish" else 0)
elif name == "python3":
    raise SystemExit(23 if stage == "setup" else 0)
else:
    raise SystemExit("Unexpected external client execution in offline test: " + name)
'''


class FinishAccountReviewTests(unittest.TestCase):
    def setUp(self):
        self.temp = self.enterContext(tempfile.TemporaryDirectory())
        root = Path(self.temp)
        self.tools = root / "checkout" / "tools"
        self.tools.mkdir(parents=True)
        self.script = self.tools / SCRIPT.name
        shutil.copyfile(SCRIPT, self.script)
        (self.tools / "setup-account-review.py").write_text("# deliberately inert test fixture\n")
        bins = root / "bin"
        bins.mkdir()
        for name in ("az", "python3", "node", "git", "curl", "bash"):
            path = bins / name
            path.write_text("#!" + sys.executable + "\n" + CLIENT)
            path.chmod(0o700)
        temporary = root / "temporary"
        temporary.mkdir()
        self.log = root / "calls.jsonl"
        self.env = {**os.environ, "PATH": str(bins) + ":/usr/bin:/bin", "TMPDIR": str(temporary),
                    "FINISH_TEST_CALLS": str(self.log), "CLONE_SHA": SHA, "FAIL_STAGE": ""}

    def run_helper(self, *args, **updates):
        return subprocess.run(["/bin/bash", str(self.script), *args], env={**self.env, **updates},
                              text=True, capture_output=True, timeout=15)

    def calls(self):
        return [json.loads(line) for line in self.log.read_text().splitlines()] if self.log.exists() else []

    def test_default_and_help_are_offline_and_mutation_free(self):
        for args in ((), ("--help",), ("-h",)):
            with self.subTest(args=args):
                result = self.run_helper(*args)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("Plan only", result.stdout)
                self.assertIn(SHA, result.stdout)
                self.assertEqual(self.calls(), [])
                self.assertEqual(list(Path(self.env["TMPDIR"]).iterdir()), [])

    def test_invalid_arguments_are_rejected_without_external_commands(self):
        for args in (("--deploy",), ("--apply", "extra"), ("--help", "--apply")):
            with self.subTest(args=args):
                result = self.run_helper(*args)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(self.calls(), [])

    def test_success_checks_commit_publishes_pinned_release_then_sets_up(self):
        result = self.run_helper("--apply")
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = self.calls()
        self.assertEqual([name for name, _ in calls], ["git", "git", "bash", "python3"])
        clone = calls[0][1]
        self.assertEqual(clone[:-1], ["-c", "advice.detachedHead=false", "clone", "--quiet", "--depth", "1",
                                     "--branch", "api-build-" + SHA, "https://github.com/Christopher-key/Budget-App.git"])
        checkout = Path(clone[-1])
        self.assertEqual(calls[1][1], ["-C", str(checkout), "rev-parse", "HEAD"])
        self.assertEqual(calls[2][1], [str(checkout / "infra" / "publish-github-build.sh"),
                                     "--subscription", SUBSCRIPTION, "--resource-group", "Simpleudget_group",
                                     "--release", "api-build-" + SHA, "--blob-name", "budget-api-" + SHA + ".zip"])
        self.assertEqual(calls[3][1], [str(self.tools / "setup-account-review.py"), "--apply"])
        self.assertFalse(checkout.parent.exists(), "Only helper-owned temporary directory must be cleaned up")
        self.assertTrue(self.tools.exists(), "Caller checkout must survive cleanup")
        self.assertIn("Run workflow (main)", result.stdout)
        self.assertIn("Enable notifications", result.stdout)

    def test_clone_failure_stops_before_publication_and_setup(self):
        result = self.run_helper("--apply", FAIL_STAGE="clone")
        self.assertEqual(result.returncode, 13)
        self.assertEqual([name for name, _ in self.calls()], ["git"])
        self.assertEqual(list(Path(self.env["TMPDIR"]).iterdir()), [])

    def test_source_mismatch_stops_before_publication_and_setup(self):
        result = self.run_helper("--apply", CLONE_SHA="a" * 40)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("does not match", result.stderr)
        self.assertEqual([name for name, _ in self.calls()], ["git", "git"])
        self.assertEqual(list(Path(self.env["TMPDIR"]).iterdir()), [])

    def test_publish_failure_does_not_run_private_setup(self):
        result = self.run_helper("--apply", FAIL_STAGE="publish")
        self.assertEqual(result.returncode, 17)
        self.assertEqual([name for name, _ in self.calls()], ["git", "git", "bash"])
        self.assertNotIn("completed.", result.stdout)
        self.assertEqual(list(Path(self.env["TMPDIR"]).iterdir()), [])

    def test_setup_failure_is_reported_without_success_claim_or_deployment(self):
        result = self.run_helper("--apply", FAIL_STAGE="setup")
        self.assertEqual(result.returncode, 23)
        self.assertEqual([name for name, _ in self.calls()], ["git", "git", "bash", "python3"])
        self.assertNotIn("completed.", result.stdout)
        self.assertNotIn("Run workflow", result.stdout)
        self.assertEqual(list(Path(self.env["TMPDIR"]).iterdir()), [])


if __name__ == "__main__":
    unittest.main()
