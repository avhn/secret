#!/usr/bin/env python3
"""Check exact runtime-conditional inventory keys with disposable shell stubs."""
import os
import pathlib
import shutil
import subprocess
import tempfile
import unittest


ROOT = pathlib.Path(__file__).resolve().parent.parent
CONDITIONAL = ["audit28_t13_compound_" + name + "_public" for name in ("time_end", "coproc", "named_coproc")] + [
    "audit28_t13_review_" + name + "_public" + suffix
    for name in ("function", "function_index") for suffix in ("", "_argv")
]


class RuntimeInventoryTests(unittest.TestCase):
    def measure(self, major, mode="--check", changed_deny=False, omit_required=False):
        with tempfile.TemporaryDirectory(prefix="inventory-test-") as directory:
            root = pathlib.Path(directory)
            tests = root / "tests"
            tests.mkdir()
            inventory = root / "testdata/inventory"
            inventory.mkdir(parents=True)
            for script in ("inventory.sh", "shard.sh"):
                shutil.copyfile(ROOT / "tests" / script, tests / script)
            rows = ["guard\trequired\tdecision\tallow\n"] + [
                "guard\t" + name + "\tdecision\t" + ("deny" if changed_deny else "allow") + "\n"
                for name in CONDITIONAL
            ]
            (inventory / "guard.tsv").write_text("".join(sorted(rows, key=lambda line: line.split("\t")[1])))
            # No guard is invoked. The runtime stub reports a major version and
            # emits the same synthetic inventory rows a conditional suite would.
            runtime = root / "bash-stub"
            runtime.write_text("#!/bin/bash\nif [[ $1 == -c ]]; then printf '%s' " + str(major) + "; exit; fi\n"
                               + (": >\"$SECRET_TEST_INVENTORY\"\n" if omit_required else
                                  "printf 'guard\\trequired\\tdecision\\tallow\\n' >\"$SECRET_TEST_INVENTORY\"\n")
                               + ("" if major < 4 else "cat <<'ROWS' >>\"$SECRET_TEST_INVENTORY\"\n" + "".join(rows[1:]) + "ROWS\n"))
            runtime.chmod(0o700)
            env = os.environ.copy()
            env.update(BASH_BIN=str(runtime), HOME=str(root / "home"))
            return subprocess.run(["bash", str(tests / "inventory.sh"), mode, "--suite", "guard"],
                                  env=env, capture_output=True, text=True, timeout=10)

    def test_only_exact_bash32_public_controls_are_optional(self):
        for major, count in [(3, 1), (5, 8)]:
            result = self.measure(major)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn(f"{count} cases match", result.stdout)

    def test_bash32_never_omits_denials_or_other_keys(self):
        for options in [dict(changed_deny=True), dict(omit_required=True)]:
            result = self.measure(3, **options)
            self.assertNotEqual(result.returncode, 0)

    def test_bash32_cannot_overwrite_canonical_inventory(self):
        result = self.measure(3, "--write")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("regenerate the canonical inventory with Bash 4+", result.stderr)


class ShardTests(unittest.TestCase):
    """A split suite may only succeed when every case really ran and passed."""

    CASES = """
one() {
    printf 'guard\\t%s\\tdecision\\tdeny\\n' "$1" >>"$SECRET_TEST_INVENTORY"
    in_shard guard "$1" || return 0
    if [[ "${2:-pass}" == pass ]]; then PASSED=$((PASSED + 1)); else FAILED=$((FAILED + 1)); fi
    printf 'guard\\t%s\\t%s\\n' "$1" "${2:-pass}" >>"$SECRET_TEST_RESULTS"
}
"""
    FOOTER = 'printf "%s passed, %s failed (synthetic)\\n" "$PASSED" "$FAILED"\n[[ "$FAILED" -eq 0 ]]\n'

    def run_suite(self, body, footer=FOOTER, jobs=2, inherited=""):
        with tempfile.TemporaryDirectory(prefix="shard-test-") as directory:
            root = pathlib.Path(directory)
            shutil.copyfile(ROOT / "tests/shard.sh", root / "shard.sh")
            (root / "suite.sh").write_text(f'set -euo pipefail\nsource "{root}/shard.sh"\nPASSED=0 FAILED=0\n'
                                           + self.CASES + body + footer)
            (root / "run.sh").write_text(
                f'set -euo pipefail\ncd "{root}"\nsource ./shard.sh\nrc=0\n'
                'run_suite suite.sh inventory results log || rc=$?\ncat log\nexit "$rc"\n')
            for shell in {"/bin/bash", shutil.which("bash")}:
                env = dict(os.environ, SECRET_TEST_JOBS=str(jobs), BASH_BIN=shell, SECRET_TEST_SHARD=inherited)
                result = subprocess.run([shell, root / "run.sh"], env=env, capture_output=True, text=True, timeout=30)
                yield result

    def check(self, status, body, **options):
        for jobs in (1, 2, 3):
            for result in self.run_suite(body, jobs=jobs, **options):
                with self.subTest(jobs=jobs):
                    self.assertEqual(result.returncode, status, result.stdout + result.stderr)

    def test_complete_runs_report_their_cases(self):
        self.check(0, "one a; one b; one a; one c; one d\n")
        self.check(1, "one a; one b fail; one c\n")

    def test_inherited_share_does_not_shrink_a_full_run(self):
        self.check(1, "one a fail; one b; one c\n", inherited="0/2")

    def test_broken_runs_are_never_mistaken_for_results(self):
        cases = "one a; one b; one c\n"
        self.check(2, cases, footer=self.FOOTER.replace("[[", "kill -9 $$; [["))  # Killed after its totals.
        self.check(2, cases + "exit 0\n")  # Ended before its totals.
        self.check(2, cases + "FAILED=$((FAILED + 1))\n")  # A failure without a row.
        self.check(2, cases + "printf 'guard\\tlost\\tdecision\\tdeny\\n' >>\"$SECRET_TEST_INVENTORY\"\n")
        self.check(2, cases, footer=self.FOOTER + "exit 3\n")
        self.check(2, cases + "printf 'guard\\tz\\tdecision\\tdeny\\n' >>\"$SECRET_TEST_INVENTORY\"\n"
                   "printf 'guard\\tz\\tskip\\n' >>\"$SECRET_TEST_RESULTS\"\n")

    def test_shards_must_agree_on_the_cases(self):
        for result in self.run_suite('one a; one "b$SHARD_INDEX"; one c\n'):
            self.assertEqual(result.returncode, 2, result.stdout)


if __name__ == "__main__":
    unittest.main()
