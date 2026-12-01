"""The dependency audit exception must never hide another vulnerable use."""
import contextlib
from copy import deepcopy
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import check_dependency_audit as audit


def fixture():
    curve = dict(audit.CURVE)
    x25519 = {**audit.X25519, "dependencies": ["curve25519-dalek 4.1.3"]}
    lock = {"package": [curve, x25519, {"name": "app", "version": "1.0.0", "dependencies": ["x25519-dalek"]}]}
    finding = {"advisory": {"id": audit.ADVISORY, "package": "curve25519-dalek", "title": "AVX-512 arithmetic bug"},
               "package": dict(curve)}
    report = {"database": {"advisory-count": 1591}, "lockfile": {"dependency-count": 3},
              "settings": {"ignore": [], "target_arch": [], "target_os": [], "severity": None},
              "vulnerabilities": {"found": True, "count": 1, "list": [finding]}, "warnings": {}}
    return lock, report


class DependencyAuditTests(unittest.TestCase):
    def test_exact_x25519_only_dependency_is_accepted(self):
        lock, report = fixture()
        accepted, blocked = audit.assess_audit(report, lock, 1)
        self.assertEqual(accepted, report["vulnerabilities"]["list"])
        self.assertEqual(blocked, [])

    def test_new_direct_workspace_or_transitive_caller_is_blocked(self):
        for caller in ({"name": "app", "version": "1.0.0"},
                       {"name": "another-library", "version": "1.0.0", "source": audit.REGISTRY}):
            with self.subTest(caller=caller):
                lock, report = fixture()
                lock["package"][2] = {**caller, "dependencies": ["curve25519-dalek 4.1.3"]}
                accepted, blocked = audit.assess_audit(report, lock, 1)
                self.assertEqual(accepted, [])
                self.assertEqual(len(blocked), 1)

    def test_unqualified_and_source_qualified_dependencies_are_resolved(self):
        for dependency in ("curve25519-dalek", f"curve25519-dalek 4.1.3 ({audit.REGISTRY})"):
            lock, report = fixture()
            lock["package"][1]["dependencies"] = [dependency]
            self.assertEqual(len(audit.assess_audit(report, lock, 1)[0]), 1)
            lock["package"][2]["dependencies"] = [dependency]
            self.assertEqual(len(audit.assess_audit(report, lock, 1)[1]), 1)

    def test_missing_or_changed_parent_is_blocked(self):
        for key, value in (("version", "2.0.2"), ("source", "git+https://example.test/x25519"),
                           ("checksum", "0" * 64), ("dependencies", []), ("replace", "fork")):
            with self.subTest(key=key):
                lock, report = fixture()
                lock["package"][1][key] = value
                self.assertEqual(len(audit.assess_audit(report, lock, 1)[1]), 1)

    def test_curve_lock_and_report_must_both_match_official_identity(self):
        for target in ("lock", "report", "both"):
            for key, value in (("source", "git+https://example.test/curve"), ("checksum", "0" * 64),
                               ("version", "4.2.0"), ("replace", "fork")):
                with self.subTest(target=target, key=key):
                    lock, report = fixture()
                    if target in ("lock", "both"):
                        lock["package"][0][key] = value
                    if target in ("report", "both"):
                        report["vulnerabilities"]["list"][0]["package"][key] = value
                    self.assertEqual(len(audit.assess_audit(report, lock, 1)[1]), 1)

    def test_same_advisory_for_curve_five_and_other_advisory_still_block(self):
        for change in ("new-version", "new-advisory"):
            lock, report = fixture()
            other = deepcopy(report["vulnerabilities"]["list"][0])
            if change == "new-version":
                other["package"]["version"] = "5.0.0"
            else:
                other["advisory"]["id"] = "RUSTSEC-2099-0001"
            report["vulnerabilities"]["list"].append(other)
            report["vulnerabilities"]["count"] = 2
            accepted, blocked = audit.assess_audit(report, lock, 1)
            self.assertEqual(len(accepted), 1)
            self.assertEqual(blocked, [other])

    def test_no_findings_pass_only_with_successful_audit(self):
        lock, report = fixture()
        report["vulnerabilities"] = {"found": False, "count": 0, "list": []}
        self.assertEqual(audit.assess_audit(report, lock, 0), ([], []))
        with self.assertRaises(audit.AuditError):
            audit.assess_audit(report, lock, 1)

    def test_tool_failures_cannot_be_masked_by_an_accepted_finding(self):
        lock, report = fixture()
        for code in (0, 2, 101, -9):
            with self.subTest(code=code), self.assertRaises(audit.AuditError):
                audit.assess_audit(report, lock, code)

    def test_incomplete_or_inconsistent_report_is_rejected(self):
        for field in ("database", "lockfile", "settings", "vulnerabilities", "warnings"):
            lock, report = fixture()
            del report[field]
            with self.subTest(missing=field), self.assertRaises(audit.AuditError):
                audit.assess_audit(report, lock, 1)
        for key, value in (("count", 0), ("count", True), ("found", False), ("list", [{}])):
            lock, report = fixture()
            report["vulnerabilities"][key] = value
            with self.subTest(metadata=key, value=value), self.assertRaises(audit.AuditError):
                audit.assess_audit(report, lock, 1)
        lock, report = fixture()
        report["lockfile"]["dependency-count"] += 1
        with self.assertRaises(audit.AuditError):
            audit.assess_audit(report, lock, 1)

    def test_inherited_ignore_and_filters_are_rejected(self):
        for key, value in (("ignore", [audit.ADVISORY]), ("target_arch", ["aarch64"]),
                           ("target_os", ["ios"]), ("severity", "critical")):
            lock, report = fixture()
            report["settings"][key] = value
            with self.subTest(key=key), self.assertRaises(audit.AuditError):
                audit.assess_audit(report, lock, 1)

    def test_ambiguous_or_duplicate_lock_entries_are_rejected(self):
        for extra in (dict(audit.CURVE), {**audit.CURVE, "version": "5.1.0"}):
            lock, report = fixture()
            lock["package"].append(extra)
            lock["package"][1]["dependencies"] = ["curve25519-dalek"]
            report["lockfile"]["dependency-count"] = len(lock["package"])
            with self.assertRaises(audit.AuditError):
                audit.assess_audit(report, lock, 1)

    def test_cli_malformed_json_and_missing_tool_fail_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            lock_path = Path(directory) / "Cargo.lock"
            lock_path.write_text('version = 4\n[[package]]\nname = "app"\nversion = "1.0.0"\n')
            result = subprocess.CompletedProcess([], 1, "not JSON", "tool diagnostic\n")
            stdout, stderr = io.StringIO(), io.StringIO()
            with patch.object(audit.subprocess, "run", return_value=result) as run, \
                    contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                self.assertEqual(audit.main(["--file", str(lock_path)]), 2)
            self.assertEqual(run.call_args.args[0], ["cargo", "audit", "--json", "--file", str(lock_path)])
            self.assertIn("not JSON", stdout.getvalue())
            self.assertIn("tool diagnostic", stderr.getvalue())
            with patch.object(audit.subprocess, "run", side_effect=FileNotFoundError("cargo missing")), \
                    contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(audit.main(["--file", str(lock_path)]), 2)


if __name__ == "__main__":
    unittest.main()
