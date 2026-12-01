#!/usr/bin/env python3
"""Run cargo-audit with one exact, dependency-graph-checked applicability exception."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import sys
import tomllib

ADVISORY = "RUSTSEC-2026-0620"
REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"
CURVE = {
    "name": "curve25519-dalek", "version": "4.1.3", "source": REGISTRY,
    "checksum": "97fb8b7c4503de7d6ae7b42ab72a5a59857b4c937ec27a3d4539dba95b5ab2be",
}
X25519 = {
    "name": "x25519-dalek", "version": "2.0.1", "source": REGISTRY,
    "checksum": "c7e468321c81fb07fa7f4c636c3972b9100f0346e5b6a9f2bd0603a52f7ed277",
}
# Upstream explicitly excludes the x-only operations exposed by x25519-dalek.
# No exception applies to Edwards/Ristretto callers or another crate version.
REFERENCE = "https://rustsec.org/advisories/RUSTSEC-2026-0620.html"


class AuditError(ValueError):
    """The audit or its applicability evidence could not be verified."""


def require(condition, message):
    if not condition:
        raise AuditError(message)


def package_key(package):
    return tuple(package.get(key) for key in ("name", "version", "source"))


def matches(package, expected):
    return all(package.get(key) == value for key, value in expected.items()) and not package.get("replace")


def x25519_only(packages):
    curve = [p for p in packages if p["name"] == CURVE["name"] and p["version"] == CURVE["version"]]
    x25519 = [p for p in packages if p["name"] == X25519["name"] and p["version"] == X25519["version"]]
    if len(curve) != 1 or len(x25519) != 1 or not matches(curve[0], CURVE) or not matches(x25519[0], X25519):
        return False
    parents = set()
    for package in packages:
        for dependency in package.get("dependencies", []):
            if dependency.split()[0] != CURVE["name"]:
                continue
            match = re.fullmatch(r"([^ ]+)(?: ([^ ()]+))?(?: \(([^)]+)\))?", dependency)
            require(match is not None, "Malformed curve25519-dalek dependency in lockfile")
            name, version, source = match.groups()
            targets = [p for p in packages if p["name"] == name
                       and (version is None or p["version"] == version)
                       and (source is None or p.get("source") == source)]
            require(len(targets) == 1, "Unresolved or ambiguous curve25519-dalek dependency in lockfile")
            if package_key(targets[0]) == package_key(curve[0]):
                parents.add(package_key(package))
    return parents == {package_key(x25519[0])}


def assess_audit(report, lockfile, returncode):
    """Return (applicability exceptions, blocking vulnerabilities); reject incomplete evidence."""
    require(type(returncode) is int and returncode in (0, 1), f"cargo audit failed with exit status {returncode}")
    require(isinstance(lockfile, dict) and isinstance(lockfile.get("package"), list), "Invalid lockfile packages")
    packages = lockfile["package"]
    for package in packages:
        require(isinstance(package, dict) and all(isinstance(package.get(k), str) and package[k]
                for k in ("name", "version")), "Invalid lockfile package identity")
        require(package.get("source") is None or isinstance(package["source"], str), "Invalid lockfile source")
        dependencies = package.get("dependencies", [])
        require(isinstance(dependencies, list) and all(isinstance(d, str) and d.strip() for d in dependencies),
                "Invalid lockfile dependencies")
    require(len({package_key(p) for p in packages}) == len(packages), "Duplicate lockfile package identity")
    require(isinstance(report, dict), "Invalid cargo audit report")
    database = report.get("database")
    require(isinstance(database, dict) and type(database.get("advisory-count")) is int
            and database["advisory-count"] > 0, "Missing or empty advisory database")
    metadata = report.get("lockfile")
    require(isinstance(metadata, dict) and type(metadata.get("dependency-count")) is int
            and metadata["dependency-count"] == len(packages), "Audit/lockfile dependency counts differ")
    settings = report.get("settings")
    require(isinstance(settings, dict) and settings.get("ignore") == []
            and settings.get("target_arch") == [] and settings.get("target_os") == []
            and "severity" in settings and settings["severity"] is None,
            "Audit ignores or target/severity filters are not permitted")
    vulnerabilities = report.get("vulnerabilities")
    require(isinstance(vulnerabilities, dict) and isinstance(vulnerabilities.get("list"), list),
            "Missing vulnerability list")
    findings = vulnerabilities["list"]
    require(type(vulnerabilities.get("count")) is int and vulnerabilities["count"] == len(findings)
            and type(vulnerabilities.get("found")) is bool and vulnerabilities["found"] == bool(findings),
            "Inconsistent vulnerability count/found metadata")
    require(returncode == int(bool(findings)), "cargo audit exit status contradicts vulnerability findings")
    warnings = report.get("warnings")
    require(isinstance(warnings, dict) and all(isinstance(items, list) for items in warnings.values()),
            "Invalid audit warnings")
    for items in warnings.values():
        require(all(isinstance(item, dict) and isinstance(item.get("package"), dict) for item in items),
                "Invalid audit warning entry")

    accepted, blocked = [], []
    for finding in findings:
        require(isinstance(finding, dict) and isinstance(finding.get("advisory"), dict)
                and isinstance(finding.get("package"), dict), "Invalid vulnerability entry")
        advisory, package = finding["advisory"], finding["package"]
        require(all(isinstance(advisory.get(k), str) and advisory[k] for k in ("id", "package", "title"))
                and all(isinstance(package.get(k), str) and package[k] for k in ("name", "version")),
                "Missing vulnerability identity")
        applicable_exception = (advisory["id"] == ADVISORY and advisory["package"] == CURVE["name"]
                                and matches(package, CURVE) and x25519_only(packages))
        (accepted if applicable_exception else blocked).append(finding)
    return accepted, blocked


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--file", type=Path, default=Path("Cargo.lock"))
    args = parser.parse_args(argv)
    try:
        original_lock = args.file.read_bytes()
        lockfile = tomllib.loads(original_lock.decode("utf-8"))
        result = subprocess.run(["cargo", "audit", "--json", "--file", str(args.file)],
                                capture_output=True, text=True, check=False)
        # Preserve every upstream finding and diagnostic, including the accepted one.
        print(result.stdout, end="" if result.stdout.endswith("\n") else "\n", flush=True)
        if result.stderr:
            print(result.stderr, end="" if result.stderr.endswith("\n") else "\n", file=sys.stderr, flush=True)
        require(args.file.read_bytes() == original_lock, "Lockfile changed while cargo audit was running")
        accepted, blocked = assess_audit(json.loads(result.stdout), lockfile, result.returncode)
        for status, findings in (("ACCEPTED (unaffected X25519 use)", accepted), ("BLOCKED", blocked)):
            for finding in findings:
                package, advisory = finding["package"], finding["advisory"]
                print(f"{status}: {advisory['id']} {package['name']} {package['version']}: {advisory['title']}")
        if accepted:
            print(f"Exception verified: only official x25519-dalek 2.0.1 depends on curve25519-dalek 4.1.3. {REFERENCE}")
        print(f"Dependency audit: {len(blocked)} blocking vulnerabilities; {len(accepted)} verified applicability exceptions.")
        return int(bool(blocked))
    except (OSError, UnicodeError, ValueError) as error:
        print(f"Dependency audit failed: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
