"""Validate release inputs and the dependency-free bootstrap lock in CI."""

import json
import os
from pathlib import Path
import re
import subprocess
import tomllib

from cargo_licenses import LicenseCheckError, verify_license_approvals
from cargo_registry import RegistryCheckError, verify_registry_lock


def git(*args):
    return subprocess.check_output(["git", *args], encoding="utf-8")


def unreleased(text):
    headings = list(re.finditer(r"^## \[[^\]\n]+\].*$", text, flags=re.MULTILINE))
    for index, heading in enumerate(headings):
        if heading.group() == "## [Unreleased]":
            end = headings[index + 1].start() if index + 1 < len(headings) else len(text)
            return text[heading.end():end].strip()
    return None


def main():
    version = Path("VERSION").read_text(encoding="utf-8").strip()
    if not re.fullmatch(r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}", version):
        raise SystemExit("VERSION must be a SemVer base version (X.Y.Z)")
    package = tomllib.loads(Path("Cargo.toml").read_text(encoding="utf-8"))["package"]
    if package["version"] != version:
        raise SystemExit("VERSION and Cargo.toml must agree")
    if git("tag", "--list", f"v{version}").strip():
        raise SystemExit("This version already has a stable tag; bump VERSION and Cargo.toml")

    lock = tomllib.loads(Path("Cargo.lock").read_text(encoding="utf-8"))
    try:
        evidence = verify_registry_lock(lock, package["name"], version)
    except RegistryCheckError as error:
        raise SystemExit(f"Cargo registry check failed: {error}") from error
    print(json.dumps({"cargo_registry": evidence}, sort_keys=True))
    try:
        ledger = tomllib.loads(Path("security/cargo-license-approvals.toml").read_text(encoding="utf-8"))
        licences = verify_license_approvals(evidence["verified_crates"], ledger)
    except (OSError, UnicodeError, tomllib.TOMLDecodeError, LicenseCheckError) as error:
        raise SystemExit(f"Cargo licence check failed: {error}") from error
    print(json.dumps({"cargo_licences": licences}, sort_keys=True))
    if lock.get("package") != [{"name": package["name"], "version": version}]:
        raise SystemExit("Complete advisory checks before admitting external crates")

    current = unreleased(Path("CHANGELOG.md").read_text(encoding="utf-8"))
    if current is None:
        raise SystemExit("CHANGELOG.md must have an [Unreleased] section")
    base = os.environ.get("PR_BASE_SHA", "")
    if base and os.environ.get("SKIP_CHANGELOG") != "true":
        if not re.fullmatch(r"[0-9a-f]{40}", base):
            raise SystemExit("PR_BASE_SHA must be the full base commit SHA")
        previous = None
        if git("ls-tree", "--name-only", base, "--", "CHANGELOG.md").strip():
            previous = unreleased(git("show", f"{base}:CHANGELOG.md"))
        if current == previous or (previous is None and not current):
            raise SystemExit("Update [Unreleased] or use changelog:skip with a reason in the PR")

    print(f"Release inputs and bootstrap lock validated for {version}")


if __name__ == "__main__":
    main()
