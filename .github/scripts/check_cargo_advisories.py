"""Scan the candidate and base Cargo lockfiles under ADR-0049 using RUNNER_TEMP."""

import argparse
from datetime import UTC, datetime
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
from urllib.request import Request, urlopen

from cargo_advisory_policy import AdvisoryError, evaluate, kev_identifiers, parse_scan
from cargo_registry import CRATES_IO_SOURCE, LockedCrate, read_crates


SCANNER_VERSION = "2.6.0"
LOCKFILE = "Cargo.lock"
SCANNERS = {
    "linux": ("osv-scanner_linux_amd64", "ca69b3d3cd08f889a49dc0a383122f71cc528b83803671df5fd874d97485b108"),
    "win32": ("osv-scanner_windows_amd64.exe", "e0ed7644118b717b028c249ee9d3515024e55e8510747ca08906eb96765354d6"),
}
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EMPTY_HISTORY = {"version": 1, "first_seen": {}}
EMPTY_CATALOGUE = {"catalogVersion": "dependency-free", "count": 0, "vulnerabilities": []}


def fingerprint(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def download(url, path):
    request = Request(url, headers={"User-Agent": "RAG-Rust release checks (https://github.com/amazen33/RAG-Rust)"})
    with urlopen(request, timeout=30) as response, path.open("wb") as stream:
        shutil.copyfileobj(response, stream)


def git(*args):
    return subprocess.check_output(["git", *args], encoding="utf-8", timeout=30)


def load_lock(manifest, lock):
    package = tomllib.loads(manifest)["package"]
    crates = read_crates(tomllib.loads(lock), package["name"], package["version"])
    return {(crate.name, crate.version): crate for crate in crates}


def base_lock(ref):
    ref = ref or git("rev-parse", "HEAD").strip()
    if not re.fullmatch(r"[0-9a-f]{40}", ref):
        raise AdvisoryError("Cargo advisory baseline must be a full commit SHA")
    if ref == "0" * 40:
        ref = git("rev-parse", "origin/main").strip()
    return ref, load_lock(git("show", f"{ref}:Cargo.toml"), git("show", f"{ref}:{LOCKFILE}"))


def write_scan_lock(path, crates):
    sections = ["version = 4\n"]
    for key in sorted(crates):
        crate = crates[key]
        sections.append("\n".join([
            "[[package]]",
            f"name = {json.dumps(crate.name)}",
            f"version = {json.dumps(crate.version)}",
            f"source = {json.dumps(CRATES_IO_SOURCE)}",
            f"checksum = {json.dumps(crate.checksum)}",
            "",
        ]))
    path.write_text("\n".join(sections), encoding="utf-8")


def scan_locked_crates(crates, evidence):
    if sys.platform not in SCANNERS or platform.machine().lower() not in {"amd64", "x86_64"}:
        raise AdvisoryError("the pinned OSV Scanner supports x86-64 Linux and Windows for this gate")
    asset, expected_digest = SCANNERS[sys.platform]
    url = f"https://github.com/google/osv-scanner/releases/download/v{SCANNER_VERSION}/{asset}"
    with tempfile.TemporaryDirectory() as directory:
        work = Path(directory)
        lock = work / LOCKFILE
        write_scan_lock(lock, crates)
        shutil.copyfile(lock, evidence / "scanned-Cargo.lock")
        binary = work / asset
        download(url, binary)
        if fingerprint(binary) != expected_digest:
            raise AdvisoryError("OSV Scanner binary SHA-256 mismatch")
        if sys.platform == "linux":
            binary.chmod(0o700)

        # Isolate the lockfile from any checkout-local scanner ignores or config.
        result = subprocess.run(
            [str(binary), "scan", "source", "--no-resolve", "--all-packages",
             "--format=json", "-L", LOCKFILE],
            cwd=work, capture_output=True, timeout=180, check=False,
        )
        (evidence / "osv.json").write_bytes(result.stdout)
        (evidence / "osv.stderr.log").write_bytes(result.stderr)
        if result.returncode not in (0, 1):
            raise AdvisoryError(f"OSV Scanner failed with status {result.returncode}")
        findings = parse_scan(json.loads(result.stdout), set(crates), result.returncode)
    return findings, {"version": SCANNER_VERSION, "asset": asset, "sha256": expected_digest}


def write_json(path, data):
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def read_kev(evidence):
    path = evidence / "kev.json"
    download(KEV_URL, path)
    catalogue = json.loads(path.read_text(encoding="utf-8"))
    kev_identifiers(catalogue)
    return catalogue, {"source": KEV_URL, "sha256": fingerprint(path)}


def probe_scanner(evidence):
    evidence.mkdir(parents=True, exist_ok=True)
    # Historical public releases exercise the scanner's JSON without installing crates.
    fixtures = [
        LockedCrate("regex", "1.5.1", "a068b905b8cb93815aa3069ae48653d90f382308aebd1d33d940ac1f1d771e2d"),
        LockedCrate("hmac", "0.12.1", "6c49c37c09c17a53d937dfbb742eb3a961d65a994e6bcdcf37e7399d0cc8ab5e"),
    ]
    catalogue, kev = read_kev(evidence)
    findings, scanner = scan_locked_crates({(crate.name, crate.version): crate for crate in fixtures}, evidence)
    write_json(evidence / "probe.json", {"scanner": scanner, "kev": kev, "findings": findings})
    print(f"Pinned OSV Scanner covered {len(fixtures)} historical crates and CISA KEV {catalogue['catalogVersion']}")


def run_check(state_path, evidence):
    observed_at = datetime.now(UTC)
    evidence.mkdir(parents=True, exist_ok=True)
    lockfile = Path(LOCKFILE)
    current = load_lock(Path("Cargo.toml").read_text(encoding="utf-8"), lockfile.read_text(encoding="utf-8"))
    ledger = tomllib.loads(Path("security/cargo-advisory-exceptions.toml").read_text(encoding="utf-8"))
    state = json.loads(state_path.read_text(encoding="utf-8")) if state_path.exists() else EMPTY_HISTORY
    ref, previous = (None, {})
    observations = []
    scanner = kev_metadata = None
    catalogue = EMPTY_CATALOGUE

    if current:
        ref, previous = base_lock(os.getenv("CARGO_BASE_SHA"))
        if previous and not state_path.exists():
            raise AdvisoryError("first-seen history unavailable for a base lockfile with external crates")
        catalogue, kev_metadata = read_kev(evidence)
        observations, scanner = scan_locked_crates(previous | current, evidence)

    target_findings = [finding for finding in observations if (finding["name"], finding["version"]) in current]
    base_findings = [finding for finding in observations if (finding["name"], finding["version"]) in previous]
    evaluated, history = evaluate(target_findings, base_findings, catalogue, state, ledger, observed_at.date())
    blocked = sum(finding["blocked"] for finding in evaluated)
    report = {
        "observed_at": observed_at.isoformat(),
        "head_lock_sha256": fingerprint(lockfile),
        "base_commit": ref,
        "scanner": scanner,
        "kev": kev_metadata,
        "findings": evaluated,
        "blocking": blocked,
    }
    write_json(evidence / "report.json", report)
    write_json(evidence / "first-seen.json", history)
    pending = state_path.with_name(state_path.name + ".new")
    write_json(pending, history)
    pending.replace(state_path)
    if output := os.getenv("GITHUB_OUTPUT"):
        with Path(output).open("a", encoding="utf-8") as stream:
            stream.write("history_written=true\n")
    print(f"Cargo advisory gate verified {len(current)} external crates and {len(evaluated)} findings, {blocked} blocking")
    return blocked


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--probe", action="store_true")
    args = parser.parse_args()
    try:
        runner_temp = Path(os.environ["RUNNER_TEMP"])
        if not runner_temp.is_absolute() or not runner_temp.is_dir():
            raise AdvisoryError("RUNNER_TEMP must be an existing absolute directory")
        evidence = runner_temp / "cargo-advisory-evidence"
        if args.probe:
            probe_scanner(evidence / "probe")
            return
        blocked = run_check(runner_temp / "rag-rust-advisory-state.json", evidence)
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        raise SystemExit(f"Cargo advisory check failed: {error}") from error
    if blocked:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
