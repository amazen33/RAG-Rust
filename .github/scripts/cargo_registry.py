"""Verify exact Cargo.lock entries against published crates.io metadata."""

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
import http.client
import json
import re
import time
from urllib.parse import quote
from urllib.request import Request, urlopen


CRATES_IO_SOURCE = "registry+https://github.com/rust-lang/crates.io-index"
MINIMUM_AGE_DAYS = 14
MAX_RESPONSE_BYTES = 128 * 1024
CRATE_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,63}")
CRATE_VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?(?:\+[A-Za-z0-9.-]+)?")
SHA256 = re.compile(r"[0-9a-f]{64}")


class RegistryCheckError(ValueError):
    """A locked artifact could not be verified under the registry policy."""


@dataclass(frozen=True)
class LockedCrate:
    name: str
    version: str
    checksum: str


def read_crates(lock, project_name, project_version):
    packages = lock.get("package")
    if lock.get("version") != 4 or not isinstance(packages, list):
        raise RegistryCheckError("expected a Cargo.lock v4 package list")

    project_present = False
    seen = set()
    crates = []
    for package in packages:
        if not isinstance(package, dict):
            raise RegistryCheckError("invalid package entry")
        name, version = package.get("name"), package.get("version")
        source = package.get("source")
        if source is None:
            if (
                project_present
                or (name, version) != (project_name, project_version)
                or "checksum" in package
            ):
                raise RegistryCheckError("unexpected local Cargo package")
            project_present = True
            continue

        if not isinstance(name, str) or not CRATE_NAME.fullmatch(name):
            raise RegistryCheckError("invalid registry crate name")
        if not isinstance(version, str) or not CRATE_VERSION.fullmatch(version):
            raise RegistryCheckError(f"invalid version for {name}")
        label = f"{name}@{version}"
        if source != CRATES_IO_SOURCE:
            raise RegistryCheckError(f"unapproved registry source for {label}")
        checksum = package.get("checksum")
        if not isinstance(checksum, str) or not SHA256.fullmatch(checksum):
            raise RegistryCheckError(f"missing or invalid SHA-256 for {label}")
        if (name, version) in seen:
            raise RegistryCheckError(f"duplicate Cargo.lock entry for {label}")
        seen.add((name, version))
        crates.append(LockedCrate(name, version, checksum))

    if not project_present:
        raise RegistryCheckError("Cargo.lock is missing the project package")
    return crates


def fetch_release(crate):
    version = quote(crate.version, safe="")
    request = Request(
        f"https://crates.io/api/v1/crates/{crate.name}/{version}",
        headers={
            "Accept": "application/json",
            "User-Agent": "RAG-Rust release checks (https://github.com/amazen33/RAG-Rust)",
        },
    )
    try:
        with urlopen(request, timeout=10) as response:
            body = response.read(MAX_RESPONSE_BYTES + 1)
        if len(body) > MAX_RESPONSE_BYTES:
            raise RegistryCheckError("crates.io response exceeded the size limit")
        return json.loads(body)
    except RegistryCheckError:
        raise
    except (OSError, ValueError, http.client.HTTPException) as error:
        raise RegistryCheckError(
            f"crates.io metadata unavailable for {crate.name}@{crate.version} ({type(error).__name__})"
        ) from error


def verify_release(crate, response, cutoff):
    label = f"{crate.name}@{crate.version}"
    release = response.get("version") if isinstance(response, dict) else None
    if not isinstance(release, dict) or (release.get("crate"), release.get("num")) != (
        crate.name,
        crate.version,
    ):
        raise RegistryCheckError(f"crates.io returned the wrong release for {label}")
    if release.get("checksum") != crate.checksum:
        raise RegistryCheckError(f"crates.io SHA-256 does not match Cargo.lock for {label}")

    try:
        published_at = datetime.fromisoformat(release["created_at"])
        if published_at.utcoffset() is None:
            raise ValueError("timestamp lacks a time zone")
        published_at = published_at.astimezone(UTC)
    except (KeyError, TypeError, ValueError) as error:
        raise RegistryCheckError(f"missing or invalid publication timestamp for {label}") from error
    if published_at > cutoff:
        raise RegistryCheckError(
            f"{label} was published after the {MINIMUM_AGE_DAYS}-day cutoff ({cutoff.isoformat()})"
        )

    return {
        "name": crate.name,
        "version": crate.version,
        "source": CRATES_IO_SOURCE,
        "sha256": crate.checksum,
        "published_at": published_at.isoformat(),
    }


def verify_registry_lock(lock, project_name, project_version, *, checked_at=None):
    crates = read_crates(lock, project_name, project_version)
    checked_at = datetime.now(UTC) if checked_at is None else checked_at.astimezone(UTC)
    cutoff = checked_at - timedelta(days=MINIMUM_AGE_DAYS)
    evidence = []
    for index, crate in enumerate(crates):
        if index:
            time.sleep(1)  # Pace requests to the public crates.io API.
        evidence.append(verify_release(crate, fetch_release(crate), cutoff))

    return {
        "checked_at": checked_at.isoformat(),
        "minimum_age_days": MINIMUM_AGE_DAYS,
        "published_by": cutoff.isoformat(),
        "verified_crates": evidence,
    }
