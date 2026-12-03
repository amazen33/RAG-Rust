"""Bind owner-reviewed licence evidence to the exact locked crate archives."""

from contextlib import contextmanager
import hashlib
import http.client
import re
import shutil
import tarfile
import tempfile
import tomllib
from urllib.parse import quote
from urllib.request import Request, urlopen

from cargo_registry import CRATE_NAME, CRATE_VERSION, SHA256


NOTICE_BASENAME = re.compile(
    r"(?:LICEN[CS]ES?|NOTICES?|COPYRIGHT|COPYING|THIRD[ _-]PARTY[ _-]NOTICES?)(?:[._-].+)?",
    re.IGNORECASE,
)
MAX_MANIFEST_SIZE = 1024 * 1024


class LicenseCheckError(ValueError):
    """A locked archive does not match the reviewed licence evidence."""


def nonempty(value):
    return isinstance(value, str) and bool(value.strip())


def package_path(value):
    if not nonempty(value) or not value.isprintable() or value.startswith("/") or "\\" in value:
        return None
    parts = value.split("/")
    if ".." in parts or ":" in parts[0]:
        return None
    return "/".join(part for part in parts if part not in ("", ".")) or None


def read_approvals(ledger):
    entries = ledger.get("approvals")
    if ledger.get("version") != 1 or not isinstance(entries, list):
        raise LicenseCheckError("expected a version-1 Cargo licence approval ledger")
    approvals = {}
    for row in entries:
        if not isinstance(row, dict):
            raise LicenseCheckError("invalid Cargo licence approval entry")
        name, version, checksum = row.get("name"), row.get("version"), row.get("sha256")
        if (
            not isinstance(name, str)
            or not CRATE_NAME.fullmatch(name)
            or not isinstance(version, str)
            or not CRATE_VERSION.fullmatch(version)
            or not isinstance(checksum, str)
            or not SHA256.fullmatch(checksum)
        ):
            raise LicenseCheckError("licence approval lacks an exact crate identity or SHA-256")
        label = f"{name}@{version}"
        if not nonempty(row.get("approved_license")) or not nonempty(row.get("owner_decision")):
            raise LicenseCheckError(f"licence approval for {label} needs a licence choice and owner decision")
        declared = row.get("manifest_license")
        license_file = row.get("manifest_license_file")
        if (
            (declared is not None and not nonempty(declared))
            or (license_file is not None and package_path(license_file) is None)
            or (declared is None and license_file is None)
        ):
            raise LicenseCheckError(f"licence approval for {label} needs the manifest licence declaration or file")
        notices = row.get("notices")
        if not isinstance(notices, dict) or any(
            package_path(path) != path or not isinstance(digest, str) or not SHA256.fullmatch(digest)
            for path, digest in notices.items()
        ):
            raise LicenseCheckError(f"invalid reviewed notice paths or SHA-256 values for {label}")
        key = (name, version, checksum)
        if key in approvals:
            raise LicenseCheckError(f"duplicate Cargo licence approval for {label}")
        approvals[key] = row
    return approvals


@contextmanager
def download_archive(crate):
    name = quote(crate["name"], safe="")
    version = quote(crate["version"], safe="")
    request = Request(
        f"https://static.crates.io/crates/{name}/{name}-{version}.crate",
        headers={"User-Agent": "RAG-Rust release checks (https://github.com/amazen33/RAG-Rust)"},
    )
    with tempfile.TemporaryFile() as archive:
        try:
            with urlopen(request, timeout=15) as response:
                shutil.copyfileobj(response, archive)
            archive.seek(0)
        except (OSError, http.client.HTTPException) as error:
            label = f"{crate['name']}@{crate['version']}"
            raise LicenseCheckError(f"crate archive unavailable for {label}") from error
        yield archive


def package_members(archive, prefix):
    members = {}
    for member in archive.getmembers():
        if member.isdir():
            continue
        path = member.name.removeprefix(prefix)
        if path == member.name or package_path(path) != path or path in members:
            raise LicenseCheckError("crate archive has an invalid or duplicate member path")
        members[path] = member
    return members


def regular_file(members, path):
    member = members.get(path)
    if member is None or not member.isfile():
        raise LicenseCheckError(f"missing or non-regular archive file {path}")
    return member


def conventional_notice(path):
    parts = path.split("/")
    return NOTICE_BASENAME.fullmatch(parts[-1]) or any(
        segment.lower() in {"licenses", "licences"} for segment in parts[:-1]
    )


def inspect_archive(archive_file, crate, review):
    if hashlib.file_digest(archive_file, "sha256").hexdigest() != crate["sha256"]:
        raise LicenseCheckError("crate archive SHA-256 does not match the verified lock")
    archive_file.seek(0)
    prefix = f"{crate['name']}-{crate['version']}/"

    with tarfile.open(fileobj=archive_file, mode="r:gz") as archive:
        members = package_members(archive, prefix)
        manifest = regular_file(members, "Cargo.toml")
        if manifest.size > MAX_MANIFEST_SIZE:
            raise LicenseCheckError("crate manifest exceeds the read limit")
        with archive.extractfile(manifest) as contents:
            package = tomllib.load(contents).get("package")
        if not isinstance(package, dict) or (package.get("name"), package.get("version")) != (
            crate["name"],
            crate["version"],
        ):
            raise LicenseCheckError("crate archive manifest has a different package identity")

        declared, license_file = package.get("license"), package.get("license-file")
        if (declared, license_file) != (
            review.get("manifest_license"),
            review.get("manifest_license_file"),
        ):
            raise LicenseCheckError("crate manifest licence differs from the owner-reviewed declaration")

        notices = review["notices"]
        required_paths = {path for path in members if conventional_notice(path)}
        if license_file is not None:
            required_paths.add(package_path(license_file))
        if missing := required_paths - notices.keys():
            raise LicenseCheckError(f"crate archive has unreviewed notices: {', '.join(sorted(missing))}")
        for path, expected in notices.items():
            with archive.extractfile(regular_file(members, path)) as contents:
                if hashlib.file_digest(contents, "sha256").hexdigest() != expected:
                    raise LicenseCheckError(f"notice SHA-256 differs from the owner-reviewed file {path}")


def verify_license_approvals(crates, ledger):
    approvals = read_approvals(ledger)
    pending = []
    for crate in crates:
        key = (crate["name"], crate["version"], crate["sha256"])
        if key not in approvals:
            raise LicenseCheckError(f"missing exact owner licence approval for {crate['name']}@{crate['version']}")
        pending.append((crate, approvals[key]))

    verified = []
    for crate, review in pending:
        label = f"{crate['name']}@{crate['version']}"
        try:
            with download_archive(crate) as archive:
                inspect_archive(archive, crate, review)
        except LicenseCheckError as error:
            raise LicenseCheckError(f"{label}: {error}") from error
        except (tarfile.TarError, OSError, EOFError, ValueError) as error:
            raise LicenseCheckError(f"could not inspect the archive or manifest for {label}") from error
        verified.append({
            "name": crate["name"],
            "version": crate["version"],
            "sha256": crate["sha256"],
            "manifest_license": review.get("manifest_license"),
            "manifest_license_file": review.get("manifest_license_file"),
            "approved_license": review["approved_license"],
            "owner_decision": review["owner_decision"],
            "notices": review["notices"],
        })
    return verified
