import hashlib
import io
import tarfile
import unittest
from unittest.mock import patch

from cargo_licenses import LicenseCheckError, verify_license_approvals


PACKAGE = b'[package]\nname = "sample-crate"\nversion = "1.2.3"\n'
DECLARATION = "MIT OR Apache-2.0"
MANIFEST = PACKAGE + b'license = "MIT OR Apache-2.0"\n'
MIT = b"synthetic MIT notice"
APACHE = b"synthetic Apache notice"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def crate_file(*members, manifest=MANIFEST):
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w:gz") as archive:
        for path, contents in [("Cargo.toml", manifest), *members]:
            member = tarfile.TarInfo(f"sample-crate-1.2.3/{path}")
            if isinstance(contents, bytes):
                member.size = len(contents)
                archive.addfile(member, io.BytesIO(contents))
            else:
                member.type = tarfile.SYMTYPE
                member.linkname = contents
                archive.addfile(member)
    return data.getvalue()


def artifact(data):
    return {"name": "sample-crate", "version": "1.2.3", "sha256": digest(data)}


def approval(crate, **overrides):
    return {
        **crate,
        "manifest_license": DECLARATION,
        "approved_license": "MIT",
        "owner_decision": "synthetic decision for fixture only",
        "notices": {"LICENSE-MIT": digest(MIT), "LICENSE-APACHE": digest(APACHE)},
        **overrides,
    }


def ledger(*rows):
    return {"version": 1, "approvals": list(rows)}


class CargoLicenseTests(unittest.TestCase):
    @patch("cargo_licenses.download_archive")
    def test_empty_bootstrap_ledger_stays_offline(self, download):
        self.assertEqual(verify_license_approvals([], ledger()), [])
        download.assert_not_called()

    @patch("cargo_licenses.download_archive")
    def test_matches_the_exact_archive_declaration_decision_and_notice_hashes(self, download):
        data = crate_file(("LICENSE-MIT", MIT), ("LICENSE-APACHE", APACHE))
        crate = artifact(data)
        review = approval(crate)
        download.return_value = io.BytesIO(data)
        [verified] = verify_license_approvals([crate], ledger(review))
        self.assertEqual(verified, {**review, "manifest_license_file": None})

    @patch("cargo_licenses.download_archive")
    def test_missing_or_wrong_artifact_approval_stops_before_download(self, download):
        crate = artifact(b"synthetic archive")
        for entries in [ledger(), ledger(approval(crate, sha256="b6" * 32))]:
            with self.subTest(entries=entries), self.assertRaisesRegex(LicenseCheckError, "missing exact owner"):
                verify_license_approvals([crate], entries)
        download.assert_not_called()

    @patch("cargo_licenses.download_archive")
    def test_rejects_ambiguous_or_incomplete_approval_records(self, download):
        crate = artifact(b"synthetic archive")
        good = approval(crate)
        for entries, verdict in [
            (ledger(approval(crate, owner_decision="")), "needs a licence choice and owner decision"),
            (ledger(approval(crate, notices={"../LICENSE": digest(MIT)})), "invalid reviewed notice paths"),
            (ledger(good, good), "duplicate Cargo licence approval"),
        ]:
            with self.subTest(verdict=verdict), self.assertRaisesRegex(LicenseCheckError, verdict):
                verify_license_approvals([crate], entries)
        download.assert_not_called()

    @patch("cargo_licenses.download_archive")
    def test_rejects_changed_archive_bytes_before_inspection(self, download):
        crate = artifact(b"approved bytes")
        download.return_value = io.BytesIO(b"different bytes")
        with self.assertRaisesRegex(LicenseCheckError, "archive SHA-256 does not match"):
            verify_license_approvals([crate], ledger(approval(crate)))

    @patch("cargo_licenses.download_archive")
    def test_rejects_changed_manifest_and_notice_hash(self, download):
        data = crate_file(("LICENSE-MIT", MIT), ("LICENSE-APACHE", APACHE))
        crate = artifact(data)
        for review, verdict in [
            (approval(crate, manifest_license="ISC"), "licence differs"),
            (approval(crate, notices={"LICENSE-MIT": digest(APACHE), "LICENSE-APACHE": digest(APACHE)}),
             "notice SHA-256 differs"),
        ]:
            download.return_value = io.BytesIO(data)
            with self.subTest(verdict=verdict), self.assertRaisesRegex(LicenseCheckError, verdict):
                verify_license_approvals([crate], ledger(review))

    @patch("cargo_licenses.download_archive")
    def test_requires_review_of_bundled_notices_including_nested_license_files(self, download):
        data = crate_file(("LICENSE-MIT", MIT), ("LICENSE-APACHE", APACHE), ("assets/licenses/Unicode.txt", b"notice"))
        crate = artifact(data)
        download.return_value = io.BytesIO(data)
        with self.assertRaisesRegex(LicenseCheckError, "unreviewed notices: assets/licenses/Unicode.txt"):
            verify_license_approvals([crate], ledger(approval(crate)))

    @patch("cargo_licenses.download_archive")
    def test_validates_a_manifest_license_file_without_an_spdx_declaration(self, download):
        data = crate_file(("legal/terms.txt", MIT), manifest=PACKAGE + b'license-file = "./legal/terms.txt"\n')
        crate = artifact(data)
        download.return_value = io.BytesIO(data)
        review = approval(
            crate,
            manifest_license=None,
            manifest_license_file="./legal/terms.txt",
            notices={"legal/terms.txt": digest(MIT)},
        )
        self.assertEqual(verify_license_approvals([crate], ledger(review)), [review])

    @patch("cargo_licenses.download_archive")
    def test_rejects_traversal_duplicate_members_and_linked_notices(self, download):
        for data, verdict in [
            (crate_file(("../LICENSE-MIT", MIT)), "invalid or duplicate member path"),
            (crate_file(("LICENSE-MIT", MIT), ("LICENSE-MIT", MIT)), "invalid or duplicate member path"),
            (crate_file(("LICENSE-MIT", "../outside"), ("LICENSE-APACHE", APACHE)), "non-regular archive file"),
        ]:
            crate = artifact(data)
            download.return_value = io.BytesIO(data)
            with self.subTest(verdict=verdict), self.assertRaisesRegex(LicenseCheckError, verdict):
                verify_license_approvals([crate], ledger(approval(crate)))


if __name__ == "__main__":
    unittest.main()
