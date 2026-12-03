from datetime import UTC, datetime
import io
import json
import unittest
from unittest.mock import Mock, patch

from cargo_registry import (
    CRATES_IO_SOURCE,
    MAX_RESPONSE_BYTES,
    LockedCrate,
    RegistryCheckError,
    fetch_release,
    verify_registry_lock,
)


CHECKED_AT = datetime(2026, 12, 3, 15, tzinfo=UTC)
PROJECT = {"name": "rag-rust", "version": "0.1.0"}
CRATE = {
    "name": "sample-crate",
    "version": "1.2.3",
    "source": CRATES_IO_SOURCE,
    "checksum": "a5" * 32,
}


def lock(*packages):
    return {"version": 4, "package": [PROJECT, *packages]}


def release(**fields):
    return {
        "version": {
            "crate": CRATE["name"],
            "num": CRATE["version"],
            "checksum": CRATE["checksum"],
            "created_at": "2026-11-19T15:00:00Z",
            **fields,
        }
    }


def verify(contents):
    return verify_registry_lock(contents, PROJECT["name"], PROJECT["version"], checked_at=CHECKED_AT)


class CargoRegistryTests(unittest.TestCase):
    @patch("cargo_registry.fetch_release")
    def test_bootstrap_lock_needs_no_network(self, fetch):
        evidence = verify(lock())
        self.assertEqual(evidence["verified_crates"], [])
        self.assertEqual(evidence["published_by"], "2026-11-19T15:00:00+00:00")
        fetch.assert_not_called()

    @patch("cargo_registry.fetch_release", return_value=release())
    def test_accepts_exact_checksum_at_publication_cutoff(self, fetch):
        evidence = verify(lock(CRATE))
        fetch.assert_called_once_with(LockedCrate(CRATE["name"], CRATE["version"], CRATE["checksum"]))
        self.assertEqual(evidence["minimum_age_days"], 14)
        self.assertEqual(evidence["verified_crates"], [{
            "name": CRATE["name"],
            "version": CRATE["version"],
            "source": CRATES_IO_SOURCE,
            "sha256": CRATE["checksum"],
            "published_at": "2026-11-19T15:00:00+00:00",
        }])

    @patch("cargo_registry.fetch_release")
    def test_rejects_unapproved_sources_and_bad_lock_entries_before_lookup(self, fetch):
        samples = [
            (lock(CRATE, {**CRATE, "name": "other", "source": "git+https://example.invalid/pkg"}), "unapproved registry source"),
            (lock({**CRATE, "source": "registry+https://example.invalid/index"}), "unapproved registry source"),
            (lock({**CRATE, "checksum": "123"}), "invalid SHA-256"),
            (lock({**CRATE, "name": "../unsupported"}), "invalid registry crate name"),
            (lock({**CRATE, "version": "1.2.3?x=bad"}), "invalid version"),
            (lock(CRATE, CRATE), "duplicate Cargo.lock entry"),
            (lock({"name": "unreviewed-path", "version": "1.0.0"}), "unexpected local Cargo package"),
            ({"version": 4, "package": [CRATE]}, "missing the project package"),
        ]
        for contents, verdict in samples:
            with self.subTest(verdict=verdict), self.assertRaisesRegex(RegistryCheckError, verdict):
                verify(contents)
        fetch.assert_not_called()

    @patch("cargo_registry.fetch_release")
    def test_rejects_other_artifacts_and_missing_or_young_publication_evidence(self, fetch):
        samples = [
            (release(crate="another-crate"), "wrong release"),
            (release(num="1.2.4"), "wrong release"),
            (release(checksum="b6" * 32), "does not match Cargo.lock"),
            (release(created_at=None), "invalid publication timestamp"),
            (release(created_at="2026-11-01T12:00:00"), "invalid publication timestamp"),
            (release(created_at="2026-11-19T15:00:01Z"), "published after the 14-day cutoff"),
        ]
        for response, verdict in samples:
            fetch.return_value = response
            with self.subTest(verdict=verdict), self.assertRaisesRegex(RegistryCheckError, verdict):
                verify(lock(CRATE))

    @patch("cargo_registry.time.sleep")
    @patch("cargo_registry.fetch_release")
    def test_verifies_each_locked_version_and_paces_requests(self, fetch, sleep):
        second = {**CRATE, "version": "2.0.0", "checksum": "d4" * 32}
        fetch.side_effect = [release(), release(num=second["version"], checksum=second["checksum"])]
        evidence = verify(lock(CRATE, second))
        self.assertEqual([entry["version"] for entry in evidence["verified_crates"]], ["1.2.3", "2.0.0"])
        self.assertEqual(fetch.call_count, 2)
        sleep.assert_called_once_with(1)

    @patch("cargo_registry.urlopen")
    def test_fetches_the_exact_release_at_the_official_https_endpoint(self, open_url):
        open_url.return_value = io.BytesIO(json.dumps(release()).encode())
        response = fetch_release(LockedCrate(CRATE["name"], "1.2.3+test", CRATE["checksum"]))
        self.assertEqual(response, release())
        request = open_url.call_args.args[0]
        self.assertEqual(request.full_url, "https://crates.io/api/v1/crates/sample-crate/1.2.3%2Btest")
        self.assertIn("RAG-Rust", request.get_header("User-agent"))
        self.assertEqual(open_url.call_args.kwargs, {"timeout": 10})

    @patch("cargo_registry.urlopen")
    def test_rejects_unavailable_or_invalid_registry_responses(self, open_url):
        crate = LockedCrate(CRATE["name"], CRATE["version"], CRATE["checksum"])
        open_url.side_effect = TimeoutError
        with self.assertRaisesRegex(RegistryCheckError, "metadata unavailable"):
            fetch_release(crate)

        open_url.side_effect = None
        for body, verdict in [(b"{", "metadata unavailable"), (b"x" * (MAX_RESPONSE_BYTES + 1), "size limit")]:
            open_url.return_value = io.BytesIO(body)
            with self.subTest(verdict=verdict), self.assertRaisesRegex(RegistryCheckError, verdict):
                fetch_release(crate)


if __name__ == "__main__":
    unittest.main()
