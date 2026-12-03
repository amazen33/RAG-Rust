from datetime import date
import unittest

from cargo_advisory_policy import AdvisoryError, evaluate, parse_scan, patched_releases


NOW = date(2026, 12, 3)
RUSTSEC = "RUSTSEC-2026-9991"
CVE = "CVE-2026-99991"
EMPTY_KEV = {"catalogVersion": "fixture", "count": 0, "vulnerabilities": []}
EMPTY_STATE = {"version": 1, "first_seen": {}}
EMPTY_EXCEPTIONS = {"version": 1, "exceptions": []}


def finding(level="high", fixes=("2.0.0",), **overrides):
    return {
        "name": "sample-crate", "version": "1.2.3", "aliases": [CVE, RUSTSEC],
        "severity": level, "fixed_versions": list(fixes), **overrides,
    }


def decide(value, previous=(), state=EMPTY_STATE, catalogue=EMPTY_KEV, exceptions=EMPTY_EXCEPTIONS):
    [result], history = evaluate([value], previous, catalogue, state, exceptions, NOW)
    return result, history


def notice(events, name="sample-crate"):
    return {"package": {"name": name, "ecosystem": "crates.io"},
            "ranges": [{"type": "SEMVER", "events": events}]}


def scanner_output(include_clean=True):
    rows = [{
        "package": {"name": "sample-crate", "version": "1.2.3", "ecosystem": "crates.io"},
        "vulnerabilities": [{
            "id": RUSTSEC,
            "aliases": [CVE],
            "affected": [notice([{"introduced": "1.0.0"}, {"fixed": "2.0.0"}])],
        }],
        "groups": [{"ids": [RUSTSEC], "max_severity": "7.5"}],
    }]
    if include_clean:
        rows.append({"package": {"name": "unaffected", "version": "1.0.0", "ecosystem": "crates.io"}})
    return {"results": [{"packages": rows}]}


class CargoAdvisoryTests(unittest.TestCase):
    def test_blocks_fixable_critical_and_introduced_high(self):
        self.assertEqual(decide(finding("critical"))[0]["block_reason"], "fixable Critical")
        self.assertEqual(decide(finding())[0]["block_reason"], "new fixable High")
        for level, fixes in [("critical", ()), ("high", ()), ("medium", ("2.0.0",))]:
            with self.subTest(level=level, fixes=fixes):
                self.assertFalse(decide(finding(level, fixes))[0]["blocked"])

    def test_blocks_kev_without_a_fix_and_rejects_invalid_catalogue(self):
        kev = {"catalogVersion": "fixture", "count": 1, "vulnerabilities": [{"cveID": CVE}]}
        result, _ = decide(finding("low", ()), catalogue=kev)
        self.assertEqual(result["block_reason"], "CISA KEV")
        self.assertTrue(result["blocked"])
        self.assertRaisesRegex(AdvisoryError, "invalid CISA KEV catalogue", decide, finding(),
                               catalogue={**kev, "count": 2})

    def test_aging_survives_alias_and_crate_version_changes(self):
        base = finding(version="1.2.0", aliases=[RUSTSEC])
        for first, blocks in [("2026-11-20", False), ("2026-11-19", True)]:
            state = {"version": 1, "first_seen": {"sample-crate": {RUSTSEC: first}}}
            result, saved = decide(finding(), [base], state)
            self.assertFalse(result["introduced"])
            self.assertEqual(result["blocked"], blocks)
            self.assertEqual(saved["first_seen"]["sample-crate"][CVE], first)

    def test_a_newly_observed_existing_high_begins_at_the_current_day(self):
        result, history = decide(finding(), [finding()])
        self.assertEqual(result["first_seen"], NOW.isoformat())
        self.assertFalse(result["blocked"])
        self.assertEqual(history["first_seen"]["sample-crate"][CVE], NOW.isoformat())
        bad_history = {"version": 1, "first_seen": {"sample-crate": {CVE: "2026-12-04"}}}
        self.assertRaisesRegex(AdvisoryError, "future first-seen date", decide, finding(), state=bad_history)

    def test_only_applies_an_exact_owner_approved_unexpired_exception(self):
        exception = {
            "name": "sample-crate", "version": "1.2.3", "advisory": RUSTSEC,
            "severity": "high", "created_on": "2026-12-03", "expires_on": "2027-02-01",
            "owner": "fixture", "approved_by": "amazen33", "reason": "fixture", "work_order": "fixture",
        }
        self.assertFalse(decide(finding(), exceptions={"version": 1, "exceptions": [exception]})[0]["blocked"])
        self.assertTrue(decide(finding(version="1.2.4"), exceptions={"version": 1, "exceptions": [exception]})[0]["blocked"])
        for update in [{"work_order": ""}, {"approved_by": "automatic"}, {"expires_on": "2027-02-02"}]:
            with self.subTest(update=update):
                invalid = {"version": 1, "exceptions": [{**exception, **update}]}
                self.assertRaises(AdvisoryError, decide, finding(), exceptions=invalid)

    def test_requires_coverage_of_vulnerable_and_unaffected_lock_entries(self):
        expected = {("sample-crate", "1.2.3"), ("unaffected", "1.0.0")}
        self.assertEqual(parse_scan(scanner_output(), expected, 1), [finding()])
        self.assertRaisesRegex(AdvisoryError, "did not cover", parse_scan, scanner_output(include_clean=False),
                               expected, 1)
        self.assertRaisesRegex(AdvisoryError, "unexpected or duplicate", parse_scan, scanner_output(),
                               {("sample-crate", "1.2.3")}, 1)
        self.assertRaisesRegex(AdvisoryError, "invalid OSV scanner JSON", parse_scan, {}, expected, 0)

    def test_fix_must_end_an_affected_interval_of_the_locked_version(self):
        advisory = {"affected": [
            notice([{"introduced": "0"}, {"fixed": "1.0.0"}, {"introduced": "1.1.0"}]),
            notice([{"introduced": "0"}, {"fixed": "5.0.0"}], name="other-crate"),
        ]}
        self.assertEqual(patched_releases(advisory, "sample-crate", "0.9.9"), {"1.0.0"})
        self.assertEqual(patched_releases(advisory, "sample-crate", "1.2.3"), set())
        prerelease = {"affected": [notice([{"introduced": "0"}, {"fixed": "2.0.0-rc.10"}])]}
        self.assertEqual(patched_releases(prerelease, "sample-crate", "2.0.0-rc.2"), {"2.0.0-rc.10"})
        self.assertEqual(patched_releases(prerelease, "sample-crate", "2.0.0"), set())


if __name__ == "__main__":
    unittest.main()
