"""Evaluate Cargo findings using the RAG-Mesh ADR-0049 admission rules."""

from datetime import date
import re

from cargo_registry import CRATE_NAME, CRATE_VERSION


LEVELS = ("unknown", "negligible", "low", "medium", "high", "critical")
ADVISORY_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")
CVE_ID = re.compile(r"CVE-\d{4}-\d{4,}", re.ASCII)


class AdvisoryError(ValueError):
    """Advisory evidence or policy input is incomplete or invalid."""


def kev_identifiers(catalogue):
    entries = catalogue.get("vulnerabilities") if isinstance(catalogue, dict) else None
    if (
        not isinstance(entries, list)
        or not isinstance(catalogue.get("catalogVersion"), str)
        or not catalogue["catalogVersion"]
        or catalogue.get("count") != len(entries)
    ):
        raise AdvisoryError("invalid CISA KEV catalogue")
    ids = set()
    for item in entries:
        identifier = item.get("cveID") if isinstance(item, dict) else None
        if not isinstance(identifier, str) or not CVE_ID.fullmatch(identifier) or identifier in ids:
            raise AdvisoryError("invalid or duplicate CISA KEV identifier")
        ids.add(identifier)
    return ids


def semver(value):
    if not isinstance(value, str) or not CRATE_VERSION.fullmatch(value):
        raise AdvisoryError("invalid version in a crates.io advisory range")
    base, _, prerelease = value.split("+", 1)[0].partition("-")
    parts = tuple(
        (0, int(part)) if part.isascii() and part.isdigit() else (1, part)
        for part in prerelease.split(".") if part
    )
    return tuple(map(int, base.split("."))), not prerelease, parts


def range_fixes(events, locked):
    applies = False
    for event in events:
        if not isinstance(event, dict) or len(event) != 1:
            raise AdvisoryError("invalid crates.io advisory range event")
        kind, value = next(iter(event.items()))
        if kind == "introduced":
            applies = value == "0" or semver(value) <= locked
            continue
        if kind not in {"fixed", "last_affected", "limit"}:
            raise AdvisoryError("unrecognized crates.io advisory range event")
        if kind == "fixed" and applies and locked < semver(value):
            yield value
        applies = False


def patched_releases(advisory, name, version):
    locked = semver(version)
    fixes = set()
    for affected in advisory.get("affected", []):
        package = affected.get("package", {})
        if (package.get("name"), package.get("ecosystem")) != (name, "crates.io"):
            continue
        for history in affected.get("ranges", []):
            if history.get("type") in {"SEMVER", "ECOSYSTEM"}:
                fixes.update(range_fixes(history["events"], locked))
    return fixes


def score_level(score):
    for cutoff, level in ((9, "critical"), (7, "high"), (4, "medium"), (0.1, "low")):
        if score >= cutoff:
            return level
    return "negligible"


def group_level(group, advisories):
    levels = ["unknown"]
    for advisory in advisories:
        level = (advisory.get("database_specific") or {}).get("severity", "")
        if isinstance(level, str):
            level = level.lower()
            if level == "moderate":
                level = "medium"
            if level in LEVELS:
                levels.append(level)
    score = group.get("max_severity")
    if score not in (None, ""):
        try:
            number = float(score)
        except (TypeError, ValueError) as error:
            raise AdvisoryError("invalid OSV severity score") from error
        if not 0 <= number <= 10:
            raise AdvisoryError("OSV severity score is outside the CVSS range")
        levels.append(score_level(number))
    return max(levels, key=LEVELS.index)


def ids_from(values):
    if not isinstance(values, list) or any(
        not isinstance(value, str) or not ADVISORY_ID.fullmatch(value) for value in values
    ):
        raise AdvisoryError("invalid OSV advisory identifiers")
    return set(values)


def package_findings(row, name, version):
    advisories = row.get("vulnerabilities") or []
    groups = row.get("groups") or []
    indexed = {value["id"]: value for value in advisories}
    if len(indexed) != len(advisories):
        raise AdvisoryError("duplicate OSV advisory record")
    remaining = set(indexed)
    findings = []
    for group in groups:
        aliases = ids_from(group["ids"])
        selected = aliases & indexed.keys()
        if not selected or not selected <= remaining:
            raise AdvisoryError("invalid OSV advisory group coverage")
        remaining -= selected
        records = [indexed[identifier] for identifier in sorted(selected)]
        fixes = set()
        for advisory in records:
            aliases.update(ids_from(advisory.get("aliases", [])))
            fixes.update(patched_releases(advisory, name, version))
        findings.append({
            "name": name,
            "version": version,
            "aliases": sorted(aliases),
            "severity": group_level(group, records),
            "fixed_versions": sorted(fixes, key=semver),
        })
    if remaining:
        raise AdvisoryError("OSV advisory records are missing severity groups")
    return findings


def parse_scan(raw, expected, exit_code):
    """Require the scanner to account for every exact Cargo lock entry."""
    if not isinstance(raw, dict) or not isinstance(raw.get("results"), list):
        raise AdvisoryError("invalid OSV scanner JSON")
    seen = set()
    findings = []
    try:
        for result in raw["results"]:
            for row in result["packages"]:
                package = row["package"]
                key = (package["name"], package["version"])
                if package["ecosystem"] != "crates.io" or key not in expected or key in seen:
                    raise AdvisoryError("unexpected or duplicate OSV package identity")
                seen.add(key)
                findings.extend(package_findings(row, *key))
    except (KeyError, TypeError, AttributeError) as error:
        raise AdvisoryError("malformed OSV scanner package evidence") from error
    if seen != expected:
        raise AdvisoryError("OSV scanner results did not cover the exact locked crates")
    if exit_code not in (0, 1) or (exit_code == 1 and not findings):
        raise AdvisoryError("OSV scanner exit status disagreed with its advisory results")
    return findings


def read_first_seen(stamp, today):
    try:
        first_seen = date.fromisoformat(stamp)
    except (TypeError, ValueError) as error:
        raise AdvisoryError("invalid first-seen date") from error
    if first_seen > today:
        raise AdvisoryError("future first-seen date")
    return first_seen


def read_history(state, today):
    values = state.get("first_seen") if isinstance(state, dict) else None
    if not isinstance(values, dict) or state.get("version") != 1:
        raise AdvisoryError("invalid Cargo advisory history")
    history = {}
    for name, entries in values.items():
        if not CRATE_NAME.fullmatch(name) or not isinstance(entries, dict):
            raise AdvisoryError("invalid crate in Cargo advisory history")
        history[name] = {}
        for identifier, stamp in entries.items():
            if not ADVISORY_ID.fullmatch(identifier):
                raise AdvisoryError("invalid advisory identifier in history")
            history[name][identifier] = read_first_seen(stamp, today)
    return history


def exception_key(row, today):
    name, version, advisory = row["name"], row["version"], row["advisory"]
    level = row["severity"]
    created = date.fromisoformat(row["created_on"])
    expires = date.fromisoformat(row["expires_on"])
    maximum = {"critical": 30, "high": 60}.get(level, 90)
    if not (created <= today <= expires and (expires - created).days <= maximum):
        raise AdvisoryError("expired or invalid advisory exception")
    if (
        not CRATE_NAME.fullmatch(name)
        or not CRATE_VERSION.fullmatch(version)
        or not ADVISORY_ID.fullmatch(advisory)
        or level not in LEVELS
        or row.get("approved_by") != "amazen33"
        or not all(isinstance(row.get(field), str) and row[field].strip() for field in ("owner", "reason"))
    ):
        raise AdvisoryError("advisory exception needs exact scope and owner approval")
    return name, version, advisory


def read_exceptions(ledger, today):
    rows = ledger.get("exceptions")
    if ledger.get("version") != 1 or not isinstance(rows, list):
        raise AdvisoryError("invalid Cargo advisory exception ledger")
    exceptions = {}
    for row in rows:
        try:
            key = exception_key(row, today)
        except AdvisoryError:
            raise
        except (KeyError, TypeError, AttributeError, ValueError) as error:
            raise AdvisoryError("malformed Cargo advisory exception") from error
        if key in exceptions:
            raise AdvisoryError("duplicate Cargo advisory exception")
        exceptions[key] = row
    return exceptions


def reason_to_block(finding, kev, introduced, age):
    if kev:
        return "CISA KEV"
    if not finding["fixed_versions"]:
        return None
    if finding["severity"] == "critical":
        return "fixable Critical"
    if finding["severity"] == "high":
        if introduced:
            return "new fixable High"
        if age >= 14:
            return "fixable High aged at least 14 days"
    return None


def matching_exception(finding, exceptions):
    name, version = finding["name"], finding["version"]
    keys = [(name, version, alias) for alias in finding["aliases"]]
    matches = [exceptions[key] for key in keys if key in exceptions]
    if len(matches) > 1:
        raise AdvisoryError("multiple exceptions match the same Cargo finding")
    if not matches:
        return None
    [exception] = matches
    work_order = exception.get("work_order")
    has_remediation = isinstance(work_order, str) and bool(work_order.strip())
    if exception["severity"] != finding["severity"] or (finding["fixed_versions"] and not has_remediation):
        raise AdvisoryError("Cargo advisory exception needs matching severity and a remediation work order when fixable")
    return exception


def evaluate(current, baseline, catalogue, state, ledger, today):
    kev_ids = kev_identifiers(catalogue)
    history = read_history(state, today)
    exceptions = read_exceptions(ledger, today)
    previous = {(finding["name"], alias) for finding in baseline for alias in finding["aliases"]}
    evaluated = []

    for finding in current:
        name, aliases = finding["name"], finding["aliases"]
        known_dates = history.setdefault(name, {})
        first_seen = min((known_dates[alias] for alias in aliases if alias in known_dates), default=today)
        for alias in aliases:
            known_dates[alias] = first_seen
        introduced = not any((name, alias) in previous for alias in aliases)
        kev = bool(kev_ids.intersection(aliases))
        reason = reason_to_block(finding, kev, introduced, (today - first_seen).days)
        exception = matching_exception(finding, exceptions)
        evaluated.append({
            **finding,
            "first_seen": first_seen.isoformat(),
            "introduced": introduced,
            "kev": kev,
            "block_reason": reason,
            "exception": exception,
            "blocked": reason is not None and exception is None,
        })

    return evaluated, {"version": 1, "first_seen": {
        name: {alias: stamp.isoformat() for alias, stamp in dates.items()}
        for name, dates in history.items()
    }}
