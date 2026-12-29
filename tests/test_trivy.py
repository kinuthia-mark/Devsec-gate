import json
from pathlib import Path

import pytest

from devsec_gate.trivy import findings

SAMPLE = json.loads((Path(__file__).parent / "data" / "trivy.json").read_text(encoding="utf-8"))


def report(**vulnerability):
    entry = {"VulnerabilityID": "CVE-2024-0001", "PkgName": "lib", "InstalledVersion": "1.0", **vulnerability}
    return {"SchemaVersion": 2, "Results": [{"Vulnerabilities": [entry]}]}


def by_id(vulnerability_id):
    return next(f for f in findings(SAMPLE) if f["id"] == vulnerability_id)


def test_a_finding_has_every_field():
    assert by_id("CVE-2024-6119") == {
        "id": "CVE-2024-6119", "package": "libssl3", "version": "3.1.4-r5", "fixed_version": "3.1.7-r0",
        "severity": "HIGH", "cvss": 7.5, "title": "openssl: Possible denial of service in X.509 name checks",
        "kev": False, "epss": None, "days_open": None,
    }


def test_duplicates_across_targets_are_merged():
    ids = [f["id"] for f in findings(SAMPLE)]
    assert len(ids) == 4
    assert ids.count("CVE-2021-44228") == 1


@pytest.mark.parametrize("backwards", [False, True])
def test_merging_never_drops_a_fix_or_a_higher_severity(backwards):
    entry = {"VulnerabilityID": "CVE-2024-0001", "PkgName": "lib", "InstalledVersion": "1.0"}
    entries = [{**entry, "Severity": "HIGH"}, {**entry, "Severity": "CRITICAL", "FixedVersion": "2"}]
    if backwards:
        entries.reverse()
    found = findings({"SchemaVersion": 2, "Results": [{"Vulnerabilities": entries}]})
    assert ("CRITICAL", "2") in [(f["severity"], f["fixed_version"]) for f in found]


def test_no_fix_is_an_empty_string():
    assert by_id("CVE-2023-42366")["fixed_version"] == ""


def test_the_highest_v3_score_is_used():
    scores = {"nvd": {"V3Score": 5.9, "V2Score": 9.9}, "redhat": {"V3Score": 7.1}}
    assert findings(report(Severity="HIGH", CVSS=scores))[0]["cvss"] == 7.1


def test_v2_is_used_when_there_is_no_v3_score():
    assert findings(report(Severity="HIGH", CVSS={"nvd": {"V2Score": 6.8}}))[0]["cvss"] == 6.8


@pytest.mark.parametrize("severity, cvss", [("CRITICAL", 9.0), ("HIGH", 7.5), ("MEDIUM", 5.0), ("LOW", 2.5)])
def test_a_missing_score_gets_the_severity_default(severity, cvss):
    assert findings(report(Severity=severity))[0]["cvss"] == cvss


def test_unknown_severity_is_low():
    assert findings(report(Severity="UNKNOWN"))[0]["severity"] == "LOW"


def test_a_missing_title_falls_back_to_the_id():
    assert findings(report(Severity="LOW"))[0]["title"] == "CVE-2024-0001"


@pytest.mark.parametrize("empty", [{"SchemaVersion": 2}, {"SchemaVersion": 2, "Results": None},
                                   {"SchemaVersion": 2, "Results": [{"Target": "x"}]}])
def test_a_scan_with_nothing_found(empty):
    assert findings(empty) == []


@pytest.mark.parametrize("other", [{}, [], None, {"SchemaVersion": 1}, {"SchemaVersion": 2, "Results": {"a": 1}},
                                   {"SchemaVersion": 2, "Results": [{"Vulnerabilities": [{"PkgName": "lib"}]}]}])
def test_anything_else_is_refused(other):
    with pytest.raises(ValueError):
        findings(other)
