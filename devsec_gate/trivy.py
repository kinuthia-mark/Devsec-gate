"""Turn a Trivy JSON report into findings."""

# Used when no source published a score.
DEFAULT_CVSS = {"CRITICAL": 9.0, "HIGH": 7.5, "MEDIUM": 5.0, "LOW": 2.5}


def _cvss(vulnerability: dict, severity: str) -> float:
    sources = (vulnerability.get("CVSS") or {}).values()
    for version in ("V3Score", "V2Score"):
        scores = [source[version] for source in sources if source.get(version)]
        if scores:
            return float(max(scores))
    return DEFAULT_CVSS[severity]


def _finding(vulnerability: dict) -> dict:
    severity = str(vulnerability.get("Severity")).upper()
    if severity not in DEFAULT_CVSS:
        severity = "LOW"
    return {
        "id": vulnerability["VulnerabilityID"],
        "package": vulnerability["PkgName"],
        "version": vulnerability.get("InstalledVersion") or "",
        "fixed_version": vulnerability.get("FixedVersion") or "",
        "severity": severity,
        "cvss": _cvss(vulnerability, severity),
        "title": vulnerability.get("Title") or vulnerability["VulnerabilityID"],
        "kev": False,
        "epss": None,
        "days_open": None,
    }


def findings(report: dict) -> list[dict]:
    if not isinstance(report, dict) or report.get("SchemaVersion") != 2:
        raise ValueError("this is not a Trivy JSON report (schema version 2)")
    unique = {}
    try:
        for result in report.get("Results") or []:
            for vulnerability in result.get("Vulnerabilities") or []:
                finding = _finding(vulnerability)
                # Several targets can report the same flaw. Entries that differ in what decides a block are all kept.
                key = tuple(finding[name] for name in ("id", "package", "version", "severity", "fixed_version"))
                unique.setdefault(key, finding)
    except (AttributeError, KeyError, TypeError) as error:
        raise ValueError(f"the Trivy report has an unexpected shape: {error!r}") from None
    return list(unique.values())
