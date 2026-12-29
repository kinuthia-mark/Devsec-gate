import html

from devsec_gate import settings
from devsec_gate.summary import render


def finding(**changes):
    return {"id": "CVE-2024-0001", "package": "lib", "version": "1.0", "fixed_version": "1.1", "severity": "HIGH",
            "cvss": 7.5, "title": "A flaw", "kev": False, "epss": 0.33, "days_open": 1,
            "status": "block", "reason": "likely_exploited", "exception": None, **changes}


def summary(*findings, strict=False):
    return render({"decision": "block" if any(f["status"] == "block" for f in findings) else "pass",
                   "strict": strict, "settings": settings.parse(None), "findings": list(findings)})


def rows(text):
    return [line for line in text.splitlines() if line.startswith("|")][2:]


def test_a_block_names_the_package_reason_and_fix():
    text = summary(finding(), finding(status="recorded", reason="none", package="calm"))
    assert "blocked" in text and "1 of 2 findings must be fixed" in text
    assert len(rows(text)) == 1
    row = html.unescape(rows(text)[0])
    assert "lib 1.0" in row and "CVE-2024-0001" in row and "33% chance of attack" in row and "1.1" in row
    assert "calm" not in text


def test_a_block_without_a_fix_says_so():
    assert "No fix yet" in rows(summary(finding(fixed_version="")))[0]


def test_scanner_text_cannot_break_the_table():
    hostile = "a|b`c\nd\r\n| e | <img src=x> [x](https://evil.example) *b*"
    text = summary(finding(package=hostile, version=hostile, fixed_version=hostile, id=hostile))
    assert len(rows(text)) == 1
    row = rows(text)[0]
    assert row.count("|") == 5
    assert not set("`<>[]()*") & set(row)


def test_a_pass_has_no_table():
    text = summary(finding(status="recorded", reason="none"), finding(status="exception"))
    assert "passed" in text and "|" not in text
    assert "1 exception" in text


def test_an_empty_scan_says_nothing_was_found():
    assert "No known flaws found" in summary()


def test_strict_mode_is_stated():
    assert "strict rule" in summary(finding(), strict=True)
    assert "strict rule" not in summary(finding())


def test_a_problem_is_never_shown_as_a_plain_pass():
    text = render({"decision": "pass", "strict": False, "settings": settings.parse(None), "findings": []},
                  "could not save <history>")
    assert text.startswith("## Devsec-gate: passed, with a problem\n")
    assert "could not save" in text and "<" not in text


def test_long_lists_are_cut_with_a_count():
    text = summary(*[finding() for _ in range(60)])
    assert len(rows(text)) == 50
    assert "10 more" in text
