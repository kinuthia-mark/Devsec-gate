import copy
import re
from datetime import datetime, timezone
from html.parser import HTMLParser

import pytest

from devsec_gate import settings
from devsec_gate.dashboard import render

META = {"name": "my-app:1", "scanned_at": datetime(2026, 12, 29, 14, 2, tzinfo=timezone.utc), "run_url": "", "notice": ""}
HOSTILE = '"><script>alert(1)</script><img src=x onerror=alert(1)>'


def finding(**changes):
    return {"id": "CVE-2024-0001", "package": "lib", "version": "1.0", "fixed_version": "1.1", "severity": "HIGH",
            "cvss": 7.5, "title": "A flaw", "kev": False, "epss": 0.02, "days_open": 1,
            "status": "recorded", "reason": "none", "exception": None, **changes}


def blocked(**changes):
    return finding(**{"status": "block", "reason": "likely_exploited", "epss": 0.33, **changes})


def page(*findings, history=None, strict=False, exceptions=(), rules=None, **meta):
    config = settings.parse(None)
    config.update(copy.deepcopy(rules or {}))
    config["exceptions"] = list(exceptions)
    result = {"decision": "block" if any(f["status"] == "block" for f in findings) else "pass",
              "strict": strict, "settings": config, "findings": list(findings)}
    return render(result, history, {**META, **meta})


class Reader(HTMLParser):
    def __init__(self, text):
        super().__init__()
        self.tags, self.text, self._skip = [], "", False
        self.feed(text)

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))
        self._skip = tag in ("script", "style")

    def handle_endtag(self, tag):
        self._skip = False
        if tag in ("p", "h1", "h2", "h3", "li", "td"):
            self.text += " "

    def handle_data(self, data):
        if not self._skip:
            self.text += data

    def all(self, name):
        return [attrs for tag, attrs in self.tags if tag == name]


def words(html):
    return " ".join(Reader(html).text.split())


def test_scanner_text_is_never_markup():
    hostile = blocked(id=HOSTILE, package=HOSTILE, version=HOSTILE, fixed_version=HOSTILE, title=HOSTILE,
                      kev=True, kev_added=HOSTILE, reason="known_exploited")
    exception = {"id": HOSTILE, "package": HOSTILE, "reason": HOSTILE, "expires": "2027-01-04"}
    html = page(hostile, exceptions=[exception], name=HOSTILE, notice=HOSTILE)
    read = Reader(html)
    assert len(read.all("script")) == 1
    assert read.all("img") == []
    assert "<script>alert(1)" not in html
    assert HOSTILE in read.text


@pytest.mark.parametrize("vulnerability_id, link", [
    ("CVE-2024-0001", "https://nvd.nist.gov/vuln/detail/CVE-2024-0001"),
    ("GHSA-ab12-cd34-ef56", "https://github.com/advisories/GHSA-ab12-cd34-ef56"),
    ("CVE-2024-0001/../x", None),
    ("CVE-2024-0001\n", None),
    ("javascript:alert(1)", None),
    ("DLA-1234-1", None),
])
def test_only_real_ids_are_linked(vulnerability_id, link):
    links = {a["href"] for a in Reader(page(blocked(id=vulnerability_id))).all("a") if not a["href"].startswith("#")}
    assert links == ({link} if link else set())


def test_the_run_link_must_be_https():
    assert "https://github.com/o/r/actions/runs/1" in page(run_url="https://github.com/o/r/actions/runs/1")
    assert "javascript:" not in page(run_url="javascript:alert(1)")


def test_the_file_loads_nothing_from_outside():
    html = page(blocked())
    read = Reader(html)
    assert read.all("link") == [] and read.all("iframe") == []
    assert not [attrs for _, attrs in read.tags if "src" in attrs]
    assert "@import" not in html and "url(" not in html


def test_blocked_counts_packages_not_findings():
    text = words(page(blocked(), blocked(id="CVE-2024-0002"), blocked(package="other"), finding(package="calm")))
    assert "Blocked until 2 packages are upgraded" in text
    assert "Upgrade lib from 1.0 to 1.1" in text
    assert "33% chance of attack in the next 30 days. The limit is 10%." in text


def test_several_fixed_versions_read_as_a_list():
    assert "to 1.1, 2.2 or 3.3" in words(page(blocked(fixed_version="1.1, 2.2, 3.3")))


def test_blocked_without_a_fix_does_not_promise_an_upgrade():
    text = words(page(blocked(fixed_version="")))
    assert "Blocked by 1 finding" in text
    assert "Upgrade" not in text
    assert "no fix yet" in text


@pytest.mark.parametrize("changes, expected", [
    ({"reason": "known_exploited", "kev": True, "kev_added": "2025-01-23"}, "On the CISA list since 23 January 2025"),
    ({"reason": "known_exploited", "kev": True, "kev_added": None}, "Known to be exploited"),
    ({"reason": "deadline_passed", "severity": "CRITICAL", "days_open": 5}, "Critical, has a fix and has been open for 5 days. The limit is 3 days."),
    ({"reason": "deadline_unknown", "severity": "CRITICAL", "days_open": None}, "no saved date"),
    ({"reason": "strict_rule", "epss": None}, "strict rule"),
])
def test_every_block_says_why(changes, expected):
    assert expected in words(page(blocked(**changes)))


def test_passed_and_empty_say_different_things():
    assert "Passed: nothing blocks this build" in words(page(finding()))
    assert "Passed: no known flaws found" in words(page())


def test_strict_mode_is_explained():
    assert "could not be downloaded" in words(page(finding(), strict=True))
    assert "could not be downloaded" not in words(page(finding()))


def test_missing_history_is_explained_and_saved_runs_are_drawn():
    assert "No saved runs yet" in words(page(finding()))
    runs = [{"date": "2026-12-28", "decision": "pass", "blocking": 0, "total": 3},
            {"date": "2026-12-29", "decision": "block", "blocking": 1, "total": 4}]
    html = page(finding(), history={"version": 1, "first_seen": {}, "runs": runs})
    assert "Last 2 runs" in words(html)
    assert "4 findings, 1 of them blocking" in Reader(html).all("svg")[0]["aria-label"]


def test_every_finding_is_in_the_page_without_javascript():
    found = [finding(id=f"CVE-2024-{n:04}") for n in range(1000, 1200)]
    read = Reader(page(*found))
    assert len([row for row in read.all("tr") if "data-status" in row]) == 200
    assert all(f["id"] in read.text for f in found)


def test_ids_in_the_page_are_unique():
    ids = [attrs["id"] for _, attrs in Reader(page(blocked(), blocked(package="other"))).tags if "id" in attrs]
    assert len(ids) == len(set(ids))


def test_notes_count_days_from_the_settings():
    late = finding(status="overdue", days_open=12)
    soon = finding(severity="CRITICAL", days_open=1)
    text = words(page(late, soon))
    assert "A flaw. 5 days past its 7-day deadline" in text
    assert "Blocks in 2 days if not fixed" in text


def test_exceptions_show_active_expired_and_unused():
    def exception(package, expires):
        return {"id": "CVE-2024-0001", "package": package, "reason": f"why {package}", "expires": expires}
    listed = [exception("lib", "2027-01-04"), exception("old", "2026-12-28"), exception("gone", "2027-06-01")]
    active = finding(status="exception", reason="known_exploited", exception=listed[0])
    late = blocked(package="old", exception=listed[1])
    text = words(page(active, late, exceptions=listed))
    assert "why lib Expires in 6 days, on 4 January 2027. It will block after that." in text
    assert "why old Expired on 28 December 2026" in text
    assert "why gone" in text and "Nothing in this scan matches it" in text


def test_a_missing_score_is_not_shown_as_zero():
    assert "No score" in words(page(finding(epss=None)))


def test_the_notice_and_rules_are_shown():
    text = words(page(finding(), notice="Sample only", rules={"epss_threshold": 0.25}))
    assert "Sample only" in text
    assert "at least a 25% chance" in text


def test_colours_always_come_with_a_word():
    read = Reader(page(blocked(), finding(status="overdue", days_open=9)))
    assert "Must fix" in read.text and "Overdue" in read.text
    assert not re.search(r'<a class="mark [^>]*></', page(blocked()))
