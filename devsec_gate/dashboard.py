"""Build the report: one HTML file that loads nothing from outside.

Everything from the scanner is untrusted. It must go through e() or link().
"""
import re
from datetime import date
from html import escape as e
from pathlib import Path

HERE = Path(__file__).parent
STATUSES = {"block": "Must fix", "exception": "Exception", "overdue": "Overdue", "recorded": "Recorded"}
SEVERITIES = {"CRITICAL": "Critical", "HIGH": "High", "MEDIUM": "Medium", "LOW": "Low"}
MANY = 60  # above this, the gate shows small marks


def _count(number: int, word: str) -> str:
    return f"{number} {word}{'' if number == 1 else 's'}"


def _percent(share: float) -> str:
    return f"{share * 100:.1f}".removesuffix(".0") + "%"


def _long_date(day: date) -> str:
    return f"{day.day} {day:%B %Y}"


def fixes(finding: dict) -> str:
    """Trivy lists one fixed version per release line, split by commas."""
    return " or ".join(finding["fixed_version"].rsplit(", ", 1))


def reason(finding: dict, settings: dict) -> str:
    """Why this finding blocks, as plain text."""
    why = finding["reason"]
    if why == "known_exploited":
        try:
            return f"Known to be exploited. On the CISA list since {_long_date(date.fromisoformat(finding['kev_added']))}."
        except (KeyError, TypeError, ValueError):
            return "Known to be exploited. It is on the CISA list."
    if why == "likely_exploited":
        return (f"{_percent(finding['epss'])} chance of attack in the next 30 days. "
                f"The limit is {_percent(settings['epss_threshold'])}.")
    if why == "deadline_passed":
        return (f"Critical, has a fix and has been open for {_count(finding['days_open'], 'day')}. "
                f"The limit is {_count(settings['deadline_days']['CRITICAL'], 'day')}.")
    if why == "deadline_unknown":
        return "Critical, has a fix, and there is no saved date for when it was first seen."
    return "Exploit data is missing, so the strict rule applies."


def link(vulnerability_id: str) -> str:
    if re.fullmatch(r"CVE-\d{4}-\d{4,}", vulnerability_id, re.ASCII):
        site = "https://nvd.nist.gov/vuln/detail/"
    elif re.fullmatch(r"GHSA(-[a-z0-9]{4}){3}", vulnerability_id):
        site = "https://github.com/advisories/"
    else:
        return e(vulnerability_id)
    return f'<a href="{site}{vulnerability_id}">{vulnerability_id}</a>'


def _headline(findings: list[dict], blocking: list[dict]) -> str:
    if not findings:
        return "Passed: no known flaws found"
    if not blocking:
        return "Passed: nothing blocks this build"
    if all(f["fixed_version"] for f in blocking):
        packages = len({f["package"] for f in blocking})
        return f"Blocked until {_count(packages, 'package')} {'is' if packages == 1 else 'are'} upgraded"
    return f"Blocked by {_count(len(blocking), 'finding')}"


def _marks(rows: list[tuple[str, dict]], small: bool) -> str:
    if small:
        return "".join(f'<span class="mark {f["status"]}"></span>' for _, f in rows)
    return "".join(
        f'<a class="mark {f["status"]}" href="#{row}" title="{e(f["package"])}: {STATUSES[f["status"]]}">'
        f'<span class="sr">{e(f["package"])}, {STATUSES[f["status"]]}</span></a>' for row, f in rows)


def _gate(rows: list[tuple[str, dict]]) -> str:
    stopped = [r for r in rows if r[1]["status"] == "block"]
    through = [r for r in rows if r[1]["status"] != "block"]
    counts = [(sum(f["status"] == status for _, f in through), word)
              for status, word in (("recorded", "recorded"), ("overdue", "overdue"), ("exception", "exception"))]
    parts = ", ".join(_count(n, word) if word == "exception" else f"{n} {word}" for n, word in counts if n)
    small = len(rows) > MANY
    kind = ' small" aria-hidden="true"' if small else '"'
    return f"""<section class="gate" aria-label="Findings at the gate">
<div class="marks l{kind}>{_marks(stopped, small)}</div><div class="bar"></div><div class="marks r{kind}>{_marks(through, small)}</div>
<p class="l{"" if stopped else " none"}">{len(stopped)} stopped</p><p class="r">{len(through)} let through{": " + parts if parts else ""}</p></section>"""


def _fix_list(blocking: list[dict], settings: dict) -> str:
    items = []
    for f in blocking:
        name = f"{f['package']} from {f['version']}" if f["version"] else f["package"]
        todo = f"Upgrade {name} to {fixes(f)}" if f["fixed_version"] else f"{f['package']} {f['version']} has no fix yet"
        extra = "" if f["fixed_version"] else " Remove the package, or add an exception with an end date."
        age = "date first seen unknown" if f["days_open"] is None else f"open {_count(f['days_open'], 'day')}"
        items.append(f"""<li><div><h3>{e(todo)}</h3><p>{e(reason(f, settings) + extra)}</p></div>
<p class="side">{link(f["id"])}<br>{SEVERITIES[f["severity"]]}, {age}</p></li>""")
    return f'<h2>Fix these to unblock the build</h2>\n<ul class="fix">{"".join(items)}</ul>'


def _exceptions(findings: list[dict], settings: dict, today: date) -> str:
    items = []
    active = 0
    for exception in sorted(settings["exceptions"], key=lambda x: x["expires"]):
        ends = date.fromisoformat(exception["expires"])
        left = (ends - today).days
        active += left >= 0
        matches = [f for f in findings if (f["id"], f["package"]) == (exception["id"], exception["package"])]
        if left < 0:
            when = f"Expired on {_long_date(ends)}. It no longer applies."
        else:
            soon = f"in {_count(left, 'day')}" if left else "today"
            when = f"Expires {soon}, on {_long_date(ends)}."
            if any(f["status"] == "exception" for f in matches):
                when += " It will block after that."
        if not matches:
            when += " Nothing in this scan matches it."
        items.append(f"""<div class="exception"><p><strong>{e(exception["package"])}</strong>, {link(exception["id"])}</p>
<p>{e(exception["reason"])}</p><p>{when}</p></div>""")
    body = f'<p class="q">{active} active, {len(items) - active} expired</p>' + "".join(items) if items else "<p>None.</p>"
    return f"<section><h2>Exceptions</h2>{body}</section>"


def _trend(history: dict | None) -> str:
    runs = history["runs"] if history else []
    if not runs:
        return ("<section><h2>Trend</h2><p>No saved runs yet. "
                "Turn on <code>save-history</code> to see how the numbers change.</p></section>")
    tallest = max(1, *(run["total"] for run in runs))
    bars = []
    for n, run in enumerate(runs):
        total = round(run["total"] / tallest * 104)
        stop = min(total, max(3, round(run["blocking"] / tallest * 104))) if run["blocking"] else 0
        bars.append(f'<rect class="all" x="{n * 24}" y="{110 - total}" width="18" height="{total - stop}"/>'
                    f'<rect class="stop" x="{n * 24}" y="{110 - stop}" width="18" height="{stop}"/>')
    last = runs[-1]
    label = f"Findings per run. The latest saved run has {_count(last['total'], 'finding')}, {last['blocking']} of them blocking."
    title = f"Last {len(runs)} runs" if len(runs) > 1 else "First saved run"
    return f"""<section><h2>{title}</h2><svg viewBox="0 0 {max(len(runs), 30) * 24 - 6} 112" role="img" aria-label="{label}">{"".join(bars)}</svg>
<p class="key"><i></i>All findings<i class="s"></i>Blocking</p></section>"""


def _note(f: dict, deadlines: dict) -> str:
    limit, days = deadlines[f["severity"]], f["days_open"]
    if f["status"] == "exception":
        return f"Exception until {_long_date(date.fromisoformat(f['exception']['expires']))}."
    if f["status"] == "overdue":
        past = days - limit
        return f"{_count(past, 'day')} past its {limit}-day deadline." if past else f"Reached its {limit}-day deadline."
    if f["status"] == "recorded" and f["severity"] == "CRITICAL" and f["fixed_version"] and days is not None:
        return f"Blocks in {_count(limit - days, 'day')} if not fixed."
    return ""


def _row(row: str, f: dict, deadlines: dict) -> str:
    note = _note(f, deadlines)
    title = f["title"] if not note or f["title"].endswith(".") else f["title"] + "."
    chance = "Known exploited" if f["kev"] else "No score" if f["epss"] is None else _percent(f["epss"])
    return f"""<tr id="{row}" data-status="{f["status"]}" data-severity="{f["severity"]}"><td class="st {f["status"]}">{STATUSES[f["status"]]}</td>
<td><strong>{e(f["package"])}</strong> {e(f["version"])}<br><span class="q">{e(title)}{f" <b>{note}</b>" if note else ""}</span></td><td>{link(f["id"])}</td><td>{SEVERITIES[f["severity"]]}</td>
<td><span class="lb">Chance of attack </span>{chance}</td><td>{"Fix: " + e(fixes(f)) if f["fixed_version"] else "No fix yet"}</td></tr>"""


def _options(choices: dict) -> str:
    return '<option value="">All</option>' + "".join(f'<option value="{k}">{v}</option>' for k, v in choices.items())


def _table(rows: list[tuple[str, dict]], deadlines: dict) -> str:
    title = "The only finding" if len(rows) == 1 else f"All {len(rows)} findings"
    return f"""<h2>{title}</h2>
<form hidden><label class="g">Search<input type="search" name="search" placeholder="Package or CVE number"></label><label>Status<select name="status">{_options(STATUSES)}</select></label><label>Severity<select name="severity">{_options(SEVERITIES)}</select></label></form>
<table><thead><tr><th>Status</th><th>Package</th><th>Flaw</th><th>Severity</th><th>Chance of attack</th><th>Fix</th></tr></thead><tbody>
{"".join(_row(row, f, deadlines) for row, f in rows)}</tbody></table><p id="none" role="status" hidden>No findings match. Clear the search or choose All.</p>"""


def _rules(settings: dict) -> str:
    days = settings["deadline_days"]["CRITICAL"]
    late = f"has a fix and has been open for {_count(days, 'day')} or more" if days else "has a fix"
    return (f"A finding blocks the build if it is known to be exploited, if it is high or critical with at least a "
            f"{_percent(settings['epss_threshold'])} chance of attack in the next 30 days, or if it is critical and {late}. "
            "Sources: Trivy, the CISA known exploited list and FIRST EPSS.")


def _order(f: dict):
    return (list(STATUSES).index(f["status"]), not f["kev"], list(SEVERITIES).index(f["severity"]), -(f["epss"] or 0),
            f["package"], f["id"])


def render(result: dict, history: dict | None, meta: dict) -> str:
    settings = result["settings"]
    findings = sorted(result["findings"], key=_order)
    rows = [(f"f{n}", f) for n, f in enumerate(findings, 1)]
    blocking = [f for f in findings if f["status"] == "block"]
    when = meta["scanned_at"]
    notices = [meta["notice"]] if meta["notice"] else []
    if result["strict"]:
        notices.append("Exploit data could not be downloaded, so the strict rule is in use: "
                       "every critical blocks, and so does every high that scores 7.0 or more.")
    run = meta["run_url"]
    run_link = f' <a href="{e(run)}">See the run</a>' if run.startswith("https://") else ""
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{"Blocked" if blocking else "Passed"}: {e(meta["name"])}</title>
<style>{(HERE / "dashboard.css").read_text(encoding="utf-8")}</style></head><body>
{"".join(f'<p class="note">{e(notice)}</p>' for notice in notices)}
<main><header><p><strong>{e(meta["name"])}</strong></p><p>Checked {_long_date(when)} at {when:%H:%M} UTC{run_link}</p></header>
<h1{"" if blocking else ' class="go"'}>{_headline(findings, blocking)}</h1>
{_gate(rows) if rows else ""}
{_fix_list(blocking, settings) if blocking else ""}
<div class="two">{_exceptions(findings, settings, when.date())}
{_trend(history)}</div>
{_table(rows, settings["deadline_days"]) if rows else ""}
<footer>{_rules(settings)}</footer></main>
<script>{(HERE / "dashboard.js").read_text(encoding="utf-8")}</script></body></html>
"""
