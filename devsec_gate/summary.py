"""The short version of the report, in Markdown, for the GitHub run page."""
import re

from devsec_gate.dashboard import count, fixes, reason

MOST = 50  # rows; GitHub drops summaries that are too long


def _plain(text: str) -> str:
    """Scanner text as one line, with everything Markdown or HTML could act on turned into entities."""
    return re.sub(r"[^A-Za-z0-9 .,/%-]", lambda m: f"&#{ord(m[0])};", " ".join(text.split()))


def render(result: dict, problem: str = "") -> str:
    findings = result["findings"]
    blocking = [f for f in findings if f["status"] == "block"]
    excepted = sum(f["status"] == "exception" for f in findings)
    lines = [f"## Devsec-gate: {'blocked' if blocking else 'passed'}{', with a problem' if problem else ''}", ""]
    if problem:
        lines += [f"Problem: {_plain(problem)}", ""]
    if not findings:
        lines.append("No known flaws found.")
    elif blocking:
        lines.append(f"{len(blocking)} of {count(len(findings), 'finding')} must be fixed.")
    else:
        lines.append(f"Nothing blocks this build. {count(len(findings), 'finding')} recorded in the dashboard.")
    if excepted:
        lines.append(f"{count(excepted, 'exception')} in use.")
    if result["strict"]:
        lines.append("Exploit data could not be downloaded, so the strict rule is in use.")
    if blocking:
        lines += ["", "| Package | Flaw | Why | Fix |", "|---|---|---|---|"]
        for f in blocking[:MOST]:
            fix = _plain(fixes(f)) if f["fixed_version"] else "No fix yet"
            lines.append(f"| {_plain(f['package'] + ' ' + f['version'])} | {_plain(f['id'])} "
                         f"| {_plain(reason(f, result['settings']))} | {fix} |")
        if len(blocking) > MOST:
            lines += ["", f"And {len(blocking) - MOST} more in the dashboard."]
    return "\n".join(lines) + "\n\n"
