"""Decide whether a scan blocks the build.

Exit codes: 0 pass, 1 block, 2 could not decide or could not save.
"""
import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

from devsec_gate import dashboard, exploit_data, history, policy, settings, summary, trivy


def _read_report(path: str) -> dict:
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise ValueError(f"could not read the report {path}: {error}") from None


def _run_url() -> str:
    server, repository, run = (os.environ.get(f"GITHUB_{n}") for n in ("SERVER_URL", "REPOSITORY", "RUN_ID"))
    return f"{server}/{repository}/actions/runs/{run}" if server and repository and run else ""


def _tell_github(variable: str, text: str) -> None:
    if os.environ.get(variable):
        with open(os.environ[variable], "a", encoding="utf-8") as file:
            file.write(text)


def _run(args) -> int:
    now = datetime.now(timezone.utc)
    today = now.date()
    report = _read_report(args.report)
    findings = trivy.findings(report)
    rules = settings.load(args.config, args.base_ref)
    strict = not exploit_data.add(findings, exploit_data.fetch_json)

    past, problem = None, None
    if args.read_history or args.save_history:
        try:
            past = history.load(".")
        except history.HistoryError as error:
            problem = error
    history.apply(past, findings, today, can_start=args.save_history and problem is None)

    result = policy.decide({"today": today.isoformat(), "strict": strict, "settings": rules, "findings": findings})

    if args.save_history and problem is None:
        try:
            past = history.save(".", result, today)
        except history.HistoryError as error:
            problem = error
    if problem:
        print(f"Devsec-gate: {problem}", file=sys.stderr)

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "result.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    notices = [os.environ.get("DEVSEC_GATE_NOTICE", ""), f"Problem: {problem}." if problem else ""]
    (out / "index.html").write_text(dashboard.render(result, past, {
        "name": report.get("ArtifactName") or Path(args.report).name,
        "scanned_at": now,
        "run_url": _run_url(),
        "notice": " ".join(filter(None, notices)),
    }), encoding="utf-8")

    blocking = sum(f["status"] == "block" for f in result["findings"])
    print(f"Devsec-gate: {result['decision']}, {blocking} of {len(result['findings'])} findings must be fixed")
    _tell_github("GITHUB_STEP_SUMMARY", summary.render(result, str(problem or "")))
    _tell_github("GITHUB_OUTPUT", f"decision={result['decision']}\nblocking-count={blocking}\n"
                                  f"dashboard={(out / 'index.html').resolve()}\n")
    if problem and args.save_history:
        return 2
    return 1 if result["decision"] == "block" else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="devsec_gate", description=__doc__.splitlines()[0])
    parser.add_argument("--report", required=True, help="Trivy JSON report")
    parser.add_argument("--config", required=True, help="settings file; it may be missing")
    parser.add_argument("--out", required=True, help="folder for the results")
    parser.add_argument("--base-ref", help="read the settings from this branch instead of the checked-out files")
    parser.add_argument("--read-history", action="store_true", help="use saved first-seen dates")
    parser.add_argument("--save-history", action="store_true", help="use saved first-seen dates and add this run")
    args = parser.parse_args(argv)
    try:
        return _run(args)
    except Exception as error:  # an uncaught error would exit 1, which means "block"
        print(f"Devsec-gate could not decide: {' '.join(str(error).split()) or repr(error)}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
