"""Remember when each finding was first seen, on a branch of its own.

The branch is written with git's low-level commands, so the user's files,
index and current branch are never touched.
"""
import json
from datetime import date

from devsec_gate import git

BRANCH = "devsec-gate-data"
FILE = "history.json"
MAX_RUNS = 90
ATTEMPTS = 3


class HistoryError(Exception):
    pass


def _key(finding: dict) -> str:
    return f"{finding['id']}|{finding['package']}"


def _check(history: dict) -> dict:
    if history["version"] != 1:
        raise ValueError(f"unknown version {history['version']!r}")
    for day in history["first_seen"].values():
        date.fromisoformat(day)
    for run in history["runs"]:
        date.fromisoformat(run["date"])
        if run["decision"] not in ("pass", "block") or type(run["blocking"]) is not int or type(run["total"]) is not int:
            raise ValueError("a run has unexpected values")
    return history


def _read(repo: str) -> tuple[str | None, dict | None]:
    """The branch's commit and contents, or two Nones when there is no branch."""
    try:
        if not git.run(repo, "ls-remote", git.remote(), f"refs/heads/{BRANCH}").strip():
            return None, None
        commit = git.fetch(repo, BRANCH)
        return commit, _check(json.loads(git.run(repo, "show", f"{commit}:{FILE}")))
    except (git.GitError, ValueError, KeyError, TypeError, AttributeError) as error:
        raise HistoryError(f"could not read history from the {BRANCH} branch: {error}") from None


def load(repo: str) -> dict | None:
    return _read(repo)[1]


def apply(history: dict | None, findings: list[dict], today: date, can_start: bool) -> None:
    for finding in findings:
        if history is None:
            finding["days_open"] = 0 if can_start else None
        else:
            first = history["first_seen"].get(_key(finding), today.isoformat())
            finding["days_open"] = max(0, (today - date.fromisoformat(first)).days)


def update(history: dict | None, result: dict, today: date) -> dict:
    past = history or {"first_seen": {}, "runs": []}
    findings = result["findings"]
    run = {
        "date": today.isoformat(),
        "decision": result["decision"],
        "blocking": sum(f["status"] == "block" for f in findings),
        "total": len(findings),
    }
    return {
        "version": 1,
        "first_seen": {_key(f): past["first_seen"].get(_key(f), today.isoformat()) for f in findings},
        "runs": [*past["runs"], run][-MAX_RUNS:],
    }


def save(repo: str, result: dict, today: date) -> dict:
    """Add this run. If another run saves first, start again from its version."""
    for _ in range(ATTEMPTS):
        parent, history = _read(repo)
        history = update(history, result, today)
        try:
            blob = git.run(repo, "hash-object", "-w", "--stdin", stdin=json.dumps(history, indent=1)).strip()
            tree = git.run(repo, "mktree", stdin=f"100644 blob {blob}\t{FILE}\n").strip()
            commit = git.run(
                repo, "-c", "user.name=github-actions[bot]",
                "-c", "user.email=41898282+github-actions[bot]@users.noreply.github.com",
                "commit-tree", tree, *(["-p", parent] if parent else []), "-m", f"Gate run on {today.isoformat()}",
            ).strip()
            git.run(repo, "push", "--quiet", git.remote(), f"{commit}:refs/heads/{BRANCH}")
            return history
        except git.GitError as error:
            problem = error
    raise HistoryError(f"could not save history to the {BRANCH} branch: {problem}")
