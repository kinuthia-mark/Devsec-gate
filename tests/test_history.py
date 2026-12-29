import json
from datetime import date, timedelta

import pytest

from conftest import git
from devsec_gate import history
from devsec_gate.history import BRANCH, HistoryError

TODAY = date(2026, 12, 29)
KEY = "CVE-2024-0001|lib"


def finding(vulnerability_id="CVE-2024-0001", status="recorded"):
    return {"id": vulnerability_id, "package": "lib", "days_open": None, "status": status}


def result(*findings, decision="pass"):
    return {"decision": decision, "findings": list(findings)}


def saved(first_seen=None, runs=None):
    return {"version": 1, "first_seen": first_seen or {}, "runs": runs or []}


def days(past, can_start=False):
    found = [finding()]
    history.apply(past, found, TODAY, can_start)
    return found[0]["days_open"]


def test_a_known_finding_counts_from_its_first_day():
    assert days(saved({KEY: "2026-12-24"})) == 5


def test_a_new_finding_starts_at_zero():
    assert days(saved({"CVE-2024-0001|other": "2026-12-24"})) == 0


def test_without_history_the_date_is_unknown_unless_this_run_starts_it():
    assert days(None) is None
    assert days(None, can_start=True) == 0


def test_update_keeps_first_days_and_adds_new_ones():
    new = history.update(saved({KEY: "2026-12-24"}), result(finding(), finding("CVE-2024-0002")), TODAY)
    assert new["first_seen"] == {KEY: "2026-12-24", "CVE-2024-0002|lib": "2026-12-29"}


def test_a_finding_that_goes_away_starts_again():
    gone = history.update(saved({KEY: "2026-12-01"}), result(), TODAY)
    assert gone["first_seen"] == {}
    back = history.update(gone, result(finding()), TODAY + timedelta(days=1))
    assert back["first_seen"] == {KEY: "2026-12-30"}


def test_each_run_adds_its_totals():
    new = history.update(None, result(finding(status="block"), finding("CVE-2024-0002"), decision="block"), TODAY)
    assert new["runs"] == [{"date": "2026-12-29", "decision": "block", "blocking": 1, "total": 2}]


def test_only_the_last_90_runs_are_kept():
    old = [{"date": "2026-01-01", "decision": "pass", "blocking": 0, "total": n} for n in range(90)]
    runs = history.update(saved(runs=old), result(), TODAY)["runs"]
    assert len(runs) == 90
    assert runs[0]["total"] == 1 and runs[-1]["date"] == "2026-12-29"


def test_no_branch_means_no_history(clone):
    assert history.load(str(clone("work"))) is None


def test_the_first_save_creates_the_branch(clone):
    returned = history.save(str(clone("work")), result(finding()), TODAY)
    assert returned["first_seen"] == {KEY: "2026-12-29"}
    assert history.load(str(clone("other"))) == returned


def test_saving_leaves_the_checkout_alone(clone):
    work = clone("work")
    (work / "app.txt").write_text("not committed")
    before = git(work, "status", "--porcelain", "--branch"), git(work, "rev-parse", "HEAD")
    history.save(str(work), result(finding()), TODAY)
    assert (git(work, "status", "--porcelain", "--branch"), git(work, "rev-parse", "HEAD")) == before
    assert (work / "app.txt").read_text() == "not committed"
    assert git(work, "ls-tree", "--name-only", git(work, "ls-remote", "origin", BRANCH).split()[0]) == "history.json"


def test_two_copies_saving_in_turn_both_count(clone):
    one, two = str(clone("one")), str(clone("two", "--depth", "1"))
    history.save(one, result(), TODAY)
    history.save(two, result(finding()), TODAY)
    assert [run["total"] for run in history.save(one, result(), TODAY)["runs"]] == [0, 1, 0]


@pytest.mark.parametrize("started", [True, False])
def test_a_save_that_loses_a_race_tries_again(clone, monkeypatch, started):
    one, two = str(clone("one")), str(clone("two"))
    if started:
        history.save(one, result(), TODAY)
    real, raced = history.git.run, []

    def run(repo, *args, **options):
        if args[0] == "push" and not raced:
            raced.append(True)
            history.save(two, result(finding(), finding("CVE-2024-0002")), TODAY)
        return real(repo, *args, **options)

    monkeypatch.setattr(history.git, "run", run)
    assert [run["total"] for run in history.save(one, result(finding()), TODAY)["runs"]][-2:] == [2, 1]
    assert history.load(two)["runs"][-1]["total"] == 1


def test_history_belongs_to_the_repository_running_the_workflow(clone, tmp_path, monkeypatch):
    git(tmp_path, "init", "-q", "--bare", str(tmp_path / "fork.git"))
    work = clone("work")
    git(work, "remote", "set-url", "origin", (tmp_path / "fork.git").as_uri())
    monkeypatch.setenv("GITHUB_SERVER_URL", tmp_path.as_uri())
    monkeypatch.setenv("GITHUB_REPOSITORY", "remote.git")
    saved_history = history.save(str(work), result(finding()), TODAY)
    assert git(work, "ls-remote", "origin") == ""
    assert history.load(str(work)) == saved_history


def put_on_branch(folder, name, text):
    git(folder, "switch", "-q", "--orphan", "data")
    (folder / name).write_text(text)
    git(folder, "add", name)
    git(folder, "commit", "-qm", "data")
    git(folder, "push", "-q", "origin", f"HEAD:{BRANCH}")


@pytest.mark.parametrize("name, text", [
    ("history.json", "{not json"),
    ("history.json", "[]"),
    ("history.json", json.dumps({"version": 2, "first_seen": {}, "runs": []})),
    ("history.json", json.dumps(saved({KEY: "yesterday"}))),
    ("history.json", json.dumps(saved(runs=[{"date": "2026-12-29"}]))),
    ("history.json", json.dumps(saved(runs=[{"date": "2026-12-29", "decision": "pass", "blocking": "<b>", "total": 1}]))),
    ("other.txt", "someone else's branch"),
])
def test_damaged_history_is_an_error_and_is_never_overwritten(clone, name, text):
    put_on_branch(clone("writer"), name, text)
    work = str(clone("work"))
    before = git(work, "ls-remote", "origin", BRANCH)
    with pytest.raises(HistoryError):
        history.load(work)
    with pytest.raises(HistoryError):
        history.save(work, result(finding()), TODAY)
    assert git(work, "ls-remote", "origin", BRANCH) == before


def test_a_refused_push_gives_up_after_three_tries(clone, remote):
    hook = remote / "hooks" / "pre-receive"
    hook.write_text("#!/bin/sh\necho try >> tries.txt\nexit 1\n", newline="\n")
    hook.chmod(0o755)
    with pytest.raises(HistoryError):
        history.save(str(clone("work")), result(), TODAY)
    assert (remote / "tries.txt").read_text().split() == ["try"] * 3


def test_an_unreachable_remote_is_an_error(clone):
    work = clone("work")
    git(work, "remote", "set-url", "origin", (work / "missing").as_uri())
    with pytest.raises(HistoryError):
        history.load(str(work))
