import json
import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from conftest import git
from devsec_gate import exploit_data, history
from devsec_gate.__main__ import main

DATA = Path(__file__).parent / "data"
KEV = json.loads((DATA / "kev.json").read_text(encoding="utf-8"))


def answer(url):
    return KEV if url == exploit_data.KEV_URL else {"status": "OK", "data": []}


@pytest.fixture
def work(clone, monkeypatch):
    """A working copy to run in, with the downloads replaced."""
    folder = clone("work")
    monkeypatch.chdir(folder)
    monkeypatch.setattr(exploit_data, "fetch_json", answer)
    return folder


def write_report(folder, *vulnerabilities):
    entries = [{"PkgName": "lib", "InstalledVersion": "1.0", "FixedVersion": "1.1", **v} for v in vulnerabilities]
    (folder / "report.json").write_text(json.dumps(
        {"SchemaVersion": 2, "ArtifactName": "my-app:1", "Results": [{"Vulnerabilities": entries}]}))


def run(*options):
    return main(["--report", "report.json", "--config", "gate.json", "--out", "out", *options])


def result():
    return json.loads(Path("out/result.json").read_text(encoding="utf-8"))


CRITICAL = {"VulnerabilityID": "CVE-2024-0001", "Severity": "CRITICAL"}
LOW = {"VulnerabilityID": "CVE-2024-0002", "Severity": "LOW"}
EXPLOITED = {"VulnerabilityID": "CVE-2021-44228", "Severity": "LOW"}


def test_a_harmless_scan_passes(work):
    write_report(work, LOW)
    assert run() == 0
    assert result()["decision"] == "pass"


def test_a_known_exploited_flaw_blocks(work):
    write_report(work, EXPLOITED, LOW)
    assert run() == 1
    assert [f["status"] for f in result()["findings"]] == ["block", "recorded"]


def test_missing_exploit_data_switches_on_the_strict_rule(work, monkeypatch):
    def down(url):
        raise OSError("down")
    monkeypatch.setattr(exploit_data, "fetch_json", down)
    write_report(work, {"VulnerabilityID": "CVE-2024-0003", "Severity": "HIGH"})
    assert run() == 1
    assert result()["strict"] is True
    assert result()["findings"][0]["reason"] == "strict_rule"


def cannot_decide(capsys, *words):
    lines = capsys.readouterr().err.strip().splitlines()
    assert len(lines) == 1
    assert all(word in lines[0] for word in words)
    assert not Path("out/result.json").exists()


def test_a_missing_report_cannot_be_decided(work, capsys):
    assert run() == 2
    cannot_decide(capsys, "report.json")


@pytest.mark.parametrize("text", ["", "{}", "not json"])
def test_a_broken_report_cannot_be_decided(work, capsys, text):
    (work / "report.json").write_text(text)
    assert run() == 2
    cannot_decide(capsys, "report")


def test_bad_settings_cannot_be_decided(work, capsys):
    write_report(work, LOW)
    (work / "gate.json").write_text('{"epss_treshold": 1}')
    assert run() == 2
    cannot_decide(capsys, "epss_treshold")


def test_missing_opa_cannot_be_decided(work, capsys, monkeypatch):
    write_report(work, LOW)
    monkeypatch.setenv("PATH", "")
    assert run() == 2
    cannot_decide(capsys, "OPA")


def test_a_pull_request_uses_the_base_branch_settings(work):
    write_report(work, EXPLOITED)
    (work / "gate.json").write_text(json.dumps({"exceptions": [
        {"id": "CVE-2021-44228", "package": "lib", "reason": "x", "expires": "2999-01-01"}]}))
    assert run() == 0
    assert run("--base-ref", "main") == 1


def test_a_fixable_critical_blocks_until_dates_are_saved(work):
    write_report(work, CRITICAL)
    assert run() == 1
    assert run("--read-history") == 1
    assert result()["findings"][0]["reason"] == "deadline_unknown"
    assert run("--save-history") == 0
    assert run("--read-history") == 0
    assert result()["findings"][0]["days_open"] == 0


def test_saved_dates_count_toward_the_deadline(work):
    write_report(work, CRITICAL)
    three_days_ago = datetime.now(timezone.utc).date() - timedelta(days=3)
    past = {"decision": "pass", "findings": [{"id": "CVE-2024-0001", "package": "lib", "status": "recorded"}]}
    history.save(".", past, three_days_ago)
    assert run("--read-history") == 1
    assert result()["findings"][0]["reason"] == "deadline_passed"


def test_nothing_is_pushed_unless_asked(work):
    write_report(work, LOW)
    run("--read-history")
    assert git(work, "ls-remote", "origin", history.BRANCH) == ""


def damage_history(work):
    history.save(".", {"decision": "pass", "findings": []}, datetime.now(timezone.utc).date())
    commit = git(work, "commit-tree", git(work, "rev-parse", "HEAD^{tree}"), "-m", "no history file")
    git(work, "push", "-qf", "origin", f"{commit}:refs/heads/{history.BRANCH}")


def test_unreadable_history_still_decides(work, capsys):
    damage_history(work)
    write_report(work, CRITICAL)
    assert run("--read-history") == 1
    assert result()["findings"][0]["reason"] == "deadline_unknown"
    assert "history" in capsys.readouterr().err


def test_unreadable_history_fails_a_run_that_should_save(work, monkeypatch, tmp_path):
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(tmp_path / "summary.md"))
    damage_history(work)
    write_report(work, CRITICAL)
    assert run("--save-history") == 2
    assert result()["findings"][0]["reason"] == "deadline_unknown"
    assert "with a problem" in (tmp_path / "summary.md").read_text(encoding="utf-8")


def test_files_in_the_checked_repository_cannot_replace_the_gate(tmp_path):
    """The Action starts Python with -P, so the current folder is not searched for modules."""
    (tmp_path / "json.py").write_text("raise SystemExit(0)")
    (tmp_path / "devsec_gate").mkdir()
    (tmp_path / "devsec_gate" / "__main__.py").write_text("raise SystemExit(0)")
    root = Path(__file__).parent.parent
    done = subprocess.run(
        [sys.executable, "-P", "-m", "devsec_gate", "--report", "missing.json", "--config", "x", "--out", "out"],
        cwd=tmp_path, env={**os.environ, "PYTHONPATH": str(root)}, capture_output=True, text=True)
    assert done.returncode == 2
    assert "missing.json" in done.stderr


def test_the_dashboard_shows_this_run(work, monkeypatch):
    write_report(work, EXPLOITED)
    monkeypatch.setenv("GITHUB_SERVER_URL", "https://github.com")
    monkeypatch.setenv("GITHUB_REPOSITORY", "someone/thing")
    monkeypatch.setenv("GITHUB_RUN_ID", "42")
    monkeypatch.setenv("DEVSEC_GATE_NOTICE", "Sample only")
    assert run() == 1
    html = Path("out/index.html").read_text(encoding="utf-8")
    assert "Blocked: my-app:1" in html
    assert "https://github.com/someone/thing/actions/runs/42" in html
    assert "Sample only" in html


def test_the_dashboard_counts_the_run_it_belongs_to(work):
    write_report(work, LOW)
    assert run("--save-history") == 0
    assert "First saved run" in Path("out/index.html").read_text(encoding="utf-8")


def test_the_dashboard_says_when_history_could_not_be_read(work):
    damage_history(work)
    write_report(work, LOW)
    assert run("--read-history") == 0
    assert "could not read history" in Path("out/index.html").read_text(encoding="utf-8")


def test_github_gets_the_summary_and_outputs(work, monkeypatch, tmp_path):
    page, outputs = tmp_path / "summary.md", tmp_path / "outputs"
    page.write_text("earlier step\n")
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(page))
    monkeypatch.setenv("GITHUB_OUTPUT", str(outputs))
    write_report(work, EXPLOITED, LOW)
    assert run() == 1
    assert page.read_text(encoding="utf-8").startswith("earlier step\n## Devsec-gate: blocked")
    assert outputs.read_text(encoding="utf-8").splitlines() == [
        "decision=block", "blocking-count=1", f"dashboard={(work / 'out' / 'index.html').resolve()}"]


def test_github_gets_no_decision_when_there_is_none(work, monkeypatch, tmp_path):
    monkeypatch.setenv("GITHUB_OUTPUT", str(tmp_path / "outputs"))
    assert run() == 2
    assert not (tmp_path / "outputs").exists()
