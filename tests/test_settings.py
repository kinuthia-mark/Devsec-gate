import json

import pytest

from conftest import git
from devsec_gate.settings import SettingsError, load, parse

EXCEPTION = {"id": "CVE-2024-0001", "package": "lib", "reason": "Build tool only", "expires": "2027-03-31"}


def test_no_file_gives_the_defaults():
    assert parse(None) == {
        "epss_threshold": 0.10,
        "deadline_days": {"CRITICAL": 3, "HIGH": 7, "MEDIUM": 14, "LOW": 30},
        "exceptions": [],
    }


def test_partial_settings_keep_the_other_defaults():
    settings = parse('{"deadline_days": {"CRITICAL": 0}}')
    assert settings["deadline_days"] == {"CRITICAL": 0, "HIGH": 7, "MEDIUM": 14, "LOW": 30}
    assert settings["epss_threshold"] == 0.10
    assert parse(None)["deadline_days"]["CRITICAL"] == 3


def test_a_complete_exception_is_kept():
    assert parse(json.dumps({"exceptions": [EXCEPTION]}))["exceptions"] == [EXCEPTION]


@pytest.mark.parametrize("settings, field", [
    ({"epss_treshold": 0.1}, "epss_treshold"),
    ({"epss_threshold": 1.1}, "epss_threshold"),
    ({"epss_threshold": -0.1}, "epss_threshold"),
    ({"epss_threshold": "0.1"}, "epss_threshold"),
    ({"epss_threshold": True}, "epss_threshold"),
    ({"epss_threshold": float("nan")}, "epss_threshold"),
    ({"deadline_days": {"CRITICAL": -1}}, "CRITICAL"),
    ({"deadline_days": {"HIGH": 1.5}}, "HIGH"),
    ({"deadline_days": {"HIGH": True}}, "HIGH"),
    ({"deadline_days": {"SEVERE": 1}}, "SEVERE"),
    ({"deadline_days": 3}, "deadline_days"),
    ({"exceptions": {}}, "exceptions"),
    ({"exceptions": ["CVE-2024-0001"]}, "exceptions"),
    ({"exceptions": [{**EXCEPTION, "note": "x"}]}, "note"),
    ({"exceptions": [{**EXCEPTION, "reason": " "}]}, "reason"),
    ({"exceptions": [{**EXCEPTION, "expires": "2027-02-30"}]}, "expires"),
    ({"exceptions": [{**EXCEPTION, "expires": "20270331"}]}, "expires"),
])
def test_bad_values_name_the_field(settings, field):
    with pytest.raises(SettingsError, match=field):
        parse(json.dumps(settings))


@pytest.mark.parametrize("missing", ["id", "package", "reason", "expires"])
def test_exceptions_need_all_four_fields(missing):
    with pytest.raises(SettingsError, match=missing):
        parse(json.dumps({"exceptions": [{k: v for k, v in EXCEPTION.items() if k != missing}]}))


@pytest.mark.parametrize("text", ["{", "[]", ""])
def test_anything_but_a_json_object_is_refused(text):
    with pytest.raises(SettingsError):
        parse(text)


def test_reads_the_checked_out_file_without_a_base(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert load("gate.json", None) == parse(None)
    (tmp_path / "gate.json").write_text('{"epss_threshold": 0.5}')
    assert load("gate.json", None)["epss_threshold"] == 0.5


def push_settings(folder, branch, settings):
    (folder / "gate.json").write_text(json.dumps(settings))
    git(folder, "add", ".")
    git(folder, "commit", "-qm", "settings")
    git(folder, "push", "-q", "origin", f"HEAD:{branch}")


def test_a_branch_cannot_excuse_itself(clone, monkeypatch):
    work = clone("work")
    push_settings(work, "main", {"epss_threshold": 0.2})
    git(work, "switch", "-qc", "feature")
    push_settings(work, "feature", {"exceptions": [EXCEPTION]})
    monkeypatch.chdir(work)
    assert load("gate.json", None)["exceptions"] == [EXCEPTION]
    assert load("gate.json", "main") == {**parse(None), "epss_threshold": 0.2}


def test_a_fork_cannot_supply_its_own_base_branch(clone, tmp_path, monkeypatch):
    """Some workflows check out the contributor's fork, so origin can't be trusted."""
    git(tmp_path, "clone", "-q", "--bare", (tmp_path / "remote.git").as_uri(), str(tmp_path / "fork.git"))
    work = clone("work")
    git(work, "remote", "set-url", "origin", (tmp_path / "fork.git").as_uri())
    push_settings(work, "main", {"exceptions": [EXCEPTION]})
    monkeypatch.chdir(work)
    monkeypatch.setenv("GITHUB_SERVER_URL", tmp_path.as_uri())
    monkeypatch.setenv("GITHUB_REPOSITORY", "remote.git")
    assert load("gate.json", "main") == parse(None)


def test_a_file_missing_from_the_base_gives_the_defaults(clone, monkeypatch):
    work = clone("work")
    (work / "gate.json").write_text(json.dumps({"exceptions": [EXCEPTION]}))
    monkeypatch.chdir(work)
    assert load("gate.json", "main") == parse(None)


def test_an_unknown_base_branch_is_an_error(clone, monkeypatch):
    monkeypatch.chdir(clone("work"))
    with pytest.raises(SettingsError, match="nope"):
        load("gate.json", "nope")


def test_reading_the_base_leaves_a_full_clone_full(clone, monkeypatch):
    work = clone("work")
    push_settings(work, "main", {})
    monkeypatch.chdir(work)
    load("gate.json", "main")
    assert git(work, "rev-parse", "--is-shallow-repository") == "false"
    assert git(work, "rev-list", "--count", "HEAD") == "2"


def test_works_in_a_shallow_checkout(clone, monkeypatch):
    push_settings(clone("other"), "main", {"epss_threshold": 0.3})
    monkeypatch.chdir(clone("work", "--depth", "1"))
    assert load("gate.json", "main")["epss_threshold"] == 0.3
