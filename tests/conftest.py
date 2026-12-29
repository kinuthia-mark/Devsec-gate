import os
import subprocess
from pathlib import Path

import pytest


def git(folder, *args):
    done = subprocess.run(["git", "-C", str(folder), *args], capture_output=True, text=True, encoding="utf-8")
    assert done.returncode == 0, done.stderr
    return done.stdout.strip()


@pytest.fixture(autouse=True)
def plain_environment(monkeypatch):
    """Keep the developer's git config and any CI variables out of the tests."""
    for name in list(os.environ):
        if name.startswith("GITHUB_") or name.startswith("DEVSEC_GATE_"):
            monkeypatch.delenv(name)
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    for role in ("AUTHOR", "COMMITTER"):
        monkeypatch.setenv(f"GIT_{role}_NAME", "Test")
        monkeypatch.setenv(f"GIT_{role}_EMAIL", "test@example.com")


@pytest.fixture
def remote(tmp_path):
    """A bare repository with one commit on main."""
    bare, seed = tmp_path / "remote.git", tmp_path / "seed"
    git(tmp_path, "init", "-q", "--bare", "-b", "main", str(bare))
    git(tmp_path, "init", "-q", "-b", "main", str(seed))
    (seed / "app.txt").write_text("app")
    git(seed, "add", ".")
    git(seed, "commit", "-qm", "first")
    git(seed, "remote", "add", "origin", bare.as_uri())
    git(seed, "push", "-q", "origin", "main")
    return bare


@pytest.fixture
def clone(remote, tmp_path):
    """Makes working copies of the bare repository."""
    def make(name, *options) -> Path:
        git(tmp_path, "clone", "-q", *options, remote.as_uri(), str(tmp_path / name))
        return tmp_path / name
    return make
