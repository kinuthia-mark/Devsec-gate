"""Run git in the repository being checked."""
import os
import subprocess


class GitError(Exception):
    pass


def run(repo: str, *args: str, stdin: str = "") -> str:
    done = subprocess.run(
        ["git", "-C", repo, *args], input=stdin, capture_output=True, encoding="utf-8", errors="replace",
        env={**os.environ, "GIT_TERMINAL_PROMPT": "0"},
    )
    if done.returncode:
        lines = done.stderr.strip().splitlines() or ["no message"]
        raise GitError(f"git {args[0]} failed: {lines[-1]}")
    return done.stdout


def fetch(repo: str, branch: str) -> str:
    """Fetch one branch from origin and return its commit."""
    # A depth on a full clone would cut the user's history short for later steps.
    shallow = run(repo, "rev-parse", "--is-shallow-repository").strip() == "true"
    run(repo, "fetch", "--quiet", "--no-tags", *(["--depth=1"] if shallow else []), "origin", f"refs/heads/{branch}")
    return run(repo, "rev-parse", "FETCH_HEAD").strip()
