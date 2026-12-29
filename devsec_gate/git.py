"""Run git in the repository being checked."""
import os
import subprocess


class GitError(Exception):
    pass


def run(repo: str, *args: str, stdin: str = "") -> str:
    # Bytes, because text mode would change line endings on Windows.
    done = subprocess.run(
        ["git", "-C", repo, *args], input=stdin.encode(), capture_output=True,
        env={**os.environ, "GIT_TERMINAL_PROMPT": "0"},
    )
    if done.returncode:
        lines = done.stderr.decode(errors="replace").strip().splitlines() or ["no message"]
        raise GitError(f"git {args[0]} failed: {lines[-1]}")
    return done.stdout.decode(errors="replace")


def remote() -> str:
    """The repository running the workflow. In a workflow, origin can be a contributor's fork."""
    server, repository = os.environ.get("GITHUB_SERVER_URL"), os.environ.get("GITHUB_REPOSITORY")
    return f"{server}/{repository}" if server and repository else "origin"


def fetch(repo: str, branch: str) -> str:
    """Fetch one branch and return its commit."""
    # A depth on a full clone would cut the user's history short for later steps.
    shallow = run(repo, "rev-parse", "--is-shallow-repository").strip() == "true"
    run(repo, "fetch", "--quiet", "--no-tags", *(["--depth=1"] if shallow else []), remote(), f"refs/heads/{branch}")
    return run(repo, "rev-parse", "FETCH_HEAD").strip()
