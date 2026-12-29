"""Load and check .devsec-gate.json. Anything unclear is an error."""
import copy
import json
from datetime import date
from pathlib import Path

from devsec_gate import git

DEFAULTS = {
    "epss_threshold": 0.10,
    "deadline_days": {"CRITICAL": 3, "HIGH": 7, "MEDIUM": 14, "LOW": 30},
    "exceptions": [],
}
EXCEPTION_FIELDS = ("id", "package", "reason", "expires")


class SettingsError(Exception):
    pass


def _reject_unknown(given: dict, allowed, where: str) -> None:
    unknown = sorted(set(given) - set(allowed))
    if unknown:
        raise SettingsError(f"{where}: unknown name {unknown[0]!r}")


def _check_exception(item, where: str) -> dict:
    if not isinstance(item, dict):
        raise SettingsError(f"{where} must be an object")
    _reject_unknown(item, EXCEPTION_FIELDS, where)
    for field in EXCEPTION_FIELDS:
        if not isinstance(item.get(field), str) or not item[field].strip():
            raise SettingsError(f"{where}: {field} is required")
    try:
        valid = date.fromisoformat(item["expires"]).isoformat() == item["expires"]
    except ValueError:
        valid = False
    if not valid:
        raise SettingsError(f"{where}: expires must be a real date like 2027-03-31")
    return item


def parse(text: str | None) -> dict:
    settings = copy.deepcopy(DEFAULTS)
    if text is None:
        return settings
    try:
        given = json.loads(text)
    except ValueError as error:
        raise SettingsError(f"settings are not valid JSON: {error}") from None
    if not isinstance(given, dict):
        raise SettingsError("settings must be a JSON object")
    _reject_unknown(given, DEFAULTS, "settings")

    if "epss_threshold" in given:
        value = given["epss_threshold"]
        if type(value) not in (int, float) or not 0 <= value <= 1:
            raise SettingsError("epss_threshold must be a number from 0 to 1")
        settings["epss_threshold"] = value

    if "deadline_days" in given:
        days = given["deadline_days"]
        if not isinstance(days, dict):
            raise SettingsError("deadline_days must be an object")
        _reject_unknown(days, DEFAULTS["deadline_days"], "deadline_days")
        for severity, value in days.items():
            if type(value) is not int or value < 0:
                raise SettingsError(f"deadline_days: {severity} must be a whole number, 0 or more")
        settings["deadline_days"].update(days)

    if "exceptions" in given:
        if not isinstance(given["exceptions"], list):
            raise SettingsError("exceptions must be a list")
        settings["exceptions"] = [
            _check_exception(item, f"exceptions, number {n}") for n, item in enumerate(given["exceptions"], 1)
        ]
    return settings


def load(path: str, base_ref: str | None) -> dict:
    """Read the settings. With a base branch, read them from there, so a change can't excuse itself."""
    if base_ref is None:
        try:
            return parse(Path(path).read_text(encoding="utf-8"))
        except FileNotFoundError:
            return parse(None)
        except (OSError, UnicodeDecodeError) as error:
            raise SettingsError(f"could not read {path}: {error}") from None

    try:
        commit = git.fetch(".", base_ref)
        file = Path(path).as_posix()
        if not git.run(".", "ls-tree", commit, "--", file).strip():
            return parse(None)
        return parse(git.run(".", "show", f"{commit}:./{file}"))
    except git.GitError as error:
        raise SettingsError(f"could not read settings from the base branch {base_ref}: {error}") from None
