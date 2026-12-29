"""The README's rule tables must match what the gate really does."""
import re
from pathlib import Path

from devsec_gate import settings

README = (Path(__file__).parent.parent / "README.md").read_text(encoding="utf-8")


def test_the_threshold_matches():
    row = next(line for line in README.splitlines() if line.startswith("| Likely to be attacked"))
    assert float(re.search(r"EPSS of (\d\.\d+) or more", row)[1]) == settings.parse(None)["epss_threshold"]


def test_the_deadlines_match():
    rows = re.findall(r"^\| (CRITICAL|HIGH|MEDIUM|LOW) \| (\d+) days \|", README, re.MULTILINE)
    assert {severity: int(days) for severity, days in rows} == settings.parse(None)["deadline_days"]


def test_the_example_settings_are_valid():
    examples = re.findall(r"```json\n(.*?)```", README, re.DOTALL)
    assert examples
    for example in examples:
        settings.parse(example)
