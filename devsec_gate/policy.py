"""Ask OPA for the decision. Nothing here decides anything itself."""
import json
import subprocess
from pathlib import Path

GATE = Path(__file__).parent.parent / "policies" / "gate.rego"


class PolicyError(Exception):
    pass


def decide(policy_input: dict) -> dict:
    try:
        done = subprocess.run(
            ["opa", "eval", "--stdin-input", "--strict-builtin-errors", "--format=json",
             "--data", str(GATE), "data.devsec_gate.result"],
            input=json.dumps(policy_input).encode(), capture_output=True, timeout=120,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise PolicyError(f"OPA could not run: {error}") from None
    if done.returncode:
        message = (done.stderr or done.stdout).decode(errors="replace")
        raise PolicyError(f"OPA failed: {' '.join(message.split())}")
    try:
        result = json.loads(done.stdout)["result"][0]["expressions"][0]["value"]
        complete = result["decision"] in ("pass", "block") and len(result["findings"]) == len(policy_input["findings"])
    except (ValueError, KeyError, IndexError, TypeError):
        complete = False
    if not complete:
        raise PolicyError("OPA gave no usable decision")
    return result
