# Devsec-gate Rebuild Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A reusable GitHub Action that blocks builds on exploitable flaws and produces a one-file dashboard.

**Architecture:** A composite Action installs pinned OPA and Trivy, then runs a Python package. Python converts the scan, adds exploit data, history and settings, and renders the results. OPA alone decides what blocks.

**Tech Stack:** Python 3.11+ standard library, OPA/Rego v1, Trivy, plain HTML/CSS/JavaScript, pytest for development only.

**Spec:** `docs/superpowers/specs/2026-12-29-devsec-gate-rebuild-design.md`

## Global Constraints

- Runtime Python uses only the standard library. Linux runners only.
- EPSS threshold `0.10`; deadlines CRITICAL 3, HIGH 7, MEDIUM 14, LOW 30 days.
- A deadline is reached when `days_open >= deadline`, so a deadline of 0 blocks at once.
- An exception is valid through its `expires` date (UTC).
- Any missing report, bad settings or OPA error exits non-zero. Never pass by default.
- Third-party Actions are pinned to full commits; OPA and Trivy to a version and SHA-256.
- Inputs reach the shell only through environment variables.
- The Action never publishes a dashboard.
- Copy is short, plain and in sentence case. No claims about tools that aren't connected.

## Review Focus

1. History branch exists but is unreadable or corrupt: the run treats dates as unknown and never overwrites it (Task 4).
2. KEV downloads as valid JSON with no entries: treated as failed, so the strict rule applies (Task 3).
3. First pull request before any history exists: a fixable CRITICAL blocks, with the reason stated (Task 4).
4. A pull request adds or edits exceptions: the base branch's settings are used (Task 2).
5. Package names or titles containing HTML: shown as text in the dashboard and run summary (Tasks 6 and 7).

## Files

| File | Responsibility |
|---|---|
| `policies/gate.rego`, `gate_test.rego` | The decision and its tests |
| `devsec_gate/trivy.py` | Trivy JSON to findings |
| `devsec_gate/exploit_data.py` | KEV and EPSS downloads |
| `devsec_gate/settings.py` | Load and check settings |
| `devsec_gate/history.py` | First-seen dates and run totals |
| `devsec_gate/policy.py` | Run OPA |
| `devsec_gate/dashboard.py`, `dashboard.css`, `dashboard.js` | HTML report |
| `devsec_gate/summary.py` | GitHub run page text |
| `devsec_gate/__main__.py` | Command line, ties it together |
| `action.yml`, `scripts/install-tools.sh` | The public Action |
| `demo/` | Deliberately vulnerable sample |

Removed in Task 9: the old `policies/`, `scripts/` and `fixtures/` files, `app/`, `terraform/`, `.checkov.yaml`, `.tflint.hcl`, `.pre-commit-config.yaml`.

## Shared shapes

```python
Finding = {
  "id": str, "package": str, "version": str, "fixed_version": str,  # "" if no fix
  "severity": "CRITICAL|HIGH|MEDIUM|LOW", "cvss": float, "title": str,
  "kev": bool, "epss": float | None, "days_open": int | None,       # None if unknown
}
PolicyInput = {"today": "YYYY-MM-DD", "strict": bool, "settings": Settings, "findings": [Finding]}
Result = {"decision": "pass|block", "strict": bool, "findings": [Finding + {
  "status": "block|exception|overdue|recorded",
  "reason": "known_exploited|likely_exploited|deadline_passed|deadline_unknown|strict_rule|none",
  "exception": {"reason": str, "expires": str} | None}]}
```

---

### Task 0: Dashboard mock-up

**Files:** Create `docs/mockups/dashboard.html`

- [ ] Build it as one static file using real published CVE, KEV and EPSS data, labelled as sample data.
- [ ] Check it at 1280 px and 375 px wide.
- [ ] **Stop: Mark approves the look before Task 6 starts.**

### Task 1: The decision

**Files:** Create `policies/gate.rego`, `policies/gate_test.rego`

**Interfaces:** Produces `data.devsec_gate.result`, taking `PolicyInput` and returning `Result`.

- [ ] Write failing tests, one per row:

| Finding | Expect |
|---|---|
| LOW, kev | block, `known_exploited` |
| HIGH, epss 0.10 / 0.0999 | block, `likely_exploited` / recorded |
| MEDIUM, epss 0.95 | recorded |
| CRITICAL, fix, days_open 2 / 3 | recorded / block, `deadline_passed` |
| CRITICAL, fix, deadline set to 0, days_open 0 | block |
| CRITICAL, fix, days_open null | block, `deadline_unknown` |
| CRITICAL, no fix, days_open 90 | overdue |
| HIGH, fix, days_open 7 | overdue |
| CRITICAL or HIGH cvss 7.0, strict | block, `strict_rule` |
| HIGH cvss 6.9, strict | recorded |
| MEDIUM, kev, strict | block, `known_exploited` |
| Blocking, exception expires today / yesterday | exception / block |
| Blocking, exception for another package | block |
| No findings | decision `pass` |

- [ ] Run `opa test policies/gate.rego policies/gate_test.rego -v`; expect failures.
- [ ] Implement `result`, checking reasons in the order known exploited, likely exploited, strict rule, deadline.
- [ ] Re-run; expect all to pass. Run `opa fmt --fail` on both files.
- [ ] Commit: `Add exploitability policy`

### Task 2: Settings

**Files:** Create `devsec_gate/__init__.py`, `devsec_gate/settings.py`, `tests/test_settings.py`

**Interfaces:** Produces `SettingsError(Exception)`, `parse(text: str | None) -> dict`, and `load(path: str, base_ref: str | None) -> dict`.

- [ ] Write failing tests: `parse(None)` returns the defaults; partial settings merge with them; these raise `SettingsError` naming the field: unknown key, threshold outside 0 to 1, negative or non-integer deadline, unknown severity, exception missing any of its four fields, invalid date, invalid JSON.
- [ ] Write a failing test with a temporary git repository: a branch adds an exception; `load(path, "main")` doesn't contain it. With no file on `main`, defaults are returned.
- [ ] Run `python -m pytest tests/test_settings.py -v`; expect failures.
- [ ] Implement. With `base_ref`, fetch that branch at depth 1 and read the file using `git show FETCH_HEAD:<path>`. A failed fetch raises `SettingsError`.
- [ ] Re-run; expect a pass. Commit: `Add checked settings and exceptions`

### Task 3: Scan conversion and exploit data

**Files:** Create `devsec_gate/trivy.py`, `devsec_gate/exploit_data.py`, `tests/test_trivy.py`, `tests/test_exploit_data.py`, `tests/data/trivy.json`, `tests/data/kev.json`

**Interfaces:**
- `trivy.findings(report: dict) -> list[Finding]`, with `kev=False`, `epss=None`, `days_open=None`; raises `ValueError` if it isn't a Trivy report.
- `exploit_data.add(findings, fetch=fetch_json) -> bool`: fills `kev` and `epss` in place, returns whether both sources worked.

- [ ] Port the existing converter tests for duplicates, highest V3 score, unknown severity and missing CVSS. Add: no `Results` key with a valid `SchemaVersion` gives no findings; `{}` raises `ValueError`.
- [ ] Write failing exploit tests with a fake `fetch`: KEV match; EPSS text converted to a number; 101 CVEs make two requests; GHSA IDs are never sent; unknown CVE stays `None`; EPSS failure returns `False` but keeps KEV matches; empty KEV returns `False`.
- [ ] Run `python -m pytest tests/test_trivy.py tests/test_exploit_data.py -v`; expect failures.
- [ ] Implement with `urllib.request`, a 20 second timeout and 3 attempts.
- [ ] Re-run; expect a pass. Commit: `Add scan conversion and exploit data`

### Task 4: History

**Files:** Create `devsec_gate/history.py`, `tests/test_history.py`

**Interfaces:**
- `HistoryError(Exception)`; `BRANCH = "devsec-gate-data"`
- `load(repo: str) -> dict | None`: `None` when the branch doesn't exist; raises `HistoryError` when unreadable.
- `apply(history: dict | None, findings, today: date, can_start: bool) -> None`: fills `days_open`.
- `update(history: dict | None, result: Result, today: date) -> dict`
- `save(repo: str, result: Result, today: date) -> dict`
- File shape: `{"version": 1, "first_seen": {"<id>|<package>": "YYYY-MM-DD"}, "runs": [{"date", "decision", "blocking", "total"}]}`

- [ ] Write failing tests: known finding gets the right days; new finding gets 0; no history gives 0 when `can_start` and `None` otherwise; missing findings are dropped and restart on return; runs are capped at 90.
- [ ] Write failing tests against a temporary bare repository: first save creates the branch; the user's checkout and current branch are unchanged; two clones saving in turn both appear in `runs`; corrupt JSON raises `HistoryError` and is not overwritten; a rejected push after 3 attempts raises `HistoryError`.
- [ ] Run `python -m pytest tests/test_history.py -v`; expect failures.
- [ ] Implement using a temporary clone of the data branch. On a rejected push, fetch, run `update` again on the new contents, and retry.
- [ ] Re-run; expect a pass. Commit: `Add first-seen history`

### Task 5: Command line

**Files:** Create `devsec_gate/policy.py`, `devsec_gate/__main__.py`, `tests/test_cli.py`

**Interfaces:**
- `policy.decide(policy_input: dict) -> Result`; raises `PolicyError` on any OPA failure or missing result.
- `python -m devsec_gate --report FILE --config PATH --out DIR [--base-ref REF] [--read-history] [--save-history]`
- Writes `DIR/result.json`. Exit codes: 0 pass, 1 block, 2 could not decide.

- [ ] Write failing tests: pass gives 0; block gives 1; missing report, bad settings and missing OPA each give 2 with a one-line message; unreadable history still decides, then gives 2 if saving was asked for; without `--save-history` nothing is pushed.
- [ ] Run `python -m pytest tests/test_cli.py -v`; expect failures.
- [ ] Implement. `can_start` is true only with `--save-history`.
- [ ] Re-run; expect a pass. Commit: `Add gate command`

### Task 6: Dashboard

**Files:** Create `devsec_gate/dashboard.py`, `devsec_gate/dashboard.css`, `devsec_gate/dashboard.js`, `tests/test_dashboard.py`; modify `devsec_gate/__main__.py`

**Interfaces:** Produces `dashboard.render(result: Result, history: dict | None, meta: dict) -> str`, where `meta` has `name`, `scanned_at`, `run_url` and `notice`. The command writes `DIR/index.html`.

- [ ] Write failing tests: a title of `<script>alert(1)</script>` appears only escaped; `javascript:` never appears in a link; only IDs matching `CVE-\d{4}-\d{4,}` or `GHSA(-[a-z0-9]{4}){3}` are linked; no outside `src`, stylesheet or font; each state from the spec shows its own message; every finding is in the HTML without JavaScript; `notice` is shown when set.
- [ ] Run `python -m pytest tests/test_dashboard.py -v`; expect failures.
- [ ] Implement to match the approved mock-up, passing every value through `html.escape`.
- [ ] Re-run; expect a pass. Check blocked, passed, empty and strict pages in a browser at 1280 px and 375 px.
- [ ] Commit: `Add dashboard`

### Task 7: Run page and Action

**Files:** Create `devsec_gate/summary.py`, `tests/test_summary.py`, `action.yml`, `scripts/install-tools.sh`; modify `devsec_gate/__main__.py`

**Interfaces:**
- `summary.render(result: Result) -> str` (Markdown), appended to `GITHUB_STEP_SUMMARY`.
- Action inputs `image`, `report`, `config`, `save-history`; outputs `decision`, `blocking-count`, `dashboard`.

- [ ] Write failing tests: a block names the package, reason and fixed version; `|`, backticks, newlines and HTML in scanner text can't break the table; strict mode is stated.
- [ ] Run `python -m pytest tests/test_summary.py -v`; expect failures, then implement and re-run to a pass.
- [ ] Write `install-tools.sh` with `set -euo pipefail`. It downloads fixed OPA and Trivy releases for the runner's architecture and stops if `sha256sum -c` fails.
- [ ] Write `action.yml`: reject both or neither of `image` and `report`; scan with `trivy image --format json --scanners vuln`; pass `--base-ref` and `--read-history` on pull requests; pass `--save-history` only on default-branch pushes or schedules; upload the dashboard even when blocked.
- [ ] Commit: `Add reusable Action`

### Task 8: Demo and workflow

**Files:** Create `demo/Dockerfile`, `demo/package.json`, `demo/package-lock.json`, `demo/server.js`; replace `.github/workflows/security-gate.yml`

- [ ] Build the demo with old packages, including `jquery` 3.4.1 (on the KEV list, only MEDIUM). Label it as deliberately vulnerable in its README line, page and `package.json`.
- [ ] Workflow jobs: `opa test` and `opa fmt --fail`; pytest; Action on `tests/data/clean.json` must output `pass`; Action on the demo image must output `block`; on `main` only, publish the demo dashboard to Pages.
- [ ] Give each job only the permissions it needs. Pin every Action to a commit.
- [ ] Commit: `Add demo and end-to-end checks`

### Task 9: README and clean-up

**Files:** Rewrite `README.md`; create `tests/test_readme.py`; delete the files listed under Files

- [ ] Write a failing test that reads the README's rule table and compares its threshold and deadlines with `settings.parse(None)`.
- [ ] Rewrite the README: screenshot, live link, setup lines, rule table, settings, the warning that history is public on public repositories, optional Pages job, limits.
- [ ] Delete the old files. Search for leftover mentions of Jira, Snyk, SonarQube, Jenkins, ArgoCD, Checkov, TFLint and Terraform.
- [ ] Run `opa test policies/ -v` and `python -m pytest tests/ -v`; expect all to pass.
- [ ] Commit: `Rewrite README and remove unused parts`

### Task 10: Release, with Mark's yes at each step

- [ ] Push `rebuild` and open a pull request; confirm the Action passes and blocks as expected on GitHub.
- [ ] Mark turns on GitHub Pages and approves the merge.
- [ ] After the merge, check the live dashboard, tag `v2`, and update the repository description, both README maps and `income.md`.
