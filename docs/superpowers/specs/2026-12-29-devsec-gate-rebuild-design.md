# Devsec-gate rebuild: design

Status: proposed, waiting for Mark's approval.

## Intent

Mark asked for a full rebuild as a reusable GitHub Action, with a dashboard to see the results. It is a portfolio piece for winning security and automation work (Claude's reading, for Mark to correct): a client should understand it in a minute and be able to try it in their own repository.

It also has to do what it says. Today the README says only exploitable, overdue findings block a build, but every CRITICAL blocks, so does every HIGH with CVSS 7.0 or above, and the overdue check never blocks.

## Goals

- Any GitHub repository can add the gate with a few lines.
- What blocks a build matches the README exactly, and tests prove it.
- Every block says what to fix and which version fixes it.
- A dashboard shows the current state, the trend and every exception.

## Non-goals

- Scanners other than Trivy
- One dashboard covering several repositories
- Accounts, a server or a database
- Jira, Slack or email
- GitLab or Jenkins

## Anti-goals

- Passing a build because exploit data could not be downloaded
- Publishing someone's unfixed flaws without them choosing to
- Claims about tools that aren't connected, or invented results in the demo

## Approaches

Mark chose an Action with a dashboard over an Action alone. How to build the dashboard is Claude's call:

1. **One self-contained HTML file made by the Action (chosen).** No server, login or cost. It can be downloaded from the run or published with GitHub Pages. Trade-off: it updates when a scan runs, not live.
2. **Hosted web app with a database.** Could cover many repositories, but needs hosting, accounts and storage of clients' security data.
3. **GitHub's own Security tab.** Nothing to build, but it can't show why the gate decided something, and private repositories need a paid GitHub plan.

The engine keeps OPA and the Trivy converter, because they work and are tested. The rules, scripts and workflow around them are replaced.

## Using it

```yaml
- uses: actions/checkout@<commit>
- uses: kinuthia-mark/Devsec-gate@v2
  with:
    image: my-app:latest      # or  report: trivy.json
```

| Input | Default | Meaning |
|---|---|---|
| `image` or `report` | none; exactly one is required | Image for the Action to scan, or an existing Trivy JSON report |
| `config` | `.devsec-gate.json` | Settings file; optional |
| `save-history` | `false` | Remember first-seen dates and past runs. Needs `contents: write` |

Outputs: `decision` (`pass` or `block`), `blocking-count` and `dashboard` (path to the HTML file).

## What blocks a build

Checked in this order for each finding:

1. **Known exploited** (in CISA's KEV list): blocks, at any severity.
2. **Likely to be exploited** (EPSS of 0.10 or more) and CRITICAL or HIGH: blocks.
3. **CRITICAL, a fix exists, and open past its deadline:** blocks.
4. Anything else is recorded and does not block.

Every decision carries its reason. EPSS is FIRST's estimate of the chance that a flaw is attacked in the next 30 days.

**Deadlines:** CRITICAL 3 days, HIGH 7, MEDIUM 14, LOW 30. They run from the day this repository first saw the finding. Only overdue CRITICALs block; the others are shown as overdue.

**Without saved history**, first-seen dates are unknown. A CRITICAL with a fix then blocks immediately, because the gate can't show that it is within its deadline.

**Missing exploit data:** if KEV or EPSS can't be downloaded or read, the run uses the strict rule: every CRITICAL, and every HIGH with CVSS 7.0 or above, blocks. The report says so. A finding with no EPSS score, such as one with only a GHSA number, is judged by rules 1 and 3 and marked "no score".

**Failing closed:** a missing or invalid report, broken settings or an OPA error fails the build with a clear message.

## Settings and exceptions

```json
{
  "epss_threshold": 0.10,
  "deadline_days": {"CRITICAL": 3, "HIGH": 7, "MEDIUM": 14, "LOW": 30},
  "exceptions": [
    {
      "id": "CVE-2024-0001",
      "package": "example-lib",
      "reason": "Only used by the build tools",
      "expires": "2027-03-31"
    }
  ]
}
```

- All four exception fields are required. Unknown settings are an error, so a typo can't silently weaken the gate.
- An expired exception stops working and is shown as expired.
- An exception can cover a known-exploited flaw, but only by naming it here. It is shown at the top of the dashboard until it expires.
- Matching on words in a description, such as "dev dependency only", is removed.
- On a pull request, settings are read from the base branch, so a change can't excuse itself.

## History

- Kept as `history.json` on a separate `devsec-gate-data` branch: first-seen date per finding (ID and package) and totals for the last 90 runs.
- Written only by runs on the default branch. Pull requests read it and never write it.
- A finding that disappears is dropped. If it returns, its clock restarts.
- If two runs save at once, the second fetches and retries.
- If history can't be read, the run is treated as having none. If it can't be saved, the run fails instead of losing dates quietly.
- On a public repository this branch is public. The README must say so beside `save-history`.

## Dashboard

One HTML file with no outside requests. Top to bottom:

```text
my-app                                   29 Dec 2026, 14:02
BLOCKED      2 of 41 findings must be fixed

MUST FIX
CVE-...  package 1.2.0 > 1.2.4   Known exploited       open 5 days
CVE-...  package 3.0.1 > 3.0.9   82% chance of attack  open 1 day

EXCEPTIONS   3 active, 1 expires in 6 days
TREND        blocking and total findings, last 90 runs
ALL FINDINGS filter by status and severity, search by ID or package
```

- **States:** blocked, passed, nothing found, strict rule in use, no history yet.
- **Look:** a plain inspection report: white, near-black text, thin rules and one typeface. Red means blocking and green means passed, always with a word beside the colour. No glow, gradients or hacker styling.
- **Access:** WCAG AA contrast, keyboard use, works at phone width, readable without JavaScript apart from filtering.
- **Safety:** scanner text is untrusted, so it is always escaped. Links are built only from valid CVE and GHSA numbers.

The same result, shortened, appears on the GitHub run page.

**Where it goes:** the HTML file is attached to the run as an artifact. The Action never publishes it. The README gives a separate GitHub Pages job for people who choose to publish.

## Demo

- `demo/` holds a small Node app with deliberately old packages. It is scanned for real and never deployed.
- This repository's workflow runs the Action on it, expects a block, and publishes that dashboard to GitHub Pages. The page is labelled as a deliberately vulnerable demo.
- The README leads with the dashboard screenshot, the live link and the setup lines.
- The Terraform folder, Checkov, TFLint and pre-commit files are removed: they check sample infrastructure and never feed the gate.

## Building it

- A composite Action: `action.yml`, a small Python package using only the standard library, and the Rego policies.
- Python fetches data, applies history and renders. OPA alone makes the decision.
- OPA and Trivy are fixed versions checked against stored SHA-256 sums. Actions used are pinned to full commits.
- Inputs reach the shell through environment variables, never pasted into commands.
- Linux runners only.
- `create-ticket.py` is removed. It files a new ticket for every blocked run, and sends the old text format to a Jira API version that expects a structured one.
- Order: (1) static dashboard mock-up for Mark to approve, (2) rules and tests, (3) data, history and settings, (4) dashboard, (5) Action and workflow, (6) demo, README and screenshots.

## Done means

- Policy tests cover each rule, its boundary values, the strict fallback, and exceptions that are valid, expired and mismatched.
- Python tests cover the converter, failed downloads, bad settings, history including simultaneous saves, and escaping hostile scanner text.
- A test asserts the README's rule table matches the policy defaults.
- GitHub runs the Action through its public interface on a clean image and the vulnerable demo, and gets a pass and a block.
- The dashboard is checked in a browser at phone and laptop widths.
- `v2` is tagged only after Mark approves the merge.

## Calls made by Claude, for Mark to check

- A new CRITICAL with a fix gets 3 days before it blocks, unless it is known or likely to be exploited. Stricter teams can set the deadline to 0.
- The 0.10 EPSS cut-off is a starting value, not an industry standard.
- Jira filing is removed.
- The Terraform sample and its checks are removed.
- The demo dashboard is public; anyone else's stays private unless they publish it.
- The name Devsec-gate stays.
