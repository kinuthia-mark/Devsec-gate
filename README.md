# Devsec-gate

[![Security gate](https://github.com/kinuthia-mark/Devsec-gate/actions/workflows/security-gate.yml/badge.svg)](https://github.com/kinuthia-mark/Devsec-gate/actions/workflows/security-gate.yml)

A GitHub Action that scans a container image and blocks the build only for flaws that attackers are likely to use. Everything else is recorded, so a long scan report doesn't stop your work.

Each run comes with a dashboard that says what to fix, which version fixes it and why it matters.

[![The dashboard: blocked until 5 packages are upgraded, with 32 other findings let through](docs/dashboard.png)](https://kinuthia-mark.github.io/Devsec-gate/)

[See the live demo](https://kinuthia-mark.github.io/Devsec-gate/). It scans the [`demo`](demo) folder, a small app with old packages. **The demo is deliberately vulnerable. Never deploy it.** In the scan pictured, 5 of 37 findings block the build.

## Set it up

```yaml
name: Security
on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: write # only needed for save-history

jobs:
  gate:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@v7
      - run: docker build --tag my-app .
      - uses: kinuthia-mark/Devsec-gate@v2
        with:
          image: my-app
          save-history: true
```

The dashboard is attached to the run as a file. A short version appears on the run page.

> **`save-history` writes to a branch called `devsec-gate-data`. If your repository is public, that branch is public too, and it lists the flaws found in your image.** Leave it off if that's a problem.

| Input | Default | Meaning |
|---|---|---|
| `image` | | The image to scan |
| `report` | | A Trivy JSON report you already have. Give this or `image`, not both |
| `config` | `.devsec-gate.json` | Settings file. It may be missing |
| `save-history` | `false` | Remember when each flaw was first seen. Set it to the same value on pull requests and on your default branch |

| Output | Meaning |
|---|---|
| `decision` | `pass` or `block`. Empty if the gate couldn't decide |
| `blocking-count` | How many findings must be fixed |
| `dashboard` | Path to the HTML file |

## What blocks a build

| Reason | Rule |
|---|---|
| Known to be exploited | It is on [CISA's list](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) of flaws used in real attacks, at any severity |
| Likely to be attacked | CRITICAL or HIGH, with an EPSS of 0.10 or more. [EPSS](https://www.first.org/epss/) estimates the chance of an attack in the next 30 days |
| Left too long | CRITICAL, a fix exists, and its deadline has been reached |

Deadlines count from the day your repository first saw the flaw. Only a CRITICAL blocks when its deadline is reached. Other severities are marked overdue.

| Severity | Deadline |
|---|---|
| CRITICAL | 3 days |
| HIGH | 7 days |
| MEDIUM | 14 days |
| LOW | 30 days |

When something is missing, the gate gets stricter:

- **No saved history:** a CRITICAL with a fix blocks at once, because nothing shows it is still within its deadline.
- **Exploit data can't be downloaded:** every CRITICAL blocks, and so does every HIGH with a CVSS score of 7.0 or more. The dashboard says so.
- **The report, settings, or policy check fails:** the build fails with a message.

## Settings and exceptions

Add `.devsec-gate.json` to change the limits or to accept a flaw for a while:

```json
{
  "epss_threshold": 0.05,
  "deadline_days": {"CRITICAL": 0},
  "exceptions": [
    {
      "id": "CVE-2021-44906",
      "package": "minimist",
      "reason": "Only used by the build script",
      "expires": "2027-03-31"
    }
  ]
}
```

An exception needs all four fields and works through its last day. Misspelled settings are an error. On a pull request, settings come from the base branch, so an exception only counts once it is merged.

## Publish the dashboard

The Action never publishes anything. To put the dashboard on GitHub Pages, turn Pages on for the repository and give the gate step `id: gate`. Then add these steps after it, and the second job:

```yaml
      - if: always() && github.event_name == 'push' && steps.gate.outputs.dashboard != ''
        env:
          DASHBOARD: ${{ steps.gate.outputs.dashboard }}
        run: mkdir site && cp "$DASHBOARD" site/index.html
      - if: always() && github.event_name == 'push' && steps.gate.outputs.dashboard != ''
        uses: actions/upload-pages-artifact@v5
        with:
          path: site

  publish:
    needs: gate
    if: always() && github.event_name == 'push'
    runs-on: ubuntu-24.04
    permissions:
      pages: write
      id-token: write
    environment: github-pages
    steps:
      - uses: actions/deploy-pages@v5
```

A published dashboard shows your unfixed flaws to anyone who can open the page.

## Limits

- Linux runners with Python 3.11 or newer, such as `ubuntu-24.04`.
- History covers one image per repository. Two images saving to the same history would reset each other's dates.
- `.trivyignore` and `trivy.yaml` files are not used, because a pull request could edit them. Use exceptions.
- Pull requests need `actions/checkout` first, with its default login kept if the repository is private.
- A push to a branch uses that branch's own settings. Run the gate on pull requests to check changes before they merge.
- A pull request can edit the workflow that runs the gate, so require a review for changes in `.github/workflows`. If people switch a pull request to another base branch, add `edited` to its trigger types so the gate runs again.
- A flaw that nobody has rated yet counts as LOW.
- A flaw that disappears and comes back starts a new deadline.

## How it works

`action.yml` downloads fixed versions of [Trivy](https://trivy.dev) and [OPA](https://www.openpolicyagent.org) and checks them against stored SHA-256 sums. The Python package `devsec_gate` turns the scan into findings and adds the exploit data and history. The rules are in [`policies/gate.rego`](policies/gate.rego), the only place that decides what blocks. No Python packages are installed.

To run the tests, install OPA and pytest:

```sh
opa test policies/ -v
python -m pytest tests/ -v
```

## License

MIT. See [LICENSE](LICENSE). Built by [Mark Kinuthia](https://github.com/kinuthia-mark).
