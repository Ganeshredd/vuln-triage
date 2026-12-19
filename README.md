<div align="center">

# vuln-triage

**Fix what attackers actually exploit first.**

Turn a Nessus, Qualys or CSV vulnerability export into a ranked, explainable remediation queue,<br>using CISA KEV, FIRST EPSS and CVSS together.

[**Live dashboard →**](https://ganeshredd.github.io/vuln-triage/) &nbsp;·&nbsp; [How it ranks](#how-it-ranks) &nbsp;·&nbsp; [CLI](#command-line) &nbsp;·&nbsp; [Formats](#supported-inputs)

![tests](https://github.com/Ganeshredd/vuln-triage/actions/workflows/ci.yml/badge.svg)
![python](https://img.shields.io/badge/python-3.10%2B-8b5cf6)
![deps](https://img.shields.io/badge/dependencies-none-10b981)
![license](https://img.shields.io/badge/license-MIT-0ea5e9)

<img src="docs/screenshot.png" alt="vuln-triage dashboard for a sample scan: 14 unique vulnerabilities, 8 known exploited, priority mix, severity heatmap, CVSS vs EPSS scatter and riskiest hosts" width="900">

</div>

## Why

A typical scan returns hundreds of "High" and "Critical" rows. Sorting by CVSS alone tells you how bad a bug *could* be, not whether anyone is exploiting it. That has two costs:

- **Exploited bugs hide in the middle of the list.** In the sample scan, Citrix Bleed (CVE-2023-4966) and HTTP/2 Rapid Reset (CVE-2023-44487) are both in CISA's Known Exploited Vulnerabilities catalog, but score only 7.5.
- **Teams spend sprints on theoretical criticals** with no known exploitation while exploited issues wait.

vuln-triage puts real-world exploitation first and shows its reasoning for every item. Engineers can see *why* something is P1, not just that it is.

## What it does

1. **Parses** Nessus CSV, Qualys CSV (including the report preamble) or any CSV with host and CVE/title columns. You can mix several files.
2. **De-duplicates.** Scanners repeat a finding per port and plugin; it merges them into one item per vulnerability, with the affected hosts and ports.
3. **Enriches** each CVE with the live [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) catalog (date added, federal due date, known ransomware use) and [FIRST EPSS](https://www.first.org/epss/) exploitation probability.
4. **Ranks** into four bands with a stable, documented sort order.
5. **Exports** a Markdown report for tickets or email, a CSV for trackers, or JSON for automation.

## How it ranks

The first rule that matches wins:

| Band | Rule | Meaning |
|---|---|---|
| **P1 · Fix now** | CVE is in CISA KEV | Exploited in the wild |
| **P2 · Fix this sprint** | EPSS ≥ 0.10, or CVSS ≥ 9.0 | Likely to be exploited, or severe |
| **P3 · Plan** | CVSS ≥ 7.0, or EPSS ≥ 0.01 | Real but less urgent |
| **P4 · Routine** | everything else | Track and batch |

Inside a band, items sort by known ransomware use, then KEV due date, EPSS, CVSS, and finally the number of affected hosts. The rules live in [`vulntriage/scoring.py`](vulntriage/scoring.py) and are mirrored line for line in [`app.js`](app.js), so the CLI and the web app always agree.

## Web app

Open the **[live dashboard](https://ganeshredd.github.io/vuln-triage/)**, then drop in your exports or click **Explore the sample scan**.

| Panel | What it shows |
|---|---|
| **KPIs** | Unique vulnerabilities (after de-duplication), affected hosts, known-exploited count, likely-exploited count (EPSS ≥ 0.10) and the fix-now total |
| **Priority mix** | How the queue splits across the four bands. Click a band to filter. |
| **Scanner severity vs. priority** | A heatmap of where the scanner's own severity and the exploit-aware priority disagree |
| **Severity vs. likelihood** | A CVSS × EPSS scatter plot with KEV items as diamonds and the decision thresholds drawn in |
| **Riskiest hosts** | Stacked bars per host. Click one to filter the queue to that asset. |
| **Remediation queue** | Searchable and filterable. Expand any row for the reasons, affected hosts, ports and fix. |
| **Hosts** | Every asset with its count per band, KEV exposure and worst CVSS |

- Your files are parsed in the browser and **never uploaded**.
- The KEV catalog is read live from CISA's official [`cisagov/kev-data`](https://github.com/cisagov/kev-data) repository, with a bundled snapshot as fallback.
- EPSS lookups send **only CVE IDs** to FIRST's public API, and you can switch them off.
- Light and dark themes are included. Exports: a Markdown report, CSV or JSON.

## Command line

No dependencies beyond the Python standard library.

```bash
git clone https://github.com/Ganeshredd/vuln-triage && cd vuln-triage
pip install -e .

vuln-triage samples/nessus_sample.csv samples/qualys_sample.csv --md report.md --csv queue.csv
```

Offline run on the sample (no EPSS); with network access, the EPSS column fills in with that day's scores:

```
Read nessus_sample.csv (nessus, 32 rows), qualys_sample.csv (qualys, 6 rows)
14 unique vulns · 13 hosts · 8 in KEV · KEV catalog 2026.12.04 (local copy) · EPSS not used

PRI  VULN              CVSS  EPSS KEV HOSTS  TITLE
P1   CVE-2021-44228    10.0     - yes     3  Apache Log4j < 2.15.0 Remote Code Execution
P1   CVE-2019-0708      9.8     - yes     2  Microsoft RDP RCE (BlueKeep) (uncredentialed check)
P1   CVE-2021-34527     8.8     - yes     3  Windows Print Spooler Remote Code Execution (PrintNightmare)
...
P2   CVE-2023-38545     9.8     -         3  curl 7.69.0 < 8.4.0 SOCKS5 Heap Buffer Overflow
...
Fix now: 8 · Fix this sprint: 1 · Plan: 2 · Routine: 3
```

| Option | Purpose |
|---|---|
| `--md / --csv / --json PATH` | Write the full queue |
| `--offline` | No network: bundled KEV snapshot, no EPSS |
| `--kev-file PATH` | Use your own KEV JSON (full CISA feed or the slim bundle) |
| `--no-epss` | Skip EPSS lookups |
| `--fail-on P1` | Exit with code 2 if anything lands in that band or higher, to gate a CI pipeline |

## Supported inputs

| Scanner | How to export | Notes |
|---|---|---|
| **Tenable Nessus** | Scan → Export → CSV | `Risk = None` (informational) rows are skipped. Findings without a CVE keep their plugin ID (`NESSUS-57582`). |
| **Qualys VM** | Report → CSV | The preamble above the header is detected automatically. `Ig` (information gathered) rows are skipped. Multiple CVEs per row are split. |
| **Anything else** | CSV with `host`/`ip`/`asset` plus `cve` and/or `title` | Optional `cvss`, `port`, `protocol`, `solution` columns |

## Project layout

```
vulntriage/   parsers.py · enrich.py (KEV + EPSS) · scoring.py · report.py · cli.py
tests/        pytest suite (parsers, bands, ordering, reports, CLI exit codes)
samples/      synthetic Nessus and Qualys exports (made-up hosts, real CVE IDs and CVSS scores)
data/kev.json bundled KEV snapshot, refreshed daily by a GitHub Action
index.html · app.js · dashboard.css   the web dashboard, served by GitHub Pages
```

## Development

```bash
pip install -e ".[test]"
pytest -q
```

CI runs the tests on Python 3.10 and 3.13. A scheduled workflow refreshes `data/kev.json` every day.

## Limitations

- EPSS and KEV describe *likelihood of exploitation*, not your environment. An internet-facing host matters more than an isolated lab box; asset criticality is a planned addition.
- Findings without a CVE (configuration issues such as weak ciphers or unsigned SMB) can only be ranked by CVSS.
- The sample data is synthetic. Do not treat it as a real organisation's scan.

## Feedback and related tools

Found an issue or have an improvement idea? Open a [GitHub issue](https://github.com/Ganeshredd/vuln-triage/issues). If this tool is useful, a star helps other practitioners discover it.

Related: [phish-header-analyzer](https://github.com/Ganeshredd/phish-header-analyzer) — offline email-header triage.

## License

MIT © Venkataganesh Reddy Annapureddy · [Portfolio](https://ganeshredd.github.io/) · [LinkedIn](https://www.linkedin.com/in/ganesh-reddy34/)
