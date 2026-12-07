"""vuln-triage: rank scanner findings by real-world exploitation, not just CVSS."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .enrich import fetch_epss, load_kev
from .parsers import dedupe, parse_file
from .report import to_csv, to_json, to_markdown
from .scoring import build_queue, summary

COLORS = {1: "\033[1;31m", 2: "\033[33m", 3: "\033[36m", 4: "\033[2m"}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="vuln-triage", description=__doc__)
    ap.add_argument("files", nargs="+", help="Nessus CSV, Qualys CSV or generic CSV exports")
    ap.add_argument("--offline", action="store_true", help="skip network lookups (uses bundled KEV, no EPSS)")
    ap.add_argument("--kev-file", help="path to a KEV JSON file (full CISA feed or the bundled slim file)")
    ap.add_argument("--no-epss", action="store_true", help="do not query FIRST EPSS")
    ap.add_argument("--md", metavar="PATH", help="write a Markdown report")
    ap.add_argument("--csv", metavar="PATH", help="write a prioritized CSV")
    ap.add_argument("--json", metavar="PATH", help="write JSON")
    ap.add_argument("--top", type=int, default=15, help="rows to print (default 15)")
    ap.add_argument("--fail-on", choices=["P1", "P2", "P3"], help="exit 2 if any item is at or above this band (for CI)")
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    a = ap.parse_args(argv)

    findings, formats = [], []
    for f in a.files:
        rows, fmt = parse_file(f)
        findings += rows
        formats.append(f"{Path(f).name} ({fmt}, {len(rows)} rows)")
    findings = dedupe(findings)

    kev = load_kev(a.kev_file, offline=a.offline)
    cves = [f.cve for f in findings if f.cve]
    epss = {} if (a.offline or a.no_epss) else fetch_epss(cves)
    kev_note = f"KEV catalog {kev.version} ({'live' if kev.source == 'live' else 'local copy'})" if kev else "KEV unavailable"
    epss_note = f"EPSS for {len(epss)}/{len(set(cves))} CVEs" if epss else "EPSS not used"

    items = build_queue(findings, kev, epss)
    s = summary(items)

    tty = sys.stdout.isatty()
    print(f"Read {', '.join(formats)}")
    print(f"{s['unique_vulns']} unique vulns · {s['hosts']} hosts · {s['kev']} in KEV · {kev_note} · {epss_note}\n")
    print(f"{'PRI':<4} {'VULN':<17} {'CVSS':>4} {'EPSS':>5} {'KEV':<3} {'HOSTS':>5}  TITLE")
    for it in items[: a.top]:
        c0, c1 = (COLORS[it.priority], "\033[0m") if tty else ("", "")
        epss_s = f"{it.epss:.2f}" if it.epss is not None else "  -"
        cvss_s = f"{it.cvss:.1f}" if it.cvss is not None else "  -"
        print(f"{c0}P{it.priority:<3} {it.vuln_id:<17} {cvss_s:>4} {epss_s:>5} {'yes' if it.kev else '':<3} "
              f"{len(it.hosts):>5}  {(it.title or '')[:60]}{c1}")
    if len(items) > a.top:
        print(f"... {len(items) - a.top} more (use --md/--csv for the full list)")
    print("\n" + " · ".join(f"{k}: {v}" for k, v in s["by_band"].items()))

    if a.md:
        Path(a.md).write_text(to_markdown(items, ", ".join(a.files), kev_note, epss_note))
    if a.csv:
        Path(a.csv).write_text(to_csv(items))
    if a.json:
        Path(a.json).write_text(to_json(items))
    if a.fail_on and any(it.priority <= int(a.fail_on[1]) for it in items):
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
