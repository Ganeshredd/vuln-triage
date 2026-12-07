"""Write the ranked queue as Markdown (for tickets/email), CSV (for trackers) or JSON."""
from __future__ import annotations

import csv
import io
import json
from datetime import date

from .scoring import Item, summary


def _hosts(it: Item, limit: int = 6) -> str:
    extra = len(it.hosts) - limit
    return ", ".join(it.hosts[:limit]) + (f" +{extra} more" if extra > 0 else "")


def to_markdown(items: list[Item], source: str = "", kev_note: str = "", epss_note: str = "") -> str:
    s = summary(items)
    lines = [
        "# Vulnerability triage report",
        "",
        f"Generated {date.today().isoformat()}" + (f" from `{source}`" if source else ""),
        "",
        f"**{s['unique_vulns']}** unique vulnerabilities across **{s['hosts']}** hosts "
        f"({s['host_findings']} host findings). **{s['kev']}** are known to be exploited (CISA KEV).",
        "",
        "| Priority | Count |",
        "|---|---|",
        *[f"| {k} | {v} |" for k, v in s["by_band"].items()],
        "",
    ]
    if kev_note or epss_note:
        lines += [f"_Threat context: {'; '.join(x for x in (kev_note, epss_note) if x)}._", ""]
    current = None
    for it in items:
        if it.band != current:
            current = it.band
            lines += [f"## P{it.priority} · {it.band}", ""]
        lines += [
            f"### {it.vuln_id}: {it.title or 'Untitled finding'}",
            "",
            f"- **Hosts ({len(it.hosts)}):** {_hosts(it)}",
        ]
        if it.ports:
            lines.append(f"- **Ports:** {', '.join(it.ports[:8])}")
        lines += [f"- **Why:** {'; '.join(it.reasons) or 'No CVSS, EPSS or KEV data'}"]
        if it.solution:
            lines.append(f"- **Fix:** {it.solution.strip()[:400]}")
        lines.append("")
    return "\n".join(lines)


def to_csv(items: list[Item]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["priority", "band", "vuln_id", "title", "cvss", "epss", "epss_percentile", "in_kev",
                "kev_due_date", "ransomware", "host_count", "hosts", "ports", "solution"])
    for it in items:
        w.writerow([f"P{it.priority}", it.band, it.vuln_id, it.title, it.cvss if it.cvss is not None else "",
                    f"{it.epss:.4f}" if it.epss is not None else "",
                    f"{it.epss_pct:.4f}" if it.epss_pct is not None else "",
                    "yes" if it.kev else "no", it.kev.due_date if it.kev else "",
                    "yes" if (it.kev and it.kev.ransomware) else "no",
                    len(it.hosts), " ".join(it.hosts), " ".join(it.ports), it.solution.strip()])
    return buf.getvalue()


def to_json(items: list[Item]) -> str:
    return json.dumps({
        "summary": summary(items),
        "items": [{
            "priority": it.priority, "band": it.band, "vuln_id": it.vuln_id, "title": it.title, "cve": it.cve,
            "cvss": it.cvss, "epss": it.epss, "epss_percentile": it.epss_pct,
            "kev": ({"date_added": it.kev.date_added, "due_date": it.kev.due_date,
                     "ransomware": it.kev.ransomware} if it.kev else None),
            "hosts": it.hosts, "ports": it.ports, "reasons": it.reasons, "solution": it.solution,
        } for it in items],
    }, indent=2)
