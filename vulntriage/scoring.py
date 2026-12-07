"""Turn findings plus threat context into a ranked, explainable remediation queue.

Priority bands (first rule that matches wins):
  P1  Fix now          the CVE is in CISA KEV (exploited in the wild)
  P2  Fix this sprint  EPSS >= 0.10, or CVSS >= 9.0
  P3  Plan             CVSS >= 7.0, or EPSS >= 0.01
  P4  Routine          everything else
Inside a band, items sort by ransomware use, KEV due date, EPSS, CVSS, then number of hosts.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .enrich import Kev, KevEntry
from .parsers import Finding

BANDS = {1: "Fix now", 2: "Fix this sprint", 3: "Plan", 4: "Routine"}
EPSS_HIGH, EPSS_LOW = 0.10, 0.01


def cvss_rating(score: float | None) -> str:
    if score is None:
        return "Unscored"
    if score >= 9:
        return "Critical"
    if score >= 7:
        return "High"
    if score >= 4:
        return "Medium"
    if score > 0:
        return "Low"
    return "None"


@dataclass
class Item:
    vuln_id: str
    title: str
    cve: str | None
    cvss: float | None
    hosts: list[str]
    ports: list[str]
    solution: str
    kev: KevEntry | None = None
    epss: float | None = None
    epss_pct: float | None = None
    priority: int = 4
    reasons: list[str] = field(default_factory=list)

    @property
    def band(self) -> str:
        return BANDS[self.priority]


def band_for(cvss: float | None, kev: KevEntry | None, epss: float | None) -> tuple[int, list[str]]:
    reasons: list[str] = []
    if kev:
        reasons.append(f"In CISA KEV since {kev.date_added} (federal due date {kev.due_date})")
        if kev.ransomware:
            reasons.append("Known to be used in ransomware campaigns")
    if epss is not None:
        reasons.append(f"EPSS {epss:.2f}: about {epss * 100:.0f}% chance of exploitation in the next 30 days")
    if cvss is not None:
        reasons.append(f"CVSS {cvss:.1f} ({cvss_rating(cvss)})")
    if kev:
        return 1, reasons
    if (epss is not None and epss >= EPSS_HIGH) or (cvss is not None and cvss >= 9.0):
        return 2, reasons
    if (cvss is not None and cvss >= 7.0) or (epss is not None and epss >= EPSS_LOW):
        return 3, reasons
    return 4, reasons


def build_queue(findings: list[Finding], kev: Kev | None, epss: dict[str, tuple[float, float]]) -> list[Item]:
    grouped: dict[str, Item] = {}
    for f in findings:
        it = grouped.get(f.vuln_id)
        if it is None:
            it = grouped[f.vuln_id] = Item(f.vuln_id, f.title, f.cve, f.cvss, [], [], f.solution)
        if f.host not in it.hosts:
            it.hosts.append(f.host)
        for p in sorted(f.ports):
            if p not in it.ports:
                it.ports.append(p)
        if f.cvss is not None and (it.cvss is None or f.cvss > it.cvss):
            it.cvss = f.cvss
        if not it.solution:
            it.solution = f.solution
    for it in grouped.values():
        it.kev = kev.get(it.cve) if kev else None
        if it.cve and it.cve in epss:
            it.epss, it.epss_pct = epss[it.cve]
        it.priority, it.reasons = band_for(it.cvss, it.kev, it.epss)
        if it.kev and not it.title:
            it.title = it.kev.name
    return sorted(grouped.values(), key=sort_key)


def sort_key(it: Item):
    return (
        it.priority,
        0 if (it.kev and it.kev.ransomware) else 1,
        it.kev.due_date if it.kev else "9999",
        -(it.epss or 0),
        -(it.cvss or 0),
        -len(it.hosts),
        it.vuln_id,
    )


def summary(items: list[Item]) -> dict:
    hosts = {h for it in items for h in it.hosts}
    return {
        "unique_vulns": len(items),
        "hosts": len(hosts),
        "host_findings": sum(len(it.hosts) for it in items),
        "kev": sum(1 for it in items if it.kev),
        "by_band": {BANDS[b]: sum(1 for it in items if it.priority == b) for b in BANDS},
    }
