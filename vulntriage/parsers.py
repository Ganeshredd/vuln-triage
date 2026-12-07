"""Read scanner exports (Nessus CSV, Qualys CSV, or a generic CSV) into one Finding model."""
from __future__ import annotations

import csv
import io
import re
from dataclasses import dataclass, field

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)
SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0, "none": 0}


@dataclass
class Finding:
    host: str
    vuln_id: str                 # CVE when the scanner gives one, otherwise SCANNER-<plugin/QID>
    title: str = ""
    cve: str | None = None
    cvss: float | None = None
    ports: set[str] = field(default_factory=set)
    solution: str = ""
    scanner_severity: str = ""
    source: str = ""

    @property
    def key(self) -> tuple[str, str]:
        return (self.host, self.vuln_id)


def _f(value: str | None) -> float | None:
    try:
        v = float(str(value).strip())
    except (TypeError, ValueError):
        return None
    return v if 0 <= v <= 10 else None


def _first(row: dict, *names: str) -> str:
    """Return the first non-empty column among several possible header names (case-insensitive)."""
    lower = {k.strip().lower(): v for k, v in row.items() if k}
    for n in names:
        v = lower.get(n.lower())
        if v not in (None, ""):
            return str(v).strip()
    return ""


def _cves(text: str) -> list[str]:
    seen: list[str] = []
    for c in CVE_RE.findall(text or ""):
        c = c.upper()
        if c not in seen:
            seen.append(c)
    return seen


def _port(port: str, proto: str) -> str:
    port = (port or "").strip()
    if not port or port == "0":
        return ""
    return f"{port}/{proto.strip().lower()}" if proto else port


def detect_format(header: list[str]) -> str:
    h = {c.strip().lower() for c in header}
    if "plugin id" in h and "host" in h:
        return "nessus"
    if "qid" in h and ("ip" in h or "dns" in h):
        return "qualys"
    if h & {"host", "ip", "asset", "hostname"} and h & {"cve", "cve id", "cve_id", "title", "name"}:
        return "generic"
    raise ValueError("Unrecognised CSV: expected a Nessus, Qualys or generic export (host + cve/title columns).")


def _locate_header(lines: list[str]) -> int:
    """Qualys reports put a preamble above the real header row; find it."""
    for i, line in enumerate(lines[:80]):
        cells = [c.strip().strip('"').lower() for c in next(csv.reader([line]), [])]
        if ("qid" in cells and "ip" in cells) or ("plugin id" in cells) or ({"host", "ip", "asset"} & set(cells)):
            return i
    return 0


def parse_text(text: str) -> tuple[list[Finding], str]:
    text = text.lstrip("﻿")
    lines = text.splitlines()
    start = _locate_header(lines)
    reader = csv.DictReader(io.StringIO("\n".join(lines[start:])))
    fmt = detect_format(reader.fieldnames or [])
    out: list[Finding] = []
    for row in reader:
        out.extend(_row(fmt, row))
    return out, fmt


def parse_file(path: str) -> tuple[list[Finding], str]:
    with open(path, encoding="utf-8-sig", errors="replace") as fh:
        return parse_text(fh.read())


def _row(fmt: str, row: dict) -> list[Finding]:
    if fmt == "nessus":
        risk = _first(row, "Risk", "Severity").lower()
        if risk in ("", "none", "info", "informational"):
            return []
        host = _first(row, "Host", "IP Address", "DNS Name")
        cves = _cves(_first(row, "CVE"))
        cvss = _f(_first(row, "CVSS v3.0 Base Score", "CVSS v3.1 Base Score", "CVSS", "CVSS v2.0 Base Score"))
        base = dict(host=host, title=_first(row, "Name", "Plugin Name"), cvss=cvss,
                    solution=_first(row, "Solution"), scanner_severity=risk.title(), source="nessus")
        port = _port(_first(row, "Port"), _first(row, "Protocol"))
        pid = _first(row, "Plugin ID")
        if not cves:
            return [Finding(vuln_id=f"NESSUS-{pid}", ports={port} - {""}, **base)]
        return [Finding(vuln_id=c, cve=c, ports={port} - {""}, **base) for c in cves]

    if fmt == "qualys":
        if _first(row, "Type").lower() in ("ig", "information gathered"):
            return []
        host = _first(row, "IP", "DNS", "NetBIOS")
        sev = _first(row, "Severity")
        cves = _cves(_first(row, "CVE ID", "CVE"))
        cvss = _f(_first(row, "CVSS3.1 Base", "CVSS3 Base", "CVSS3.1", "CVSS Base", "CVSS"))
        sev_name = {"5": "Critical", "4": "High", "3": "Medium", "2": "Low", "1": "Low"}.get(sev, sev)
        base = dict(host=host, title=_first(row, "Title"), cvss=cvss, solution=_first(row, "Solution"),
                    scanner_severity=sev_name, source="qualys")
        port = _port(_first(row, "Port"), _first(row, "Protocol"))
        if not cves:
            return [Finding(vuln_id=f"QID-{_first(row, 'QID')}", ports={port} - {""}, **base)]
        return [Finding(vuln_id=c, cve=c, ports={port} - {""}, **base) for c in cves]

    host = _first(row, "host", "ip", "asset", "hostname")
    cves = _cves(_first(row, "cve", "cve id", "cve_id", "cves"))
    base = dict(host=host, title=_first(row, "title", "name", "vulnerability"),
                cvss=_f(_first(row, "cvss", "cvss_score", "cvss3", "score")),
                solution=_first(row, "solution", "fix", "remediation"),
                scanner_severity=_first(row, "severity", "risk").title(), source="generic")
    port = _port(_first(row, "port"), _first(row, "protocol", "proto"))
    if not cves:
        ident = _first(row, "id", "plugin", "plugin id", "qid") or base["title"]
        if not ident:
            return []
        return [Finding(vuln_id=f"ID-{ident}", ports={port} - {""}, **base)]
    return [Finding(vuln_id=c, cve=c, ports={port} - {""}, **base) for c in cves]


def dedupe(findings: list[Finding]) -> list[Finding]:
    """Merge rows for the same host + vulnerability (scanners repeat them per port/plugin)."""
    merged: dict[tuple[str, str], Finding] = {}
    for f in findings:
        if not f.host:
            continue
        cur = merged.get(f.key)
        if cur is None:
            merged[f.key] = Finding(**{**f.__dict__, "ports": set(f.ports)})
            continue
        cur.ports |= f.ports
        if f.cvss is not None and (cur.cvss is None or f.cvss > cur.cvss):
            cur.cvss = f.cvss
        if SEVERITY_ORDER.get(f.scanner_severity.lower(), 0) > SEVERITY_ORDER.get(cur.scanner_severity.lower(), 0):
            cur.scanner_severity = f.scanner_severity
        if not cur.solution and f.solution:
            cur.solution = f.solution
    return list(merged.values())
