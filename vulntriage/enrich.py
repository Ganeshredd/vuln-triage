"""Threat context: CISA Known Exploited Vulnerabilities (KEV) and FIRST EPSS scores."""
from __future__ import annotations

import json
import urllib.request
from dataclasses import dataclass
from pathlib import Path

KEV_URL = "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss?cve={}"
UA = {"User-Agent": "vuln-triage (+https://github.com/Ganeshredd/vuln-triage)"}


@dataclass
class KevEntry:
    date_added: str
    due_date: str
    ransomware: bool
    name: str


@dataclass
class Kev:
    version: str
    released: str
    entries: dict[str, KevEntry]
    source: str

    def get(self, cve: str | None) -> KevEntry | None:
        return self.entries.get(cve) if cve else None


def slim_kev(full: dict) -> dict:
    """Compact form of the KEV catalog that we bundle in the repo as an offline fallback."""
    return {
        "catalogVersion": full.get("catalogVersion", ""),
        "dateReleased": full.get("dateReleased", ""),
        "vulns": {
            v["cveID"]: [v.get("dateAdded", ""), v.get("dueDate", ""),
                         v.get("knownRansomwareCampaignUse", "") == "Known", v.get("vulnerabilityName", "")]
            for v in full.get("vulnerabilities", [])
        },
    }


def kev_from_obj(obj: dict, source: str) -> Kev:
    if "vulnerabilities" in obj:
        obj = slim_kev(obj)
    entries = {c: KevEntry(a, d, bool(r), n) for c, (a, d, r, n) in obj.get("vulns", {}).items()}
    return Kev(obj.get("catalogVersion", ""), obj.get("dateReleased", ""), entries, source)


def load_kev(path: str | None = None, offline: bool = False, timeout: float = 20) -> Kev | None:
    """Live catalog first (unless offline), then a local file. Returns None if neither works."""
    if not offline:
        try:
            req = urllib.request.Request(KEV_URL, headers=UA)
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return kev_from_obj(json.load(r), "live")
        except Exception:
            pass
    for p in [path, Path(__file__).resolve().parent.parent / "data" / "kev.json"]:
        if p and Path(p).exists():
            return kev_from_obj(json.loads(Path(p).read_text()), str(p))
    return None


def fetch_epss(cves: list[str], timeout: float = 20, batch: int = 80) -> dict[str, tuple[float, float]]:
    """Return {cve: (epss probability, percentile)}. Missing CVEs or network errors yield an empty result."""
    out: dict[str, tuple[float, float]] = {}
    uniq = sorted({c for c in cves if c})
    for i in range(0, len(uniq), batch):
        chunk = uniq[i:i + batch]
        try:
            req = urllib.request.Request(EPSS_URL.format(",".join(chunk)), headers=UA)
            with urllib.request.urlopen(req, timeout=timeout) as r:
                data = json.load(r)
        except Exception:
            continue
        for row in data.get("data", []):
            try:
                out[row["cve"].upper()] = (float(row["epss"]), float(row["percentile"]))
            except (KeyError, ValueError):
                continue
    return out


def refresh_bundle(dest: str) -> int:
    """Used by the scheduled GitHub Action to refresh data/kev.json."""
    req = urllib.request.Request(KEV_URL, headers=UA)
    with urllib.request.urlopen(req, timeout=60) as r:
        slim = slim_kev(json.load(r))
    Path(dest).write_text(json.dumps(slim, separators=(",", ":")))
    return len(slim["vulns"])


if __name__ == "__main__":
    import sys
    print(refresh_bundle(sys.argv[1] if len(sys.argv) > 1 else "data/kev.json"), "KEV entries written")
