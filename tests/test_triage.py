from pathlib import Path

import pytest

from vulntriage.enrich import kev_from_obj, load_kev
from vulntriage.parsers import dedupe, detect_format, parse_file, parse_text
from vulntriage.report import to_csv, to_json, to_markdown
from vulntriage.scoring import band_for, build_queue, cvss_rating
from vulntriage.cli import main

ROOT = Path(__file__).resolve().parent.parent
NESSUS = ROOT / "samples" / "nessus_sample.csv"
QUALYS = ROOT / "samples" / "qualys_sample.csv"

KEV = kev_from_obj({"catalogVersion": "test", "dateReleased": "2026-01-01", "vulns": {
    "CVE-2021-44228": ["2021-12-10", "2021-12-24", True, "Apache Log4j2 RCE"],
    "CVE-2017-0144": ["2022-02-10", "2022-08-10", True, "Microsoft SMBv1 RCE"],
}}, "test")


def test_detects_formats():
    assert detect_format(["Plugin ID", "CVE", "Host", "Risk"]) == "nessus"
    assert detect_format(["IP", "DNS", "QID", "Title"]) == "qualys"
    assert detect_format(["hostname", "cve", "cvss"]) == "generic"
    with pytest.raises(ValueError):
        detect_format(["foo", "bar"])


def test_nessus_skips_informational_and_dedupes_ports():
    rows, fmt = parse_file(str(NESSUS))
    assert fmt == "nessus"
    assert not any(r.vuln_id == "NESSUS-19506" for r in rows)      # "None" risk rows dropped
    merged = {f.key: f for f in dedupe(rows)}
    sweet = merged[("10.20.2.5", "CVE-2016-2183")]
    assert sweet.ports == {"443/tcp", "8443/tcp"}                     # duplicate row merged
    assert ("10.20.1.10", "NESSUS-57582") in merged                   # no-CVE finding keeps plugin id


def test_qualys_preamble_and_info_gathered():
    rows, fmt = parse_file(str(QUALYS))
    assert fmt == "qualys"
    assert all(not r.vuln_id.startswith("QID-45038") for r in rows)  # "Ig" rows dropped
    assert {r.host for r in rows} == {"10.30.0.15", "10.30.0.16", "10.30.0.30"}
    assert any(r.cve == "CVE-2019-0708" and r.cvss == 9.8 and r.scanner_severity == "Critical" for r in rows)


def test_generic_csv_with_multiple_cves_in_one_cell():
    rows, fmt = parse_text("host,cve,cvss,title\nweb1,\"CVE-2023-1111, CVE-2023-2222\",8.1,Thing\n")
    assert fmt == "generic"
    assert [r.cve for r in rows] == ["CVE-2023-1111", "CVE-2023-2222"]


def test_bands():
    kev = KEV.get("CVE-2021-44228")
    assert band_for(5.0, kev, None)[0] == 1          # KEV beats a low CVSS
    assert band_for(5.0, None, 0.4)[0] == 2          # high EPSS
    assert band_for(9.8, None, 0.001)[0] == 2        # critical CVSS
    assert band_for(7.5, None, None)[0] == 3
    assert band_for(5.3, None, 0.02)[0] == 3
    assert band_for(5.3, None, None)[0] == 4
    assert cvss_rating(None) == "Unscored" and cvss_rating(9.0) == "Critical"


def test_queue_order_and_grouping():
    rows, _ = parse_file(str(NESSUS))
    items = build_queue(dedupe(rows), KEV, {"CVE-2023-38545": (0.35, 0.97)})
    ids = [i.vuln_id for i in items]
    assert ids[0] == "CVE-2021-44228"                 # KEV + ransomware, earliest due date
    log4j = items[0]
    assert sorted(log4j.hosts) == ["10.20.1.10", "10.20.1.11"]
    curl = next(i for i in items if i.vuln_id == "CVE-2023-38545")
    assert curl.priority == 2 and curl.epss == 0.35
    assert items[-1].priority == 4


def test_reports_render():
    rows, _ = parse_file(str(NESSUS))
    items = build_queue(dedupe(rows), KEV, {})
    md = to_markdown(items, "sample.csv")
    assert "# Vulnerability triage report" in md and "## P1 · Fix now" in md
    assert to_csv(items).splitlines()[0].startswith("priority,band,vuln_id")
    assert '"summary"' in to_json(items)


def test_bundled_kev_loads_offline():
    kev = load_kev(offline=True)
    assert kev is not None and len(kev.entries) > 1000
    assert kev.get("CVE-2021-44228") is not None


def test_cli_end_to_end(tmp_path, capsys):
    md, csvp = tmp_path / "r.md", tmp_path / "r.csv"
    code = main([str(NESSUS), str(QUALYS), "--offline", "--md", str(md), "--csv", str(csvp), "--fail-on", "P1"])
    out = capsys.readouterr().out
    assert code == 2                                  # KEV items present -> CI gate trips
    assert "in KEV" in out and md.exists() and csvp.read_text().count("\n") > 10
