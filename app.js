/* vuln-triage web app: same rules as the Python package (vulntriage/), running fully in the browser. */
(() => {
"use strict";
const KEV_URL = "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json";
const EPSS_URL = "https://api.first.org/data/v1/epss?cve=";
const BANDS = {1: "Fix now", 2: "Fix this sprint", 3: "Plan", 4: "Routine"};
const CVE_RE = /CVE-\d{4}-\d{4,}/gi;
const $ = s => document.querySelector(s);
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));

let KEV = null, KEV_NOTE = "loading…", items = [], filters = {band: 0, kevOnly: false, q: ""}, lastSource = "";

/* ---------- CSV ---------- */
function parseCSV(text) {
  const rows = []; let row = [], cell = "", q = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (q) {
      if (c === '"') { if (text[i + 1] === '"') { cell += '"'; i++; } else q = false; }
      else cell += c;
    } else if (c === '"') q = true;
    else if (c === ",") { row.push(cell); cell = ""; }
    else if (c === "\n" || c === "\r") {
      if (c === "\r" && text[i + 1] === "\n") i++;
      row.push(cell); rows.push(row); row = []; cell = "";
    } else cell += c;
  }
  if (cell !== "" || row.length) { row.push(cell); rows.push(row); }
  return rows;
}
const lowerSet = r => new Set(r.map(c => c.trim().toLowerCase()));
function detectFormat(h) {
  if (h.has("plugin id") && h.has("host")) return "nessus";
  if (h.has("qid") && (h.has("ip") || h.has("dns"))) return "qualys";
  if (["host","ip","asset","hostname"].some(x => h.has(x)) && ["cve","cve id","cve_id","title","name"].some(x => h.has(x))) return "generic";
  return null;
}
const num = v => { const n = parseFloat(v); return isFinite(n) && n >= 0 && n <= 10 ? n : null; };
const cvesIn = t => [...new Set((String(t || "").match(CVE_RE) || []).map(c => c.toUpperCase()))];
const portOf = (p, pr) => (!p || p.trim() === "0") ? "" : (pr ? `${p.trim()}/${pr.trim().toLowerCase()}` : p.trim());

function parseText(text) {
  const rows = parseCSV(text.replace(/^﻿/, ""));
  let start = rows.findIndex((r, i) => i < 80 && detectFormat(lowerSet(r)));
  if (start < 0) throw new Error("Unrecognised CSV. Expected a Nessus, Qualys or generic export with host and CVE/title columns.");
  const header = rows[start].map(c => c.trim().toLowerCase());
  const fmt = detectFormat(new Set(header));
  const get = (r, ...names) => { for (const n of names) { const i = header.indexOf(n.toLowerCase()); if (i >= 0 && r[i] && r[i].trim()) return r[i].trim(); } return ""; };
  const out = [];
  for (const r of rows.slice(start + 1)) {
    if (r.length < 2) continue;
    let host, cves, base, port, fallback;
    if (fmt === "nessus") {
      const risk = get(r, "Risk", "Severity").toLowerCase();
      if (!risk || ["none","info","informational"].includes(risk)) continue;
      host = get(r, "Host", "IP Address", "DNS Name"); cves = cvesIn(get(r, "CVE"));
      base = {title: get(r, "Name", "Plugin Name"), cvss: num(get(r, "CVSS v3.0 Base Score", "CVSS v3.1 Base Score", "CVSS", "CVSS v2.0 Base Score")), solution: get(r, "Solution"), sev: risk};
      port = portOf(get(r, "Port"), get(r, "Protocol")); fallback = "NESSUS-" + get(r, "Plugin ID");
    } else if (fmt === "qualys") {
      if (["ig","information gathered"].includes(get(r, "Type").toLowerCase())) continue;
      host = get(r, "IP", "DNS", "NetBIOS"); cves = cvesIn(get(r, "CVE ID", "CVE"));
      base = {title: get(r, "Title"), cvss: num(get(r, "CVSS3.1 Base", "CVSS3 Base", "CVSS3.1", "CVSS Base", "CVSS")), solution: get(r, "Solution"), sev: get(r, "Severity")};
      port = portOf(get(r, "Port"), get(r, "Protocol")); fallback = "QID-" + get(r, "QID");
    } else {
      host = get(r, "host", "ip", "asset", "hostname"); cves = cvesIn(get(r, "cve", "cve id", "cve_id", "cves"));
      base = {title: get(r, "title", "name", "vulnerability"), cvss: num(get(r, "cvss", "cvss_score", "cvss3", "score")), solution: get(r, "solution", "fix", "remediation"), sev: get(r, "severity", "risk")};
      port = portOf(get(r, "port"), get(r, "protocol", "proto"));
      const ident = get(r, "id", "plugin", "plugin id", "qid") || base.title; if (!ident && !cves.length) continue;
      fallback = "ID-" + ident;
    }
    if (!host) continue;
    const ids = cves.length ? cves : [fallback];
    for (const id of ids) out.push({host, id, cve: cves.length ? id : null, port, ...base});
  }
  return {rows: out, fmt};
}

/* ---------- threat context ---------- */
function slimKev(full) {
  const vulns = {};
  for (const v of full.vulnerabilities || []) vulns[v.cveID] = [v.dateAdded, v.dueDate, v.knownRansomwareCampaignUse === "Known", v.vulnerabilityName];
  return {catalogVersion: full.catalogVersion, dateReleased: full.dateReleased, vulns};
}
async function loadKev() {
  try {
    const r = await fetch(KEV_URL, {cache: "no-store"}); if (!r.ok) throw 0;
    KEV = slimKev(await r.json()); KEV_NOTE = `CISA KEV ${KEV.catalogVersion} (live, ${Object.keys(KEV.vulns).length.toLocaleString()} CVEs)`;
  } catch {
    try { const r = await fetch("data/kev.json"); KEV = await r.json(); KEV_NOTE = `CISA KEV ${KEV.catalogVersion} (bundled copy)`; }
    catch { KEV = {vulns: {}}; KEV_NOTE = "KEV unavailable"; }
  }
  $("#kevNote").textContent = KEV_NOTE;
}
async function fetchEpss(cves) {
  const out = {}; const uniq = [...new Set(cves)].sort();
  for (let i = 0; i < uniq.length; i += 80) {
    try {
      const r = await fetch(EPSS_URL + uniq.slice(i, i + 80).join(","));
      if (!r.ok) continue;
      for (const d of (await r.json()).data || []) out[d.cve.toUpperCase()] = [parseFloat(d.epss), parseFloat(d.percentile)];
    } catch { /* offline or blocked: ranking falls back to KEV + CVSS */ }
  }
  return out;
}

/* ---------- scoring (mirrors vulntriage/scoring.py) ---------- */
const rating = s => s == null ? "Unscored" : s >= 9 ? "Critical" : s >= 7 ? "High" : s >= 4 ? "Medium" : s > 0 ? "Low" : "None";
function band(cvss, kev, epss) {
  const why = [];
  if (kev) { why.push(`In CISA KEV since ${kev[0]} (federal due date ${kev[1]})`); if (kev[2]) why.push("Known to be used in ransomware campaigns"); }
  if (epss != null) why.push(`EPSS ${epss.toFixed(2)}: about ${Math.round(epss * 100)}% chance of exploitation in the next 30 days`);
  if (cvss != null) why.push(`CVSS ${cvss.toFixed(1)} (${rating(cvss)})`);
  let p = 4;
  if (kev) p = 1; else if ((epss != null && epss >= .10) || (cvss != null && cvss >= 9)) p = 2;
  else if ((cvss != null && cvss >= 7) || (epss != null && epss >= .01)) p = 3;
  return [p, why];
}
function buildQueue(rows, epss) {
  const g = new Map(), seen = new Set();
  for (const f of rows) {
    let it = g.get(f.id);
    if (!it) g.set(f.id, it = {id: f.id, cve: f.cve, title: f.title, cvss: f.cvss, hosts: [], ports: [], solution: f.solution});
    const hk = f.host + "|" + f.id;
    if (!seen.has(hk)) { seen.add(hk); it.hosts.push(f.host); }
    if (f.port && !it.ports.includes(f.port)) it.ports.push(f.port);
    if (f.cvss != null && (it.cvss == null || f.cvss > it.cvss)) it.cvss = f.cvss;
    if (!it.solution && f.solution) it.solution = f.solution;
  }
  for (const it of g.values()) {
    it.kev = it.cve ? KEV.vulns[it.cve] || null : null;
    [it.epss, it.pct] = it.cve && epss[it.cve] ? epss[it.cve] : [null, null];
    [it.p, it.why] = band(it.cvss, it.kev, it.epss);
    if (!it.title && it.kev) it.title = it.kev[3];
  }
  return [...g.values()].sort((a, b) =>
    a.p - b.p || (b.kev?.[2] ? 1 : 0) - (a.kev?.[2] ? 1 : 0) || (a.kev?.[1] || "9999").localeCompare(b.kev?.[1] || "9999") ||
    (b.epss || 0) - (a.epss || 0) || (b.cvss || 0) - (a.cvss || 0) || b.hosts.length - a.hosts.length || a.id.localeCompare(b.id));
}

/* ---------- rendering ---------- */
function render() {
  const hosts = new Set(items.flatMap(i => i.hosts));
  const by = [1,2,3,4].map(b => items.filter(i => i.p === b).length);
  $("#results").hidden = false; $("#empty").hidden = true;
  $("#s-vulns").textContent = items.length; $("#s-hosts").textContent = hosts.size;
  $("#s-kev").textContent = items.filter(i => i.kev).length; $("#s-p1").textContent = by[0];
  $("#bar").innerHTML = by.map((n, i) => n ? `<span class="b${i+1}" style="flex:${n}" title="${BANDS[i+1]}: ${n}">${n}</span>` : "").join("");
  $("#bandChips").innerHTML = `<button data-b="0" class="${filters.band===0?"on":""}">All <b>${items.length}</b></button>` +
    [1,2,3,4].map(b => `<button data-b="${b}" class="c${b} ${filters.band===b?"on":""}">P${b} · ${BANDS[b]} <b>${by[b-1]}</b></button>`).join("");
  // insight: where CVSS-only sorting would mislead
  const overrated = items.filter(i => i.cvss >= 9 && !i.kev && (i.epss == null || i.epss < .10)).length;
  const underrated = items.filter(i => i.kev && (i.cvss ?? 0) < 9).length;
  $("#insight").innerHTML = underrated || overrated
    ? `<b>Why not just sort by CVSS?</b> ${underrated ? `<span class="u">${underrated} exploited-in-the-wild ${underrated===1?"issue scores":"issues score"} below 9.0</span> and would sink in a CVSS-only list. ` : ""}${overrated ? `<span class="o">${overrated} "critical" CVSS ${overrated===1?"item has":"items have"} no known exploitation</span>, so ${overrated===1?"it waits":"they wait"} behind them.` : ""}`
    : "<b>Ranking:</b> KEV first, then EPSS and CVSS. Open any row to see exactly why it landed there.";
  renderTable();
}
function renderTable() {
  const q = filters.q.trim().toLowerCase();
  const list = items.filter(i => (!filters.band || i.p === filters.band) && (!filters.kevOnly || i.kev) &&
    (!q || (i.id + " " + i.title + " " + i.hosts.join(" ")).toLowerCase().includes(q)));
  $("#rows").innerHTML = list.map((i, n) => `
    <tr class="row" data-i="${items.indexOf(i)}" tabindex="0" aria-expanded="false">
      <td><span class="pri c${i.p}">P${i.p}</span></td>
      <td class="id">${i.cve ? `<a href="https://nvd.nist.gov/vuln/detail/${esc(i.cve)}" target="_blank" rel="noopener">${esc(i.id)}</a>` : esc(i.id)}</td>
      <td class="t">${esc(i.title || "Untitled finding")}${i.kev ? ` <span class="kev" title="CISA Known Exploited Vulnerability">KEV</span>` : ""}${i.kev?.[2] ? ` <span class="rw" title="Known ransomware use">ransomware</span>` : ""}</td>
      <td class="n"><span class="cv ${rating(i.cvss).toLowerCase()}">${i.cvss != null ? i.cvss.toFixed(1) : "–"}</span></td>
      <td class="n">${i.epss != null ? `<span class="ep"><i style="width:${Math.max(4, i.epss*100)}%"></i>${i.epss.toFixed(2)}</span>` : "–"}</td>
      <td class="n">${i.hosts.length}</td>
    </tr>
    <tr class="detail" hidden><td colspan="6"><div class="d">
      <div><h4>Why it's P${i.p}</h4><ul>${i.why.map(w => `<li>${esc(w)}</li>`).join("") || "<li>No CVSS, EPSS or KEV data</li>"}</ul></div>
      <div><h4>Affected (${i.hosts.length})</h4><p class="mono">${i.hosts.map(esc).join("<br>")}</p>${i.ports.length ? `<h4>Ports</h4><p class="mono">${i.ports.map(esc).join(", ")}</p>` : ""}</div>
      <div><h4>Fix</h4><p>${esc(i.solution || "See vendor guidance.")}</p>${i.kev ? `<p class="due">CISA due date: <b>${esc(i.kev[1])}</b></p>` : ""}</div>
    </div></td></tr>`).join("") || `<tr><td colspan="6" class="none">Nothing matches these filters.</td></tr>`;
  $("#count").textContent = `${list.length} of ${items.length}`;
}

/* ---------- run ---------- */
async function run(files) {
  try {
    $("#status").textContent = "Reading files…";
    let rows = [], parts = [];
    for (const f of files) { const {rows: r, fmt} = parseText(f.text); rows = rows.concat(r); parts.push(`${f.name} (${fmt}, ${r.length} rows)`); }
    if (!rows.length) throw new Error("No vulnerability rows found in that file.");
    lastSource = files.map(f => f.name).join(", ");
    if (!KEV) await loadKev();
    let epss = {};
    if ($("#useEpss").checked) {
      $("#status").textContent = "Looking up EPSS scores…";
      epss = await fetchEpss(rows.filter(r => r.cve).map(r => r.cve));
    }
    const nCve = new Set(rows.filter(r => r.cve).map(r => r.cve)).size;
    $("#epssNote").textContent = $("#useEpss").checked ? (Object.keys(epss).length ? `EPSS for ${Object.keys(epss).length}/${nCve} CVEs (FIRST, today)` : "EPSS unavailable, ranked on KEV + CVSS") : "EPSS off";
    items = buildQueue(rows, epss); filters = {band: 0, kevOnly: false, q: ""}; $("#q").value = ""; $("#kevOnly").checked = false;
    $("#status").textContent = "Read " + parts.join(" · ");
    render();
    $("#results").scrollIntoView({behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth", block: "start"});
  } catch (e) { $("#status").innerHTML = `<span class="err">${esc(e.message)}</span>`; }
}
const readFiles = list => Promise.all([...list].map(f => f.text().then(text => ({name: f.name, text}))));

$("#file").addEventListener("change", async e => { if (e.target.files.length) run(await readFiles(e.target.files)); e.target.value = ""; });
const dz = $("#drop");
["dragenter","dragover"].forEach(t => dz.addEventListener(t, e => { e.preventDefault(); dz.classList.add("over"); }));
["dragleave","drop"].forEach(t => dz.addEventListener(t, e => { e.preventDefault(); dz.classList.remove("over"); }));
dz.addEventListener("drop", async e => { if (e.dataTransfer.files.length) run(await readFiles(e.dataTransfer.files)); });
document.querySelectorAll("[data-sample]").forEach(b => b.addEventListener("click", async () => {
  const names = b.dataset.sample.split(",");
  run(await Promise.all(names.map(n => fetch("samples/" + n).then(r => r.text()).then(text => ({name: n, text})))));
}));
$("#bandChips").addEventListener("click", e => { const b = e.target.closest("button"); if (!b) return; filters.band = +b.dataset.b; render(); });
$("#kevOnly").addEventListener("change", e => { filters.kevOnly = e.target.checked; renderTable(); });
$("#q").addEventListener("input", e => { filters.q = e.target.value; renderTable(); });
const toggle = tr => { const d = tr.nextElementSibling, open = d.hidden; d.hidden = !open; tr.setAttribute("aria-expanded", open); tr.classList.toggle("open", open); };
$("#rows").addEventListener("click", e => { if (e.target.closest("a")) return; const tr = e.target.closest("tr.row"); if (tr) toggle(tr); });
$("#rows").addEventListener("keydown", e => { const tr = e.target.closest("tr.row"); if (tr && (e.key === "Enter" || e.key === " ")) { e.preventDefault(); toggle(tr); } });

/* ---------- exports (same columns as the CLI) ---------- */
function download(name, text, type) { const a = document.createElement("a"); a.href = URL.createObjectURL(new Blob([text], {type})); a.download = name; a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 1000); }
const csvCell = v => /[",\n]/.test(String(v)) ? `"${String(v).replace(/"/g, '""')}"` : String(v);
$("#exCsv").addEventListener("click", () => {
  const head = ["priority","band","vuln_id","title","cvss","epss","epss_percentile","in_kev","kev_due_date","ransomware","host_count","hosts","ports","solution"];
  const lines = [head.join(",")].concat(items.map(i => [`P${i.p}`, BANDS[i.p], i.id, i.title, i.cvss ?? "", i.epss != null ? i.epss.toFixed(4) : "", i.pct != null ? i.pct.toFixed(4) : "",
    i.kev ? "yes" : "no", i.kev ? i.kev[1] : "", i.kev?.[2] ? "yes" : "no", i.hosts.length, i.hosts.join(" "), i.ports.join(" "), i.solution].map(csvCell).join(",")));
  download("triage.csv", lines.join("\n") + "\n", "text/csv");
});
$("#exMd").addEventListener("click", () => {
  const by = [1,2,3,4].map(b => items.filter(i => i.p === b).length), hosts = new Set(items.flatMap(i => i.hosts));
  let md = `# Vulnerability triage report\n\nGenerated ${new Date().toISOString().slice(0,10)} from \`${lastSource}\`\n\n` +
    `**${items.length}** unique vulnerabilities across **${hosts.size}** hosts. **${items.filter(i=>i.kev).length}** are known to be exploited (CISA KEV).\n\n` +
    `| Priority | Count |\n|---|---|\n` + [1,2,3,4].map(b => `| ${BANDS[b]} | ${by[b-1]} |`).join("\n") + `\n\n_Threat context: ${KEV_NOTE}; ${$("#epssNote").textContent}._\n\n`;
  let cur = 0;
  for (const i of items) {
    if (i.p !== cur) { cur = i.p; md += `## P${i.p} · ${BANDS[i.p]}\n\n`; }
    md += `### ${i.id}: ${i.title || "Untitled finding"}\n\n- **Hosts (${i.hosts.length}):** ${i.hosts.slice(0,6).join(", ")}${i.hosts.length > 6 ? ` +${i.hosts.length-6} more` : ""}\n` +
      (i.ports.length ? `- **Ports:** ${i.ports.slice(0,8).join(", ")}\n` : "") + `- **Why:** ${i.why.join("; ")}\n` + (i.solution ? `- **Fix:** ${i.solution.slice(0,400)}\n` : "") + "\n";
  }
  download("triage-report.md", md, "text/markdown");
});
$("#exJson").addEventListener("click", () => download("triage.json", JSON.stringify(items.map(i => ({priority: i.p, band: BANDS[i.p], vuln_id: i.id, title: i.title, cve: i.cve, cvss: i.cvss, epss: i.epss, epss_percentile: i.pct, kev: i.kev ? {date_added: i.kev[0], due_date: i.kev[1], ransomware: i.kev[2]} : null, hosts: i.hosts, ports: i.ports, reasons: i.why, solution: i.solution})), null, 2), "application/json"));

loadKev();
})();
