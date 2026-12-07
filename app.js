/* vuln-triage dashboard: same rules as the Python package (vulntriage/), running fully in the browser. */
(() => {
"use strict";
const KEV_URL = "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json";
const EPSS_URL = "https://api.first.org/data/v1/epss?cve=";
const BANDS = {1: "Fix now", 2: "Fix this sprint", 3: "Plan", 4: "Routine"};
const CVE_RE = /CVE-\d{4}-\d{4,}/gi;
const $ = s => document.querySelector(s);
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));

let KEV = null, KEV_NOTE = "loading…", items = [], lastSource = "";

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
const SEV_NAMES = ["Info", "Low", "Medium", "High", "Critical"];
function sevRank(sev, cvss) {
  const s = String(sev || "").trim().toLowerCase();
  const byWord = {critical: 4, high: 3, medium: 2, moderate: 2, low: 1, "5": 4, "4": 3, "3": 2, "2": 1, "1": 1};
  if (s in byWord) return byWord[s];
  return cvss == null ? 0 : cvss >= 9 ? 4 : cvss >= 7 ? 3 : cvss >= 4 ? 2 : cvss > 0 ? 1 : 0;
}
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
    if (!it) g.set(f.id, it = {id: f.id, cve: f.cve, title: f.title, cvss: f.cvss, hosts: [], ports: [], solution: f.solution, sev: 0});
    it.sev = Math.max(it.sev, sevRank(f.sev, f.cvss));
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


/* ---------- state ---------- */
let rawRows = 0, view = {band: 0, kevOnly: false, q: "", host: null}, epssOn = false;
const tip = $("#tip");
const PRI = {1: "var(--p1)", 2: "var(--p2)", 3: "var(--p3)", 4: "var(--p4)"};
const fmtN = n => n.toLocaleString();
const pct = (a, b) => b ? Math.round(a / b * 100) : 0;

function showTip(e, html) { tip.innerHTML = html; tip.hidden = false; moveTip(e); }
function moveTip(e) {
  const r = tip.getBoundingClientRect(), pad = 14;
  let x = e.clientX + pad, y = e.clientY + pad;
  if (x + r.width > innerWidth - 8) x = e.clientX - r.width - pad;
  if (y + r.height > innerHeight - 8) y = e.clientY - r.height - pad;
  tip.style.left = x + "px"; tip.style.top = y + "px";
}
const hideTip = () => { tip.hidden = true; };
function bindTips(root, sel, html) {
  root.querySelectorAll(sel).forEach(el => {
    el.addEventListener("pointerenter", e => showTip(e, html(el)));
    el.addEventListener("pointermove", moveTip);
    el.addEventListener("pointerleave", hideTip);
    el.addEventListener("focus", () => { const r = el.getBoundingClientRect(); showTip({clientX: r.right, clientY: r.top}, html(el)); });
    el.addEventListener("blur", hideTip);
  });
}

/* ---------- host model ---------- */
function hostModel() {
  const m = new Map();
  for (const it of items) for (const h of it.hosts) {
    let r = m.get(h); if (!r) m.set(h, r = {host: h, c: [0, 0, 0, 0, 0], kev: 0, max: null, n: 0});
    r.c[it.p]++; r.n++; if (it.kev) r.kev++; if (it.cvss != null && (r.max == null || it.cvss > r.max)) r.max = it.cvss;
  }
  const w = r => r.c[1] * 1000 + r.c[2] * 100 + r.c[3] * 10 + r.c[4];
  return [...m.values()].sort((a, b) => w(b) - w(a) || b.n - a.n || a.host.localeCompare(b.host, undefined, {numeric: true}));
}

/* ---------- dashboard ---------- */
function renderDash() {
  const hosts = hostModel(), by = [0, 1, 2, 3, 4].map(b => items.filter(i => i.p === b).length);
  const kev = items.filter(i => i.kev), rw = kev.filter(i => i.kev[2]);
  const scored = items.filter(i => i.epss != null), likely = scored.filter(i => i.epss >= .10);
  const p1hosts = hosts.filter(h => h.c[1]).length;
  $("#empty").hidden = true; $("#dash").hidden = false; $("#exports").hidden = false;
  $("#title").textContent = "Remediation overview";
  $("#k-vulns").textContent = fmtN(items.length); $("#k-vulns-sub").textContent = `from ${fmtN(rawRows)} scanner rows`;
  $("#k-hosts").textContent = fmtN(hosts.length); $("#k-hosts-sub").textContent = `${p1hosts} with a fix-now item`;
  $("#k-kev").textContent = kev.length; $("#k-kev-sub").textContent = `${rw.length} linked to ransomware`;
  $("#k-epss").textContent = epssOn ? likely.length : "–";
  $("#k-epss-sub").textContent = epssOn ? `EPSS ≥ 0.10 · ${scored.length} CVEs scored` : "EPSS lookups are off";
  $("#k-p1").textContent = by[1]; $("#k-p1-sub").textContent = `${pct(by[1], items.length)}% of the queue`;

  const under = kev.filter(i => (i.cvss ?? 0) < 9).length, over = items.filter(i => i.cvss >= 9 && !i.kev && (i.epss == null || i.epss < .10)).length;
  const ico = `<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3l9 16H3z"/><path d="M12 10v4M12 17h.01"/></svg>`;
  $("#insight").innerHTML = ico + `<div>` + (under || over
    ? `<b>A CVSS-only list would mislead here.</b> ${under ? `${under} exploited-in-the-wild ${under === 1 ? "vulnerability scores" : "vulnerabilities score"} below 9.0 and would sink. ` : ""}${over ? `${over} "critical" ${over === 1 ? "item has" : "items have"} no sign of exploitation and can wait behind them.` : ""}`
    : `<b>Ranking:</b> known exploitation first, then likelihood (EPSS), then severity (CVSS). Open any row to see why.`) + `</div>`;

  renderMix(by); renderHeat(); renderScatter(); renderHostBars(hosts); renderHostTable(hosts); renderChips(by); renderTable();
}

function renderMix(by) {
  const total = items.length || 1, desc = {1: "In CISA KEV", 2: "EPSS ≥ 0.10 or CVSS ≥ 9", 3: "CVSS ≥ 7 or EPSS ≥ 0.01", 4: "Everything else"};
  $("#mix").innerHTML = `<div class="segbar" role="img" aria-label="${[1,2,3,4].map(b => `${BANDS[b]} ${by[b]}`).join(", ")}">${[1,2,3,4].map(b => by[b] ? `<span class="s${b}" style="flex:${by[b]}" data-b="${b}"></span>` : "").join("")}</div>
  <div class="mixrows">${[1,2,3,4].map(b => `<button class="mixrow ${view.band === b ? "on" : ""}" data-b="${b}"><i class="pdot p${b}"></i><span class="nm">P${b} · ${BANDS[b]}<span class="ds">${desc[b]}</span></span><span class="ct">${by[b]}</span><span class="pc">${pct(by[b], total)}%</span></button>`).join("")}</div>`;
  $("#mix").querySelectorAll(".mixrow").forEach(r => r.addEventListener("click", () => setBand(view.band === +r.dataset.b ? 0 : +r.dataset.b, true)));
  bindTips($("#mix"), ".segbar span", el => `<b>P${el.dataset.b} · ${BANDS[el.dataset.b]}</b>${by[el.dataset.b]} of ${items.length} vulnerabilities (${pct(by[el.dataset.b], items.length)}%)`);
}

function renderHeat() {
  const sevs = [4, 3, 2, 1], m = {};
  let off = 0, up = 0;
  for (const it of items) { const s = Math.max(1, it.sev); m[s + "-" + it.p] = (m[s + "-" + it.p] || 0) + 1; }
  const max = Math.max(1, ...Object.values(m));
  const diag = (s, p) => (s === 4 && p <= 2) || (s === 3 && p === 3) || (s <= 2 && p === 4) || (s === 2 && p === 3);
  for (const it of items) { const s = Math.max(1, it.sev); if (!diag(s, it.p)) { off++; if ((s <= 3 && it.p <= 2) || (s <= 2 && it.p === 3)) up++; } }
  const step = v => v ? Math.min(6, 1 + Math.floor((v / max) * 5.999)) : 0;
  let h = `<div class="heat" role="table" aria-label="Scanner severity by priority"><span></span>${[1,2,3,4].map(p => `<span class="hd" role="columnheader"><i class="pdot p${p}"></i>P${p}</span>`).join("")}`;
  for (const s of sevs) {
    h += `<span class="rh" role="rowheader">${SEV_NAMES[s]}</span>`;
    for (const p of [1, 2, 3, 4]) {
      const v = m[s + "-" + p] || 0, st = step(v);
      h += `<span class="cell s${st} ${diag(s, p) ? "diag" : ""}" role="cell" tabindex="${v ? 0 : -1}" data-s="${s}" data-p="${p}" data-v="${v}">${v || ""}</span>`;
    }
  }
  $("#heat").innerHTML = h + `</div><p class="heat-note">Outlined cells are where scanner severity and priority agree. <b>${up}</b> ${up === 1 ? "finding was" : "findings were"} moved up because of threat intel.</p>`;
  bindTips($("#heat"), ".cell", el => `<b>${el.dataset.v} ${+el.dataset.v === 1 ? "vulnerability" : "vulnerabilities"}</b>Scanner said ${SEV_NAMES[el.dataset.s]} · ranked P${el.dataset.p} (${BANDS[el.dataset.p]})`);
}

function renderScatter() {
  const box = $("#scatter"), W = Math.max(320, box.clientWidth || 600), H = 300, m = {l: 44, r: 16, t: 22, b: 36};
  const iw = W - m.l - m.r, ih = H - m.t - m.b;
  const pts = items.filter(i => i.cvss != null);
  const useEpss = pts.some(i => i.epss != null);
  const x = v => m.l + v / 10 * iw, y = v => m.t + (1 - v) * ih;
  // lay points with a small deterministic jitter so identical scores stay visible
  const seen = {};
  const pos = pts.map(it => {
    const yv = it.epss ?? 0, k = it.cvss.toFixed(1) + "|" + yv.toFixed(2), n = seen[k] = (seen[k] || 0) + 1;
    const a = n * 2.4, r = n > 1 ? 6 + n * 1.6 : 0;
    return {it, cx: x(it.cvss) + Math.cos(a) * r, cy: y(yv) + Math.sin(a) * r};
  });
  let s = `<svg viewBox="0 0 ${W} ${H}" width="100%" height="${H}" role="img" aria-label="Scatter of CVSS against EPSS for ${pts.length} vulnerabilities">`;
  s += `<rect class="zone" x="${x(0)}" y="${y(1)}" width="${iw}" height="${y(.10) - y(1)}"/>`;
  for (let v = 0; v <= 10; v += 2) s += `<line class="grid-l" x1="${x(v)}" x2="${x(v)}" y1="${m.t}" y2="${m.t + ih}"/><text x="${x(v)}" y="${H - m.b + 16}" text-anchor="middle">${v}</text>`;
  for (const v of [0, .25, .5, .75, 1]) s += `<line class="grid-l" x1="${m.l}" x2="${m.l + iw}" y1="${y(v)}" y2="${y(v)}"/><text x="${m.l - 8}" y="${y(v) + 4}" text-anchor="end">${v.toFixed(2)}</text>`;
  s += `<line class="thr" x1="${x(9)}" x2="${x(9)}" y1="${m.t}" y2="${m.t + ih}"/><line class="thr" x1="${m.l}" x2="${m.l + iw}" y1="${y(.10)}" y2="${y(.10)}"/>`;
  s += `<text class="zl" x="${m.l + 8}" y="${y(1) + 16}">Likely to be exploited (EPSS ≥ 0.10)</text>`;
  s += `<text class="zl" x="${x(9) - 6}" y="${m.t + ih - 8}" text-anchor="end">CVSS 9 →</text>`;
  s += `<text x="${m.l + iw / 2}" y="${H - 4}" text-anchor="middle">CVSS base score</text>`;
  s += `<text transform="translate(12 ${m.t + ih / 2}) rotate(-90)" text-anchor="middle">${useEpss ? "EPSS probability" : "EPSS (not loaded)"}</text>`;
  for (const p of pos.sort((a, b) => b.it.p - a.it.p)) {
    const c = PRI[p.it.p], i = items.indexOf(p.it);
    s += p.it.kev
      ? `<rect class="pt" data-i="${i}" tabindex="0" x="${p.cx - 6}" y="${p.cy - 6}" width="12" height="12" rx="2" transform="rotate(45 ${p.cx} ${p.cy})" fill="${c}"/>`
      : `<circle class="pt" data-i="${i}" tabindex="0" cx="${p.cx}" cy="${p.cy}" r="6" fill="${c}"/>`;
  }
  box.innerHTML = s + "</svg>";
  $("#scatterLegend").innerHTML = [1,2,3,4].map(b => `<span><i class="pdot p${b}"></i>P${b}</span>`).join("") + `<span><i class="diamond"></i>In KEV</span><span><i class="pdot" style="border:1px dashed var(--text-3);background:none"></i>Thresholds</span>`;
  bindTips(box, ".pt", el => { const it = items[el.dataset.i]; return `<b>${esc(it.id)}</b>${esc(it.title || "")}<br><span class="m">CVSS ${it.cvss.toFixed(1)} · EPSS ${it.epss != null ? it.epss.toFixed(2) : "–"} · ${it.hosts.length} host${it.hosts.length === 1 ? "" : "s"}</span><br>P${it.p} · ${BANDS[it.p]}${it.kev ? " · in KEV" : ""}`; });
  box.querySelectorAll(".pt").forEach(el => el.addEventListener("click", () => openItem(+el.dataset.i)));
}

function renderHostBars(hosts) {
  const top = hosts.slice(0, 8), max = Math.max(1, ...top.map(h => h.n));
  $("#hostLegend").innerHTML = [1,2,3,4].map(b => `<span><i class="pdot p${b}"></i>${BANDS[b]}</span>`).join("");
  $("#hostbars").innerHTML = `<div class="hb">${top.map(h => `<button class="hbrow ${view.host === h.host ? "on" : ""}" data-h="${esc(h.host)}" aria-label="${esc(h.host)}: ${h.n} vulnerabilities"><span class="hn">${esc(h.host)}</span><span class="bars" style="width:${Math.max(6, h.n / max * 100)}%">${[1,2,3,4].map(b => h.c[b] ? `<i style="flex:${h.c[b]};background:${PRI[b]}" data-h="${esc(h.host)}" data-b="${b}" data-v="${h.c[b]}"></i>` : "").join("")}</span><span class="tot">${h.n}</span></button>`).join("")}</div>` + (hosts.length > 8 ? `<p class="fine" style="margin-top:10px">+${hosts.length - 8} more hosts in the table below</p>` : "");
  $("#hostbars").querySelectorAll(".hbrow").forEach(r => r.addEventListener("click", () => setHost(view.host === r.dataset.h ? null : r.dataset.h, true)));
  bindTips($("#hostbars"), ".bars i", el => `<b>${esc(el.dataset.h)}</b>${el.dataset.v} × P${el.dataset.b} · ${BANDS[el.dataset.b]}`);
}

function renderHostTable(hosts) {
  const z = v => v ? v : `<span class="zero">0</span>`;
  $("#hostRows").innerHTML = hosts.map(h => `<tr data-h="${esc(h.host)}" tabindex="0"><td>${esc(h.host)}</td><td class="n">${h.n}</td><td class="n">${z(h.c[1])}</td><td class="n">${z(h.c[2])}</td><td class="n">${z(h.c[3])}</td><td class="n">${z(h.c[4])}</td><td class="n">${z(h.kev)}</td><td class="n">${h.max != null ? h.max.toFixed(1) : "–"}</td></tr>`).join("");
  $("#hostRows").querySelectorAll("tr").forEach(tr => {
    const go = () => setHost(tr.dataset.h, true);
    tr.addEventListener("click", go); tr.addEventListener("keydown", e => { if (e.key === "Enter") go(); });
  });
}

function renderChips(by) {
  $("#bandChips").innerHTML = `<button data-b="0" class="${view.band === 0 ? "on" : ""}">All <b>${items.length}</b></button>` +
    [1,2,3,4].map(b => `<button data-b="${b}" class="${view.band === b ? "on" : ""}"><i class="pdot p${b}"></i>P${b} <b>${by[b]}</b></button>`).join("");
}

function filtered() {
  const q = view.q.trim().toLowerCase();
  return items.filter(i => (!view.band || i.p === view.band) && (!view.kevOnly || i.kev) && (!view.host || i.hosts.includes(view.host)) &&
    (!q || (i.id + " " + i.title + " " + i.hosts.join(" ")).toLowerCase().includes(q)));
}
function renderTable() {
  const list = filtered();
  $("#rows").innerHTML = list.map(i => {
    const n = items.indexOf(i);
    return `<tr class="row" data-i="${n}" tabindex="0" aria-expanded="false">
      <td><span class="chip p${i.p}"><i class="pdot p${i.p}"></i>P${i.p} · ${BANDS[i.p]}</span></td>
      <td class="id">${i.cve ? `<a href="https://nvd.nist.gov/vuln/detail/${esc(i.cve)}" target="_blank" rel="noopener">${esc(i.id)}</a>` : esc(i.id)}</td>
      <td class="t">${esc(i.title || "Untitled finding")}${i.kev ? `<span class="tag kev" title="CISA Known Exploited Vulnerability">KEV</span>` : ""}${i.kev?.[2] ? `<span class="tag rw" title="Known ransomware use">Ransomware</span>` : ""}</td>
      <td class="n"><span class="cv ${i.cvss >= 9 ? "critical" : ""}">${i.cvss != null ? i.cvss.toFixed(1) : "–"}</span></td>
      <td class="n ep">${i.epss != null ? `<span class="epbar"><i style="--w:${Math.max(3, i.epss * 100)}%"></i>${i.epss.toFixed(2)}</span>` : `<span class="zero">–</span>`}</td>
      <td class="n du"><span class="due">${i.kev ? esc(i.kev[1]) : "–"}</span></td>
      <td class="n hc">${i.hosts.length}</td>
    </tr>
    <tr class="detail" hidden><td colspan="7"><div class="d">
      <div><h4>Why it's P${i.p}</h4><ul>${i.why.map(w => `<li>${esc(w)}</li>`).join("") || "<li>No CVSS, EPSS or KEV data</li>"}</ul></div>
      <div><h4>Affected hosts (${i.hosts.length})</h4><p class="mono">${i.hosts.map(esc).join("<br>")}</p>${i.ports.length ? `<h4>Ports</h4><p class="mono">${i.ports.map(esc).join(", ")}</p>` : ""}</div>
      <div><h4>Fix</h4><p>${esc(i.solution || "See vendor guidance.")}</p>${i.kev ? `<p class="due">CISA due date: ${esc(i.kev[1])} · added ${esc(i.kev[0])}</p>` : ""}</div>
    </div></td></tr>`;
  }).join("") || `<tr><td colspan="7" class="none">Nothing matches these filters.</td></tr>`;
  $("#count").textContent = `${list.length} of ${items.length} vulnerabilities${view.band ? ` · P${view.band}` : ""}${view.kevOnly ? " · KEV only" : ""}`;
  const hf = $("#hostFilter");
  hf.hidden = !view.host;
  if (view.host) { hf.innerHTML = `Showing vulnerabilities on <button id="clearHost" aria-label="Clear host filter">${esc(view.host)} ✕</button>`; $("#clearHost").onclick = () => setHost(null); }
}
const toggleRow = tr => { const d = tr.nextElementSibling, open = d.hidden; d.hidden = !open; tr.setAttribute("aria-expanded", open); tr.classList.toggle("open", open); };
function openItem(i) {
  view.band = 0; view.kevOnly = false; view.q = ""; view.host = null; $("#q").value = ""; $("#kevOnly").checked = false;
  renderChips([0,1,2,3,4].map(b => items.filter(x => x.p === b).length)); renderTable();
  const tr = $(`#rows tr.row[data-i="${i}"]`); if (!tr) return;
  if (tr.nextElementSibling.hidden) toggleRow(tr);
  tr.scrollIntoView({behavior: RM ? "auto" : "smooth", block: "center"}); tr.focus({preventScroll: true});
}
function setBand(b, scroll) {
  view.band = b; renderChips([0,1,2,3,4].map(x => items.filter(i => i.p === x).length)); renderTable();
  $("#mix").querySelectorAll(".mixrow").forEach(r => r.classList.toggle("on", +r.dataset.b === b));
  if (scroll) $("#queue").scrollIntoView({behavior: RM ? "auto" : "smooth"});
}
function setHost(h, scroll) {
  view.host = h; renderTable();
  $("#hostbars").querySelectorAll(".hbrow").forEach(r => r.classList.toggle("on", r.dataset.h === h));
  if (scroll && h) $("#queue").scrollIntoView({behavior: RM ? "auto" : "smooth"});
}
const RM = matchMedia("(prefers-reduced-motion: reduce)").matches;

$("#bandChips").addEventListener("click", e => { const b = e.target.closest("button"); if (b) setBand(+b.dataset.b); });
$("#kevOnly").addEventListener("change", e => { view.kevOnly = e.target.checked; renderTable(); });
$("#q").addEventListener("input", e => { view.q = e.target.value; renderTable(); });
$("#rows").addEventListener("click", e => { if (e.target.closest("a")) return; const tr = e.target.closest("tr.row"); if (tr) toggleRow(tr); });
$("#rows").addEventListener("keydown", e => { const tr = e.target.closest("tr.row"); if (tr && (e.key === "Enter" || e.key === " ")) { e.preventDefault(); toggleRow(tr); } });
let rz; addEventListener("resize", () => { clearTimeout(rz); rz = setTimeout(() => { if (items.length) renderScatter(); }, 150); });

/* ---------- run ---------- */
async function run(files) {
  const st = $("#status");
  try {
    st.textContent = "Reading files…";
    let rows = [], parts = [];
    for (const f of files) { const {rows: r, fmt} = parseText(f.text); rows = rows.concat(r); parts.push(`${f.name} (${fmt})`); }
    if (!rows.length) throw new Error("No vulnerability rows found in that file.");
    rawRows = rows.length; lastSource = files.map(f => f.name).join(", ");
    if (!KEV) await loadKev();
    let epss = {}; epssOn = $("#useEpss").checked;
    if (epssOn) { st.textContent = "Looking up EPSS scores…"; epss = await fetchEpss(rows.filter(r => r.cve).map(r => r.cve)); }
    const nCve = new Set(rows.filter(r => r.cve).map(r => r.cve)).size, got = Object.keys(epss).length;
    $("#epssNote").textContent = !epssOn ? "Off" : got ? `${got}/${nCve} CVEs scored today` : "Unavailable: ranked on KEV + CVSS";
    $("#epssLed").className = "led " + (epssOn && got ? "ok" : "warn");
    if (epssOn && !got) epssOn = false;
    items = buildQueue(rows, epss); view = {band: 0, kevOnly: false, q: "", host: null}; $("#q").value = ""; $("#kevOnly").checked = false;
    st.textContent = parts.join(" + ") + ` · ${fmtN(rawRows)} rows → ${items.length} unique vulnerabilities`;
    renderDash();
    scrollTo({top: 0, behavior: RM ? "auto" : "smooth"});
  } catch (e) { st.innerHTML = `<span style="color:var(--p1)">${esc(e.message)}</span>`; }
}
const readFiles = list => Promise.all([...list].map(f => f.text().then(text => ({name: f.name, text}))));
for (const [inp, dz] of [["#file", "#drop"], ["#file2", "#drop2"]]) {
  $(inp).addEventListener("change", async e => { if (e.target.files.length) run(await readFiles(e.target.files)); e.target.value = ""; });
  const d = $(dz);
  ["dragenter", "dragover"].forEach(t => d.addEventListener(t, e => { e.preventDefault(); d.classList.add("over"); }));
  ["dragleave", "drop"].forEach(t => d.addEventListener(t, e => { e.preventDefault(); d.classList.remove("over"); }));
  d.addEventListener("drop", async e => { if (e.dataTransfer.files.length) run(await readFiles(e.dataTransfer.files)); });
}
document.querySelectorAll("[data-sample]").forEach(b => b.addEventListener("click", async e => {
  e.preventDefault();
  const names = b.dataset.sample.split(",");
  run(await Promise.all(names.map(n => fetch("samples/" + n).then(r => r.text()).then(text => ({name: n, text})))));
}));

/* ---------- nav + theme ---------- */
const navLinks = [...document.querySelectorAll(".nav a")];
const spy = new IntersectionObserver(es => es.forEach(e => { if (e.isIntersecting) navLinks.forEach(a => a.classList.toggle("on", a.getAttribute("href") === "#" + e.target.id)); }), {rootMargin: "-30% 0px -60% 0px"});
["overview", "queue", "hosts", "method"].forEach(id => { const el = document.getElementById(id); if (el) spy.observe(el); });
$("#theme").addEventListener("click", () => {
  const next = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
  document.documentElement.dataset.theme = next;
  try { localStorage.setItem("vt-theme", next); } catch (e) {}
  document.querySelector('meta[name="theme-color"]').content = next === "dark" ? "#111016" : "#f6f4ef";
});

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
    `| Priority | Count |\n|---|---|\n` + [1,2,3,4].map(b => `| ${BANDS[b]} | ${by[b-1]} |`).join("\n") + `\n\n_Threat context: ${KEV_NOTE}; EPSS ${$("#epssNote").textContent}._\n\n`;
  let cur = 0;
  for (const i of items) {
    if (i.p !== cur) { cur = i.p; md += `## P${i.p} · ${BANDS[i.p]}\n\n`; }
    md += `### ${i.id}: ${i.title || "Untitled finding"}\n\n- **Hosts (${i.hosts.length}):** ${i.hosts.slice(0,6).join(", ")}${i.hosts.length > 6 ? ` +${i.hosts.length-6} more` : ""}\n` +
      (i.ports.length ? `- **Ports:** ${i.ports.slice(0,8).join(", ")}\n` : "") + `- **Why:** ${i.why.join("; ")}\n` + (i.solution ? `- **Fix:** ${i.solution.slice(0,400)}\n` : "") + "\n";
  }
  download("triage-report.md", md, "text/markdown");
});
$("#exJson").addEventListener("click", () => download("triage.json", JSON.stringify(items.map(i => ({priority: i.p, band: BANDS[i.p], vuln_id: i.id, title: i.title, cve: i.cve, cvss: i.cvss, epss: i.epss, epss_percentile: i.pct, kev: i.kev ? {date_added: i.kev[0], due_date: i.kev[1], ransomware: i.kev[2]} : null, hosts: i.hosts, ports: i.ports, reasons: i.why, solution: i.solution})), null, 2), "application/json"));

loadKev().then(() => {
  const n = Object.keys(KEV.vulns || {}).length;
  $("#kevLed").className = "led " + (n ? "ok" : "warn");
  $("#kevNote").textContent = n ? `Catalog ${KEV.catalogVersion} · ${n.toLocaleString()} CVEs · ${KEV_NOTE.includes("live") ? "live" : "bundled copy"}` : "Unavailable";
});
})();
