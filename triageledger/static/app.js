"use strict";
const $ = (id) => document.getElementById(id);
const form = $("report-form");
const buttons = [...document.querySelectorAll("[data-format]")];
const filters = [$("search"), $("severity-filter"), $("status-filter")];
const severities = ["critical", "high", "medium", "low", "info", "unknown"];
let payload = null;
let findings = [];
let visible = [];
let busy = false;

function status(text, error = false) {
  $("status").textContent = text;
  $("status").className = `status${error ? " error" : ""}`;
}
function setBusy(value) {
  busy = value;
  $("build").disabled = value;
  buttons.forEach(b => b.disabled = value || payload === null);
}
async function readFile(file) {
  if (file.size > 25 * 1024 * 1024) throw new Error(`${file.name}: exceeds 25 MiB`);
  return {name: file.name, text: new TextDecoder("utf-8", {fatal:true}).decode(await file.arrayBuffer())};
}
async function api(path, data) {
  const body = JSON.stringify(data);
  if (new TextEncoder().encode(body).length > 60 * 1024 * 1024) throw new Error("Combined request exceeds 60 MiB.");
  const response = await fetch(path, {method:"POST", headers:{"Content-Type":"application/json"}, body});
  if (!response.ok) {
    let detail = `Request failed (${response.status})`;
    try { detail = (await response.json()).error || detail; } catch (_) { /* Use HTTP status. */ }
    throw new Error(detail);
  }
  return response;
}
function element(tag, text, className) {
  const e = document.createElement(tag);
  if (className) e.className = className;
  if (text !== undefined) e.textContent = String(text);
  return e;
}
function pill(value) {
  const span = element("span", value === "resolved" ? "Absent" : value, "pill");
  span.dataset.kind = value;
  return span;
}
function render() {
  const search = $("search").value.trim().toLowerCase();
  const severity = $("severity-filter").value;
  const state = $("status-filter").value;
  visible = findings.filter(f => (!severity || f.severity === severity) && (!state || f.status === state) &&
      (!search || [f.tool,f.rule,f.path,f.message].join(" ").toLowerCase().includes(search)));
  const rows = document.createDocumentFragment();
  // Bound DOM rendering for very large scans; exports include all matching rows.
  const displayed = visible.slice(0, 1000);
  displayed.forEach(f => {
    const tr = element("tr");
    const sev = element("td"); sev.append(pill(f.severity)); tr.append(sev);
    const st = element("td"); st.append(pill(f.status)); tr.append(st);
    const rule = element("td"); rule.append(element("div",f.rule,"rule"),element("div",f.tool,"tool")); tr.append(rule);
    tr.append(element("td",f.path ? `${f.path}${f.line ? `:${f.line}` : ""}` : "—","mono"),element("td",f.message,"message"),element("td",f.occurrences));
    rows.append(tr);
  });
  $("rows").replaceChildren(rows);
  $("tablewrap").hidden = visible.length === 0;
  $("empty").hidden = visible.length !== 0;
  $("empty").textContent = payload ? "No findings match these filters." : "No report loaded";
  $("results-info").textContent = `${visible.length.toLocaleString()} of ${findings.length.toLocaleString()} findings${visible.length > displayed.length ? `; first ${displayed.length} shown, export includes all matching` : ""}`;
}
function showReport(data) {
  findings = data.findings;
  $("active").textContent = data.summary.active;
  ["new","unchanged","resolved"].forEach(s => $(s).textContent = data.summary.status[s]);
  severities.forEach(s => $(s).textContent = data.summary.severity[s]);
  filters.forEach(f => {f.value = ""; f.disabled = false;});
  render();
}
form.addEventListener("submit", async e => {
  e.preventDefault();
  if (busy) return;
  const current = [...$("current").files];
  const baseline = [...$("baseline").files];
  if (!current.length || current.length + baseline.length > 20) { status("Choose 1–20 report files, including the baseline.",true); return; }
  setBusy(true); status("Reading and processing files locally…");
  try {
    const candidate = {current:await Promise.all(current.map(readFile)),baseline:await Promise.all(baseline.map(readFile)),title:$("report-title").value};
    const response = await api("/api/report",candidate);
    const data = await response.json();
    payload = candidate;
    showReport(data);
    status(`Report built: ${data.summary.active} active findings, ${data.summary.occurrences} observations.`);
  } catch (error) { status(error.message,true); }
  finally { setBusy(false); }
});
filters.forEach(f => f.addEventListener(f.tagName === "INPUT" ? "input" : "change", render));
buttons.forEach(button => button.addEventListener("click", async () => {
  if (!payload || busy) return;
  const fmt = button.dataset.format;
  setBusy(true); status(`Exporting ${visible.length} filtered findings…`);
  try {
    const response = await api("/api/export",{...payload,format:fmt,selection:visible.map(f => f.identity)});
    const url = URL.createObjectURL(await response.blob());
    const link = element("a"); link.href = url; link.download = `triageledger-report.${fmt === "markdown" ? "md" : fmt}`;
    document.body.append(link);link.click();link.remove();setTimeout(() => URL.revokeObjectURL(url),1000);
    status("Report exported.");
  } catch (error) { status(error.message,true); }
  finally { setBusy(false); }
}));
