// Member: 2 Magan Jama : VINChain front-end (vanilla JS). All dynamic text goes through esc() to avoid XSS.
const $ = (s, r = document) => r.querySelector(s);
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const short = h => h ? h.slice(0, 10) + "…" + h.slice(-6) : "";
const when = t => new Date(t * 1000).toLocaleString();
let SCHEMA = null, STATE = null;

async function api(path, body) {
  const opt = body === undefined ? {} : {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(body)};
  const r = await fetch(path, opt);
  const j = await r.json();
  if (!r.ok || j.ok === false) throw new Error(j.error || "Request failed");
  return j;
}
function toast(msg, bad) {
  const t = $("#toast"); t.textContent = msg; t.style.display = "block";
  t.style.background = bad ? "var(--bad)" : "var(--ink)"; t.style.color = bad ? "#fff" : "var(--bg)";
  clearTimeout(toast.h); toast.h = setTimeout(() => t.style.display = "none", 4500);
}
const guard = fn => async (...a) => { try { await fn(...a); } catch (e) { toast(e.message, true); } };

// ---------------- tabs
document.querySelectorAll("#tabs button").forEach(b => b.onclick = () => {
  document.querySelectorAll("#tabs button,.tab").forEach(x => x.classList.remove("active"));
  b.classList.add("active"); $("#" + b.dataset.tab).classList.add("active");
  refreshTab(b.dataset.tab);
});
function refreshTab(t) {
  if (t === "dash") loadDash(); if (t === "verify") loadVinList(); if (t === "submit") loadParties();
  if (t === "explorer") loadBlocks(); if (t === "security") loadSecurity();
}

// ---------------- dashboard
const loadDash = guard(async () => {
  STATE = await api("/api/state");
  const s = STATE;
  $("#stats").innerHTML = [["Blocks", s.height], ["Events on-chain", s.events], ["Vehicles", s.vehicles],
    ["Pending", s.mempool.length], ["Quorum needed", s.quorum]].map(([k, v]) => `<div class="card"><b>${esc(v)}</b><span>${k}</span></div>`).join("");
  $("#nodes").innerHTML = s.nodes.map(n => `
    <div class="node ${n.healthy ? "" : "bad"} ${n.online ? "" : "off"}">
      <b>${esc(n.org_id)}</b>
      <span class="pill ${n.healthy ? "ok" : "bad"}">${n.healthy ? "valid chain" : "CORRUPT"}</span>
      <span class="pill ${n.online ? "gray" : "warn"}">${n.online ? "online" : "offline"}</span>
      <div class="hint">height ${n.height}</div><code>${esc(short(n.head_hash))}</code>
      <div class="acts"><button class="btn" data-off="${esc(n.org_id)}" data-on="${n.online ? 0 : 1}">${n.online ? "Take offline" : "Bring online"}</button></div>
    </div>`).join("");
  document.querySelectorAll("[data-off]").forEach(b => b.onclick = guard(async () => {
    await api("/api/node", {org_id: b.dataset.off, online: b.dataset.on === "1"}); loadDash(); }));
  $("#mempool").innerHTML = s.mempool.length ? `<table><tr><th>Type</th><th>VIN</th><th>Signed by</th></tr>${s.mempool.map(e =>
    `<tr><td>${esc(e.type)}</td><td class="mono">${esc(e.vin)}</td><td>${esc(e.org_id)}</td></tr>`).join("")}</table>` : `<div class="empty">No pending events.</div>`;
  $("#rejected").innerHTML = s.rejected.length ? `<table><tr><th>Attempt</th><th>Why refused</th></tr>${s.rejected.map(r =>
    `<tr><td>${esc(r.event.type)}<br><span class="hint">${esc(r.event.org_id)} · ${esc(r.event.vin)}</span></td><td class="err">${esc(r.reason)}</td></tr>`).join("")}</table>` : `<div class="empty">Nothing rejected yet.</div>`;
});
$("#btnSeal").onclick = guard(async () => {
  const r = await api("/api/seal", {});
  $("#sealLog").innerHTML = `<h3>Block ${r.block.index} sealed - quorum ${esc(r.quorum)}</h3><pre class="code">${esc(r.log.join("\n"))}</pre>`;
  toast("Block " + r.block.index + " committed"); loadDash();
});
$("#btnDemo").onclick = guard(async () => {
  const r = await api("/api/demo", {});
  $("#demoLog").innerHTML = `<table>${r.log.map(l => `<tr><td class="${l.ok ? "ok" : "err"}">${l.ok ? "✔" : "✘"}</td><td>${esc(l.step)}<br><span class="hint">${esc(l.note)}</span></td></tr>`).join("")}</table>`;
  toast("Demo loaded"); loadDash();
});
$("#btnReset").onclick = guard(async () => {
  if (!confirm("Erase the ledger and all off-chain data?")) return;
  await api("/api/reset", {}); $("#demoLog").innerHTML = ""; $("#sealLog").innerHTML = ""; toast("Ledger reset"); loadDash();
});

// ---------------- verify vehicle
const STAGES = ["REGISTERED", "LISTED", "EXPORT_CLEARED", "LOADED", "ARRIVED", "IMPORT_CLEARED", "DELIVERED"];
const loadVinList = guard(async () => {
  const list = await api("/api/vehicles");
  $("#vinList").innerHTML = list.length ? list.map(v => `<span class="chip" data-vin="${esc(v.vin)}"><code>${esc(v.vin)}</code> ${esc(v.year)} ${esc(v.make)} ${esc(v.model)}
    ${v.stolen ? '<span class="pill bad">stolen</span>' : ""}${v.liens ? '<span class="pill warn">lien</span>' : ""}</span>`).join("") : `<span class="empty">No vehicles yet - load the demo or submit a REGISTER event.</span>`;
  document.querySelectorAll("[data-vin]").forEach(c => c.onclick = () => { $("#vinInput").value = c.dataset.vin; checkVin(); });
});
const checkVin = guard(async () => {
  const vin = $("#vinInput").value.trim().toUpperCase();
  const r = await api("/api/vehicle/" + encodeURIComponent(vin));
  if (!r.found) { $("#vinResult").innerHTML = `<div class="banner warn"><h3>No record</h3>This VIN is not on the ledger. Treat it as unverified.</div>`; return; }
  const v = r.vehicle, blockers = v.export_blockers;
  let banner;
  if (v.stolen) banner = `<div class="banner bad"><h3>⚠ REPORTED STOLEN</h3>Report ${esc(v.stolen.report_no)} filed by ${esc(v.stolen.by)}. Do not buy, finance, insure or clear this vehicle.</div>`;
  else if (Object.keys(v.liens).length) banner = `<div class="banner bad"><h3>⚠ ACTIVE LIEN</h3>${Object.entries(v.liens).map(([k, l]) => `${esc(k)}: $${esc(l.amount)} held by ${esc(l.lender)}`).join("<br>")}</div>`;
  else banner = `<div class="banner good"><h3>✔ Clean title</h3>No active lien or stolen report. Current stage: ${esc(v.stage)}.</div>`;
  const reached = STAGES.indexOf(v.stage);
  const exportInfo = v.stage === "DELIVERED" || v.export_cleared ? "" :
    (blockers.length ? `<div class="banner warn"><h3>Not yet exportable</h3><ul>${blockers.map(b => `<li>${esc(b)}</li>`).join("")}</ul></div>` : `<div class="banner good"><h3>Ready for export clearance</h3>All ledger conditions are met.</div>`);
  $("#vinResult").innerHTML = `
    <div class="panel"><h2>${esc(v.year)} ${esc(v.make)} ${esc(v.model)} <span class="mono">${esc(v.vin)}</span></h2>
      <div class="hint">Registered owner: <b>${esc(v.owner)}</b> · odometer ${esc(v.odometer_km)} km</div>
      <div class="stages">${STAGES.map((s, i) => `<div class="stage ${i <= reached ? "done" : ""}">${s.replace("_", " ")}</div>`).join("")}</div></div>
    ${banner}${exportInfo}
    <div class="panel"><h2>Signed history <span class="hint">${r.history.length} events</span></h2><div class="timeline">${r.history.map(h => `
      <div class="tl"><b>${esc(h.type)}</b> <span class="pill gray">${esc(h.role)}</span>
        <div class="meta">${esc(h.org_name)} · ${when(h.timestamp)} · block ${h.block}</div>
        <div class="meta">${esc(Object.entries(h.data).filter(([k]) => !k.endsWith("_commitment")).map(([k, x]) => k + ": " + x).join(" · "))}</div>
        <div class="meta mono">sig ${esc(short(h.signature))} <a href="#" data-proof="${esc(h.event_id)}">Merkle proof</a></div>
        <div class="proof mono"></div></div>`).join("")}</div></div>`;
  document.querySelectorAll("[data-proof]").forEach(a => a.onclick = guard(async e => {
    e.preventDefault(); const p = (await api("/api/proof/" + a.dataset.proof)).proof;
    a.closest(".tl").querySelector(".proof").innerHTML = `Block ${p.block}, root ${esc(short(p.merkle_root))}, ${p.proof.length} sibling hashes → <b class="${p.valid ? "ok" : "err"}">${p.valid ? "VALID" : "INVALID"}</b>`;
  }));
});
$("#vinForm").onsubmit = e => { e.preventDefault(); checkVin(); };

// ---------------- submit event
async function initSubmit() {
  SCHEMA = await api("/api/schema");
  $("#evType").innerHTML = Object.keys(SCHEMA.allowed_role).map(t => `<option>${t}</option>`).join("");
  $("#evOrg").innerHTML = SCHEMA.orgs.map(o => `<option value="${esc(o.org_id)}">${esc(o.name)} - ${o.role}</option>`).join("");
  $("#evType").onchange = renderFields; renderFields();
}
const loadParties = guard(async () => {
  STATE = await api("/api/state");
  const rows = Object.entries(STATE.parties);
  $("#partyList").innerHTML = rows.length ? rows.map(([c, n]) => `<div class="hint"><b>${esc(n)}</b><br><span class="mono">${esc(short(c))}</span>
    <a href="#" data-erase="${esc(c)}">erase personal data</a></div>`).join("") : `<div class="empty">None yet.</div>`;
  document.querySelectorAll("[data-erase]").forEach(a => a.onclick = guard(async e => {
    e.preventDefault(); await api("/api/erase", {commitment: a.dataset.erase}); toast("Off-chain data erased (hash stays on-chain, now unlinkable)"); loadParties(); }));
  renderFields();
});
function renderFields() {
  if (!SCHEMA) return;
  const type = $("#evType").value, role = SCHEMA.allowed_role[type];
  const match = SCHEMA.orgs.find(o => o.role === role); if (match && !renderFields.userPicked) $("#evOrg").value = match.org_id;
  const parties = STATE ? Object.entries(STATE.parties) : [];
  const keep = {}; document.querySelectorAll("#evFields [data-f]").forEach(i => keep[i.dataset.f] = i.value);   // don't wipe typed input
  $("#evFields").innerHTML = SCHEMA.required[type].map(f => {
    const label = f.replace(/_/g, " ");
    if (f.endsWith("commitment")) return `<label>${label}<select data-f="${f}">${parties.map(([c, n]) => `<option value="${esc(c)}">${esc(n)}</option>`).join("") || "<option value=''>(register a party first)</option>"}</select></label>`;
    if (f === "result") return `<label>${label}<select data-f="${f}"><option>pass</option><option>fail</option></select></label>`;
    const num = ["amount", "odometer_km", "year"].includes(f);
    return `<label>${label}<input data-f="${f}" ${num ? 'type="number" step="any"' : ""} autocomplete="off"></label>`;
  }).join("");
  document.querySelectorAll("#evFields [data-f]").forEach(i => { if (keep[i.dataset.f]) i.value = keep[i.dataset.f]; });
}
$("#evOrg").onchange = () => renderFields.userPicked = true;
$("#evType").addEventListener("change", () => renderFields.userPicked = false);
$("#evForm").onsubmit = guard(async e => {
  e.preventDefault(); const data = {};
  document.querySelectorAll("#evFields [data-f]").forEach(i => data[i.dataset.f] = i.type === "number" && i.value !== "" ? Number(i.value) : i.value);
  try {
    const r = await api("/api/event", {org_id: $("#evOrg").value, vin: $("#evVin").value, type: $("#evType").value, data});
    $("#evMsg").innerHTML = `<div class="banner good">Signed and queued. event_id <span class="mono">${esc(short(r.event.event_id))}</span>. Seal a block on the Dashboard to commit it.</div>`;
  } catch (ex) { $("#evMsg").innerHTML = `<div class="banner bad"><b>Rejected by validators:</b> ${esc(ex.message)}</div>`; }
});
$("#partyForm").onsubmit = guard(async e => {
  e.preventDefault();
  const r = await api("/api/party", {name: $("#pName").value, address: $("#pAddr").value, id_number: $("#pId").value});
  $("#partyMsg").innerHTML = `<div class="hint">On-chain commitment: <span class="mono">${esc(r.commitment)}</span></div>`;
  $("#partyForm").reset(); loadParties();
});

// ---------------- explorer
const loadBlocks = guard(async () => {
  const bl = await api("/api/blocks");
  $("#blocks").innerHTML = bl.map(b => `<details class="block"><summary>Block ${b.index} · ${b.event_count} events · ${esc(b.proposer)}${b.round ? " (round " + b.round + ")" : ""}
      <span class="hint">${when(b.timestamp)}</span></summary>
    <div class="mono">hash ${esc(b.hash)}<br>prev ${esc(b.prev_hash)}<br>merkle ${esc(b.merkle)}<br>endorsed by: ${esc([b.proposer, ...b.endorsements.map(e => e.org_id)].join(", "))}</div>
    ${b.events.length ? `<table><tr><th>Type</th><th>VIN</th><th>Signer</th><th>Signature</th></tr>${b.events.map(e => `<tr><td>${esc(e.type)}</td><td class="mono">${esc(e.vin)}</td><td>${esc(e.org_id)}</td><td class="mono">${esc(short(e.signature))}</td></tr>`).join("")}</table>` : '<div class="hint">Genesis: defines the consortium members and their public keys.</div>'}</details>`).join("");
});

// ---------------- security lab
const loadSecurity = guard(async () => {
  const [v, a, s] = await Promise.all([api("/api/verify"), api("/api/anchor"), api("/api/state")]);
  $("#verifyOut").innerHTML = `<table><tr><th>Node</th><th>Height</th><th>Result</th></tr>${v.map(n => `<tr><td>${esc(n.org_id)}</td><td>${n.height}</td>
    <td>${n.valid ? '<span class="pill ok">chain valid</span>' : `<span class="pill bad">INVALID</span><div class="err hint">${n.errors.map(esc).join("<br>")}</div><button class="btn sm" data-heal="${esc(n.org_id)}">Heal from peers</button>`}</td></tr>`).join("")}</table>`;
  document.querySelectorAll("[data-heal]").forEach(b => b.onclick = guard(async () => { const r = await api("/api/heal", {org_id: b.dataset.heal}); toast(r.ok ? "Node re-synced from healthy peers" : "Nothing to heal"); loadSecurity(); }));
  $("#tNode").innerHTML = s.nodes.map(n => `<option value="${esc(n.org_id)}">${esc(n.name)}</option>`).join("");
  $("#anchor").textContent = JSON.stringify(a, null, 2);
});
$("#btnVerify").onclick = loadSecurity;
$("#tamperForm").onsubmit = guard(async e => {
  e.preventDefault();
  const r = await api("/api/tamper", {org_id: $("#tNode").value, block: $("#tBlock").value});
  $("#tMsg").innerHTML = `<div class="banner bad">${esc(r.message)}</div>`; loadSecurity();
});

initSubmit().then(loadDash);
