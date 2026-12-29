(function () {
  "use strict";

  const Engine = window.ZendeskExitEngine;
  const CFG = window.ZENDESKEXIT_CONFIG || { proPriceLabel: "$24", licensePrefix: "ZDEX-PRO-" };

  let lastAuditResults = [];
  let lastCsvResult = null;
  let proUnlocked = (typeof window !== "undefined" && !!window.ZENDESKEXIT_CONFIG && window.ZENDESKEXIT_CONFIG.offlinePro === true);

  const SAMPLE_CODE = `# Synthetic sample (.env + curl + Python + n8n snippet — example.invalid)
ZENDESK_SUBDOMAIN=acme-support.example.invalid
ZENDESK_API_TOKEN=demo_synthetic_token_0000000000000000

# Legacy curl using {email}/token Basic Auth (Ticketing API)
curl -u ops@example.invalid/token:demo_synthetic_token_0000000000000000 \\
  https://acme-support.example.invalid/api/v2/tickets.json

# Base64 Basic header encoding ops@example.invalid/token:demo_secret
Authorization: Basic b3BzQGV4YW1wbGUuaW52YWxpZC90b2tlbjpkZW1vX3NlY3JldA==

# Deprecated token-creation endpoint (blocked since 2026-10-27)
POST https://acme-support.example.invalid/api/v2/api_tokens.json

# Help Center API using OAuth 2.0 Bearer (safe, runs in parallel until 2027-04-30)
curl -H "Authorization: Bearer demo_oauth_access_token_xyz" \\
  https://acme-support.example.invalid/api/v2/help_center/en-us/articles.json
`;

  const SAMPLE_CSV = `Token Description,User Email,Status,Last Used,Request Count
Legacy Billing Sync,billing-bot@example.invalid,active,2026-12-26,18420
Old Reporting Script,ops@example.invalid,active,2026-11-30,14
Q3 Import Job,admin@example.invalid,deactivated,2026-10-05,0
Help Center Publisher,docs@example.invalid,active,2026-12-20,612
`;

  function esc(str) {
    return String(str || "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function updateProUI() {
    const statusEl = document.getElementById("proStatusBadge");
    const exportMdBtn = document.getElementById("exportMdBtn");
    const exportJsonBtn = document.getElementById("exportJsonBtn");
    const exportIcsBtn = document.getElementById("exportIcsBtn");
    if (statusEl) {
      statusEl.textContent = proUnlocked ? "Pro Unlocked (Offline)" : "Free Mode — " + CFG.proPriceLabel;
      statusEl.className = "pill " + (proUnlocked ? "ok" : "info");
    }
    [exportMdBtn, exportJsonBtn, exportIcsBtn].forEach((b) => {
      if (b) b.disabled = !proUnlocked;
    });
  }

  function renderTimeline() {
    const host = document.getElementById("timelineList");
    if (!host) return;
    host.innerHTML = Engine.TIMELINE_EVENTS.map((ev) => {
      const cls = ev.severity === "urgent" ? "urgent" : ev.severity === "warn" ? "warn" : "";
      return `
        <div class="timeline-item ${cls}">
          <div class="date">${esc(ev.date)} · <span class="pill">${esc(ev.track)}</span></div>
          <div><strong>${esc(ev.title)}</strong></div>
          <div style="color:#cbd5e1;font-size:13px;margin-top:3px;">${esc(ev.detail)}</div>
        </div>
      `;
    }).join("");
  }

  function renderAuditResults() {
    const summaryEl = document.getElementById("auditSummary");
    const bodyEl = document.getElementById("auditTableBody");
    if (!summaryEl || !bodyEl) return;

    let totalHigh = 0, totalInfo = 0, totalSafe = 0, allRows = [];
    lastAuditResults.forEach((res) => {
      totalHigh += res.summary.high;
      totalInfo += res.summary.info;
      totalSafe += res.summary.safe;
      allRows = allRows.concat(res.findings);
    });

    summaryEl.innerHTML = `
      <div class="stat-card"><div class="label">Files / Snippets Scanned</div><div class="val">${lastAuditResults.length}</div></div>
      <div class="stat-card"><div class="label">Action Needed (API Token)</div><div class="val" style="color:#fca5a5;">${totalHigh}</div></div>
      <div class="stat-card"><div class="label">Endpoints to Verify</div><div class="val" style="color:#93c5fd;">${totalInfo}</div></div>
      <div class="stat-card"><div class="label">OAuth 2.0 Signals</div><div class="val" style="color:#86efac;">${totalSafe}</div></div>
    `;

    if (allRows.length === 0) {
      bodyEl.innerHTML = `<tr><td colspan="5" style="color:#94a3b8;">No Zendesk API token patterns detected in the scanned input.</td></tr>`;
      return;
    }

    bodyEl.innerHTML = allRows.map((f) => {
      const sevCls = f.severity === "high" ? "sev-high" : f.severity === "safe" ? "sev-safe" : "sev-info";
      return `
        <tr>
          <td><code>${esc(f.file)}:${f.line}</code></td>
          <td class="${sevCls}">${esc(f.severity.toUpperCase())}</td>
          <td><strong>${esc(f.rule)}</strong><br><span style="color:#94a3b8;font-size:12px;">${esc(f.category)}</span></td>
          <td><code>${esc(f.snippet)}</code></td>
          <td>${esc(f.guidance)}</td>
        </tr>
      `;
    }).join("");
  }

  function renderCsvResults() {
    const out = document.getElementById("csvTableBody");
    const msg = document.getElementById("csvStatus");
    if (!out || !msg) return;
    if (!lastCsvResult) return;
    if (lastCsvResult.error) {
      msg.textContent = lastCsvResult.error;
      out.innerHTML = "";
      return;
    }
    msg.textContent = `Parsed ${lastCsvResult.rows.length} tokens locally (no upload). Remember: a Usage Report CSV only shows tokens that hit Zendesk; scan repos, Postman, and n8n above for dormant or hardcoded scripts.`;
    out.innerHTML = lastCsvResult.rows.map((r) => {
      const cls = r.severity === "high" ? "sev-high" : "sev-med";
      return `
        <tr>
          <td>${esc(r.label)}</td>
          <td>${esc(r.owner)}</td>
          <td>${esc(r.status)}</td>
          <td>${esc(r.lastUsed)}${r.daysIdle !== null ? ` (${r.daysIdle}d ago)` : ""}</td>
          <td>${r.reqCount.toLocaleString()}</td>
          <td class="${cls}">${esc(r.risk)}</td>
        </tr>
      `;
    }).join("");
  }

  function renderPlanner() {
    const opts = {
      usesApiTokens: document.getElementById("chkTokens").checked,
      usesAutoreplies: document.getElementById("chkAutoreplies").checked,
      hasAutorepliesExtension: document.getElementById("chkAutorepliesExt").checked,
      usesAiEssential: document.getElementById("chkAiEssential").checked,
      usesBotBuilder: document.getElementById("chkBotBuilder").checked,
      hasAiAdvanced: document.getElementById("chkAiAdvanced").checked
    };
    const items = Engine.buildTrackPlan(opts);
    const out = document.getElementById("plannerOutput");
    if (!out) return;
    if (items.length === 0) {
      out.innerHTML = `<p style="color:#94a3b8;">Select at least one Zendesk feature above to see your 2027 track deadlines.</p>`;
      return;
    }
    out.innerHTML = items.map((it) => {
      const cls = it.urgency === "high" ? "sev-high" : it.urgency === "safe" ? "sev-safe" : "sev-med";
      const daysTxt = it.daysLeft !== null ? ` (${it.daysLeft} days from 2026-12-27)` : "";
      return `
        <div class="stat-card" style="margin-bottom:10px;">
          <div class="${cls}">${esc(it.track)} — ${esc(it.deadline)}${esc(daysTxt)}</div>
          <div style="font-size:13px;color:#cbd5e1;margin-top:6px;">${esc(it.action)}</div>
        </div>
      `;
    }).join("");
  }

  function downloadFile(filename, content, mime) {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function buildMarkdownReport() {
    const lines = [
      "# ZendeskExit Offline 2027 Audit Report (Redacted)",
      "",
      "- Generated locally in browser (zero uploads; detected secrets auto-redacted).",
      "- API Token removal deadline (Ticketing, Help Center, Voice): **2027-04-30** (OAuth & API tokens can run in parallel until cutover).",
      "- AI agents - Essential: self-service tool ends **2027-01-31**, auto-upgrade **2027-02-01 – 2027-03-31**, final shutdown **2027-03-31**.",
      "- Bot builder, answers, intents: auto-upgrade **mid-Feb – 2027-03-31**, final shutdown **2027-06-30**.",
      "- Autoreplies article recommendations: ends **2027-01-06** (or **2027-03-10** with approved extension), no auto-upgrade.",
      "",
      "## Code / Config / Postman / n8n Findings",
      ""
    ];
    let count = 0;
    lastAuditResults.forEach((r) => {
      r.findings.forEach((f) => {
        count++;
        lines.push(`- **[${f.severity.toUpperCase()}]** \`${f.file}:${f.line}\` — ${f.rule}: \`${f.snippet}\` → ${f.guidance}`);
      });
    });
    if (count === 0) lines.push("- No code/config findings recorded yet.");

    if (lastCsvResult && lastCsvResult.rows && lastCsvResult.rows.length) {
      lines.push("", "## API Token Usage Report CSV Summary", "");
      lastCsvResult.rows.forEach((r) => {
        lines.push(`- **${r.label}** (${r.owner}) · status=${r.status} · lastUsed=${r.lastUsed} · requests=${r.reqCount} → ${r.risk}`);
      });
    }
    return lines.join("\n");
  }

  function init() {
    // Tabs
    document.querySelectorAll(".tab-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.querySelectorAll(".tab-btn").forEach((b) => b.classList.remove("active"));
        document.querySelectorAll(".panel").forEach((p) => p.classList.remove("active"));
        btn.classList.add("active");
        const target = document.getElementById(btn.dataset.tab);
        if (target) target.classList.add("active");
      });
    });

    // Scanner actions
    const inputEl = document.getElementById("codeInput");
    document.getElementById("scanCodeBtn").addEventListener("click", () => {
      lastAuditResults = [Engine.auditSourceText("pasted-config", inputEl.value)];
      renderAuditResults();
    });
    document.getElementById("loadSampleCodeBtn").addEventListener("click", () => {
      inputEl.value = SAMPLE_CODE;
      lastAuditResults = [Engine.auditSourceText("sample-zendesk-config.env", SAMPLE_CODE)];
      renderAuditResults();
    });

    // Multi-file dropzone
    const dz = document.getElementById("fileDropzone");
    const fileInput = document.getElementById("filePicker");
    const handleFiles = (fileList) => {
      const files = Array.from(fileList || []);
      if (!files.length) return;
      const promises = files.map((file) => file.text().then((txt) => Engine.auditSourceText(file.name, txt)));
      Promise.all(promises).then((results) => {
        lastAuditResults = results;
        renderAuditResults();
      });
    };
    dz.addEventListener("click", () => fileInput.click());
    dz.addEventListener("dragover", (e) => { e.preventDefault(); dz.classList.add("dragover"); });
    dz.addEventListener("dragleave", () => dz.classList.remove("dragover"));
    dz.addEventListener("drop", (e) => {
      e.preventDefault();
      dz.classList.remove("dragover");
      handleFiles(e.dataTransfer.files);
    });
    fileInput.addEventListener("change", (e) => handleFiles(e.target.files));

    // CSV tab
    const csvEl = document.getElementById("csvInput");
    document.getElementById("parseCsvBtn").addEventListener("click", () => {
      lastCsvResult = Engine.parseUsageCsv(csvEl.value);
      renderCsvResults();
    });
    document.getElementById("loadSampleCsvBtn").addEventListener("click", () => {
      csvEl.value = SAMPLE_CSV;
      lastCsvResult = Engine.parseUsageCsv(SAMPLE_CSV);
      renderCsvResults();
    });
    document.getElementById("csvFilePicker").addEventListener("change", (e) => {
      const f = e.target.files && e.target.files[0];
      if (!f) return;
      f.text().then((txt) => {
        csvEl.value = txt;
        lastCsvResult = Engine.parseUsageCsv(txt);
        renderCsvResults();
      });
    });

    // Planner checkboxes
    ["chkTokens", "chkAutoreplies", "chkAutorepliesExt", "chkAiEssential", "chkBotBuilder", "chkAiAdvanced"].forEach((id) => {
      const el = document.getElementById(id);
      if (el) el.addEventListener("change", renderPlanner);
    });

    // Pro unlock

    document.getElementById("exportMdBtn").addEventListener("click", () => {
      downloadFile("zendeskexit-audit-report.md", buildMarkdownReport(), "text/markdown;charset=utf-8");
    });
    document.getElementById("exportJsonBtn").addEventListener("click", () => {
      const payload = { generatedOffline: true, audit: lastAuditResults, usageCsv: lastCsvResult };
      downloadFile("zendeskexit-audit-report.json", JSON.stringify(payload, null, 2), "application/json;charset=utf-8");
    });
    document.getElementById("exportIcsBtn").addEventListener("click", () => {
      downloadFile("zendesk-2027-deadlines.ics", Engine.generateIcs(Engine.TIMELINE_EVENTS), "text/calendar;charset=utf-8");
    });

    renderTimeline();
    renderPlanner();
    updateProUI();
  }

  document.addEventListener("DOMContentLoaded", init);
})();

;(function () {
  function renderProPurchase() {
    var cfg = window.ZENDESKEXIT_CONFIG || {};
    var box = document.getElementById("pro-purchase");
    if (!box) return;
    var price = cfg.proPriceLabel || ("$" + (cfg.proPriceUsd || cfg.priceUsd));
    if (!/one[ -]?time/i.test(price)) price += " one-time";
    document.getElementById("pro-purchase-price").textContent = price;
    var target = document.getElementById("pro-checkout");
    target.textContent = "";
    var url = typeof cfg.checkoutUrl === "string" ? cfg.checkoutUrl.trim() : "";
    if (url && /^https:\/\//i.test(url)) {
      var link = document.createElement("a");
      link.id = "pro-get-link";
      link.className = "btn";
      link.href = url;
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      link.textContent = "Get Pro";
      target.appendChild(link);
    } else {
      target.textContent = "Coming soon on SellApp";
    }
    if (cfg.offlinePro === true) {
      target.textContent = "You are using the Pro offline package.";
    }
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", renderProPurchase);
  else renderProPurchase();
})();
