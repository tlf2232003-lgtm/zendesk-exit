(function (root) {
  "use strict";

  const TIMELINE_EVENTS = [
    {
      id: "token-inactive-30d",
      track: "API Tokens",
      date: "2026-07-28",
      severity: "past-active",
      title: "30-day inactivity deactivation & new-account cutoff",
      detail: "API tokens unused for 30 days are automatically deactivated; 60 days after deactivation they are permanently deleted (reactivation allowed within 60 days). New Zendesk accounts created on or after 2026-07-28 cannot create or use API tokens."
    },
    {
      id: "token-no-new",
      track: "API Tokens",
      date: "2026-10-27",
      severity: "past-active",
      title: "No new API tokens via UI or API",
      detail: "All accounts are blocked from creating new API tokens via Admin Center UI or API. Existing active tokens keep working until 2027-04-30 unless deactivated earlier."
    },
    {
      id: "autoreplies-cutoff",
      track: "Autoreplies",
      date: "2027-01-06",
      severity: "urgent",
      title: "Autoreplies article recommendations end (standard accounts)",
      detail: "Unavailable from 2027-01-06 unless you have an approved extension (2027-03-10). Auto-reply emails still send, but without Help Center article recommendations. There is NO auto-upgrade for Autoreplies."
    },
    {
      id: "ai-essential-selfservice-end",
      track: "AI agents - Essential",
      date: "2027-01-31",
      severity: "urgent",
      title: "Self-service migration tool for AI agents - Essential retires",
      detail: "Last day to run the self-service upgrade before automatic upgrades begin on 2027-02-01."
    },
    {
      id: "ai-essential-autoupgrade",
      track: "AI agents - Essential",
      date: "2027-02-01",
      severity: "warn",
      title: "AI agents - Essential auto-upgrade window opens (Feb 1 – Mar 31)",
      detail: "Automatic upgrades run from 2027-02-01 through 2027-03-31. Final shutdown of AI agents - Essential is 2027-03-31. (AI agents - Advanced customers are out of scope.)"
    },
    {
      id: "bot-builder-autoupgrade",
      track: "Bot builder / answers / intents",
      date: "2027-02-15",
      severity: "warn",
      title: "Bot builder, answers & intents auto-upgrade begins (mid-Feb – Mar 31)",
      detail: "Auto-upgrade runs mid-February through 2027-03-31, while final shutdown of legacy Bot builder, answers, and intents is 2027-06-30 (NOT March 31)."
    },
    {
      id: "autoreplies-extension-cutoff",
      track: "Autoreplies",
      date: "2027-03-10",
      severity: "warn",
      title: "Autoreplies cutoff for accounts with approved extension",
      detail: "Accounts granted an extension lose Help Center article recommendations in Autoreplies on 2027-03-10. No automatic upgrade."
    },
    {
      id: "ai-essential-shutdown",
      track: "AI agents - Essential",
      date: "2027-03-31",
      severity: "urgent",
      title: "AI agents - Essential final shutdown & auto-upgrade completion",
      detail: "AI agents - Essential shuts down on 2027-03-31. Note: Bot builder, answers, and intents remain until 2027-06-30."
    },
    {
      id: "token-permanent-removal",
      track: "API Tokens",
      date: "2027-04-30",
      severity: "urgent",
      title: "All remaining API tokens permanently deactivated",
      detail: "Remaining API tokens for Ticketing, Help Center, and Voice APIs are permanently deactivated and admins cannot reactivate them. OAuth and API tokens can run in parallel until this date."
    },
    {
      id: "bot-builder-shutdown",
      track: "Bot builder / answers / intents",
      date: "2027-06-30",
      severity: "warn",
      title: "Bot builder, answers & intents final shutdown",
      detail: "Final end-of-support shutdown for legacy Bot builder, answers, and intents (three months after AI agents - Essential)."
    }
  ];

  function redactSecret(str) {
    if (!str) return "";
    let out = String(str);
    // Redact Basic base64 payloads
    out = out.replace(/(Basic\s+)[A-Za-z0-9+/=]{12,}/gi, "$1[REDACTED_BASIC_AUTH]");
    // Redact Bearer tokens
    out = out.replace(/(Bearer\s+)[A-Za-z0-9._\-]{12,}/gi, "$1[REDACTED_BEARER]");
    // Redact email/token:SECRET
    out = out.replace(/([A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\/token\s*:\s*)([^\s"'`,;}\]]+)/gi, "$1[REDACTED_TOKEN]");
    // Redact env/JSON token assignments
    out = out.replace(/((?:ZENDESK|ZD)[A-Z0-9_]*TOKEN["'\s:=]+)([^\s"'`,;}\]]{6,})/gi, "$1[REDACTED_TOKEN]");
    out = out.replace(/("apiToken"\s*:\s*")([^"]{6,})(")/gi, "$1[REDACTED_TOKEN]$3");
    out = out.replace(/("password"\s*:\s*")([^"]{12,})(")/gi, "$1[REDACTED_SECRET]$3");
    return out;
  }

  function decodeBase64Safe(b64) {
    try {
      if (typeof Buffer !== "undefined") {
        return Buffer.from(b64, "base64").toString("utf8");
      }
      if (typeof atob === "function") {
        return atob(b64);
      }
    } catch (_) {}
    return "";
  }

  function classifyEndpoint(text) {
    const hits = [];
    if (/\/api\/v2\/(?:tickets|users|organizations|groups|search|views|macros|triggers|automations|incremental)/i.test(text)) {
      hits.push("Ticketing API");
    }
    if (/\/api\/v2\/help_center/i.test(text)) {
      hits.push("Help Center API");
    }
    if (/\/api\/v2\/channels\/voice/i.test(text)) {
      hits.push("Voice API");
    }
    if (/\/api\/v2\/chat|zopim\.com|sunco|smooch\.io|\/v2\/apps\//i.test(text)) {
      hits.push("Other Zendesk product (Verify scope — API token removal applies to Ticketing, Help Center, Voice)");
    }
    return hits;
  }

  function auditSourceText(filename, content) {
    const findings = [];
    const lines = String(content || "").split(/\r?\n/);
    const fileLabel = filename || "pasted-snippet";

    const add = (lineNo, severity, category, rule, snippet, guidance) => {
      findings.push({
        file: fileLabel,
        line: lineNo,
        severity,
        category,
        rule,
        snippet: redactSecret(snippet).slice(0, 180),
        guidance
      });
    };

    // Detect n8n workflow JSON structure
    let parsedJson = null;
    const trimmed = String(content || "").trim();
    if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
      try { parsedJson = JSON.parse(trimmed); } catch (_) {}
    }

    if (parsedJson && typeof parsedJson === "object") {
      // Check n8n nodes
      if (Array.isArray(parsedJson.nodes)) {
        parsedJson.nodes.forEach((node) => {
          const t = String(node.type || "");
          const creds = node.credentials || {};
          if (/zendesk/i.test(t) || Object.keys(creds).some((k) => /zendesk/i.test(k))) {
            const credKeys = Object.keys(creds);
            const usesOAuth = credKeys.some((k) => /oauth2/i.test(k));
            const usesApiToken = credKeys.some((k) => /zendeskApi/i.test(k) && !/oauth2/i.test(k));
            if (usesApiToken) {
              add(
                1,
                "high",
                "n8n Workflow",
                "n8n zendeskApi credential (API Token)",
                `Node "${node.name || t}" uses credentials: ${credKeys.join(", ")}`,
                "Switch n8n node credential from zendeskApi to zendeskOAuth2Api before 2027-04-30. OAuth and API tokens can run in parallel during cutover."
              );
            } else if (usesOAuth) {
              add(
                1,
                "safe",
                "n8n Workflow",
                "n8n zendeskOAuth2Api detected",
                `Node "${node.name || t}" uses OAuth 2.0 (${credKeys.join(", ")})`,
                "Already using OAuth 2.0 credential type; verify scopes and refresh-token handling."
              );
            }
          }
        });
      }

      // Check Postman Collection
      if (parsedJson.info && /postman/i.test(String(parsedJson.info.schema || ""))) {
        const walkPostman = (items) => {
          (items || []).forEach((it) => {
            if (Array.isArray(it.item)) walkPostman(it.item);
            const req = it.request || {};
            const auth = req.auth || {};
            const urlRaw = typeof req.url === "string" ? req.url : (req.url && req.url.raw) || "";
            if (auth.type === "basic" && Array.isArray(auth.basic)) {
              const userObj = auth.basic.find((b) => b.key === "username");
              const userVal = userObj ? String(userObj.value || "") : "";
              if (/\/token$/i.test(userVal) || /zendesk\.com/i.test(urlRaw)) {
                add(
                  1,
                  "high",
                  "Postman Collection",
                  "Postman Basic Auth with /token",
                  `Request "${it.name || "unnamed"}" (${urlRaw || "Zendesk URL"}) username="${userVal}"`,
                  "Migrate Postman request/collection auth from Basic {email}/token to OAuth 2.0 Bearer before 2027-04-30."
                );
              }
            }
          });
        };
        walkPostman(parsedJson.item);
      }
    }

    // Line-by-line scan for code, curl, .env, YAML, JSON, Postman, n8n
    lines.forEach((rawLine, idx) => {
      const lineNo = idx + 1;
      const line = rawLine.trim();
      if (!line) return;

      // 1. Explicit /token pattern (email/token or {var}/token)
      if (/(?:[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+|\$\{?[A-Za-z0-9_]+\}?)\/token\b/i.test(line)) {
        add(
          lineNo,
          "high",
          "API Token Auth",
          "Legacy {email}/token Basic Auth pattern",
          line,
          "API tokens for Ticketing, Help Center, and Voice APIs are permanently deactivated on 2027-04-30. Migrate to OAuth 2.0 (can run in parallel until 2027-04-30)."
        );
      }

      // 2. Encoded Basic Auth header — decode locally to see if it hides /token:
      const basicMatch = line.match(/Basic\s+([A-Za-z0-9+/=]{12,})/i);
      if (basicMatch) {
        const decoded = decodeBase64Safe(basicMatch[1]);
        if (/\/token:/i.test(decoded)) {
          add(
            lineNo,
            "high",
            "Encoded Basic Auth",
            "Base64 Basic header decodes to /token",
            line,
            "Decoded locally in browser: this Basic header contains '/token:'. Replace with OAuth 2.0 Bearer token before 2027-04-30."
          );
        }
      }

      // 3. Zendesk API token environment variable or config key
      if (/\b(?:ZENDESK|ZD)_[A-Z0-9_]*API_?TOKEN\b/i.test(line) || /"zendeskApi"\s*:/i.test(line)) {
        add(
          lineNo,
          "high",
          "Config / Env",
          "Zendesk API token env var or credential key",
          line,
          "Audit every consumer of this token variable. Remember: tokens unused for 30 days are already auto-deactivating since 2026-07-28, and all remaining tokens end 2027-04-30."
        );
      }

      // 4. Direct API token creation endpoint (blocked since 2026-10-27)
      if (/\/api\/v2\/api_tokens\b/i.test(line)) {
        add(
          lineNo,
          "high",
          "Deprecated Endpoint",
          "Calls /api/v2/api_tokens endpoint",
          line,
          "Creating new API tokens via UI or API was disabled for all accounts on 2026-10-27. Remove token-provisioning scripts and use OAuth clients."
        );
      }

      // 5. SDK / client library token constructors (Zenpy, node-zendesk, zendesk_api ruby, python)
      if (/(?:Zendesk|Zenpy|createClient)\s*\([^)]*(?:token\s*[:=]|api_token\s*[:=])/i.test(line) || /config\.token\s*=/i.test(line)) {
        add(
          lineNo,
          "high",
          "SDK Client",
          "Zendesk SDK initialized with API token",
          line,
          "Update SDK initialization to OAuth access token (e.g., oauth_token / oauth: true) before 2027-04-30."
        );
      }

      // 6. Zendesk v2 endpoints to classify product scope
      if (/zendesk\.com\/api\/v2\//i.test(line) || /\/api\/v2\/(?:tickets|help_center|channels\/voice)/i.test(line)) {
        const products = classifyEndpoint(line);
        if (products.length > 0 && !/\/token\b/i.test(line)) {
          add(
            lineNo,
            "info",
            "Endpoint Scope",
            "Zendesk API endpoint detected (" + products.join(", ") + ")",
            line,
            "Confirm auth method used for this endpoint. API token removal applies specifically to Ticketing, Help Center, and Voice APIs."
          );
        }
      }

      // 7. OAuth Bearer usage (positive / safe signal)
      if ((/zendesk|\/api\/v2\/(?:tickets|help_center|channels\/voice)/i.test(line)) && (/Bearer\s+/i.test(line) || /oauth_token|oauth2/i.test(line))) {
        add(
          lineNo,
          "safe",
          "OAuth 2.0",
          "OAuth 2.0 auth reference found",
          line,
          "OAuth 2.0 is supported and can run in parallel with API tokens until 2027-04-30."
        );
      }
    });

    const summary = {
      file: fileLabel,
      total: findings.length,
      high: findings.filter((f) => f.severity === "high").length,
      med: findings.filter((f) => f.severity === "med").length,
      info: findings.filter((f) => f.severity === "info").length,
      safe: findings.filter((f) => f.severity === "safe").length
    };

    return { summary, findings };
  }

  function parseUsageCsv(csvText) {
    const lines = String(csvText || "").trim().split(/\r?\n/).filter(Boolean);
    if (lines.length < 2) return { rows: [], error: "CSV needs a header row and at least one data row." };

    const splitCsvLine = (line) => {
      const out = [];
      let cur = "";
      let inQ = false;
      for (let i = 0; i < line.length; i++) {
        const ch = line[i];
        if (ch === '"') {
          if (inQ && line[i + 1] === '"') { cur += '"'; i++; }
          else inQ = !inQ;
        } else if (ch === "," && !inQ) {
          out.push(cur.trim());
          cur = "";
        } else {
          cur += ch;
        }
      }
      out.push(cur.trim());
      return out;
    };

    const headers = splitCsvLine(lines[0]).map((h) => h.toLowerCase());
    const findCol = (pats) => headers.findIndex((h) => pats.some((p) => h.includes(p)));
    const idxToken = findCol(["token", "description", "name", "id"]);
    const idxUser = findCol(["user", "email", "owner"]);
    const idxLast = findCol(["last", "used", "activity", "date"]);
    const idxStatus = findCol(["status", "state", "active"]);
    const idxCount = findCol(["count", "request", "calls", "volume"]);

    const rows = [];
    const refDate = new Date("2026-12-27T00:00:00Z");

    for (let i = 1; i < lines.length; i++) {
      const cols = splitCsvLine(lines[i]);
      const label = idxToken >= 0 ? cols[idxToken] : cols[0] || `Row ${i}`;
      const owner = idxUser >= 0 ? cols[idxUser] : "—";
      const lastUsedRaw = idxLast >= 0 ? cols[idxLast] : "";
      const statusRaw = idxStatus >= 0 ? cols[idxStatus] : "active";
      const reqCount = idxCount >= 0 ? Number(String(cols[idxCount] || "0").replace(/[^0-9.-]/g, "")) || 0 : 0;

      let daysIdle = null;
      if (lastUsedRaw) {
        const d = new Date(lastUsedRaw);
        if (!isNaN(d.getTime())) {
          daysIdle = Math.floor((refDate - d) / (1000 * 60 * 60 * 24));
        }
      }

      let risk = "Migrate before 2027-04-30";
      let severity = "med";
      if (/deactivat|inactive|disabled/i.test(statusRaw)) {
        risk = "Deactivated (60-day permanent delete clock after deactivation; check if still needed)";
        severity = "high";
      } else if (daysIdle !== null && daysIdle >= 25) {
        risk = `Idle ${daysIdle}d — at risk of 30-day auto-deactivation (active since 2026-07-28)`;
        severity = "high";
      } else if (reqCount > 0) {
        risk = "Active token — run OAuth 2.0 in parallel & cut over before 2027-04-30";
        severity = "med";
      }

      rows.push({
        label: redactSecret(label),
        owner,
        lastUsed: lastUsedRaw || "—",
        daysIdle,
        status: statusRaw,
        reqCount,
        risk,
        severity
      });
    }
    return { rows, error: null };
  }

  function buildTrackPlan(opts) {
    const plan = [];
    const today = new Date("2026-12-27T00:00:00Z");
    const daysUntil = (iso) => Math.ceil((new Date(iso + "T00:00:00Z") - today) / (1000 * 60 * 60 * 24));

    if (opts.usesApiTokens) {
      plan.push({
        track: "API Tokens (Ticketing / Help Center / Voice)",
        deadline: "2027-04-30",
        daysLeft: daysUntil("2027-04-30"),
        urgency: "high",
        action: "Migrate scripts, Postman collections, and n8n workflows from {email}/token to OAuth 2.0. OAuth and API tokens can run in parallel until 2027-04-30. Watch the 30-day inactivity auto-deactivation rule (live since 2026-07-28)."
      });
    }
    if (opts.usesAutoreplies) {
      const cut = opts.hasAutorepliesExtension ? "2027-03-10" : "2027-01-06";
      plan.push({
        track: "Autoreplies (Article Recommendations)",
        deadline: cut,
        daysLeft: daysUntil(cut),
        urgency: opts.hasAutorepliesExtension ? "med" : "high",
        action: `Help Center article recommendations in Autoreplies end on ${cut}. Emails still send without article links. There is NO automatic upgrade — plan replacement workflow manually.`
      });
    }
    if (opts.usesAiEssential && !opts.hasAiAdvanced) {
      plan.push({
        track: "AI agents - Essential",
        deadline: "2027-01-31 (self-service) / 2027-03-31 (shutdown)",
        daysLeft: daysUntil("2027-01-31"),
        urgency: "high",
        action: "Use the self-service migration tool before 2027-01-31, or expect automatic upgrade between 2027-02-01 and 2027-03-31 (final shutdown 2027-03-31). Note: automated resolutions (AR) counts may change after upgrade, which may affect usage/billing; existing AR overage settings carry over."
      });
    }
    if (opts.usesBotBuilder && !opts.hasAiAdvanced) {
      plan.push({
        track: "Bot builder, answers & intents",
        deadline: "2027-03-31 (auto-upgrade) / 2027-06-30 (shutdown)",
        daysLeft: daysUntil("2027-06-30"),
        urgency: "med",
        action: "Auto-upgrade runs mid-February through 2027-03-31, with final legacy shutdown on 2027-06-30 (not March 31). Validate flows and AR overage caps before cutover."
      });
    }
    if (opts.hasAiAdvanced) {
      plan.push({
        track: "AI agents - Advanced",
        deadline: "Out of scope",
        daysLeft: null,
        urgency: "safe",
        action: "Customers who already purchased AI agents - Advanced are not included in the AI agents - Essential / legacy Bot builder end-of-support migration."
      });
    }
    return plan;
  }

  function generateIcs(events) {
    const lines = [
      "BEGIN:VCALENDAR",
      "VERSION:2.0",
      "PRODID:-//ZendeskExit//Offline 2027 Migration Milestones//EN"
    ];
    events.forEach((ev) => {
      const dt = ev.date.replace(/-/g, "");
      lines.push("BEGIN:VEVENT");
      lines.push("UID:zendeskexit-" + ev.id + "@offline.local");
      lines.push("DTSTART;VALUE=DATE:" + dt);
      lines.push("SUMMARY:[Zendesk 2027] " + ev.track + ": " + ev.title);
      lines.push("DESCRIPTION:" + ev.detail.replace(/\n/g, " "));
      lines.push("END:VEVENT");
    });
    lines.push("END:VCALENDAR");
    return lines.join("\r\n");
  }

  const api = {
    TIMELINE_EVENTS,
    redactSecret,
    auditSourceText,
    parseUsageCsv,
    buildTrackPlan,
    generateIcs
  };

  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  } else {
    root.ZendeskExitEngine = api;
  }
})(typeof window !== "undefined" ? window : globalThis);
