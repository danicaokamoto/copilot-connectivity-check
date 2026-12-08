(function () {
  "use strict";

  const TIMEOUT_MS = 10000;
  const SLOW_MS = 3000;
  const $ = (id) => document.getElementById(id);
  let lastReport = null;

  function selectedEndpoints() {
    const plan = $("plan").value;
    const list = window.CCC_ENDPOINTS.filter((e) =>
      plan === "any" || e.plans.includes("all") || e.plans.includes(plan));
    const sub = $("ghe").value.trim().toLowerCase();
    if (sub) {
      if (!/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(sub)) {
        throw new Error("GHE.com subdomain may only contain letters, numbers, and hyphens.");
      }
      list.push(
        { group: "GHE.com (data residency)", host: `${sub}.ghe.com`, url: `https://${sub}.ghe.com/login`, purpose: "Sign in to your GHE.com enterprise" },
        { group: "GHE.com (data residency)", host: `api.${sub}.ghe.com`, url: `https://api.${sub}.ghe.com/`, purpose: "API for your GHE.com enterprise" },
        { group: "GHE.com (data residency)", host: `copilot-proxy.${sub}.ghe.com`, url: `https://copilot-proxy.${sub}.ghe.com/`, purpose: "Copilot service for your GHE.com enterprise" }
      );
    }
    return list;
  }

  async function probe(endpoint) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
    const start = performance.now();
    try {
      // "no-cors" returns an opaque response when the TLS connection succeeds and
      // rejects on DNS, TCP, TLS, or proxy failures, which is what we want to detect.
      await fetch(endpoint.url, { mode: "no-cors", cache: "no-store", credentials: "omit", redirect: "follow", signal: controller.signal });
      const ms = Math.round(performance.now() - start);
      return { status: ms > SLOW_MS ? "slow" : "reachable", ms };
    } catch (err) {
      const ms = Math.round(performance.now() - start);
      const detail = err.name === "AbortError" ? `Timed out after ${TIMEOUT_MS / 1000}s` : "Connection failed (DNS, firewall, proxy, or TLS)";
      return { status: "blocked", ms, detail };
    } finally {
      clearTimeout(timer);
    }
  }

  const BADGE = {
    pending: ["pending", "Checking…"],
    reachable: ["ok", "Reachable"],
    slow: ["warn", "Slow"],
    blocked: ["fail", "Blocked"]
  };

  function el(tag, attrs, ...children) {
    const node = document.createElement(tag);
    Object.entries(attrs || {}).forEach(([k, v]) => (k === "class" ? (node.className = v) : node.setAttribute(k, v)));
    children.forEach((c) => node.append(c));
    return node;
  }

  function badge(status) {
    const [cls, label] = BADGE[status];
    return el("span", { class: `badge ${cls}` }, label);
  }

  function renderTable(endpoints) {
    const table = el("table");
    table.append(el("thead", {}, el("tr", {}, el("th", { scope: "col" }, "Host"), el("th", { scope: "col" }, "Used for"), el("th", { scope: "col" }, "Result"), el("th", { scope: "col" }, "Time"))));
    const body = el("tbody");
    let group = null;
    const cells = [];
    endpoints.forEach((e) => {
      if (e.group !== group) {
        group = e.group;
        body.append(el("tr", {}, el("th", { class: "group", colspan: "4", scope: "colgroup" }, group)));
      }
      const result = el("td", {}, badge("pending"));
      const time = el("td", {}, "—");
      body.append(el("tr", {}, el("td", {}, el("code", {}, e.host)), el("td", {}, e.purpose), result, time));
      cells.push({ result, time });
    });
    table.append(body);
    $("results").replaceChildren(table);
    return cells;
  }

  function toMarkdown(report) {
    const lines = [
      "# Copilot Connectivity Check report",
      "",
      `- Date: ${report.date}`,
      `- Plan: ${report.plan}`,
      `- Browser: ${report.userAgent}`,
      `- Summary: ${report.summary}`,
      "",
      "| Host | Used for | Result | Time (ms) | Detail |",
      "|---|---|---|---|---|"
    ];
    report.results.forEach((r) => lines.push(`| ${r.host} | ${r.purpose} | ${r.status} | ${r.ms} | ${r.detail || ""} |`));
    lines.push("", "_Browser-only check. DNS, TLS certificate, and editor proxy settings were not verified._");
    return lines.join("\n");
  }

  function download(name, type, text) {
    const url = URL.createObjectURL(new Blob([text], { type }));
    const a = el("a", { href: url, download: name });
    document.body.append(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  async function run() {
    let endpoints;
    try {
      endpoints = selectedEndpoints();
    } catch (err) {
      $("summary").textContent = err.message;
      return;
    }
    const btn = $("run");
    btn.disabled = true;
    btn.textContent = "Checking…";
    $("report-actions").hidden = true;
    $("summary").textContent = `Checking ${endpoints.length} hosts…`;
    const cells = renderTable(endpoints);

    const results = await Promise.all(endpoints.map(async (e, i) => {
      const r = await probe(e);
      cells[i].result.replaceChildren(badge(r.status));
      if (r.detail) cells[i].result.append(el("div", { class: "muted" }, r.detail));
      cells[i].time.textContent = `${r.ms} ms`;
      return { host: e.host, purpose: e.purpose, ...r };
    }));

    const blocked = results.filter((r) => r.status === "blocked");
    const slow = results.filter((r) => r.status === "slow");
    const summary = blocked.length
      ? `${blocked.length} of ${results.length} hosts are blocked: ${blocked.map((r) => r.host).join(", ")}.`
      : slow.length
        ? `All hosts are reachable, but ${slow.length} responded slowly.`
        : `All ${results.length} hosts are reachable from this browser.`;
    $("summary").textContent = summary;

    lastReport = {
      tool: "copilot-connectivity-check",
      date: new Date().toISOString(),
      plan: $("plan").selectedOptions[0].textContent,
      userAgent: navigator.userAgent,
      summary,
      results
    };
    $("report-actions").hidden = false;
    btn.disabled = false;
    btn.textContent = "Run again";
  }

  $("run").addEventListener("click", run);
  $("copy").addEventListener("click", async () => {
    if (!lastReport) return;
    try {
      await navigator.clipboard.writeText(toMarkdown(lastReport));
      $("copy").textContent = "Copied!";
    } catch {
      $("copy").textContent = "Copy failed";
    }
    setTimeout(() => ($("copy").textContent = "Copy report"), 2000);
  });
  $("download-md").addEventListener("click", () => lastReport && download("copilot-connectivity-report.md", "text/markdown", toMarkdown(lastReport)));
  $("download-json").addEventListener("click", () => lastReport && download("copilot-connectivity-report.json", "application/json", JSON.stringify(lastReport, null, 2)));
})();
