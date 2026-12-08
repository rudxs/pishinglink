// PhishGuard front-end: talks to the Python API in app.py
(function () {
  const $ = (sel) => document.querySelector(sel);
  const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const level = (r) => (r.verdict === "Potentially Safe" ? "safe" : r.risk_level === "High" ? "high" : "medium");
  const label = (r) => (r.verdict === "Potentially Safe" ? "Potentially Safe" : r.risk_level === "High" ? "Suspicious · High risk" : "Suspicious");
  const history = [];

  // ---------------- tabs ----------------
  function showTab(name) {
    document.querySelectorAll(".tab").forEach((t) => t.classList.toggle("active", t.dataset.tab === name));
    $("#tab-single").hidden = name !== "single";
    $("#tab-batch").hidden = name !== "batch";
  }
  document.querySelectorAll(".tab").forEach((t) => t.addEventListener("click", () => showTab(t.dataset.tab)));

  // ---------------- single URL ----------------
  async function analyze(url) {
    $("#error").hidden = true;
    const btn = $("#analyze-btn");
    btn.disabled = true;
    btn.textContent = "Analyzing…";
    try {
      const res = await fetch("/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "Analysis failed");
      render(data);
      addHistory(data);
    } catch (err) {
      $("#result").hidden = true;
      $("#error").textContent = err.message;
      $("#error").hidden = false;
    } finally {
      btn.disabled = false;
      btn.textContent = "Analyze URL";
    }
  }

  function render(r) {
    const lv = level(r);
    const box = $("#verdict");
    box.className = "card verdict " + lv;
    $("#verdict-tag").textContent = label(r);
    $("#verdict-url").textContent = r.url;
    $("#verdict-meta").textContent =
      `Risk score ${r.score}/100 · ${r.flagged_count} of ${r.check_count} checks flagged · threshold ${r.threshold}`;
    $("#score").textContent = r.score;
    const circ = 2 * Math.PI * 50;
    $("#gauge-fg").style.strokeDashoffset = String(circ * (1 - Math.max(r.score, 2) / 100));

    $("#reasons").innerHTML = r.top_reasons.length
      ? r.top_reasons.map((t) => `<li>${esc(t)}</li>`).join("")
      : "<li>No warning signs found in the URL.</li>";

    const P = r.parts;
    const rows = [
      ["Protocol", P.scheme.toUpperCase()],
      ["Hostname", P.hostname],
      ["Registered domain", P.registered_domain],
      ["Top-level domain", P.tld ? "." + P.tld : "-"],
      ["Subdomain", P.subdomain],
      ["Port", P.port],
      ["Path", P.path],
      ["Query", P.query],
      ["URL length", P.length + " characters"],
    ];
    $("#parts").innerHTML = rows.map(([k, v]) => `<tr><th>${k}</th><td>${esc(v)}</td></tr>`).join("");

    let html = "";
    let lastCat = "";
    r.checks.forEach((c) => {
      if (c.category !== lastCat) {
        html += `<div class="cat">${c.category}</div>`;
        lastCat = c.category;
      }
      html += `<div class="check">
        <span class="icon ${c.flagged ? "bad" : "ok"}">${c.flagged ? "!" : "✓"}</span>
        <div><div class="check-name">${esc(c.name)}</div><div class="check-detail">${esc(c.detail)}</div></div>
        <span class="pts ${c.points ? "" : "zero"}">${c.points ? "+" + c.points : "0"}</span>
      </div>`;
    });
    $("#checks").innerHTML = html;
    $("#check-summary").textContent = `(${r.check_count - r.flagged_count} passed, ${r.flagged_count} flagged)`;
    $("#result").hidden = false;
  }

  function addHistory(r) {
    history.unshift(r);
    if (history.length > 8) history.pop();
    $("#history tbody").innerHTML = history
      .map((h) => `<tr><td class="mono">${esc(h.url)}</td><td>${h.score}</td><td><span class="badge ${level(h)}">${label(h)}</span></td></tr>`)
      .join("");
    $("#history-card").hidden = false;
  }

  $("#url-form").addEventListener("submit", (e) => {
    e.preventDefault();
    analyze($("#url-input").value);
  });
  document.querySelectorAll(".chip").forEach((c) =>
    c.addEventListener("click", () => {
      $("#url-input").value = c.dataset.url;
      analyze(c.dataset.url);
    })
  );

  // ---------------- batch ----------------
  async function loadSamples() {
    const res = await fetch("/api/samples");
    const data = await res.json();
    $("#batch-input").value = data.samples.map((s) => s.url).join("\n");
  }

  async function runBatch() {
    const urls = $("#batch-input").value.split("\n").map((s) => s.trim()).filter(Boolean);
    if (!urls.length) return;
    const res = await fetch("/api/batch", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ urls }),
    });
    const data = await res.json();
    const ok = data.results.filter((r) => !r.error);
    const sus = ok.filter((r) => r.verdict === "Suspicious").length;
    $("#batch-stats").innerHTML = `
      <div class="stat"><b>${data.results.length}</b><span>URLs scanned</span></div>
      <div class="stat s"><b>${ok.length - sus}</b><span>Potentially safe</span></div>
      <div class="stat d"><b>${sus}</b><span>Suspicious</span></div>
      <div class="stat"><b>${data.results.length - ok.length}</b><span>Invalid input</span></div>`;
    $("#batch-table tbody").innerHTML = data.results
      .map((r, i) =>
        r.error
          ? `<tr><td>${i + 1}</td><td class="mono">${esc(r.url)}</td><td>-</td><td><span class="badge medium">Invalid</span></td><td>${esc(r.error)}</td></tr>`
          : `<tr><td>${i + 1}</td><td class="mono">${esc(r.url)}</td><td>${r.score}</td><td><span class="badge ${level(r)}">${label(r)}</span></td><td class="small">${esc(r.top_reason)}</td></tr>`
      )
      .join("");
    $("#batch-result").hidden = false;
  }

  $("#batch-btn").addEventListener("click", runBatch);
  $("#load-samples").addEventListener("click", loadSamples);

  // ---------------- deep links (?url=..., ?tab=batch&demo=1) ----------------
  const qs = new URLSearchParams(location.search);
  if (qs.get("tab") === "batch") {
    showTab("batch");
    if (qs.get("urls")) {
      $("#batch-input").value = qs.get("urls").split("|").join("\n");
      runBatch();
    } else if (qs.get("demo")) loadSamples().then(runBatch);
  } else if (qs.get("url")) {
    $("#url-input").value = qs.get("url");
    analyze(qs.get("url"));
  }
})();
