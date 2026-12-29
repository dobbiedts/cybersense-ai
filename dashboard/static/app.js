// CyberSense AI dashboard.
// Every value from the API is inserted with textContent, never innerHTML:
// payloads and URIs on this page are real attack strings.

const REFRESH_MS = 10000;
const PASS = 0.7,
    FAIL = 0.5;
const CONTROLS = [
    ["CE1_firewalls", "CE1 Boundary firewalls", "#4ea1ff"],
    ["CE2_secure_config", "CE2 Secure configuration", "#e0a83a"],
    ["CE3_user_access", "CE3 User access control", "#3fb37f"],
    ["CE4_malware_protection", "CE4 Malware protection", "#9a7cf0"],
    ["CE5_patch_management", "CE5 Patch management", "#e5534b"],
];

const $ = (sel) => document.querySelector(sel);

function el(tag, opts = {}, ...children) {
    const node = document.createElement(tag);
    if (opts.cls) node.className = opts.cls;
    if (opts.text !== undefined) node.textContent = String(opts.text);
    if (opts.title) node.title = opts.title;
    children.forEach((c) => c && node.appendChild(c));
    return node;
}

function svg(tag, attrs = {}) {
    const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
    Object.entries(attrs).forEach(([k, v]) => node.setAttribute(k, v));
    return node;
}

async function getJSON(path) {
    const r = await fetch(path, { headers: { Accept: "application/json" } });
    if (!r.ok) throw new Error(`${path}: HTTP ${r.status}`);
    return r.json();
}

const status = (s) => (s >= PASS ? "pass" : s >= FAIL ? "warn" : "fail");
const fmtTime = (t) => (t ? String(t).replace("T", " ").replace(/\.\d+Z?$/, "").replace("Z", "") : "-");
const num = (v, d = 2) => (v === null || v === undefined ? "-" : Number(v).toFixed(d));
// Score for one control; a missing score counts as 1 (no evidence against it)
const scoreOf = (scores, key) => (scores && scores[key] !== undefined && scores[key] !== null ? Number(scores[key]) : 1);

function emptyRow(tbody, cols, text) {
    const tr = el("tr");
    const td = el("td", { cls: "empty", text });
    td.colSpan = cols;
    tr.appendChild(td);
    tbody.appendChild(tr);
}

function fillTable(id, rows, cols, render, emptyText) {
    const tbody = $(`#${id} tbody`);
    tbody.replaceChildren();
    if (!rows.length) return emptyRow(tbody, cols, emptyText);
    rows.forEach((r) => tbody.appendChild(render(r)));
}

function cell(text, cls) {
    return el("td", { text, cls, title: cls === "code" ? String(text) : undefined });
}

function pillCell(text, cls) {
    const td = el("td");
    td.appendChild(el("span", { cls: `pill ${cls || ""}`, text }));
    return td;
}

// ---------------------------------------------------------------- sections
function renderRisk(attack, cfg) {
    const card = $(`#risk-${attack}`);
    const level = card.querySelector('[data-field="level"]');
    if (!cfg || cfg.error) {
        level.textContent = "unreachable";
        level.className = "risk-level";
        return;
    }
    level.textContent = cfg.risk_level;
    level.className = `risk-level ${cfg.risk_level}`;
    card.querySelector('[data-field="escalation"]').textContent = `+${cfg.severity_escalation}`;
    card.querySelector('[data-field="watch"]').textContent =
        cfg.watch_threshold === null || cfg.watch_threshold === undefined ? "off" : cfg.watch_threshold;
    card.querySelector('[data-field="detect"]').textContent = cfg.detection_threshold;
}

function renderStats(s) {
    const box = $("#stats");
    box.replaceChildren();
    const items = [
        ["Threats", s.total],
        ["SQL injection", s.sqli.total],
        ["XSS", s.xss.total],
        ["High severity", s.high_severity],
        ["Blocked by WAF", s.waf],
        ["Caught by AI", s.ai],
    ];
    items.forEach(([k, v]) => box.appendChild(el("div", { cls: "stat" },
        el("div", { cls: "v", text: v }), el("div", { cls: "k", text: k }))));
}

function renderCeBars(data) {
    const box = $("#ce-bars");
    box.replaceChildren();
    if (!data || !data.scores) {
        box.appendChild(el("div", { cls: "empty", text: "No assessment yet. Run one to see scores." }));
        $("#ce-time").textContent = "";
        return;
    }
    $("#ce-time").textContent = `(${fmtTime(data.timestamp)} UTC)`;
    CONTROLS.forEach(([key, label]) => {
        const score = scoreOf(data.scores, key);
        const st = status(score);
        const fill = el("div", { cls: `ce-fill ${st}` });
        fill.style.width = `${Math.max(2, score * 100)}%`;
        const track = el("div", { cls: "ce-track" }, fill);
        [FAIL, PASS].forEach((m) => {
            const mark = el("div", { cls: "ce-mark" });
            mark.style.left = `${m * 100}%`;
            track.appendChild(mark);
        });
        const scoreBox = el("div", { cls: "ce-score", text: score.toFixed(2) });
        scoreBox.appendChild(el("span", { cls: `tag ${st}`, text: st }));
        box.appendChild(el("div", { cls: "ce-row" }, el("div", { cls: "ce-name", text: label }), track, scoreBox));
    });
}

function renderTrend(history) {
    const box = $("#ce-trend");
    const legend = $("#ce-trend-legend");
    box.replaceChildren();
    legend.replaceChildren();
    if (!history.length) {
        box.appendChild(el("div", { cls: "empty", text: "No assessments yet." }));
        return;
    }
    const W = 600,
        H = 220,
        L = 34,
        R = 10,
        T = 10,
        B = 26;
    const x = (i) => L + (history.length === 1 ? (W - L - R) / 2 : (i * (W - L - R)) / (history.length - 1));
    const y = (v) => T + (1 - v) * (H - T - B);
    const chart = svg("svg", {
        viewBox: `0 0 ${W} ${H}`,
        preserveAspectRatio: "none",
        role: "img",
        "aria-label": "Cyber Essentials control scores over time"
    });

    [
        [0, "0"],
        [FAIL, "0.5"],
        [PASS, "0.7"],
        [1, "1.0"]
    ].forEach(([v, label]) => {
        chart.appendChild(svg("line", {
            x1: L,
            x2: W - R,
            y1: y(v),
            y2: y(v),
            class: "axis",
            "stroke-dasharray": v === FAIL || v === PASS ? "4 4" : ""
        }));
        const t = svg("text", { x: L - 6, y: y(v) + 3, "text-anchor": "end", class: "tick" });
        t.textContent = label;
        chart.appendChild(t);
    });
    [0, history.length - 1].forEach((i) => {
        const t = svg("text", { x: x(i), y: H - 8, "text-anchor": i === 0 ? "start" : "end", class: "tick" });
        t.textContent = fmtTime(history[i].timestamp).slice(5, 16);
        chart.appendChild(t);
    });

    CONTROLS.forEach(([key, label, color]) => {
        const pts = history.map((h, i) => `${x(i)},${y(scoreOf(h.scores, key))}`).join(" ");
        chart.appendChild(svg("polyline", {
            points: pts,
            fill: "none",
            stroke: color,
            "stroke-width": 2,
            "vector-effect": "non-scaling-stroke"
        }));
        history.forEach((h, i) => chart.appendChild(svg("circle", {
            cx: x(i),
            cy: y(scoreOf(h.scores, key)),
            r: 2.5,
            fill: color
        })));
        const item = el("span");
        const sw = el("span", { cls: "swatch" });
        sw.style.background = color;
        item.appendChild(sw);
        item.appendChild(document.createTextNode(label.split(" ")[0]));
        legend.appendChild(item);
    });
    box.appendChild(chart);
}

function renderSplit(s) {
    const box = $("#split");
    box.replaceChildren();
    [
        ["SQL injection", s.sqli],
        ["XSS", s.xss]
    ].forEach(([label, d]) => {
        const total = d.waf + d.ai;
        const bar = el("div", { cls: "split-bar" });
        if (total) {
            [
                ["waf", d.waf],
                ["ai", d.ai]
            ].forEach(([cls, n]) => {
                const seg = el("div", { cls, title: `${n} ${cls === "waf" ? "blocked by WAF" : "caught by AI"}` });
                seg.style.width = `${(100 * n) / total}%`;
                bar.appendChild(seg);
            });
        }
        box.appendChild(el("div", { cls: "split-row" },
            el("div", { cls: "split-label" }, el("span", { text: label }),
                el("span", { text: total ? `WAF ${d.waf} / AI ${d.ai}` : "none" })),
            bar));
    });
    const legend = el("p", { cls: "legend" });
    [
        ["waf", "ModSecurity signatures"],
        ["ai", "AI models (ML/DL)"]
    ].forEach(([cls, text]) => {
        const item = el("span");
        item.appendChild(el("span", { cls: `swatch ${cls}` }));
        item.appendChild(document.createTextNode(text));
        legend.appendChild(item);
    });
    box.appendChild(legend);
}

function renderRules(s) {
    const box = $("#rules");
    box.replaceChildren();
    const rows = [];
    ["sqli", "xss"].forEach((a) => Object.entries(s[a].rules || {}).forEach(([rule, n]) => rows.push([a, rule, n])));
    rows.sort((p, q) => q[2] - p[2]);
    if (!rows.length) {
        box.appendChild(el("div", { cls: "empty", text: "No WAF blocks in the last 24 hours." }));
        return;
    }
    const max = rows[0][2];
    rows.slice(0, 8).forEach(([attack, rule, n]) => {
        const bar = el("div", { cls: `rule-bar ${attack}`, title: attack });
        bar.style.width = `${(100 * n) / max}%`;
        box.appendChild(el("div", { cls: "rule-row" }, el("span", { text: rule }), el("div", {}, bar), el("span", { text: n })));
    });
    box.appendChild(el("p", { cls: "legend", text: "942xxx = SQL injection rules, 941xxx = XSS rules (OWASP CRS)" }));
}

// ---------------------------------------------------------------- refresh
async function refresh() {
    const results = await Promise.allSettled([
        getJSON("/api/summary"), getJSON("/api/ce-scores"), getJSON("/api/ce-history"),
        getJSON("/api/events"), getJSON("/api/watchlist"), getJSON("/api/waf-events"),
        getJSON("/api/feedback"), getJSON("/api/evidence-preview"),
        getJSON("/api/config/sqli"), getJSON("/api/config/xss"),
    ]);
    const [summary, ce, history, events, watch, waf, feedback, evidence, cfgSqli, cfgXss] =
    results.map((r) => (r.status === "fulfilled" ? r.value : null));

    renderRisk("sqli", cfgSqli);
    renderRisk("xss", cfgXss);
    if (summary) { renderStats(summary);
        renderSplit(summary);
        renderRules(summary); }
    renderCeBars(ce && ce.scores ? ce : null);
    renderTrend(history ? history.history : []);

    fillTable("events", events ? events.events : [], 6, (e) => {
        const tr = el("tr");
        tr.append(cell(fmtTime(e.timestamp)), cell(e.attack_type.toUpperCase()),
            pillCell(e.source === "waf" ? "WAF" : "AI", e.source),
            cell(e.source === "waf" ? "-" : e.ml_verdict), cell(e.source === "waf" ? "-" : e.dl_verdict),
            pillCell(e.severity, e.severity));
        return tr;
    }, "No threat events yet.");

    fillTable("watchlist", watch ? watch.watchlist : [], 5, (w) => {
        const tr = el("tr");
        tr.append(cell(fmtTime(w.timestamp)), cell(w.attack_type.toUpperCase()),
            cell(num(w.ml_score)), cell(num(w.dl_score)), cell(w.payload, "code"));
        return tr;
    }, "Nothing on the watchlist. It only fills at elevated or critical risk.");

    fillTable("waf", waf ? waf.waf_events : [], 4, (w) => {
        const tr = el("tr");
        tr.append(cell(fmtTime(w.timestamp)), cell(w.attack_type.toUpperCase()),
            cell(w.rule_ids.join(", ")), cell(`${w.method} ${w.uri}`, "code"));
        return tr;
    }, "No WAF blocks recorded.");

    fillTable("feedback", feedback ? feedback.risk_log : [], 5, (f) => {
        const tr = el("tr");
        tr.append(cell(fmtTime(f.timestamp)), cell(f.trigger),
            pillCell(f.sqli_risk, f.sqli_risk), pillCell(f.xss_risk, f.xss_risk), cell(f.events_assessed));
        return tr;
    }, "No assessments yet.");

    $("#evidence").textContent = evidence && evidence.evidence ?
        evidence.evidence : "No threats in the last 24 hours, so there is no report to send.";

    const failed = results.filter((r) => r.status === "rejected").length;
    $("#updated").textContent = failed ?
        `Updated ${new Date().toLocaleTimeString()} (${failed} source${failed > 1 ? "s" : ""} unreachable)` :
        `Updated ${new Date().toLocaleTimeString()}`;
}

function notice(text, ok) {
    const n = $("#notice");
    n.textContent = text;
    n.className = ok ? "notice ok" : "notice";
    n.hidden = false;
}

async function runAssessment() {
    const btn = $("#run");
    btn.disabled = true;
    btn.textContent = "Assessing...";
    try {
        const r = await fetch("/api/push-evidence", {
            method: "POST",
            headers: { "X-Requested-With": "cybersense-dashboard" },
        });
        const body = await r.json();
        if (body.status === "assessed") {
            const p = body.feedback_applied.plan;
            notice(`Assessment done: ${body.events_processed} events. SQLi risk ${p.sqli.risk_level}, XSS risk ${p.xss.risk_level}.`, true);
        } else if (body.status === "no_threats") {
            notice("No threats in the last 24 hours, so there was nothing to assess.", true);
        } else {
            notice(`Assessment failed: ${body.error || body.status || r.status}`);
        }
    } catch (err) {
        notice(`Assessment failed: ${err.message}`);
    } finally {
        btn.disabled = false;
        btn.textContent = "Run assessment";
        refresh();
    }
}

// ---------------------------------------------------------------- demo controls
const LAYER_LABEL = {
    waf: "Blocked by WAF",
    ai: "Blocked by AI",
    allowed: "Allowed",
    error: "Detection unavailable",
    other: "Other",
};

function setDemoButtons(disabled) {
    document.querySelectorAll(".demo-buttons button").forEach((b) => { b.disabled = disabled; });
}

async function postJSON(path) {
    const r = await fetch(path, { method: "POST", headers: { "X-Requested-With": "cybersense-dashboard" } });
    const body = await r.json();
    if (!r.ok) throw new Error(body.error || `HTTP ${r.status}`);
    return body;
}

function renderSimulation(res) {
    const summary = $("#sim-summary");
    summary.replaceChildren();
    const head = el("span");
    head.appendChild(el("strong", { text: `${res.sent} requests` }));
    head.appendChild(document.createTextNode(` in ${res.seconds}s:`));
    summary.appendChild(head);
    ["waf", "ai", "allowed", "error"].forEach((k) => {
        if (res.counts[k]) summary.appendChild(el("span", { cls: `pill ${k}`, text: `${LAYER_LABEL[k]}: ${res.counts[k]}` }));
    });
    summary.hidden = false;

    fillTable("sim", res.results, 3, (r) => {
        const tr = el("tr");
        tr.append(cell(r.name), cell(r.request, "code"), pillCell(LAYER_LABEL[r.layer], r.layer));
        return tr;
    }, "No requests sent.");
    $("#sim-wrap").hidden = false;
}

async function runScenario(btn) {
    const label = btn.textContent;
    setDemoButtons(true);
    btn.textContent = "Sending...";
    try {
        renderSimulation(await postJSON(`/api/simulate/${btn.dataset.scenario}`));
    } catch (err) {
        notice(`Simulation failed: ${err.message}`);
    } finally {
        btn.textContent = label;
        setDemoButtons(false);
        setTimeout(refresh, 2500); // give the WAF logger a moment to record ModSecurity blocks
    }
}

let resetArmed = null;
async function resetDemo() {
    const btn = $("#reset");
    if (!resetArmed) {
        // Two-step confirm without a browser dialog
        btn.textContent = "Click again to wipe all data";
        btn.classList.add("confirm");
        resetArmed = setTimeout(() => {
            btn.textContent = "Reset demo";
            btn.classList.remove("confirm");
            resetArmed = null;
        }, 4000);
        return;
    }
    clearTimeout(resetArmed);
    resetArmed = null;
    btn.classList.remove("confirm");
    btn.textContent = "Resetting...";
    setDemoButtons(true);
    try {
        const body = await postJSON("/api/demo/reset");
        const n = Object.values(body.cleared).reduce((a, b) => a + b, 0);
        notice(`Demo reset: ${n} records cleared, both APIs back to normal risk.`, true);
        $("#sim-summary").hidden = true;
        $("#sim-wrap").hidden = true;
    } catch (err) {
        notice(`Reset failed: ${err.message}`);
    } finally {
        btn.textContent = "Reset demo";
        setDemoButtons(false);
        refresh();
    }
}

document.addEventListener("DOMContentLoaded", () => {
    $("#run").addEventListener("click", runAssessment);
    document.querySelectorAll("[data-scenario]").forEach((b) => b.addEventListener("click", () => runScenario(b)));
    $("#reset").addEventListener("click", resetDemo);
    refresh();
    setInterval(refresh, REFRESH_MS);
});