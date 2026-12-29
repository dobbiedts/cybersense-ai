// CyberSense AI printable Cyber Essentials report.
// Values are inserted with textContent only.

const CONTROLS = [
    ["CE1", "CE1_firewalls", "Boundary firewalls and internet gateways"],
    ["CE2", "CE2_secure_config", "Secure configuration"],
    ["CE3", "CE3_user_access", "User access control"],
    ["CE4", "CE4_malware_protection", "Malware protection"],
    ["CE5", "CE5_patch_management", "Security update management"],
];
const PASS = 0.7,
    FAIL = 0.5;

const $ = (sel) => document.querySelector(sel);

function el(tag, cls, text) {
    const node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined) node.textContent = String(text);
    return node;
}

async function getJSON(path) {
    const r = await fetch(path, { headers: { Accept: "application/json" } });
    if (!r.ok) throw new Error(`${path}: HTTP ${r.status}`);
    return r.json();
}

function statusOf(score) {
    return score >= PASS ? "pass" : score >= FAIL ? "warn" : "fail";
}

function fact(list, label, value) {
    const row = el("div");
    row.appendChild(el("dt", "", label));
    row.appendChild(el("dd", "", value));
    list.appendChild(row);
}

function fmtTime(t) {
    return t ? String(t).replace("T", " ").replace(/\.\d+Z?$/, "").replace("Z", "") + " UTC" : "-";
}

async function load() {
    const [latest, summary, evidence] = await Promise.all([
        getJSON("/api/ce-latest"), getJSON("/api/summary"), getJSON("/api/evidence-preview"),
    ]);

    if (!latest.result) {
        $("#meta").textContent = "No assessment has been run yet. Run one from the dashboard first.";
        return;
    }
    const res = latest.result;
    const scores = res.ce_scores || {};
    const status = res.status || {};
    const fixes = res.remediation || {};

    $("#meta").textContent = `Assessment: ${fmtTime(latest.timestamp)}  |  ${latest.events_assessed} threat events assessed  |  Engine: ${res.engine || "rules"}`;

    const levels = CONTROLS.map(([code, key]) => status[code] || statusOf(Number(scores[key] === undefined ? 1 : scores[key])));
    const overall = levels.indexOf("fail") >= 0 ? "fail" : levels.indexOf("warn") >= 0 ? "warn" : "pass";
    const overallBox = $("#overall");
    overallBox.textContent = { pass: "All controls pass", warn: "Gaps to review", fail: "Action required" }[overall];
    overallBox.className = `overall ${overall}`;

    const tbody = $("#controls");
    tbody.replaceChildren();
    CONTROLS.forEach(([code, key, name], i) => {
        const score = Number(scores[key] === undefined ? 1 : scores[key]);
        const tr = el("tr");
        const nameCell = el("td");
        nameCell.appendChild(el("strong", "", code));
        nameCell.appendChild(document.createTextNode(` ${name}`));
        tr.appendChild(nameCell);
        tr.appendChild(el("td", "score", score.toFixed(2)));
        const st = el("td");
        st.appendChild(el("span", `status ${levels[i]}`, levels[i]));
        tr.appendChild(st);
        const fix = fixes[code];
        tr.appendChild(el("td", fix ? "fix" : "fix none", fix || "No action indicated by current evidence."));
        tbody.appendChild(tr);
    });

    const facts = $("#facts");
    facts.replaceChildren();
    fact(facts, "Threats detected", summary.total);
    fact(facts, "SQL injection attempts", summary.sqli.total);
    fact(facts, "Cross-site scripting attempts", summary.xss.total);
    fact(facts, "High or critical severity", summary.high_severity);

    const layers = $("#layers");
    layers.replaceChildren();
    fact(layers, "Blocked by WAF signatures", summary.waf);
    fact(layers, "Caught by AI models", summary.ai);
    fact(layers, "SQL injection: WAF / AI", `${summary.sqli.waf} / ${summary.sqli.ai}`);
    fact(layers, "XSS: WAF / AI", `${summary.xss.waf} / ${summary.xss.ai}`);

    const rules = [];
    ["sqli", "xss"].forEach((a) => Object.entries(summary[a].rules || {}).forEach(([r, n]) => rules.push([r, n])));
    rules.sort((p, q) => q[1] - p[1]);
    $("#rules").textContent = rules.length ?
        rules.slice(0, 6).map(([r, n]) => `${r} (${n})`).join(", ") + ". 942xxx are SQL injection rules and 941xxx are XSS rules from the OWASP Core Rule Set." :
        "No WAF blocks in the last 24 hours.";

    $("#evidence").textContent = evidence.evidence || "No threats in the last 24 hours.";
}

document.addEventListener("DOMContentLoaded", () => {
    $("#print").addEventListener("click", () => window.print());
    load().catch((err) => { $("#meta").textContent = `Could not load report data: ${err.message}`; });
});