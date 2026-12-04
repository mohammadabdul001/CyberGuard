
function getVulnerabilityHeaders() {
    const csrfToken =
        document.querySelector('meta[name="csrf-token"]')?.getAttribute("content") ||
        document.querySelector('input[name="csrf_token"]')?.value;

    if (!csrfToken) {
        throw new Error("CSRF token not found. Check base.html.");
    }

    return {
        "Content-Type": "application/json",
        "X-CSRFToken": csrfToken
    };
}

document.addEventListener("DOMContentLoaded", () => {
    const startButton = document.getElementById("startVulnerabilityScan");
    const pipButton = document.getElementById("runPipAudit");
    const banditButton = document.getElementById("runBandit");

    startButton?.addEventListener("click", () => runScan("pip-audit"));
    pipButton?.addEventListener("click", () => runScan("pip-audit"));
    banditButton?.addEventListener("click", () => runScan("bandit"));

    loadResults();
});

async function loadResults() {
    try {
        const data = await apiFetch("/api/vulnerability-results");

        if (!data.success) {
            throw new Error(data.error || "Could not load scan results.");
        }

        const results = Array.isArray(data.results) ? data.results : [];
        updateStats(results);
        renderVulnTable(results);
    } catch (err) {
        console.error("Failed to load vulnerability results:", err);
        renderMessage("Could not load previous scan results.");
    }
}

async function runScan(tool = "pip-audit") {
    const buttons = [
        document.getElementById("startVulnerabilityScan"),
        document.getElementById("runPipAudit"),
        document.getElementById("runBandit")
    ].filter(Boolean);

    buttons.forEach(button => {
        button.disabled = true;
        button.dataset.originalText = button.textContent;
        button.textContent = "Scanning...";
    });

    try {
        const data = await apiFetch("/api/vulnerabilities", {
            method: "POST",
            headers: getVulnerabilityHeaders(),
            body: JSON.stringify({ tool })
        });

        if (!data.success) {
            throw new Error(data.error || "The scan did not complete.");
        }

        const vulnerabilities = Array.isArray(data.vulnerabilities)
            ? data.vulnerabilities
            : [];

        updateStats(vulnerabilities);
        renderVulnTable(vulnerabilities);

        const advice = document.getElementById("vulnerabilityAdvice");
        if (advice) {
            advice.textContent =
                `${tool} scan completed. ${vulnerabilities.length} finding(s) reported.`;
            advice.classList.remove("empty");
        }

        await loadResults();
    } catch (err) {
        console.error("Vulnerability scan failed:", err);
        alert("Vulnerability scan failed: " + err.message);
    } finally {
        buttons.forEach(button => {
            button.disabled = false;
            button.textContent = button.dataset.originalText || "Run Scan";
        });
    }
}

function updateStats(vulns) {
    const total = document.getElementById("vulnTotal");
    const critical = document.getElementById("vulnCritical");
    const high = document.getElementById("vulnHigh");
    const packages = document.getElementById("packagesChecked");

    if (total) total.textContent = vulns.length;
    if (critical) {
        critical.textContent = vulns.filter(
            v => String(v.severity).toLowerCase() === "critical"
        ).length;
    }
    if (high) {
        high.textContent = vulns.filter(
            v => String(v.severity).toLowerCase() === "high"
        ).length;
    }

    if (packages) {
        packages.textContent = new Set(
            vulns.map(v => v.package).filter(Boolean)
        ).size;
    }
}

function renderVulnTable(vulns) {
    const tbody = document.getElementById("vulnerabilityTable");
    if (!tbody) return;

    tbody.replaceChildren();

    if (!vulns.length) {
        renderMessage("No vulnerability findings were reported.");
        return;
    }

    vulns.forEach(vulnerability => {
        const row = document.createElement("tr");
        const severity = vulnerability.severity || "Unknown";
        const severityLower = severity.toLowerCase();

        const severityClass =
            severityLower === "critical" ? "red" :
            severityLower === "high" ? "orange" :
            severityLower === "medium" ? "orange" : "";

        const values = [
            vulnerability.package || "Unknown",
            vulnerability.advisory || vulnerability.issue || vulnerability.id || "",
            vulnerability.installed_version || "N/A",
            severity
        ];

        values.forEach((value, index) => {
            const cell = document.createElement("td");
            cell.textContent = value;

            if (index === 3 && severityClass) {
                cell.className = severityClass;
            }

            row.appendChild(cell);
        });

        const actionCell = document.createElement("td");
        const button = document.createElement("button");

        button.type = "button";
        button.className = "primary-btn";
        button.textContent = "View Fix";
        button.addEventListener("click", () => selectVuln(vulnerability));

        actionCell.appendChild(button);
        row.appendChild(actionCell);
        tbody.appendChild(row);
    });
}

function renderMessage(message) {
    const tbody = document.getElementById("vulnerabilityTable");
    if (!tbody) return;

    const row = document.createElement("tr");
    const cell = document.createElement("td");

    cell.colSpan = 5;
    cell.textContent = message;

    row.appendChild(cell);
    tbody.replaceChildren(row);
}

function selectVuln(v) {
    const advice = document.getElementById("vulnerabilityAdvice");
    const askButton = document.getElementById("vulnerabilityAskAI");

    if (!advice || !askButton) return;

    advice.replaceChildren();

    const details = [
        ["Package / File", v.package],
        ["Installed Version", v.installed_version],
        ["Fixed Version", v.fixed_version || "Not available"],
        ["Severity", v.severity || "Unknown"],
        ["Advisory", v.advisory || v.issue || v.id || "No description available"],
        ["Tool", v.tool || "Unknown"]
    ];

    details.forEach(([label, value]) => {
        const paragraph = document.createElement("p");
        const strong = document.createElement("strong");

        strong.textContent = label + ": ";
        paragraph.appendChild(strong);
        paragraph.appendChild(document.createTextNode(value || "N/A"));
        advice.appendChild(paragraph);
    });

    const action = document.createElement("p");
    action.textContent =
        "Review the package's official advisory and update to a version confirmed to contain the fix.";
    advice.appendChild(action);

    advice.classList.remove("empty");
    askButton.disabled = false;
    askButton.onclick = () => askAIAboutVuln(v);
}

async function askAIAboutVuln(v) {
    const question =
        `Explain this security finding and how to address it:\n\n` +
        `Package or file: ${v.package || "Unknown"}\n` +
        `Installed version: ${v.installed_version || "N/A"}\n` +
        `Fixed version: ${v.fixed_version || "Not provided"}\n` +
        `Severity: ${v.severity || "Unknown"}\n` +
        `Advisory: ${v.advisory || v.issue || v.id || "Not provided"}\n\n` +
        `Explain how to verify the recommended fix. Do not assume a fixed version if one is not provided.`;

    try {
        const result = await apiFetch("/api/ai-assistant", {
    method: "POST",
    headers: getVulnerabilityHeaders(),
    body: JSON.stringify({
        question,
        context: { vulnerabilities: [v] }
    })
});


        if (!result.success) {
            throw new Error(result.error || "AI assistant returned no answer.");
        }

        showAIAnswer(result.answer || "No response from AI assistant.");
    } catch (err) {
        alert("AI assistant unavailable: " + err.message);
    }
}

function showAIAnswer(answer) {
    const advice = document.getElementById("vulnerabilityAdvice");
    if (!advice) return;

    const divider = document.createElement("hr");
    const heading = document.createElement("h4");
    const paragraph = document.createElement("p");

    heading.textContent = "AI Guidance";
    paragraph.textContent = answer;

    advice.append(divider, heading, paragraph);
}
