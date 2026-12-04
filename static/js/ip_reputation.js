// IP Reputation Checker page JavaScript

let lastResult = null;

document.addEventListener("DOMContentLoaded", () => {
    loadHistory();

    document.getElementById("ipLookupForm")
        .addEventListener("submit", checkIP);

    document.getElementById("ipAskAI")
        .addEventListener("click", askAIAboutIP);
});

async function checkIP(e) {
    e.preventDefault();


    const ip = document.getElementById("ipAddress").value.trim();
    if (!ip) {
        alert("Please enter an IP address.");
        return;
    }

    const status = document.getElementById("ipLookupStatus");
    status.textContent = "Checking IP reputation...";
    status.className = "";

    try {
        const result = await apiFetch("/api/ip-reputation", {
            method: "POST",
            body: JSON.stringify({ ip }),
        });

        lastResult = result;
        if (result.status !== "Completed") {
        status.textContent = result.message || "IP lookup could not be completed.";
        status.className = "red";
        displayResult(result);
        document.getElementById("ipAskAI").disabled = true;
        return;
}
        window.lastIPResult = result;
        displayResult(result);
        status.textContent = "Lookup complete.";
        status.className = "green";

        document.getElementById("ipAskAI").disabled = false;
    } catch (err) {
        status.textContent = "Error: " + err.message;
        status.className = "red";
    }
}

function displayResult(result) {
    document.getElementById("checkedIP").textContent = result.ip || "--";
    document.getElementById("ipRisk").textContent = (result.reputation || "unknown").toUpperCase();
    document.getElementById("ipReports").textContent = result.score ?? "--";
    document.getElementById("ipSource").textContent = result.source || "local";

    const risk = (result.reputation || "unknown").toLowerCase();
    const riskEl = document.getElementById("ipRisk");
    riskEl.className = risk === "malicious" ? "red" : risk === "suspicious" ? "orange" : "green";

    const details = document.getElementById("ipDetails");
    let detailHtml = `
        <p><strong>IP Address:</strong> ${escapeHtml(result.ip)}</p>
        <p><strong>Reputation:</strong> ${escapeHtml(result.reputation || "unknown")}</p>
        <p><strong>Score:</strong> ${result.score ?? "N/A"}</p>
        <p><strong>Source:</strong> ${escapeHtml(result.source || "local")}</p>
        <p><strong>Local Check:</strong> ${result.local ? "Yes (no API key configured)" : "No (remote threat-intelligence API)"}</p>
    `;

    if (result.details) {
        detailHtml += `<p><strong>Details:</strong> ${escapeHtml(typeof result.details === "string" ? result.details : JSON.stringify(result.details).substring(0, 500))}</p>`;
    }

    details.innerHTML = detailHtml;
    details.classList.remove("empty");

    document.getElementById("ipAIAdvice").innerHTML = "<p>Complete an IP lookup to receive additional guidance.</p>";
}

async function askAIAboutIP() {
    if (!lastResult) return;

    const question = `Explain this IP reputation result and whether this IP is dangerous:\n\nIP: ${lastResult.ip}\nReputation: ${lastResult.reputation}\nScore: ${lastResult.score}\nSource: ${lastResult.source}\n\nIs this IP safe to connect to? What should I do if I see connections to this IP?`;
    const context = { ip_reputation: lastResult };

    try {
        const result = await apiFetch("/api/ai-assistant", {
            method: "POST",
            body: JSON.stringify({ question, context }),
        });
        showAIAnswer(result.answer || "No response from AI assistant.");
    } catch (err) {
        alert("AI assistant unavailable: " + err.message);
    }
}

function showAIAnswer(answer) {
    const advice = document.getElementById("ipAIAdvice");
    advice.innerHTML = `<p><strong>AI Analysis:</strong><br>${answer.replace(/\n/g, "<br>")}</p>`;
}

async function loadHistory() {
    try {
        const data = await apiFetch("/api/ip-history");
        const history = data.history || [];

        const tbody = document.getElementById("ipHistory");
        tbody.innerHTML = "";

        if (!history.length) {
            tbody.innerHTML = "<tr><td colspan='4'>No lookup history available.</td></tr>";
            return;
        }

        history.forEach(h => {
            const row = document.createElement("tr");
            row.innerHTML = `
                <td>${escapeHtml(h.ip_address)}</td>
                <td>${escapeHtml(h.reputation || "unknown")}</td>
                <td>${escapeHtml(h.source || "local")}</td>
                <td>${h.checked_at ? new Date(h.checked_at).toLocaleString() : "--"}</td>
            `;
            tbody.appendChild(row);
        });
    } catch (err) {
        console.error("Failed to load IP history:", err);
    }
}

function escapeHtml(text) {
    if (!text) return "";
    const div = document.createElement("div");
    div.textContent = text;
    return div.innerHTML;
}
