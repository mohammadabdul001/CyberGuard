// Security Alerts page JavaScript

document.addEventListener("DOMContentLoaded", () => {
    loadAlerts();
    document.getElementById("refreshAlerts").addEventListener("click", loadAlerts);
    document.getElementById("alertSeverity").addEventListener("change", loadAlerts);
});

async function loadAlerts() {
    const severity = document.getElementById("alertSeverity").value;
    const url = severity === "all" ? "/api/alerts" : `/api/alerts?severity=${severity}`;

    try {
        const data = await apiFetch(url);
        const alerts = data.alerts || [];

        updateStats(alerts);
        renderAlertTable(alerts);
    } catch (err) {
        console.error("Failed to load alerts:", err);
        document.getElementById("alertTable").innerHTML =
            "<tr><td colspan='7'>Error loading alerts.</td></tr>";
    }
}

function updateStats(alerts) {
    document.getElementById("alertTotal").textContent = alerts.length;
    document.getElementById("alertCritical").textContent = alerts.filter(a => a.severity === "Critical").length;
    document.getElementById("alertUnresolved").textContent = alerts.filter(a => a.status === "open").length;
    document.getElementById("alertResolved").textContent = alerts.filter(a => a.status === "resolved").length;
}

function renderAlertTable(alerts) {
    const tbody = document.getElementById("alertTable");
    tbody.innerHTML = "";

    if (!alerts.length) {
        tbody.innerHTML = "<tr><td colspan='7'>No alerts available.</td></tr>";
        return;
    }

    alerts.forEach(alert => {
        const row = document.createElement("tr");
        const date = alert.created_at ? new Date(alert.created_at).toLocaleString() : "--";
        const statusClass = alert.status === "resolved" ? "green" : "orange";

        row.innerHTML = `
            <td>#${alert.id}</td>
            <td>${escapeHtml(alert.title)}</td>
            <td>${escapeHtml(alert.category)}</td>
            <td class="${statusClass}">${escapeHtml(alert.severity)}</td>
            <td>${date}</td>
            <td>${escapeHtml(alert.status)}</td>
            <td>
                <button class="primary-btn" onclick="selectAlert(${alert.id}, '${escapeJs(alert.title)}', '${escapeJs(alert.description)}', '${escapeJs(alert.severity)}', '${escapeJs(alert.category)}', '${escapeJs(alert.status)}')">
                    View
                </button>
                ${alert.status === "open" ? `<button class="secondary-btn" onclick="resolveAlert(${alert.id})">Resolve</button>` : ""}
            </td>
        `;
        tbody.appendChild(row);
    });
}

function selectAlert(id, title, description, severity, category, status) {
    const details = document.getElementById("alertDetails");
    details.innerHTML = `
        <p><strong>Alert ID:</strong> #${id}</p>
        <p><strong>Title:</strong> ${title}</p>
        <p><strong>Category:</strong> ${category}</p>
        <p><strong>Severity:</strong> <span class="${status === 'resolved' ? 'green' : 'orange'}">${severity}</span></p>
        <p><strong>Status:</strong> ${status}</p>
        <p><strong>Description:</strong> ${description}</p>
    `;
    details.classList.remove("empty");

    const btn = document.getElementById("alertAskAI");
    btn.disabled = false;
    btn.onclick = () => askAIAboutAlert(id, title, description, severity, category);
}

async function resolveAlert(alertId) {
    try {
        await apiFetch(`/api/alerts/${alertId}/resolve`, { method: "PATCH" });
        loadAlerts();
        document.getElementById("alertDetails").innerHTML = "<p>Alert resolved.</p>";
        document.getElementById("alertAskAI").disabled = true;
    } catch (err) {
        alert("Failed to resolve alert: " + err.message);
    }
}

async function askAIAboutAlert(id, title, description, severity, category) {
    const question = `Can you explain this security alert in simple language?\n\nTitle: ${title}\nSeverity: ${severity}\nCategory: ${category}\nDescription: ${description}\n\nWhat does this mean and what should I do about it?`;
    const context = { alert: { id, title, description, severity, category } };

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
    const details = document.getElementById("alertDetails");
    details.innerHTML += `<hr><p><strong>AI Explanation:</strong><br>${answer.replace(/\n/g, "<br>")}</p>`;
}

function escapeHtml(text) {
    if (!text) return "";
    const div = document.createElement("div");
    div.textContent = text;
    return div.innerHTML;
}

function escapeJs(text) {
    if (!text) return "";
    return text.replace(/'/g, "\\'").replace(/"/g, '\\"');
}
