// Login Activity page JavaScript

document.addEventListener("DOMContentLoaded", () => {
    loadLogins();
    document.getElementById("refreshLogins").addEventListener("click", loadLogins);
    document.getElementById("loginFilter").addEventListener("change", loadLogins);
});

async function loadLogins() {
    const filter = document.getElementById("loginFilter").value;
    const url = filter === "all" ? "/api/login-events" : `/api/login-events?result=${filter}`;

    try {
        const data = await apiFetch(url);
        const events = data.events || [];

        updateStats(events);
        renderLoginTable(events);
    } catch (err) {
        console.error("Failed to load login events:", err);
        document.getElementById("loginTable").innerHTML =
            "<tr><td colspan='5'>Error loading login data.</td></tr>";
    }
}

function updateStats(events) {
    document.getElementById("loginTotal").textContent = events.length;
    document.getElementById("loginSuccess").textContent = events.filter(e => e.result === "success").length;
    document.getElementById("loginFailed").textContent = events.filter(e => e.result === "failed").length;
    document.getElementById("loginSuspicious").textContent = events.filter(e => e.result === "failed").length;
}

function renderLoginTable(events) {
    const tbody = document.getElementById("loginTable");
    tbody.innerHTML = "";

    if (!events.length) {
        tbody.innerHTML = "<tr><td colspan='5'>No login records available.</td></tr>";
        return;
    }

    events.forEach(e => {
        const row = document.createElement("tr");
        const date = e.created_at ? new Date(e.created_at).toLocaleString() : "--";
        const statusClass = e.result === "success" ? "green" : "red";

        row.innerHTML = `
            <td>${escapeHtml(e.username)}</td>
            <td>${escapeHtml(e.source_ip)}</td>
            <td>${date}</td>
            <td class="${statusClass}">${escapeHtml(e.result)}</td>
            <td>${escapeHtml(e.detail || "")}</td>
        `;
        tbody.appendChild(row);
    });
}

function escapeHtml(text) {
    if (!text) return "";
    const div = document.createElement("div");
    div.textContent = text;
    return div.innerHTML;
}
