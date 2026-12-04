// Incident Management page JavaScript

let currentIncidentId = null;

document.addEventListener("DOMContentLoaded", () => {
    loadIncidents();
    document.getElementById("newIncident").addEventListener("click", () => {
        const panel = document.getElementById("incidentFormPanel");
        panel.hidden = !panel.hidden;
    });
    document.getElementById("cancelIncident").addEventListener("click", () => {
        document.getElementById("incidentFormPanel").hidden = true;
    });
    document.getElementById("incidentForm").addEventListener("submit", createIncident);
    document.getElementById("saveIncidentUpdate").addEventListener("click", updateIncident);
});

async function loadIncidents() {
    try {
        const data = await apiFetch("/api/incidents");
        const incidents = data.incidents || [];

        updateStats(incidents);
        renderIncidentTable(incidents);
    } catch (err) {
        console.error("Failed to load incidents:", err);
        document.getElementById("incidentTable").innerHTML =
            "<tr><td colspan='6'>Error loading incidents.</td></tr>";
    }
}

function updateStats(incidents) {
    document.getElementById("incidentTotal").textContent = incidents.length;
    document.getElementById("incidentOpen").textContent = incidents.filter(i => i.status === "Open").length;
    document.getElementById("incidentInvestigating").textContent = incidents.filter(i => i.status === "Investigating").length;
    document.getElementById("incidentResolved").textContent = incidents.filter(i => i.status === "Resolved").length;
}

function renderIncidentTable(incidents) {
    const tbody = document.getElementById("incidentTable");
    tbody.innerHTML = "";

    if (!incidents.length) {
        tbody.innerHTML = "<tr><td colspan='6'>No incident records available.</td></tr>";
        return;
    }

    incidents.forEach(inc => {
        const row = document.createElement("tr");
        const date = inc.created_at ? new Date(inc.created_at).toLocaleString() : "--";
        const statusClass = inc.status === "Resolved" ? "green" : inc.status === "Investigating" ? "orange" : "red";

        row.innerHTML = `
            <td>#${inc.id}</td>
            <td>${escapeHtml(inc.title)}</td>
            <td class="${statusClass}">${escapeHtml(inc.severity)}</td>
            <td>${date}</td>
            <td class="${statusClass}">${escapeHtml(inc.status)}</td>
            <td>
                <button class="primary-btn" onclick="selectIncident(${inc.id}, '${escapeJs(inc.title)}', '${escapeJs(inc.description)}', '${escapeJs(inc.severity)}', '${escapeJs(inc.category)}', '${escapeJs(inc.status)}', '${escapeJs(inc.note || "")}')">
                    View
                </button>
            </td>
        `;
        tbody.appendChild(row);
    });
}

function selectIncident(id, title, description, severity, category, status, note) {
    currentIncidentId = id;

    const details = document.getElementById("incidentDetails");
    details.innerHTML = `
        <p><strong>Incident ID:</strong> #${id}</p>
        <p><strong>Title:</strong> ${title}</p>
        <p><strong>Category:</strong> ${category}</p>
        <p><strong>Severity:</strong> <span class="${status === 'Resolved' ? 'green' : status === 'Investigating' ? 'orange' : 'red'}">${severity}</span></p>
        <p><strong>Status:</strong> ${status}</p>
        <p><strong>Description:</strong> ${description}</p>
        ${note ? `<p><strong>Notes:</strong> ${note}</p>` : ""}
    `;
    details.classList.remove("empty");

    document.getElementById("incidentNotes").value = note || "";
    document.getElementById("incidentStatus").value = status;
    document.getElementById("saveIncidentUpdate").disabled = false;
}

async function createIncident(e) {
    e.preventDefault();

    const title = document.getElementById("incidentTitle").value.trim();
    const description = document.getElementById("incidentDescription").value.trim();
    const severity = document.getElementById("incidentSeverity").value;
    const category = "general";

    if (!title || !description) {
        alert("Title and description are required.");
        return;
    }

    try {
        await apiFetch("/api/incidents", {
            method: "POST",
            body: JSON.stringify({ title, description, severity, category }),
        });

        document.getElementById("incidentForm").reset();
        document.getElementById("incidentFormPanel").hidden = true;
        loadIncidents();
    } catch (err) {
        alert("Failed to create incident: " + err.message);
    }
}

async function updateIncident() {
    if (!currentIncidentId) return;

    const status = document.getElementById("incidentStatus").value;
    const note = document.getElementById("incidentNotes").value.trim();

    try {
        await apiFetch(`/api/incidents/${currentIncidentId}`, {
            method: "PATCH",
            body: JSON.stringify({ status, note }),
        });

        loadIncidents();
        selectIncident(currentIncidentId,
            document.getElementById("incidentDetails").querySelector("p:nth-child(2)").textContent.replace("Title: ", ""),
            "", "", "", status, note);
    } catch (err) {
        alert("Failed to update incident: " + err.message);
    }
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
