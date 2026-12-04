// Security Reports page JavaScript

document.addEventListener("DOMContentLoaded", () => {
    loadReports();
    document.getElementById("reportForm").addEventListener("submit", generateReport);
});

async function generateReport(e) {
    e.preventDefault();

    const btn = document.querySelector("#reportForm button[type='submit']");
    const status = document.getElementById("reportStatus");

    btn.disabled = true;
    btn.textContent = "Generating...";
    status.textContent = "Generating PDF report...";
    status.className = "";

    try {
        const response = await fetch("/api/report/pdf", {
            method: "POST",
            headers: { "Accept": "application/json" },
        });

        if (!response.ok) {
            const err = await response.json().catch(() => ({}));
            throw new Error(err.error || "Failed to generate report");
        }

        const blob = await response.blob();
        const url = window.URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = "security_report.pdf";
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        window.URL.revokeObjectURL(url);

        status.textContent = "PDF report downloaded successfully.";
        status.className = "green";
        loadReports();
    } catch (err) {
        status.textContent = "Error: " + err.message;
        status.className = "red";
    } finally {
        btn.disabled = false;
        btn.textContent = "Generate PDF Report";
    }
}

async function loadReports() {
    try {
        const tbody = document.getElementById("reportTable");
        tbody.innerHTML = "<tr><td colspan='4'>No reports available.</td></tr>";

        const reportDir = await fetch("/api/reports/list").then(r => r.json()).catch(() => null);
    } catch (err) {
        console.error("Failed to load reports:", err);
    }
}

function escapeHtml(text) {
    if (!text) return "";
    const div = document.createElement("div");
    div.textContent = text;
    return div.innerHTML;
}
