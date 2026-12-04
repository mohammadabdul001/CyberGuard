document.addEventListener("DOMContentLoaded", () => {
    const scanButton = document.getElementById("scanThreats");
    const threatTable = document.getElementById("threatTable");
    const threatFilter = document.getElementById("threatFilter");
    const details = document.getElementById("threatDetails");
    const askAIButton = document.getElementById("askAIThreat");

    const totalElement = document.getElementById("threatTotal");
    const criticalElement = document.getElementById("criticalThreats");
    const highElement = document.getElementById("highThreats");
    const resolvedElement = document.getElementById("resolvedThreats");

    let threats = [];
    let selectedThreat = null;
    let threatChart = null;

function initializeThreatChart() {
    const canvas = document.getElementById("threatSeverityChart");

    if (!canvas) {
        console.error("Threat chart canvas not found.");
        return;
    }

    if (typeof Chart === "undefined") {
        console.error("Chart.js did not load.");
        return;
    }

    threatChart = new Chart(canvas, {
        type: "bar",
        data: {
            labels: ["Critical", "High", "Medium", "Low"],
            datasets: [{
                label: "Number of Threats",
                data: [0, 0, 0, 0],
                backgroundColor: [
                    "#dc2626",
                    "#f97316",
                    "#eab308",
                    "#16a34a"
                ],
                borderRadius: 6
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            indexAxis: "y",
            scales: {
                x: {
                    beginAtZero: true,
                    ticks: {
                        precision: 0
                    }
                }
            },
            plugins: {
                legend: {
                    display: false
                }
            }
        }
    });
}

function updateThreatChart(filteredThreats) {
    if (!threatChart) return;

    const severities = ["Critical", "High", "Medium", "Low"];

    const counts = severities.map(severity =>
        filteredThreats.filter(threat =>
            String(threat.severity || "").toLowerCase() ===
            severity.toLowerCase()
        ).length
    );

    threatChart.data.datasets[0].data = counts;
    threatChart.update();

    const selectedFilter = threatFilter.value;
    const label = document.getElementById("chartFilterLabel");

    if (label) {
        label.textContent = selectedFilter === "all"
            ? "Showing all threat severities"
            : `Showing ${selectedFilter} threats only`;
    }
}

    function escapeHTML(value) {
        return String(value ?? "").replace(/[&<>"']/g, char => ({
            "&": "&amp;",
            "<": "&lt;",
            ">": "&gt;",
            '"': "&quot;",
            "'": "&#39;"
        })[char]);
    }

    function getCSRFToken() {
        const meta = document.querySelector('meta[name="csrf-token"]');
        if (meta) return meta.getAttribute("content");

        const input = document.querySelector(
            'input[name="csrf_token"]'
        );
        return input ? input.value : "";
    }

    async function requestThreats(method = "GET") {
        const headers = {
            "Accept": "application/json"
        };

        if (method === "POST") {
            headers["Content-Type"] = "application/json";

            const csrfToken = getCSRFToken();
            if (csrfToken) {
                headers["X-CSRFToken"] = csrfToken;
            }
        }

        const response = await fetch("/api/threats", {
            method,
            headers,
            credentials: "same-origin",
            body: method === "POST" ? JSON.stringify({}) : undefined
        });

        const data = await response.json();

        if (!response.ok || !data.success) {
            throw new Error(data.error || "Threat request failed.");
        }

        return data;
    }

    function updateStatistics() {
    const count = severity =>
        threats.filter(t =>
            String(t.severity || "").toLowerCase() === severity.toLowerCase()
        ).length;

    totalElement.textContent = threats.length;
    criticalElement.textContent = count("Critical");
    highElement.textContent = count("High");

    const mediumElement = document.getElementById("mediumThreats");
    const lowElement = document.getElementById("lowThreats");

    if (mediumElement) mediumElement.textContent = count("Medium");
    if (lowElement) lowElement.textContent = count("Low");

    resolvedElement.textContent = threats.filter(t =>
        String(t.status || "").toLowerCase() === "resolved"
    ).length;
}

    function renderThreats() {
    const filter = threatFilter.value;

    const filteredThreats = threats.filter(threat => {
        return filter === "all" ||
            String(threat.severity || "").toLowerCase() ===
            filter.toLowerCase();
    });

    // Update chart even when the filtered table is empty.
    updateThreatChart(filteredThreats);

    if (filteredThreats.length === 0) {
        threatTable.innerHTML = `
            <tr>
                <td colspan="7">No threats found for this filter.</td>
            </tr>
        `;
        return;
    }

    threatTable.innerHTML = filteredThreats.map(threat => {
        const originalIndex = threats.indexOf(threat);

        return `
            <tr>
                <td>${escapeHTML(threat.title)}</td>
                <td>${escapeHTML(threat.category)}</td>
                <td>${escapeHTML(threat.source)}</td>
                <td>
                    <span class="severity-${escapeHTML(
                        String(threat.severity).toLowerCase()
                    )}">
                        ${escapeHTML(threat.severity)}
                    </span>
                </td>
                <td>${escapeHTML(threat.detected_at)}</td>
                <td>${escapeHTML(threat.status || "New")}</td>
                <td>
                    <button
                        type="button"
                        class="secondary-btn view-threat"
                        data-index="${originalIndex}">
                        View
                    </button>
                </td>
            </tr>
        `;
    }).join("");
}

    function showThreatDetails(index) {
        const threat = threats[index];

        if (!threat) return;

        selectedThreat = threat;

        details.innerHTML = `
            <strong>${escapeHTML(threat.title)}</strong>
            <p><strong>Category:</strong>
                ${escapeHTML(threat.category)}</p>
            <p><strong>Source:</strong>
                ${escapeHTML(threat.source)}</p>
            <p><strong>Severity:</strong>
                ${escapeHTML(threat.severity)}</p>
            <p><strong>Detected:</strong>
                ${escapeHTML(threat.detected_at)}</p>
            <p><strong>Description:</strong>
                ${escapeHTML(threat.description)}</p>
        `;

        askAIButton.disabled = false;
    }

    async function loadThreats(method = "GET") {
        try {
            const data = await requestThreats(method);

            threats = data.alerts || [];

            updateStatistics();
            renderThreats();

            if (selectedThreat) {
                const index = threats.findIndex(threat =>
                    threat.title === selectedThreat.title &&
                    threat.source === selectedThreat.source
                );

                if (index !== -1) {
                    selectedThreat = threats[index];
                } else {
                    selectedThreat = null;
                    details.textContent =
                        "Select a threat to view its details.";
                    askAIButton.disabled = true;
                }
            }

        } catch (error) {
            console.error("Threat detection error:", error);

            threatTable.innerHTML = `
                <tr>
                    <td colspan="7">
                        Unable to load threats:
                        ${escapeHTML(error.message)}
                    </td>
                </tr>
            `;
        }
    }

    // File integrity monitoring: baselines are created only on explicit request.
    const integrityStatus = document.getElementById("fileIntegrityStatus");
    const baselineButton = document.getElementById("createFileBaseline");

    async function loadFileIntegrityStatus() {
        if (!integrityStatus) return;
        try {
            const response = await fetch("/api/file-integrity", {
                credentials: "same-origin",
                headers: { "Accept": "application/json" }
            });
            const data = await response.json();
            if (!response.ok) throw new Error(data.error || "Unable to check file integrity.");

            if (data.status === "not_configured") {
                integrityStatus.textContent =
                    "Not configured. Add trusted file paths to CYBERGUARD_MONITORED_FILES in .env.";
            } else if (data.status === "baseline_required") {
                integrityStatus.textContent =
                    "Files are configured, but no approved baseline exists yet. Verify the files, then create a baseline.";
            } else if (data.status === "clean") {
                integrityStatus.textContent =
                    `No changes detected in ${data.monitored} monitored file(s). Baseline: ${data.baseline_created_at || "unknown"}.`;
            } else if (data.status === "changed") {
                integrityStatus.textContent =
                    `${data.modified.length} changed/new file(s), ${data.missing.length} missing file(s). Review the File Integrity alerts.`;
            } else {
                integrityStatus.textContent =
                    "File integrity check could not complete. Review the configured paths and baseline.";
            }
        } catch (error) {
            integrityStatus.textContent = error.message;
        }
    }

    if (baselineButton) {
        baselineButton.addEventListener("click", async () => {
            baselineButton.disabled = true;
            baselineButton.textContent = "Creating...";
            try {
                const tokenMeta = document.querySelector('meta[name="csrf-token"]');
                const headers = { "Accept": "application/json", "Content-Type": "application/json" };
                if (tokenMeta) headers["X-CSRFToken"] = tokenMeta.content;

                const response = await fetch("/api/file-integrity/baseline", {
                    method: "POST",
                    credentials: "same-origin",
                    headers,
                    body: JSON.stringify({})
                });
                const data = await response.json();
                if (!response.ok || !data.success) {
                    throw new Error(data.error || data.message || "Baseline creation failed.");
                }
                integrityStatus.textContent =
                    `Approved baseline created for ${data.files} file(s). Re-run the threat scan to check for changes.`;
                if (data.errors && data.errors.length) {
                    integrityStatus.textContent += ` ${data.errors.length} file(s) could not be included.`;
                }
            } catch (error) {
                integrityStatus.textContent = error.message;
            } finally {
                baselineButton.disabled = false;
                baselineButton.textContent = "Create Approved Baseline";
            }
        });
    }
    loadFileIntegrityStatus();

    // Manual scan button
    scanButton.addEventListener("click", async () => {
        scanButton.disabled = true;
        scanButton.textContent = "Scanning...";

        await loadThreats("POST");
        await loadFileIntegrityStatus();

        scanButton.disabled = false;
        scanButton.textContent = "Run Threat Scan";
    });

    // Threat severity filter
    threatFilter.addEventListener("change", renderThreats);

    // View threat details
    threatTable.addEventListener("click", event => {
        const button = event.target.closest(".view-threat");

        if (!button) return;

        showThreatDetails(Number(button.dataset.index));
    });

    // Initial automatic scan and refresh every 15 seconds
    initializeThreatChart();
    loadThreats("GET");
    setInterval(() => loadThreats("GET"), 15000);

    // AI explanation button
    askAIButton.addEventListener("click", () => {
        if (!selectedThreat) return;

        const question =
            "Explain this CyberGuard security alert and recommend " +
            "safe investigation steps:\n\n" +
            "Title: " + selectedThreat.title + "\n" +
            "Category: " + selectedThreat.category + "\n" +
            "Severity: " + selectedThreat.severity + "\n" +
            "Source: " + selectedThreat.source + "\n" +
            "Description: " + selectedThreat.description;

        // Send the question into the existing ChatGPT conversation flow
        // only if the app has a suitable AI page/route.
        window.dispatchEvent(new CustomEvent("cyberguard:ask-ai", {
            detail: { question }
        }));
    });
});