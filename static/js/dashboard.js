// Shared dashboard JavaScript for CyberGuard

document.addEventListener("DOMContentLoaded", () => {
    loadDashboardStats();
    startNetworkChart();
});

function formatBytes(n) {
    if (n == null) return "--";
    const u = ["B", "KB", "MB", "GB", "TB"];
    let i = 0;
    let val = Number(n);
    while (val >= 1024 && i < u.length - 1) {
        val /= 1024;
        i++;
    }
    return val.toFixed(1) + " " + u[i];
}


async function apiFetch(url, options = {}) {
    const csrfToken = document.querySelector(
        'meta[name="csrf-token"]'
    )?.getAttribute("content");

    const headers = {
        "Content-Type": "application/json",
        ...(options.headers || {})
    };

    if (csrfToken) {
        headers["X-CSRFToken"] = csrfToken;
    }

    const res = await fetch(url, {
        ...options,
        headers
    });

    const contentType = res.headers.get("content-type") || "";

    const result = contentType.includes("application/json")
        ? await res.json()
        : {};

    if (!res.ok) {
        throw new Error(
            result.message ||
            result.error ||
            `Request failed (${res.status})`
        );
    }

    return result;
}


async function loadDashboardStats() {
    try {
        const data = await apiFetch("/api/dashboard-stats");

        // Update only when the API actually provides a value.
        // This preserves the last successful scan results.

        const firewallStatus =
            data.firewall_status ??
            data.firewall?.status;

        if (firewallStatus !== undefined && firewallStatus !== null) {
            const fwEl = document.getElementById("firewallStatus");

            if (fwEl) {
                const status = String(firewallStatus).toLowerCase();
                fwEl.textContent = status.toUpperCase();
                fwEl.className =
                    status === "enabled" ? "success" :
                    status === "disabled" ? "danger" :
                    "unknown";
            }
        }

        const totalAlerts =
            data.total_alerts ?? data.alerts?.total;

        if (totalAlerts !== undefined) {
            document.getElementById("totalAlerts").textContent = totalAlerts;
        }

        const totalConnections =
            data.total_connections ?? data.network?.total_connections;

        if (totalConnections !== undefined) {
            document.getElementById("totalConnections").textContent =
                totalConnections;
        }

        const totalProcesses =
            data.total_processes ?? data.processes?.total;

        if (totalProcesses !== undefined) {
            document.getElementById("totalProcesses").textContent =
                totalProcesses;
        }

        const cpu =
            data.cpu_percent ?? data.cpu_usage ?? data.system?.cpu_percent;

        if (cpu !== undefined && cpu !== null) {
            document.getElementById("cpuUsage").textContent = cpu + "%";
        }

        const memory =
            data.memory_percent ?? data.memory_usage ?? data.system?.memory_percent;

        if (memory !== undefined && memory !== null) {
            document.getElementById("memoryUsage").textContent = memory + "%";
        }

        if (data.last_scan) {
            document.getElementById("lastScan").textContent =
                `Last scan: ${new Date(data.last_scan).toLocaleString()}`;
        }

        // Load alerts independently. An alert failure should not
        // erase the dashboard statistics.
        loadRecentAlerts();

    } catch (err) {
        console.error("Failed to load dashboard stats:", err);
        // Keep the previous displayed values.
    }
}

async function loadRecentAlerts() {
    try {
        const data = await apiFetch("/api/alerts");
        const alerts = data.alerts || [];
        const tbody = document.getElementById("recentAlerts");
        tbody.innerHTML = "";

        if (!alerts.length) {
            tbody.innerHTML = "<tr><td colspan='4'>No recent alerts.</td></tr>";
            return;
        }

        alerts.slice(0, 5).forEach(alert => {
            const date = alert.created_at ? new Date(alert.created_at).toLocaleString() : "--";
            const sevClass = alert.severity === "Critical" ? "red" : alert.severity === "High" ? "orange" : "green";
            const row = document.createElement("tr");
            row.innerHTML = `
                <td>${escapeHtml(alert.title)}</td>
                <td>${escapeHtml(alert.category)}</td>
                <td class="${sevClass}">${escapeHtml(alert.severity)}</td>
                <td>${date}</td>
            `;
            tbody.appendChild(row);
        });
    } catch (err) {
        console.error("Failed to load recent alerts:", err);
    }
}

let networkChart = null;
let lastBytes = null;
let lastTime = null;

function startNetworkChart() {
    const ctx = document.getElementById("networkChart");
    if (!ctx) return;

    networkChart = new Chart(ctx.getContext("2d"), {
        type: "line",
        data: {
            labels: [],
            datasets: [
                {
                    label: "Download (B/s)",
                    borderColor: "#2563eb",
                    backgroundColor: "rgba(37, 99, 235, 0.1)",
                    fill: true,
                    tension: 0.3,
                    data: [],
                },
                {
                    label: "Upload (B/s)",
                    borderColor: "#f59e0b",
                    backgroundColor: "rgba(245, 158, 11, 0.1)",
                    fill: true,
                    tension: 0.3,
                    data: [],
                },
            ],
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            scales: {
                x: { display: false },
                y: { beginAtZero: true, title: { display: true, text: "Bytes per second" } },
            },
            plugins: { legend: { display: true, position: "top" } },
        },
    });

    updateNetworkChart();
    setInterval(updateNetworkChart, 5000);
}

async function updateNetworkChart() {
    try {
        const data = await apiFetch("/api/network");
        const now = Date.now();
        const bytesRecv = data.bytes_recv || 0;
        const bytesSent = data.bytes_sent || 0;

        let recvSpeed = 0;
        let sentSpeed = 0;

        if (lastBytes && lastTime) {
            const dt = (now - lastTime) / 1000;
            recvSpeed = Math.max(0, (bytesRecv - lastBytes.recv) / dt);
            sentSpeed = Math.max(0, (bytesSent - lastBytes.sent) / dt);
        }

        lastBytes = { recv: bytesRecv, sent: bytesSent };
        lastTime = now;

        const downloadElement = document.getElementById("downloadSpeed");
        const uploadElement = document.getElementById("uploadSpeed");

        if (downloadElement) {
            downloadElement.textContent = formatBytes(recvSpeed) + "/s";
        }

        if (uploadElement) {
            uploadElement.textContent = formatBytes(sentSpeed) + "/s";
        }

        if (networkChart) {
            networkChart.data.labels.push(now);
            networkChart.data.datasets[0].data.push(recvSpeed);
            networkChart.data.datasets[1].data.push(sentSpeed);

            if (networkChart.data.labels.length > 30) {
                networkChart.data.labels.shift();
                networkChart.data.datasets[0].data.shift();
                networkChart.data.datasets[1].data.shift();
            }

            networkChart.update();
        }
    } catch (err) {
        console.error("Failed to update network chart:", err);
    }
}

function addText(parent, tag, text, className = "") {
    const element = document.createElement(tag);
    element.textContent = text;
    if (className) {
        element.className = className;
    }
    parent.appendChild(element);
    return element;
}

function showConnections(connections) {
    const table = document.getElementById("connectionTable");
    if (!table) return;

    table.replaceChildren();

    if (!connections.length) {
        const row = document.createElement("tr");
        const cell = document.createElement("td");
        cell.colSpan = 6;
        cell.textContent = "No connections returned.";
        row.appendChild(cell);
        table.appendChild(row);
        return;
    }

    connections.forEach(connection => {
        const row = document.createElement("tr");
        const values = [
            connection.protocol,
            connection.category,
            connection.local
                ? `${connection.local.ip}:${connection.local.port}`
                : "--",
            connection.remote
                ? `${connection.remote.ip}:${connection.remote.port}`
                : "--",
            connection.process,
            connection.pid ?? "--"
        ];

        values.forEach(value => {
            addText(row, "td", String(value));
        });

        table.appendChild(row);
    });
}

function showWarnings(warnings) {
    const container = document.getElementById("warningList");
    if (!container) return;

    container.replaceChildren();

    if (!warnings.length) {
        addText(container, "p", "No warnings were generated by the available checks.", "success");
        return;
    }

    warnings.forEach(warning => {
        const alert = document.createElement("div");
        alert.className = `alert ${warning.severity}`;
        addText(alert, "strong", warning.severity.toUpperCase());
        addText(alert, "p", warning.message);
        container.appendChild(alert);
    });
}


function showResults(data) {
    if (!data) {
        throw new Error("The scan returned an empty report.");
    }

    const firewall = data.firewall || {};
    const network = data.network || {};
    const system = data.system || {};
    const processes = data.processes || {};


    // Update system performance progress bars
    const cpu = Number(system.cpu_percent) || 0;
    const memory = Number(system.memory_percent) || 0;
    const disk = Number(system.disk_percent) || 0;

    const cpuBar = document.getElementById("cpuBar");
    const memoryBar = document.getElementById("memoryBar");
    const diskBar = document.getElementById("diskBar");

    if (cpuBar) cpuBar.style.width = `${Math.min(100, Math.max(0, cpu))}%`;
    if (memoryBar) memoryBar.style.width = `${Math.min(100, Math.max(0, memory))}%`;
    if (diskBar) diskBar.style.width = `${Math.min(100, Math.max(0, disk))}%`;

    // Update the firewall overview
    
    const firewallOverview = document.getElementById("firewallOverview");

    if (firewallOverview) {
        const status = firewall.status || "unknown";

        firewallOverview.textContent = status
            .replaceAll("_", " ")
            .toUpperCase();

        firewallOverview.className =
            status.toLowerCase() === "enabled" ? "success" :
            status.toLowerCase() === "disabled" ? "danger" :
            "unknown";
}



    // Update firewall status
    const firewallElement = document.getElementById("firewallStatus");

    if (firewallElement) {
        const status = firewall.status || "unknown";

        firewallElement.textContent = status.toUpperCase();
        firewallElement.className =
            status === "enabled" ? "success" :
            status === "disabled" ? "danger" : "unknown";
    }

    // Update network statistics
    const totalConnections = network.total_connections || 0;
    const listeningPorts = network.listening || 0;
    const establishedConnections = network.established || 0;

    const totalConnectionsElement = document.getElementById("totalConnections");
    if (totalConnectionsElement) {
        totalConnectionsElement.textContent = totalConnections;
    }

    const listeningElement = document.getElementById("listeningPorts");
    if (listeningElement) {
        listeningElement.textContent = listeningPorts;
    }

    const establishedElement = document.getElementById("establishedConnections");
    if (establishedElement) {
        establishedElement.textContent = establishedConnections;
    }

    // Update process count
    const processElement = document.getElementById("totalProcesses");
    if (processElement) {
        processElement.textContent = processes.total || 0;
    }

    // Update system resources
    const cpuElement = document.getElementById("cpuUsage");
    if (cpuElement) {
        cpuElement.textContent = `${system.cpu_percent ?? 0}%`;
    }

    const memoryElement = document.getElementById("memoryUsage");
    if (memoryElement) {
        memoryElement.textContent = `${system.memory_percent ?? 0}%`;
    }

    const diskElement = document.getElementById("diskUsage");
    if (diskElement) {
        diskElement.textContent = `${system.disk_percent ?? 0}%`;
    }

    const hostnameElement = document.getElementById("hostname");
    if (hostnameElement) {
        hostnameElement.textContent = `Hostname: ${system.hostname || "--"}`;
    }

    const osElement = document.getElementById("operatingSystem");
    if (osElement) {
        osElement.textContent =
            `Operating system: ${system.operating_system || "--"}`;
    }

    // Firewall details
    
const firewallDetails = document.getElementById("firewallDetails");

if (firewallDetails) {
    firewallDetails.replaceChildren();

    if (Array.isArray(firewall.details)) {
        firewall.details.forEach(profile => {
            const enabled = ["true", "1", "yes"].includes(
                String(profile.Enabled).toLowerCase()
            );

            addText(
                firewallDetails,
                "p",
                `${profile.Name || "Profile"}: ${enabled ? "Enabled" : "Disabled"}`
            );
        });
    } else {
        addText(
            firewallDetails,
            "p",
            typeof firewall.details === "string"
                ? firewall.details
                : "Firewall information unavailable."
        );
    }
}


    // Network information
    const systemInfo = document.getElementById("systemInfo");

    if (systemInfo) {
        systemInfo.textContent =
            network.errors && network.errors.length
                ? `Network scan completed with ${network.errors.length} warning(s).`
                : "Network connection information collected.";
    }

    // Display connections
    if (document.getElementById("connectionTable")) {
        showConnections(network.connections || []);
    }

    // Display alerts
    if (document.getElementById("warningList")) {
        showWarnings(data.alerts || []);
    }

    // Update scan time
    const lastScan = document.getElementById("lastScan");

    if (lastScan) {
        lastScan.textContent = data.scan_time
            ? `Last scan: ${new Date(data.scan_time).toLocaleString()}`
            : "Last scan completed";
    }

    // Update scan status
    const scanStatus = document.getElementById("scanStatus");

    if (scanStatus) {
        scanStatus.textContent = "Security scan completed successfully!";
    }
}



async function startScan() {
    const scanButton = document.getElementById("scanButton");
    if (!scanButton) return;

    scanButton.disabled = true;
    scanButton.textContent = "Scanning...";

    const scanStatus = document.getElementById("scanStatus");

    if (scanStatus) {
        scanStatus.textContent = "Collecting security information...";
    }

    try {
        const csrfToken = document.querySelector(
            'meta[name="csrf-token"]'
        )?.getAttribute("content");

        const response = await fetch("/api/scan", {
            method: "POST",
            headers: {
                "Content-Type": "application/json",
                "X-CSRFToken": csrfToken || ""
            },
            body: JSON.stringify({})
        });

        const result = await response.json();

        if (!response.ok || !result.success) {
            throw new Error(
                result.message || result.error || "Unable to complete security scan."
            );
        }

        showResults(result.report);

        if (scanStatus) {
            scanStatus.textContent = "Security scan completed successfully!";
        }

        await loadDashboardStats();

    } catch (error) {
        console.error("Security scan error:", error);

        if (scanStatus) {
            scanStatus.textContent = "Scan failed: " + error.message;
        }

        const warnings = document.getElementById("warningList");

        if (warnings) {
            warnings.replaceChildren();
            addText(warnings, "p", error.message, "danger");
        }

    } finally {
        scanButton.disabled = false;
        scanButton.textContent = "🔍 Start Security Scan";
    }
}
