
// Network Monitoring page JavaScript

let networkMonitorChart = null;
let networkMonitorLastBytes = null;
let networkMonitorLastTime = null;

document.addEventListener("DOMContentLoaded", () => {
    initChart();

    const refreshButton = document.getElementById("refreshNetwork");
    const protocolFilter = document.getElementById("protocolFilter");

    if (refreshButton) {
        refreshButton.addEventListener("click", loadNetwork);
    }

    if (protocolFilter) {
        protocolFilter.addEventListener("change", () => {
            if (window.latestNetworkData) {
                renderConnectionTable(
                    window.latestNetworkData.connections || []
                );
            }
        });
    }

    loadNetwork();
    setInterval(loadNetwork, 5000);
});

async function loadNetwork() {
    try {
        const data = await apiFetch("/api/network");

        window.latestNetworkData = data;

        updateStats(data);

        renderConnectionTable(data.connections || []);
        renderInterfaces(data.interfaces || []);

        updateChart(data);

    } catch (err) {
        console.error("Failed to load network data:", err);
        showNetworkError(err.message);
    }
}

function updateStats(data) {
    const downloadElement = document.getElementById("downloadSpeed");
    const uploadElement = document.getElementById("uploadSpeed");
    const activeElement = document.getElementById("activeConnections");
    const portsElement = document.getElementById("networkPorts");

    const connections = data.connections || [];

    if (downloadElement) {
        downloadElement.textContent =
            formatBytes(data.download_speed || 0) + "/s";
    }

    if (uploadElement) {
        uploadElement.textContent =
            formatBytes(data.upload_speed || 0) + "/s";
    }

    if (activeElement) {
        activeElement.textContent = connections.length;
    }

    if (portsElement) {
        portsElement.textContent = connections.filter(
            c => (c.status || "").toUpperCase() === "LISTEN"
        ).length;
    }
}


function updateChart(data) {
    const now = Date.now();

    const bytesRecv = Number(data.bytes_recv || 0);
    const bytesSent = Number(data.bytes_sent || 0);

    let recvSpeed = 0;
    let sentSpeed = 0;

    if (networkMonitorLastBytes && networkMonitorLastTime) {
        const elapsed = (now - networkMonitorLastTime) / 1000;

        if (elapsed > 0) {
            recvSpeed = Math.max(
                0,
                (bytesRecv - networkMonitorLastBytes.recv) / elapsed
            );

            sentSpeed = Math.max(
                0,
                (bytesSent - networkMonitorLastBytes.sent) / elapsed
            );
        }
    }

    networkMonitorLastBytes = {
        recv: bytesRecv,
        sent: bytesSent
    };

    networkMonitorLastTime = now;

    // Update live speed cards
    const downloadElement = document.getElementById("downloadSpeed");
    const uploadElement = document.getElementById("uploadSpeed");

    if (downloadElement) {
        downloadElement.textContent = formatBytes(recvSpeed) + "/s";
    }

    if (uploadElement) {
        uploadElement.textContent = formatBytes(sentSpeed) + "/s";
    }

    // Update chart
    if (networkMonitorChart) {
        networkMonitorChart.data.labels.push(
            new Date().toLocaleTimeString()
        );

        networkMonitorChart.data.datasets[0].data.push(recvSpeed);
        networkMonitorChart.data.datasets[1].data.push(sentSpeed);

        if (networkMonitorChart.data.labels.length > 30) {
            networkMonitorChart.data.labels.shift();

            networkMonitorChart.data.datasets.forEach(dataset => {
                dataset.data.shift();
            });
        }

        networkMonitorChart.update();
    }
}
function initChart() {
    const canvas = document.getElementById("networkTrafficChart");

    if (!canvas) return;

    if (typeof Chart === "undefined") {
        console.error("Chart.js is not loaded.");
        return;
    }

    networkMonitorChart = new Chart(canvas.getContext("2d"), {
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
                    data: []
                },
                {
                    label: "Upload (B/s)",
                    borderColor: "#f59e0b",
                    backgroundColor: "rgba(245, 158, 11, 0.1)",
                    fill: true,
                    tension: 0.3,
                    data: []
                }
            ]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            scales: {
                x: { display: true },
                y: {
                    beginAtZero: true,
                    title: {
                        display: true,
                        text: "Bytes per second"
                    }
                }
            },
            plugins: {
                legend: {
                    display: true,
                    position: "top"
                }
            }
        }
    });
}


function renderConnectionTable(connections) {
    const tbody = document.getElementById("networkTable");

    if (!tbody) return;

    tbody.innerHTML = "";

    const filter = document.getElementById("protocolFilter");
    const selectedProtocol = filter ? filter.value : "all";

    const filtered = connections.filter(conn => {
        const protocol = conn.protocol || (
            conn.type === 1 ? "TCP" :
            conn.type === 2 ? "UDP" :
            conn.category || ""
        );

        return selectedProtocol === "all" ||
            protocol.toUpperCase() === selectedProtocol;
    });

    if (filtered.length === 0) {
        tbody.innerHTML =
            "<tr><td colspan='6'>No connection data available.</td></tr>";
        return;
    }

    filtered.forEach(conn => {
        const protocol = conn.protocol || conn.category || "Unknown";

        const local = typeof conn.local === "object" && conn.local !== null
            ? `${conn.local.ip || ""}:${conn.local.port || ""}`
            : conn.local_address || "--";

        const remote = typeof conn.remote === "object" && conn.remote !== null
            ? `${conn.remote.ip || ""}:${conn.remote.port || ""}`
            : conn.remote_address || "--";

        const row = document.createElement("tr");

        const values = [
            protocol,
            local,
            remote,
            conn.status || "UNKNOWN",
            conn.process || "Unknown",
            conn.pid ?? "--"
        ];

        values.forEach(value => {
            const cell = document.createElement("td");
            cell.textContent = String(value);
            row.appendChild(cell);
        });

        tbody.appendChild(row);
    });
}

function renderInterfaces(interfaces) {
    const tbody = document.getElementById("interfaceTable");

    if (!tbody) return;

    tbody.innerHTML = "";

    if (!interfaces.length) {
        tbody.innerHTML =
            "<tr><td colspan='4'>No interface information available.</td></tr>";
        return;
    }

    interfaces.forEach(item => {
        const row = document.createElement("tr");

        [
            item.name || "Unknown",
            item.ip || "--",
            item.status || "Unknown",
            item.speed ? `${item.speed} Mbps` : "--"
        ].forEach(value => {
            const cell = document.createElement("td");
            cell.textContent = String(value);
            row.appendChild(cell);
        });

        tbody.appendChild(row);
    });
}

function showNetworkError(message) {
    const tbody = document.getElementById("networkTable");

    if (tbody) {
        tbody.innerHTML =
            `<tr><td colspan="6">Network error: ${escapeHtml(message)}</td></tr>`;
    }
}

function escapeHtml(text) {
    const div = document.createElement("div");
    div.textContent = String(text || "");
    return div.innerHTML;
}
