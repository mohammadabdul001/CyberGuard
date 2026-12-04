
// Process Monitor page JavaScript

document.addEventListener("DOMContentLoaded", () => {
    const refreshButton = document.getElementById("refreshProcesses");
    const searchInput = document.getElementById("processSearch");
    const processTable = document.getElementById("processTable");

    window.allProcesses = [];

    if (refreshButton) {
        refreshButton.addEventListener("click", loadProcesses);
    }

    if (searchInput) {
        searchInput.addEventListener("input", filterProcesses);
    }

    // Use event delegation instead of putting process data inside onclick HTML.
    if (processTable) {
        processTable.addEventListener("click", event => {
            const button = event.target.closest(".investigate-process");
            if (!button) return;

            const index = Number(button.dataset.index);
            const proc = window.visibleProcesses?.[index];

            if (proc) selectProcess(proc);
        });
    }

    window.visibleProcesses = [];
    loadProcesses();
});

function getProcessCPU(proc) {
    return Number(proc.cpu_percent ?? proc.cpu ?? 0);
}

function getProcessMemory(proc) {
    return Number(proc.memory_percent ?? proc.memory ?? 0);
}

function getProcessUser(proc) {
    return proc.username ?? proc.user ?? "Unknown";
}

async function loadProcesses() {
    const tbody = document.getElementById("processTable");

    try {
        const data = await apiFetch("/api/processes");

        if (!data || !Array.isArray(data.processes)) {
            throw new Error("The server returned an invalid process list.");
        }

        window.allProcesses = data.processes;

        updateStats(window.allProcesses);
        renderProcessTable(window.allProcesses);

        if (data.errors?.length) {
            console.warn("Some processes could not be inspected:", data.errors);
        }

    } catch (err) {
        console.error("Failed to load processes:", err);

        if (tbody) {
            tbody.innerHTML =
                `<tr><td colspan="7">Error loading process data: ${
                    escapeHtml(err.message)
                }</td></tr>`;
        }
    }
}

function updateStats(processes) {
    const total = processes.length;

    // Display thresholds: CPU >= 50%, memory >= 10%.
    const highCPU = processes.filter(
        proc => getProcessCPU(proc) >= 50
    ).length;

    const highMemory = processes.filter(
        proc => getProcessMemory(proc) >= 10
    ).length;

    const warnings = processes.filter(
        proc => getProcessCPU(proc) >= 80 ||
                getProcessMemory(proc) >= 80
    ).length;

    document.getElementById("processTotal").textContent = total;
    document.getElementById("highCpu").textContent = highCPU;
    document.getElementById("highMemory").textContent = highMemory;
    document.getElementById("processWarnings").textContent = warnings;
}

function renderProcessTable(processes) {
    const tbody = document.getElementById("processTable");
    if (!tbody) return;

    tbody.innerHTML = "";
    window.visibleProcesses = processes;

    if (!processes.length) {
        tbody.innerHTML =
            "<tr><td colspan='7'>No process data available.</td></tr>";
        return;
    }

    processes.forEach((proc, index) => {
        const cpu = getProcessCPU(proc);
        const memory = getProcessMemory(proc);

        const risk =
            cpu >= 80 || memory >= 80 ? "High" :
            cpu >= 50 || memory >= 50 ? "Medium" : "Low";

        const riskClass =
            risk === "High" ? "red" :
            risk === "Medium" ? "orange" : "green";

        const row = document.createElement("tr");

        row.innerHTML = `
            <td>${escapeHtml(proc.pid)}</td>
            <td>${escapeHtml(proc.name || "Unknown")}</td>
            <td>${cpu.toFixed(1)}%</td>
            <td>${memory.toFixed(1)}%</td>
            <td>${escapeHtml(proc.status || "Unknown")}</td>
            <td class="${riskClass}">${risk}</td>
            <td>
                <button type="button"
                        class="primary-btn investigate-process"
                        data-index="${index}">
                    Investigate
                </button>
            </td>
        `;

        tbody.appendChild(row);
    });
}

function filterProcesses() {
    const searchInput = document.getElementById("processSearch");
    const term = (searchInput?.value || "").toLowerCase();

    const filtered = window.allProcesses.filter(proc => {
        const name = String(proc.name || "").toLowerCase();
        const pid = String(proc.pid || "");

        return name.includes(term) || pid.includes(term);
    });

    renderProcessTable(filtered);
}

function selectProcess(proc) {
    const details = document.getElementById("processDetails");
    if (!details) return;

    const cpu = getProcessCPU(proc);
    const memory = getProcessMemory(proc);
    const username = getProcessUser(proc);

    details.replaceChildren();

    const fields = [
        ["PID", proc.pid],
        ["Name", proc.name],
        ["User", username],
        ["CPU Usage", `${cpu.toFixed(1)}%`],
        ["Memory Usage", `${memory.toFixed(1)}%`],
        ["Status", proc.status]
    ];

    fields.forEach(([label, value]) => {
        const p = document.createElement("p");
        const strong = document.createElement("strong");

        strong.textContent = `${label}: `;
        p.appendChild(strong);
        p.appendChild(document.createTextNode(String(value ?? "Unknown")));

        details.appendChild(p);
    });

    details.classList.remove("empty");

    const btn = document.getElementById("processAskAI");

    if (btn) {
        btn.disabled = false;
        btn.onclick = () => askAIAboutProcess(proc);
    }
}

async function askAIAboutProcess(proc) {
    const question =
        `Explain this process and whether it might be suspicious:\n\n` +
        `Process: ${proc.name}\n` +
        `PID: ${proc.pid}\n` +
        `User: ${getProcessUser(proc)}\n` +
        `CPU: ${getProcessCPU(proc)}%\n` +
        `Memory: ${getProcessMemory(proc)}%\n` +
        `Status: ${proc.status}\n\n` +
        `Is this normal? What should I check?`;

    const csrfToken =
        document.querySelector('meta[name="csrf-token"]')?.content ||
        document.querySelector('input[name="csrf_token"]')?.value ||
        "";

    const btn = document.getElementById("processAskAI");

    try {
        if (btn) {
            btn.disabled = true;
            btn.textContent = "Asking AI...";
        }

        const response = await fetch("/api/ai-assistant", {
            method: "POST",
            credentials: "same-origin",
            headers: {
                "Content-Type": "application/json",
                "Accept": "application/json",
                "X-CSRFToken": csrfToken
            },
            body: JSON.stringify({
                question,
                context: { processes: [proc] }
            })
        });

        const result = await response.json().catch(() => ({}));

        if (!response.ok || !result.success) {
            throw new Error(
                result.error ||
                result.message ||
                `AI request failed (HTTP ${response.status}).`
            );
        }

        const answer = typeof result.answer === "string"
            ? result.answer
            : result.answer?.answer;

        if (!answer) {
            throw new Error("The AI returned an empty answer.");
        }

        showAIAnswer(answer);

    } catch (err) {
        console.error("Process AI request failed:", err);
        alert("AI assistant unavailable: " + err.message);

    } finally {
        if (btn) {
            btn.disabled = false;
            btn.textContent = "Ask AI to Explain";
        }
    }
}

function showAIAnswer(answer) {
    const details = document.getElementById("processDetails");
    if (!details) return;

    const hr = document.createElement("hr");
    const heading = document.createElement("strong");
    const paragraph = document.createElement("p");

    heading.textContent = "AI Explanation:";
    paragraph.textContent = answer;

    details.append(hr, heading, paragraph);
}

function escapeHtml(value) {
    const div = document.createElement("div");
    div.textContent = String(value ?? "");
    return div.innerHTML;
}
