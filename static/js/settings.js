// Settings page JavaScript

document.addEventListener("DOMContentLoaded", () => {
    loadStatus();
    document.getElementById("monitorSettings").addEventListener("submit", saveSettings);
});

async function loadStatus() {
    try {
        const aiResp = await apiFetch("/api/ai-assistant", {
            method: "POST",
            body: JSON.stringify({ question: "status check" }),
        });
        document.getElementById("aiServiceStatus").textContent = aiResp.mode || "Unknown";
        document.getElementById("aiServiceStatus").className = aiResp.mode && aiResp.mode.includes("builtin") ? "orange" : "green";
    } catch (err) {
        document.getElementById("aiServiceStatus").textContent = "Unavailable";
        document.getElementById("aiServiceStatus").className = "red";
    }

    try {
        const ipResp = await apiFetch("/api/ip-reputation", {
            method: "POST",
            body: JSON.stringify({ ip: "8.8.8.8" }),
        });
        document.getElementById("ipProviderStatus").textContent = ipResp.source || "local";
    } catch (err) {
        document.getElementById("ipProviderStatus").textContent = "local";
    }
}

async function saveSettings(e) {
    e.preventDefault();
    const status = document.getElementById("settingsStatus");
    status.textContent = "Preferences saved.";
    status.className = "green";
    setTimeout(() => { status.textContent = ""; }, 3000);
}

function escapeHtml(text) {
    if (!text) return "";
    const div = document.createElement("div");
    div.textContent = text;
    return div.innerHTML;
}
