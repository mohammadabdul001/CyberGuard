
document.addEventListener("DOMContentLoaded", () => {
    const checkButton = document.getElementById("checkFirewall");

    if (checkButton) {
        checkButton.addEventListener("click", loadFirewall);
    }

    loadFirewall();

    // Refresh firewall information every 30 seconds.
    setInterval(loadFirewall, 30000);
});

async function loadFirewall() {
    const button = document.getElementById("checkFirewall");
    const message = document.getElementById("firewallMessage");

    try {
        if (button) {
            button.disabled = true;
            button.textContent = "Checking...";
        }

        message.textContent = "Checking Windows Firewall...";
        message.className = "empty";

        const response = await apiFetch("/api/firewall");

        const firewall = response.firewall;

        if (!firewall) {
            throw new Error(response.error || "No firewall data received.");
        }

        updateStats(firewall);
        renderDetails(firewall);
        renderProfiles(firewall);
        renderRules(firewall);

        if (!firewall.available) {
            message.textContent = firewall.error || "Firewall status unavailable.";
            message.className = "orange";
        }

    } catch (error) {
        console.error("Firewall monitor error:", error);

        message.textContent = "Unable to load firewall information: " + error.message;
        message.className = "red";

        document.getElementById("firewallState").textContent = "ERROR";
        document.getElementById("activeProfiles").textContent = "--";
        document.getElementById("firewallRules").textContent = "--";
        document.getElementById("firewallPorts").textContent = "--";

    } finally {
        if (button) {
            button.disabled = false;
            button.textContent = "Check Firewall";
        }
    }
}

function updateStats(data) {
    const status = String(data.status || "unknown").toLowerCase();

    const state = document.getElementById("firewallState");

    state.textContent = status.toUpperCase();
    state.className =
        status === "enabled" ? "green" :
        status === "disabled" ? "red" :
        status === "partial" ? "orange" : "orange";

    const profiles = data.profiles || [];

    const enabledProfiles = profiles.filter(p => p.enabled);

    document.getElementById("activeProfiles").textContent =
        enabledProfiles.length + " / " + profiles.length;

    document.getElementById("firewallRules").textContent =
        Number(data.rule_count || 0).toLocaleString();

    document.getElementById("firewallPorts").textContent =
        (data.listening_ports || []).length;

    document.getElementById("firewallService").textContent =
        status.toUpperCase();

    const message = document.getElementById("firewallMessage");

    if (status === "enabled") {
        message.textContent = "All detected Windows Firewall profiles are enabled.";
        message.className = "green";
    } else if (status === "disabled") {
        message.textContent = "Warning: All detected firewall profiles are disabled.";
        message.className = "red";
    } else if (status === "partial") {
        message.textContent = "Warning: Some firewall profiles are disabled.";
        message.className = "orange";
    } else {
        message.textContent = data.error || "Firewall status could not be verified.";
        message.className = "orange";
    }
}

function renderDetails(data) {
    document.getElementById("firewallOS").textContent =
        data.os || "Unknown";
}

function renderProfiles(data) {
    const tbody = document.getElementById("firewallProfileTable");
    tbody.replaceChildren();

    const profiles = data.profiles || [];

    if (!profiles.length) {
        tbody.innerHTML =
            '<tr><td colspan="4">No profile information available.</td></tr>';
        return;
    }

    profiles.forEach(profile => {
        const row = document.createElement("tr");

        const values = [
            profile.name || "Unknown",
            profile.status || "Unknown",
            profile.inbound || "Unknown",
            profile.outbound || "Unknown"
        ];

        values.forEach((value, index) => {
            const cell = document.createElement("td");
            cell.textContent = value;

            if (index === 1) {
                cell.className =
                    profile.enabled ? "green" : "red";
            }

            row.appendChild(cell);
        });

        tbody.appendChild(row);
    });
}

function renderRules(data) {
    const tbody = document.getElementById("firewallRuleTable");
    tbody.replaceChildren();

    const rules = data.rules || [];

    if (!rules.length) {
        tbody.innerHTML =
            '<tr><td colspan="5">No enabled firewall rules available.</td></tr>';
        return;
    }

    rules.forEach(rule => {
        const row = document.createElement("tr");

        const values = [
            rule.name || "Unknown",
            rule.direction || "Unknown",
            rule.action || "Unknown",
            rule.protocol || "Unknown",
            rule.status || "Unknown"
        ];

        values.forEach(value => {
            const cell = document.createElement("td");
            cell.textContent = value;
            row.appendChild(cell);
        });

        tbody.appendChild(row);
    });
}
