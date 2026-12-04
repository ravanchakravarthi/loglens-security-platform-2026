const API_BASE = "https://loglens-security-platform-2026.onrender.com";

async function fetchData(endpoint) {
    const response = await fetch(`${API_BASE}${endpoint}`);

    if (!response.ok) {
        throw new Error(`API error: ${endpoint}`);
    }

    return response.json();
}

function displayAlerts(alerts) {
    const table = document.getElementById("alertsTable");

    if (!alerts.length) {
        table.innerHTML = `
            <tr><td colspan="5">No security alerts detected.</td></tr>
        `;
        return;
    }

    table.innerHTML = alerts.map(alert => `
        <tr>
            <td>${escapeHTML(alert.ip_address)}</td>
            <td>${escapeHTML(alert.alert_type)}</td>
            <td>${escapeHTML(alert.severity)}</td>
            <td>${escapeHTML(alert.description)}</td>
            <td>${escapeHTML(alert.created_at)}</td>
        </tr>
    `).join("");
}

function displayLogs(logs) {
    const container = document.getElementById("logsList");

    if (!logs.length) {
        container.textContent = "No system logs available.";
        return;
    }

    container.innerHTML = logs.map(log => `
        <div>◈ ${escapeHTML(log.log_message)}
        <span style="color:#52657e"> — ${escapeHTML(log.created_at)}</span>
        </div>
    `).join("");
}

function escapeHTML(value) {
    return String(value ?? "").replace(/[&<>"']/g, character => ({
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
        "'": "&#39;"
    })[character]);
}

async function loadDashboard() {
    try {
        const [stats, alerts, logs] = await Promise.all([
            fetchData("/stats"),
            fetchData("/alerts"),
            fetchData("/logs")
        ]);

        document.getElementById("totalLogs").textContent =
            stats.total_logs ?? 0;

        document.getElementById("totalAlerts").textContent =
            stats.total_alerts ?? 0;

        document.getElementById("highRisk").textContent =
            stats.high_risk_alerts ?? 0;


// Update Threat Analytics cards
document.getElementById("analyticsLogs").textContent =
    stats.total_logs ?? 0;

document.getElementById("analyticsThreats").textContent =
    stats.total_alerts ?? 0;

document.getElementById("analyticsHigh").textContent =
    stats.high_risk_alerts ?? 0;

document.getElementById("analyticsMedium").textContent =
    stats.medium_risk_alerts ?? 0;

// Calculate threat severity percentages
const totalRisk =
    (stats.high_risk_alerts ?? 0) +
    (stats.medium_risk_alerts ?? 0);

const highPercentage = totalRisk
    ? ((stats.high_risk_alerts / totalRisk) * 100)
    : 0;

const mediumPercentage = totalRisk
    ? ((stats.medium_risk_alerts / totalRisk) * 100)
    : 0;

// Update severity distribution bar
document.getElementById("highBar").style.width =
    `${highPercentage}%`;

document.getElementById("mediumBar").style.width =
    `${mediumPercentage}%`;

        displayAlerts(alerts);
        displayLogs(logs);

    } catch (error) {
        console.error("LogLens connection failed:", error);

        document.getElementById("alertsTable").innerHTML =
            `<tr><td colspan="5">Backend connection unavailable.</td></tr>`;

        document.getElementById("logsList").textContent =
            "Unable to retrieve system logs.";
    }
}

loadDashboard();
setInterval(loadDashboard, 10000);
async function analyzeLog() {
    const input = document.getElementById("logInput");
    const resultBox = document.getElementById("analysisResult");
    const button = document.getElementById("analyzeButton");

    const logMessage = input.value.trim();

    if (!logMessage) {
        resultBox.textContent = "Enter a security event first.";
        return;
    }

    button.disabled = true;
    button.textContent = "ANALYZING...";

    try {
        const response = await fetch(`${API_BASE}/analyze`, {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({
                log_message: logMessage
            })
        });

        const data = await response.json();

        if (!response.ok) {
            throw new Error(data.detail || "Analysis failed");
        }


if (data.is_suspicious) {
    resultBox.className = "threat-result";

    resultBox.innerHTML = `
        <h3>⚠ THREAT DETECTED</h3>
        <p><strong>Attack Type:</strong>
        ${escapeHTML(data.threats_detected.join(", "))}</p>
        <p><strong>Status:</strong> HIGH RISK</p>
        <p><strong>Analysis:</strong> Security event flagged by LogLens.</p>
    `;
} else {
    resultBox.className = "safe-result";

    resultBox.innerHTML = `
        <h3>✓ NO KNOWN THREAT DETECTED</h3>
        <p><strong>Status:</strong> No matching threat pattern found.</p>
        <p><strong>Analysis:</strong> Security event processed successfully.</p>
    `;
}


        input.value = "";
        await loadDashboard();

    } catch (error) {
        resultBox.textContent = `ERROR: ${error.message}`;
    } finally {
        button.disabled = false;
        button.textContent = "ANALYZE SECURITY EVENT";
    }
}