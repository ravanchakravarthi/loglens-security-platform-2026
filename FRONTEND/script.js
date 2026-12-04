
// ==========================================
// LOGLENS - FRONTEND APPLICATION
// ==========================================

const API_BASE = window.location.origin;

async function fetchData(endpoint) {
    const response = await fetch(`${API_BASE}${endpoint}`);

    if (!response.ok) {
        throw new Error(`API error: ${endpoint}`);
    }

    return response.json();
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


// ==========================================
// WORKSPACE NAVIGATION
// ==========================================

const pageInformation = {
    command: {
        title: "Command Center",
        eyebrow: "SECURITY / OVERVIEW"
    },
    threat: {
        title: "Threat Intelligence",
        eyebrow: "SECURITY / INVESTIGATION"
    },
    analytics: {
        title: "Attack Analytics",
        eyebrow: "SECURITY / ANALYTICS"
    },
    incidents: {
        title: "Incident Management",
        eyebrow: "SECURITY / INCIDENTS"
    },
    monitoring: {
        title: "Live Monitoring",
        eyebrow: "SECURITY / MONITORING"
    }
};

function showWorkspace(viewName) {
    const information = pageInformation[viewName];

    if (!information) return;

    document.querySelectorAll(".workspace").forEach(section => {
        section.hidden = section.id !== `view-${viewName}`;
    });

    document.querySelectorAll("[data-view]").forEach(link => {
        link.classList.toggle("active", link.dataset.view === viewName);
    });

    document.getElementById("pageTitle").textContent = information.title;
    document.getElementById("pageEyebrow").textContent = information.eyebrow;

    if (
        viewName === "command" ||
        viewName === "analytics" ||
        viewName === "monitoring"
    ) {
        loadDashboard();
    }

    if (viewName === "incidents") {
        loadIncidents();
    }
}

document.querySelectorAll("[data-view]").forEach(link => {
    link.addEventListener("click", event => {
        event.preventDefault();
        showWorkspace(link.dataset.view);
    });
});


// ==========================================
// SECURITY ALERTS
// ==========================================

function displayAlerts(alerts) {
    const table = document.getElementById("alertsTable");

    if (!alerts.length) {
        table.innerHTML = `
            <tr>
                <td colspan="5">No security alerts detected.</td>
            </tr>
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


// ==========================================
// SYSTEM LOGS
// ==========================================

function displayLogs(logs) {
    const container = document.getElementById("logsList");

    if (!logs.length) {
        container.textContent = "No system logs available.";
        return;
    }

    container.innerHTML = logs.map(log => `
        <div>
            ◈ ${escapeHTML(log.log_message)}
            <span style="color:#52657e">
                — ${escapeHTML(log.created_at)}
            </span>
        </div>
    `).join("");
}


// ==========================================
// ATTACK TYPE ANALYTICS
// ==========================================

function displayAttackTypes(alerts) {
    const container = document.getElementById("attackTypeChart");

    if (!container) return;

    const attackTypes = {
        "BRUTE FORCE": 0,
        "SQL INJECTION": 0,
        "XSS": 0,
        "DIRECTORY TRAVERSAL": 0,
        "OTHER": 0
    };

    alerts.forEach(alert => {
        const type = String(alert.alert_type || "")
            .trim()
            .toUpperCase()
            .replace(/[_-]/g, " ");

        if (type.includes("BRUTE FORCE")) {
            attackTypes["BRUTE FORCE"]++;
        } else if (type.includes("SQL INJECTION")) {
            attackTypes["SQL INJECTION"]++;
        } else if (type === "XSS" || type.includes("CROSS SITE SCRIPT")) {
            attackTypes["XSS"]++;
        } else if (type.includes("DIRECTORY TRAVERSAL")) {
            attackTypes["DIRECTORY TRAVERSAL"]++;
        } else {
            attackTypes["OTHER"]++;
        }
    });

    const total = alerts.length;

    if (total === 0) {
        container.innerHTML = `
            <p class="analytics-empty">
                No attack records available yet.
                Detected attacks will appear here automatically.
            </p>
        `;
        return;
    }

    container.innerHTML = Object.entries(attackTypes).map(([name, count]) => {
        const percentage = (count / total) * 100;

        return `
            <div class="attack-type-row">
                <div class="attack-type-info">
                    <span>${escapeHTML(name)}</span>
                    <strong>${count}</strong>
                </div>

                <div class="attack-type-track">
                    <div
                        class="attack-type-fill"
                        style="width:${percentage}%"
                    ></div>
                </div>

                <small>${percentage.toFixed(1)}% of returned alerts</small>
            </div>
        `;
    }).join("");
}


// ==========================================
// DASHBOARD STATISTICS
// ==========================================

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

        document.getElementById("mediumRisk").textContent =
            stats.medium_risk_alerts ?? 0;

        document.getElementById("analyticsLogs").textContent =
            stats.total_logs ?? 0;

        document.getElementById("analyticsThreats").textContent =
            stats.total_alerts ?? 0;

        document.getElementById("analyticsHigh").textContent =
            stats.high_risk_alerts ?? 0;

        document.getElementById("analyticsMedium").textContent =
            stats.medium_risk_alerts ?? 0;

        const high = Number(stats.high_risk_alerts ?? 0);
        const medium = Number(stats.medium_risk_alerts ?? 0);
        const totalRisk = high + medium;

        const highPercentage = totalRisk ? (high / totalRisk) * 100 : 0;
        const mediumPercentage = totalRisk ? (medium / totalRisk) * 100 : 0;

        document.getElementById("highBar").style.width =
            `${highPercentage}%`;

        document.getElementById("mediumBar").style.width =
            `${mediumPercentage}%`;

        displayAlerts(alerts);
        displayLogs(logs);
        displayAttackTypes(alerts);

    } catch (error) {
        console.error("LogLens connection failed:", error);

        document.getElementById("alertsTable").innerHTML = `
            <tr>
                <td colspan="5">Backend connection unavailable.</td>
            </tr>
        `;

        document.getElementById("logsList").textContent =
            "Unable to retrieve system logs.";

        const chart = document.getElementById("attackTypeChart");

        if (chart) {
            chart.textContent = "Unable to retrieve attack analytics.";
        }
    }
}


// ==========================================
// LIVE THREAT SCANNER
// ==========================================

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
                <p>
                    <strong>Attack Type:</strong>
                    ${escapeHTML((data.threats_detected || []).join(", "))}
                </p>
                <p><strong>Status:</strong> HIGH RISK</p>
                <p>
                    <strong>Analysis:</strong>
                    Security event flagged by LogLens.
                </p>
            `;
        } else {
            resultBox.className = "safe-result";

            resultBox.innerHTML = `
                <h3>✓ NO KNOWN THREAT DETECTED</h3>
                <p>
                    <strong>Status:</strong>
                    No matching threat pattern found.
                </p>
                <p>
                    <strong>Analysis:</strong>
                    Security event processed successfully.
                </p>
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


// ==========================================
// IP INTELLIGENCE INVESTIGATION
// ==========================================

async function lookupIP() {
    const input = document.getElementById("ipInput");
    const resultBox = document.getElementById("ipResult");
    const button = document.getElementById("ipLookupButton");

    const ipAddress = input.value.trim();

    if (!ipAddress) {
        resultBox.textContent = "Enter an IPv4 address to investigate.";
        return;
    }

    button.disabled = true;
    button.textContent = "INVESTIGATING...";
    resultBox.textContent = "Analyzing IP intelligence...";

    try {
        const response = await fetch(
            `${API_BASE}/ip-intelligence/${encodeURIComponent(ipAddress)}`
        );

        const data = await response.json();

        if (!response.ok) {
            throw new Error(data.detail || "IP investigation failed");
        }

        if (!data.valid) {
            resultBox.className = "threat-result";

            resultBox.innerHTML = `
                <h3>⚠ INVALID IP ADDRESS</h3>
                <p><strong>Address:</strong> ${escapeHTML(data.ip_address)}</p>
                <p><strong>Classification:</strong> ${escapeHTML(data.classification)}</p>
                <p>${escapeHTML(data.message)}</p>
            `;

            return;
        }

        const isMatch = data.watchlist_status === "MATCH";
        const details = data.watchlist_details || {};

        resultBox.className = isMatch ? "threat-result" : "safe-result";

        resultBox.innerHTML = `
            <h3>
                ${isMatch
                    ? "⚠ WATCHLIST MATCH DETECTED"
                    : "✓ IP INVESTIGATION COMPLETED"}
            </h3>

            <p><strong>IP Address:</strong> ${escapeHTML(data.ip_address)}</p>
            <p><strong>Validation:</strong> VALID IPv4</p>
            <p><strong>Classification:</strong> ${escapeHTML(data.classification)}</p>
            <p><strong>Private Address:</strong> ${data.is_private ? "YES" : "NO"}</p>
            <p><strong>Global Address:</strong> ${data.is_global ? "YES" : "NO"}</p>
            <p><strong>Watchlist Status:</strong> ${escapeHTML(data.watchlist_status)}</p>

            ${isMatch ? `
                <p><strong>Watchlist Label:</strong> ${escapeHTML(details.label || "Watchlist entry")}</p>
                <p><strong>Reason:</strong> ${escapeHTML(details.reason || "No additional details")}</p>
            ` : `
                <p>
                    No matching entry was found in the local watchlist.
                    This does not prove that the IP is harmless.
                </p>
            `}
        `;

    } catch (error) {
        resultBox.className = "threat-result";
        resultBox.textContent = `ERROR: ${error.message}`;
    } finally {
        button.disabled = false;
        button.textContent = "INVESTIGATE IP ADDRESS";
    }
}


// ==========================================
// INCIDENT MANAGEMENT
// ==========================================

async function loadIncidents() {
    const table = document.getElementById("incidentsTable");
    const message = document.getElementById("incidentMessage");

    table.innerHTML = `
        <tr><td colspan="6">Loading incidents...</td></tr>
    `;

    try {
        const incidents = await fetchData("/incidents");

        updateIncidentSummary(incidents);

        if (!incidents.length) {
            table.innerHTML = `
                <tr>
                    <td colspan="6">
                        No incidents available. Detected security alerts
                        will automatically create incidents.
                    </td>
                </tr>
            `;
            return;
        }

        table.innerHTML = incidents.map(incident => {
            const status = String(incident.status || "OPEN").toUpperCase();

            return `
                <tr data-incident-id="${Number(incident.incident_id)}">
                    <td>#${Number(incident.incident_id)}</td>
                    <td>${escapeHTML(incident.alert_type)}</td>
                    <td>${escapeHTML(incident.ip_address)}</td>
                    <td>${escapeHTML(incident.severity)}</td>

                    <td>
                        <select class="incident-status-select"
                                aria-label="Incident status">
                            <option value="OPEN" ${status === "OPEN" ? "selected" : ""}>OPEN</option>
                            <option value="INVESTIGATING" ${status === "INVESTIGATING" ? "selected" : ""}>INVESTIGATING</option>
                            <option value="RESOLVED" ${status === "RESOLVED" ? "selected" : ""}>RESOLVED</option>
                        </select>

                        <p class="incident-extra">
                            Assigned: ${escapeHTML(incident.assigned_to || "Unassigned")}
                        </p>
                    </td>

                    <td>
                        <button type="button"
                                class="incident-edit-button"
                                data-action="edit">
                            EDIT
                        </button>

                        <div class="incident-edit-area" hidden>
                            <div class="incident-editor">
                                <label>Assigned To</label>

                                <input
                                    class="incident-assignee"
                                    type="text"
                                    value="${escapeHTML(incident.assigned_to || "Unassigned")}"
                                    placeholder="Enter assignee"
                                >

                                <label>Resolution Notes</label>

                                <textarea
                                    class="incident-notes"
                                    rows="2"
                                    placeholder="Enter investigation or resolution notes"
                                >${escapeHTML(incident.resolution_notes || "")}</textarea>

                                <div class="incident-editor-actions">
                                    <button type="button" data-action="save">
                                        SAVE CHANGES
                                    </button>

                                    <button type="button" data-action="cancel">
                                        CANCEL
                                    </button>
                                </div>
                            </div>
                        </div>
                    </td>
                </tr>
            `;
        }).join("");

        message.textContent = "";

    } catch (error) {
        console.error("Incident loading failed:", error);

        table.innerHTML = `
            <tr>
                <td colspan="6">
                    Unable to load incidents: ${escapeHTML(error.message)}
                </td>
            </tr>
        `;
    }
}


// ==========================================
// INCIDENT SUMMARY COUNTERS
// ==========================================

function updateIncidentSummary(incidents) {
    const total = incidents.length;

    const open = incidents.filter(
        item => String(item.status).toUpperCase() === "OPEN"
    ).length;

    const investigating = incidents.filter(
        item => String(item.status).toUpperCase() === "INVESTIGATING"
    ).length;

    const resolved = incidents.filter(
        item => String(item.status).toUpperCase() === "RESOLVED"
    ).length;

    document.getElementById("incidentTotal").textContent = total;
    document.getElementById("incidentOpen").textContent = open;
    document.getElementById("incidentInvestigating").textContent = investigating;
    document.getElementById("incidentResolved").textContent = resolved;
}


// ==========================================
// INCIDENT TABLE ACTIONS
// ==========================================

document.getElementById("incidentsTable").addEventListener(
    "click",
    async event => {
        const button = event.target.closest("button[data-action]");

        if (!button) return;

        const action = button.dataset.action;
        const row = button.closest("tr");

        if (!row) return;

        const editor = row.querySelector(".incident-edit-area");
        const message = document.getElementById("incidentMessage");

        if (action === "edit") {
            editor.hidden = false;
            return;
        }

        if (action === "cancel") {
            editor.hidden = true;
            return;
        }

        if (action === "save") {
            const incidentId = row.dataset.incidentId;

            const status = row.querySelector(
                ".incident-status-select"
            ).value;

            const assignedTo = row.querySelector(
                ".incident-assignee"
            ).value.trim();

            const resolutionNotes = row.querySelector(
                ".incident-notes"
            ).value.trim();

            button.disabled = true;
            button.textContent = "SAVING...";

            try {
                const response = await fetch(
                    `${API_BASE}/incidents/${incidentId}`,
                    {
                        method: "PUT",
                        headers: {
                            "Content-Type": "application/json"
                        },
                        body: JSON.stringify({
                            status,
                            assigned_to: assignedTo,
                            resolution_notes: resolutionNotes
                        })
                    }
                );

                const data = await response.json();

                if (!response.ok) {
                    throw new Error(data.detail || "Incident update failed");
                }

                await loadIncidents();

                message.textContent =
                    `Incident #${incidentId} updated successfully.`;

                message.className = "safe-result";

            } catch (error) {
                message.textContent = `ERROR: ${error.message}`;
                message.className = "threat-result";

                button.disabled = false;
                button.textContent = "SAVE CHANGES";
            }
        }
    }
);


// ==========================================
// APPLICATION INITIALIZATION
// ==========================================

showWorkspace("command");
loadDashboard();

// Refresh dashboard data every 10 seconds.
setInterval(loadDashboard, 10000);
