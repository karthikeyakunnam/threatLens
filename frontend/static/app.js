/* ==========================================================================
   ThreatLens Dashboard Logic - WebSocket streams & SIEM API Client
   ========================================================================== */

const API_BASE = `${window.location.origin}/api/v1`;
const WS_URL = `${window.location.protocol === 'https:' ? 'wss:' : 'ws:'}//${window.location.host}/ws/alerts`;

// State Store
const state = {
    token: localStorage.getItem('token') || null,
    username: localStorage.getItem('username') || null,
    role: localStorage.getItem('role') || null,
    activeTab: 'dashboard',
    charts: {},
    alerts: [],
    selectedIncident: null,
    selectedIP: null,
    ws: null
};

// Start-Up Handler
document.addEventListener('DOMContentLoaded', () => {
    initAuth();
    setupEventListeners();
    switchTab('dashboard');
    connectWebSocket();
    loadDashboardData();
});

// --- Authentication & Headers Helper ---
function getHeaders() {
    const headers = { 'Content-Type': 'application/json' };
    if (state.token) {
        headers['Authorization'] = `Bearer ${state.token}`;
    }
    return headers;
}

function initAuth() {
    if (state.token) {
        document.getElementById('nav-username').textContent = state.username;
        document.getElementById('nav-role').textContent = `${state.role} Role`;
        document.getElementById('btn-login-modal').style.display = 'none';
        document.getElementById('btn-logout').style.display = 'inline-flex';
    } else {
        document.getElementById('nav-username').textContent = 'Guest Analyst';
        document.getElementById('nav-role').textContent = 'Unauthorized';
        document.getElementById('btn-login-modal').style.display = 'inline-flex';
        document.getElementById('btn-logout').style.display = 'none';
    }
}

// --- WebSocket Event Stream Binding ---
function connectWebSocket() {
    console.log(`[WebSocket] Connecting to: ${WS_URL}`);
    state.ws = new WebSocket(WS_URL);

    state.ws.onopen = () => {
        console.log('[WebSocket] Connection established successfully.');
        const statusEl = document.getElementById('ws-status');
        statusEl.querySelector('.status-indicator').className = 'status-indicator online';
        statusEl.querySelector('.status-text').textContent = 'WS Connected';
    };

    state.ws.onmessage = (event) => {
        const payload = JSON.parse(event.data);
        console.log('[WebSocket] Event received:', payload);
        if (payload.event === 'new_alert') {
            handleIncomingAlert(payload);
        }
    };

    state.ws.onclose = () => {
        console.warn('[WebSocket] Connection lost. Attempting reconnection in 5s...');
        const statusEl = document.getElementById('ws-status');
        statusEl.querySelector('.status-indicator').className = 'status-indicator offline';
        statusEl.querySelector('.status-text').textContent = 'WS Reconnecting...';
        setTimeout(connectWebSocket, 5000);
    };

    state.ws.onerror = (err) => {
        console.error('[WebSocket] Socket error:', err);
    };
}

function handleIncomingAlert(alert) {
    // 1. Increment Counter Widgets
    const totalAlertsEl = document.getElementById('val-total-alerts');
    totalAlertsEl.textContent = parseInt(totalAlertsEl.textContent) + 1;
    
    if (alert.rule_name.includes("Failed Login")) {
        const failedEl = document.getElementById('val-failed-logins');
        failedEl.textContent = parseInt(failedEl.textContent) + 1;
    } else if (alert.rule_name.includes("Brute Force")) {
        const bruteEl = document.getElementById('val-brute-forces');
        bruteEl.textContent = parseInt(bruteEl.textContent) + 1;
    }

    // Add CSS Flash Animation
    totalAlertsEl.parentElement.parentElement.classList.add('alert-flash');
    setTimeout(() => {
        totalAlertsEl.parentElement.parentElement.classList.remove('alert-flash');
    }, 1500);

    // 2. Prepend to Live Alert Stream Log Table
    const tbody = document.getElementById('live-alerts-tbody');
    const emptyRow = tbody.querySelector('.empty-state');
    if (emptyRow) tbody.removeChild(emptyRow);

    const tr = document.createElement('tr');
    tr.className = 'alert-flash';
    const timestamp = new Date(alert.created_at).toLocaleTimeString();
    
    let sevClass = alert.severity.toLowerCase();
    tr.innerHTML = `
        <td>${timestamp}</td>
        <td><code>${alert.source_ip || 'N/A'}</code></td>
        <td><span class="badge ${sevClass}">${alert.severity}</span></td>
        <td style="max-width: 250px; overflow:hidden; text-overflow:ellipsis;">${alert.title}</td>
    `;
    tbody.insertBefore(tr, tbody.firstChild);

    // Maintain max 10 alerts in streaming log
    if (tbody.children.length > 10) {
        tbody.removeChild(tbody.lastChild);
    }

    // 3. Dynamic Charts Incremental Refresh
    updateChartsOnNewAlert(alert.severity);
}

// --- UI Navigation Setup ---
function setupEventListeners() {
    // Sidebar Tabs navigation
    document.querySelectorAll('.nav-item').forEach(item => {
        item.addEventListener('click', (e) => {
            e.preventDefault();
            const tabName = item.getAttribute('data-tab');
            switchTab(tabName);
        });
    });

    // Auth modal controls
    document.getElementById('btn-login-modal').addEventListener('click', () => {
        document.getElementById('login-modal').classList.add('active');
    });
    document.getElementById('close-login-modal').addEventListener('click', () => {
        document.getElementById('login-modal').classList.remove('active');
    });

    document.getElementById('tab-btn-signin').addEventListener('click', () => {
        document.getElementById('tab-btn-signin').classList.add('active');
        document.getElementById('tab-btn-signup').classList.remove('active');
        document.getElementById('form-signin').style.display = 'block';
        document.getElementById('form-signup').style.display = 'none';
    });

    document.getElementById('tab-btn-signup').addEventListener('click', () => {
        document.getElementById('tab-btn-signup').classList.add('active');
        document.getElementById('tab-btn-signin').classList.remove('active');
        document.getElementById('form-signup').style.display = 'block';
        document.getElementById('form-signin').style.display = 'none';
    });

    // Submit Logins
    document.getElementById('form-signin').addEventListener('submit', handleSignInSubmit);
    document.getElementById('form-signup').addEventListener('submit', handleSignUpSubmit);
    
    document.getElementById('btn-logout').addEventListener('click', () => {
        localStorage.clear();
        window.location.reload();
    });

    // Refresh Alerts Buttons
    document.getElementById('btn-refresh-alerts').addEventListener('click', loadDetailedAlerts);
    document.getElementById('filter-severity').addEventListener('change', loadDetailedAlerts);
    document.getElementById('filter-status').addEventListener('change', loadDetailedAlerts);

    // Incident management controls
    document.getElementById('btn-new-incident-modal').addEventListener('click', () => {
        loadIncidentAlertsSelection();
        document.getElementById('incident-modal').classList.add('active');
    });
    document.getElementById('close-incident-modal').addEventListener('click', () => {
        document.getElementById('incident-modal').classList.remove('remove');
        document.getElementById('incident-modal').classList.remove('active');
    });

    document.getElementById('form-create-incident').addEventListener('submit', handleCreateIncidentSubmit);
    document.getElementById('btn-save-inc-status').addEventListener('click', handleSaveIncidentStatus);
    document.getElementById('btn-generate-ai-writeup').addEventListener('click', handleGenerateAIWriteup);

    // Threat Explainer controls
    document.getElementById('btn-load-ai-explainer').addEventListener('click', handleLoadAIExplainer);

    // IOC block controls
    document.getElementById('form-add-ioc').addEventListener('submit', handleAddIOCSubmit);
}

function switchTab(tabName) {
    state.activeTab = tabName;
    document.querySelectorAll('.nav-item').forEach(item => {
        if (item.getAttribute('data-tab') === tabName) {
            item.classList.add('active');
        } else {
            item.classList.remove('active');
        }
    });

    document.querySelectorAll('.tab-pane').forEach(pane => {
        pane.classList.remove('active');
    });
    
    const targetPane = document.getElementById(`tab-${tabName}`);
    if (targetPane) targetPane.classList.add('active');

    // Trigger tab-specific data load
    if (tabName === 'dashboard') {
        loadDashboardData();
    } else if (tabName === 'alerts') {
        loadDetailedAlerts();
    } else if (tabName === 'incidents') {
        loadIncidentsData();
    } else if (tabName === 'threat-scores') {
        loadThreatScoresData();
    } else if (tabName === 'iocs') {
        loadIOCsData();
    }
}

// --- API FETCH & RENDER CALLS ---

async function loadDashboardData() {
    try {
        // Fetch counters and rankings
        const resAlerts = await fetch(`${API_BASE}/alerts`, { headers: getHeaders() });
        const alertsData = await resAlerts.json();
        
        const resScores = await fetch(`${API_BASE}/threats/scores`, { headers: getHeaders() });
        const scoresData = await resScores.json();

        const resIOCs = await fetch(`${API_BASE}/threats/iocs`, { headers: getHeaders() });
        const iocsData = await resIOCs.json();

        if (resAlerts.status === 401 || resAlerts.status === 403) {
            console.warn("Unauthenticated Guest User.");
            return;
        }

        // Render counters
        document.getElementById('val-total-alerts').textContent = alertsData.length;
        document.getElementById('val-failed-logins').textContent = alertsData.filter(a => a.rule_name.includes("Failed Login")).length;
        document.getElementById('val-brute-forces').textContent = alertsData.filter(a => a.rule_name.includes("Brute Force")).length;
        document.getElementById('val-active-threats').textContent = iocsData.length;

        // Render charts
        renderSeverityPieChart(alertsData);
        renderSeverityTrendChart(alertsData);

        // Render Top IPs
        renderTopThreatIPs(scoresData.filter(s => s.entity_type === 'IP').slice(0, 10));

    } catch (err) {
        console.error("Error loading dashboard data:", err);
    }
}

function renderTopThreatIPs(ips) {
    const tbody = document.getElementById('top-ips-tbody');
    tbody.innerHTML = '';
    
    if (ips.length === 0) {
        tbody.innerHTML = '<tr class="empty-state"><td colspan="4">No host threats evaluated.</td></tr>';
        return;
    }

    ips.forEach(ip => {
        const tr = document.createElement('tr');
        let sevClass = ip.severity.toLowerCase();
        tr.innerHTML = `
            <td><code>${ip.entity_value}</code></td>
            <td><strong>${ip.score}/100</strong></td>
            <td><span class="badge ${sevClass}">${ip.severity}</span></td>
            <td>
                <button class="btn btn-secondary btn-sm" onclick="investigateIP('${ip.entity_value}')">Investigate</button>
            </td>
        `;
        tbody.appendChild(tr);
    });
}

function investigateIP(ip) {
    switchTab('threat-scores');
    selectIPForExplainer(ip);
}

// Render Pie chart
function renderSeverityPieChart(alerts) {
    const counts = { Low: 0, Medium: 0, High: 0, Critical: 0 };
    alerts.forEach(a => counts[a.severity]++);

    const ctx = document.getElementById('chart-severity-pie').getContext('2d');
    if (state.charts.pie) state.charts.pie.destroy();

    state.charts.pie = new Chart(ctx, {
        type: 'doughnut',
        data: {
            labels: Object.keys(counts),
            datasets: [{
                data: Object.values(counts),
                backgroundColor: ['#10B981', '#3B82F6', '#F59E0B', '#EF4444'],
                borderWidth: 1,
                borderColor: '#161C2D'
            }]
        },
        options: {
            responsive: true,
            plugins: {
                legend: { position: 'bottom', labels: { color: '#9CA3AF' } }
            }
        }
    });
}

// Render Line Trend
function renderSeverityTrendChart(alerts) {
    // Group alerts by hour/time block
    const trendData = {};
    alerts.slice(0, 50).reverse().forEach(a => {
        const date = new Date(a.created_at);
        const label = `${date.getHours()}:00`;
        trendData[label] = (trendData[label] || 0) + a.count;
    });

    const ctx = document.getElementById('chart-severity-trend').getContext('2d');
    if (state.charts.trend) state.charts.trend.destroy();

    state.charts.trend = new Chart(ctx, {
        type: 'line',
        data: {
            labels: Object.keys(trendData),
            datasets: [{
                label: 'Triggered Threat Activity Volume',
                data: Object.values(trendData),
                borderColor: '#06B6D4',
                backgroundColor: 'rgba(6, 182, 212, 0.1)',
                fill: true,
                tension: 0.4
            }]
        },
        options: {
            responsive: true,
            scales: {
                x: { grid: { color: 'rgba(255,255,255,0.05)' }, ticks: { color: '#9CA3AF' } },
                y: { grid: { color: 'rgba(255,255,255,0.05)' }, ticks: { color: '#9CA3AF' } }
            },
            plugins: {
                legend: { labels: { color: '#9CA3AF' } }
            }
        }
    });
}

function updateChartsOnNewAlert(severity) {
    if (state.charts.pie) {
        const chart = state.charts.pie;
        const index = chart.data.labels.indexOf(severity);
        if (index !== -1) {
            chart.data.datasets[0].data[index] += 1;
            chart.update();
        }
    }
}

// --- ALERTS TAB ---
async function loadDetailedAlerts() {
    const sev = document.getElementById('filter-severity').value;
    const stat = document.getElementById('filter-status').value;
    
    let url = `${API_BASE}/alerts?limit=100`;
    if (sev) url += `&severity=${sev}`;
    if (stat) url += `&status=${stat}`;

    try {
        const res = await fetch(url, { headers: getHeaders() });
        const alerts = await res.json();
        
        const tbody = document.getElementById('detailed-alerts-tbody');
        tbody.innerHTML = '';

        if (alerts.length === 0) {
            tbody.innerHTML = '<tr class="empty-state"><td colspan="6">No alerts match the current filter matrix.</td></tr>';
            return;
        }

        alerts.forEach(alert => {
            const tr = document.createElement('tr');
            const dateStr = new Date(alert.created_at).toLocaleString();
            let sevClass = alert.severity.toLowerCase();
            let statClass = alert.status.toLowerCase();

            tr.innerHTML = `
                <td>${dateStr}</td>
                <td><strong>${alert.rule_name}</strong></td>
                <td><code>${alert.source_ip || 'N/A'}</code></td>
                <td><span class="badge ${sevClass}">${alert.severity}</span></td>
                <td><span class="badge status-${statClass}">${alert.status}</span></td>
                <td>
                    <select onchange="updateAlertStatus('${alert.id}', this.value)" style="padding:4px 8px; font-size:11px;">
                        <option value="New" ${alert.status === 'New' ? 'selected' : ''}>New</option>
                        <option value="Acknowledged" ${alert.status === 'Acknowledged' ? 'selected' : ''}>Ack</option>
                        <option value="Closed" ${alert.status === 'Closed' ? 'selected' : ''}>Close</option>
                    </select>
                </td>
            `;
            tbody.appendChild(tr);
        });

    } catch (err) {
        console.error("Error fetching detailed alerts:", err);
    }
}

async function updateAlertStatus(alertId, newStatus) {
    try {
        const res = await fetch(`${API_BASE}/alerts/${alertId}`, {
            method: 'PATCH',
            headers: getHeaders(),
            body: JSON.stringify({ status: newStatus })
        });
        if (res.ok) {
            loadDetailedAlerts();
        } else {
            const err = await res.json();
            alert(`Error: ${err.detail}`);
        }
    } catch (err) {
        console.error("Error updating alert status:", err);
    }
}

// --- INCIDENTS TAB ---
async function loadIncidentsData() {
    try {
        const res = await fetch(`${API_BASE}/incidents`, { headers: getHeaders() });
        const incidents = await res.json();
        
        const tbody = document.getElementById('incidents-tbody');
        tbody.innerHTML = '';

        if (incidents.length === 0) {
            tbody.innerHTML = '<tr class="empty-state"><td colspan="5">No incidents declared in directory.</td></tr>';
            return;
        }

        incidents.forEach(inc => {
            const tr = document.createElement('tr');
            tr.style.cursor = 'pointer';
            tr.addEventListener('click', () => viewIncidentDetail(inc.id));
            
            const dateStr = new Date(inc.updated_at).toLocaleDateString();
            let sevClass = inc.severity.toLowerCase();
            let statClass = inc.status.toLowerCase();

            tr.innerHTML = `
                <td><code>${inc.id.substring(0, 8)}</code></td>
                <td><strong>${inc.title}</strong></td>
                <td><span class="badge ${sevClass}">${inc.severity}</span></td>
                <td><span class="badge status-${statClass}">${inc.status}</span></td>
                <td>${dateStr}</td>
            `;
            tbody.appendChild(tr);
        });

    } catch (err) {
        console.error("Error loading incidents:", err);
    }
}

async function viewIncidentDetail(id) {
    try {
        const res = await fetch(`${API_BASE}/incidents/${id}`, { headers: getHeaders() });
        const inc = await res.json();
        
        state.selectedIncident = inc;
        
        document.getElementById('incident-detail-empty').style.display = 'none';
        const contentEl = document.getElementById('incident-detail-content');
        contentEl.style.display = 'block';

        document.getElementById('inc-det-title').textContent = inc.title;
        document.getElementById('inc-det-desc').textContent = inc.description;
        
        const sevEl = document.getElementById('inc-det-severity');
        sevEl.textContent = inc.severity;
        sevEl.className = `badge ${inc.severity.toLowerCase()}`;

        const statusEl = document.getElementById('inc-det-status');
        statusEl.textContent = inc.status;
        statusEl.className = `badge status-${inc.status.toLowerCase()}`;

        // Set controls status dropdown
        document.getElementById('inc-action-status').value = inc.status;

        // Alerts List
        const listEl = document.getElementById('inc-det-alerts-list');
        listEl.innerHTML = '';
        inc.alerts.forEach(a => {
            const li = document.createElement('li');
            li.innerHTML = `
                <span>${a.title}</span>
                <span class="badge ${a.severity.toLowerCase()}">${a.severity}</span>
            `;
            listEl.appendChild(li);
        });

        // Clear previous AI summaries
        document.getElementById('ai-writeup-box').style.display = 'none';

    } catch (err) {
        console.error("Error viewing incident details:", err);
    }
}

async function handleSaveIncidentStatus() {
    if (!state.selectedIncident) return;
    const newStatus = document.getElementById('inc-action-status').value;
    try {
        const res = await fetch(`${API_BASE}/incidents/${state.selectedIncident.id}`, {
            method: 'PATCH',
            headers: getHeaders(),
            body: JSON.stringify({ status: newStatus })
        });
        if (res.ok) {
            alert("Incident status updated successfully!");
            loadIncidentsData();
            viewIncidentDetail(state.selectedIncident.id);
        } else {
            alert("Action rejected. Check analyst authorization.");
        }
    } catch (err) {
        console.error("Error updating incident status:", err);
    }
}

async function handleGenerateAIWriteup() {
    if (!state.selectedIncident) return;
    const btn = document.getElementById('btn-generate-ai-writeup');
    btn.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i> Asking AI Analyst...';
    btn.disabled = true;
    
    try {
        const res = await fetch(`${API_BASE}/incidents/${state.selectedIncident.id}/ai-summary`, { headers: getHeaders() });
        const data = await res.json();
        
        const reportBox = document.getElementById('ai-writeup-box');
        reportBox.style.display = 'block';
        document.getElementById('ai-writeup-content').textContent = data.ai_summary;
        
    } catch (err) {
        console.error("AI writeup failed:", err);
    } finally {
        btn.innerHTML = '<i class="fa-solid fa-wand-magic-sparkles"></i> Generate AI Investigation Report';
        btn.disabled = false;
    }
}

// Populate Modal Selection dropdown for alerts
async function loadIncidentAlertsSelection() {
    try {
        const res = await fetch(`${API_BASE}/alerts`, { headers: getHeaders() });
        const alerts = await res.json();
        
        const select = document.getElementById('inc-alerts-select');
        select.innerHTML = '';
        alerts.forEach(a => {
            const opt = document.createElement('option');
            opt.value = a.id;
            opt.textContent = `[${a.severity}] ${a.title} (${a.source_ip || 'No IP'})`;
            select.appendChild(opt);
        });
    } catch (err) {
        console.error("Error listing alerts in selection:", err);
    }
}

async function handleCreateIncidentSubmit(e) {
    e.preventDefault();
    const title = document.getElementById('inc-title').value;
    const description = document.getElementById('inc-desc').value;
    const severity = document.getElementById('inc-severity').value;
    
    const select = document.getElementById('inc-alerts-select');
    const alert_ids = Array.from(select.selectedOptions).map(opt => opt.value);

    try {
        const res = await fetch(`${API_BASE}/incidents`, {
            method: 'POST',
            headers: getHeaders(),
            body: JSON.stringify({ title, description, severity, alert_ids })
        });
        if (res.ok) {
            alert("Incident declared successfully!");
            document.getElementById('incident-modal').classList.remove('active');
            loadIncidentsData();
        } else {
            const err = await res.json();
            alert(`Error: ${err.detail}`);
        }
    } catch (err) {
        console.error("Error creating incident:", err);
    }
}

// --- RISK SCORES TAB ---
async function loadThreatScoresData() {
    try {
        const res = await fetch(`${API_BASE}/threats/scores`, { headers: getHeaders() });
        const scores = await res.json();
        
        const tbody = document.getElementById('scores-table-tbody');
        tbody.innerHTML = '';

        scores.forEach(s => {
            const tr = document.createElement('tr');
            let sevClass = s.severity.toLowerCase();
            tr.innerHTML = `
                <td><code>${s.entity_value}</code> (${s.entity_type})</td>
                <td><strong>${s.score}/100</strong></td>
                <td><span class="badge ${sevClass}">${s.severity}</span></td>
                <td>
                    <button class="btn btn-secondary btn-sm" onclick="selectIPForExplainer('${s.entity_value}')">Explain Threat</button>
                </td>
            `;
            tbody.appendChild(tr);
        });

    } catch (err) {
        console.error("Error loading threat scores:", err);
    }
}

function selectIPForExplainer(ip) {
    state.selectedIP = ip;
    document.getElementById('explainer-empty').style.display = 'none';
    const contentEl = document.getElementById('explainer-content');
    contentEl.style.display = 'block';

    document.getElementById('explain-ip-val').textContent = `IP: ${ip}`;
    document.getElementById('ai-explanation-box').style.display = 'none';
}

async function handleLoadAIExplainer() {
    if (!state.selectedIP) return;
    const btn = document.getElementById('btn-load-ai-explainer');
    btn.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i> Analysis in progress...';
    btn.disabled = true;

    try {
        const res = await fetch(`${API_BASE}/threats/scores/ip/${state.selectedIP}/explain`, { headers: getHeaders() });
        const data = await res.json();

        // Convert simple markdown/lines into HTML tags
        let html = data.explanation
            .replace(/\n\n/g, '<br><br>')
            .replace(/\n/g, '<br>')
            .replace(/### (.*?)(<br>|$)/g, '<h3>$1</h3>')
            .replace(/#### (.*?)(<br>|$)/g, '<h4>$1</h4>')
            .replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>')
            .replace(/- (.*?)(<br>|$)/g, '<li>$1</li>');

        const box = document.getElementById('ai-explanation-box');
        box.style.display = 'block';
        document.getElementById('ai-explanation-text').innerHTML = html;
        
    } catch (err) {
        console.error("IP threat explainer failed:", err);
    } finally {
        btn.innerHTML = '<i class="fa-solid fa-wand-magic-sparkles"></i> Query AI Analyst Explanation';
        btn.disabled = false;
    }
}

// --- IOCs TAB ---
async function loadIOCsData() {
    try {
        const res = await fetch(`${API_BASE}/threats/iocs`, { headers: getHeaders() });
        const iocs = await res.json();
        
        const tbody = document.getElementById('iocs-tbody');
        tbody.innerHTML = '';

        if (iocs.length === 0) {
            tbody.innerHTML = '<tr class="empty-state"><td colspan="6">No indicators actively blocked.</td></tr>';
            return;
        }

        iocs.forEach(ioc => {
            const tr = document.createElement('tr');
            const dateStr = new Date(ioc.created_at).toLocaleDateString();
            
            tr.innerHTML = `
                <td><code>${ioc.ioc_value}</code></td>
                <td><span class="badge ${ioc.risk_score >= 70 ? 'high' : 'low'}">${ioc.ioc_type}</span></td>
                <td>${ioc.threat_feed}</td>
                <td><strong>${ioc.risk_score}/100</strong></td>
                <td>${dateStr}</td>
                <td>
                    <button class="btn btn-secondary btn-sm" onclick="deleteIOC('${ioc.id}')" style="color:var(--clr-red)"><i class="fa-solid fa-trash"></i></button>
                </td>
            `;
            tbody.appendChild(tr);
        });

    } catch (err) {
        console.error("Error loading IOCs:", err);
    }
}

async function handleAddIOCSubmit(e) {
    e.preventDefault();
    const ioc_type = document.getElementById('ioc-type').value;
    const ioc_value = document.getElementById('ioc-value').value;
    const threat_feed = document.getElementById('ioc-feed').value;
    const risk_score = parseInt(document.getElementById('ioc-risk').value);

    try {
        const res = await fetch(`${API_BASE}/threats/iocs`, {
            method: 'POST',
            headers: getHeaders(),
            body: JSON.stringify({ ioc_type, ioc_value, threat_feed, risk_score })
        });
        if (res.ok) {
            alert("Indicator blocked successfully!");
            document.getElementById('form-add-ioc').reset();
            loadIOCsData();
        } else {
            const err = await res.json();
            alert(`Error: ${err.detail}`);
        }
    } catch (err) {
        console.error("Error adding IOC:", err);
    }
}

async function deleteIOC(id) {
    if (!confirm("Are you sure you want to remove this indicator from active blocklists?")) return;
    try {
        const res = await fetch(`${API_BASE}/threats/iocs/${id}`, {
            method: 'DELETE',
            headers: getHeaders()
        });
        if (res.ok) {
            loadIOCsData();
        } else {
            alert("Action rejected. Check administrative permissions.");
        }
    } catch (err) {
        console.error("Error deleting IOC:", err);
    }
}

// --- AUTH SUBMISSIONS ---

async function handleSignInSubmit(e) {
    e.preventDefault();
    const username = document.getElementById('signin-username').value;
    const password = document.getElementById('signin-password').value;

    const data = new URLSearchParams();
    data.append('username', username);
    data.append('password', password);

    try {
        const res = await fetch(`${API_BASE}/auth/login`, {
            method: 'POST',
            body: data
        });
        if (res.ok) {
            const token = await res.json();
            localStorage.setItem('token', token.access_token);
            localStorage.setItem('username', token.username);
            localStorage.setItem('role', token.role);
            
            state.token = token.access_token;
            state.username = token.username;
            state.role = token.role;

            initAuth();
            document.getElementById('login-modal').classList.remove('active');
            window.location.reload();
        } else {
            alert("Failed authentication. Check credentials.");
        }
    } catch (err) {
        console.error("Authentication Error:", err);
    }
}

async function handleSignUpSubmit(e) {
    e.preventDefault();
    const username = document.getElementById('signup-username').value;
    const email = document.getElementById('signup-email').value;
    const role = document.getElementById('signup-role').value;
    const password = document.getElementById('signup-password').value;

    try {
        const res = await fetch(`${API_BASE}/auth/register`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ username, email, role, password })
        });
        if (res.ok) {
            alert("Account registered successfully! Please log in.");
            document.getElementById('tab-btn-signin').click();
        } else {
            const err = await res.json();
            alert(`Registration Error: ${err.detail}`);
        }
    } catch (err) {
        console.error("Registration Request Error:", err);
    }
}
