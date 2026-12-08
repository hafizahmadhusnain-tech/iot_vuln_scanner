/**
 * IoT Vulnerability Scanner v2.0 - Frontend Controller
 * Covers all 7 upgrades:
 *  1. Network Discovery (Python + Nmap)
 *  2. Vulnerability Intelligence (NVD + CISA KEV + EPSS)
 *  3. AI Security Analyst (Gemini API + LangChain + Offline Fallback)
 *  4. Network Topology (Cytoscape.js)
 *  5. Automated Security Alerts (n8n)
 *  6. Security History & Drift Detection (SQLite)
 *  7. JWT Authentication & RBAC
 */

let currentDevices = [];
let currentTopology = { nodes: [], edges: [] };
let currentFilter = 'ALL';
let cyInstance = null;
let jwtToken = localStorage.getItem('iot_jwt_token') || '';
let currentUser = null;

document.addEventListener('DOMContentLoaded', () => {
    checkBackendHealth();
    setInterval(checkBackendHealth, 10000);
    if (jwtToken) {
        verifySession();
    } else {
        showAuthGate();
    }
});

// ============================================================================
// Authentication & Session Control (Upgrade #7)
// ============================================================================

function fillCredentials(username, password) {
    document.getElementById('login-username').value = username;
    document.getElementById('login-password').value = password;
}

async function handleLogin(event) {
    event.preventDefault();
    const username = document.getElementById('login-username').value.trim();
    const password = document.getElementById('login-password').value;
    const errBox = document.getElementById('login-error');
    errBox.style.display = 'none';

    try {
        const res = await fetch('/auth/login', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ username, password })
        });
        const data = await res.json();
        if (!res.ok) {
            errBox.textContent = data.detail || 'Authentication failed.';
            errBox.style.display = 'block';
            return;
        }
        jwtToken = data.access_token;
        currentUser = data.user;
        localStorage.setItem('iot_jwt_token', jwtToken);
        showDashboard();
    } catch (err) {
        errBox.textContent = 'Connection error while authenticating.';
        errBox.style.display = 'block';
    }
}

async function verifySession() {
    try {
        const res = await authFetch('/auth/me');
        if (res.ok) {
            currentUser = await res.json();
            showDashboard();
        } else {
            logoutUser();
        }
    } catch (e) {
        logoutUser();
    }
}

function showAuthGate() {
    document.getElementById('auth-panel').style.display = 'flex';
    document.getElementById('dashboard-content').style.display = 'none';
    document.getElementById('user-badge').style.display = 'none';
    document.getElementById('btn-logout').style.display = 'none';
}

function showDashboard() {
    document.getElementById('auth-panel').style.display = 'none';
    document.getElementById('dashboard-content').style.display = 'block';
    document.getElementById('user-badge').style.display = 'inline-flex';
    document.getElementById('btn-logout').style.display = 'inline-flex';

    const roleUpper = (currentUser?.role || 'analyst').toUpperCase();
    document.getElementById('user-badge-text').textContent = `${currentUser?.username} [${roleUpper}]`;

    // Enforce RBAC in UI controls
    const isAdmin = currentUser?.role === 'admin';
    const scanBtn = document.getElementById('btn-scan');
    const testAlertBtn = document.getElementById('btn-test-alert');
    if (!isAdmin) {
        scanBtn.disabled = true;
        scanBtn.title = 'Admin role required to launch live network scans';
        testAlertBtn.disabled = true;
        testAlertBtn.title = 'Admin role required to dispatch test alerts';
    } else {
        scanBtn.disabled = false;
        scanBtn.title = '';
        testAlertBtn.disabled = false;
        testAlertBtn.title = '';
    }

    refreshHistory();
    refreshAlerts();
}

function logoutUser() {
    jwtToken = '';
    currentUser = null;
    localStorage.removeItem('iot_jwt_token');
    showAuthGate();
}

async function authFetch(url, options = {}) {
    const headers = Object.assign({}, options.headers || {}, {
        'Authorization': `Bearer ${jwtToken}`
    });
    const res = await fetch(url, Object.assign({}, options, { headers }));
    if (res.status === 401 && url !== '/auth/login') {
        logoutUser();
    }
    return res;
}

// ============================================================================
// Health, Tabs & Logs
// ============================================================================

async function checkBackendHealth() {
    const statusPill = document.getElementById('backend-status');
    try {
        const response = await fetch('/api/health');
        const data = await response.json();
        if (data.status === 'connected') {
            statusPill.className = 'status-pill online';
            statusPill.innerHTML = `<i class="fa-solid fa-circle-dot dot-indicator"></i> FastAPI Connected (:8000)`;
        } else {
            statusPill.className = 'status-pill online';
            statusPill.innerHTML = `<i class="fa-solid fa-circle-dot dot-indicator"></i> Standalone Engine`;
        }
    } catch (e) {
        statusPill.className = 'status-pill offline';
        statusPill.innerHTML = '<i class="fa-solid fa-circle-dot dot-indicator"></i> Engine Offline';
    }
}

function switchTab(tabId) {
    document.querySelectorAll('.tab-btn').forEach(btn => {
        btn.classList.toggle('active', btn.dataset.tab === tabId);
    });
    document.querySelectorAll('.tab-panel').forEach(panel => {
        panel.style.display = panel.id === tabId ? 'block' : 'none';
    });

    if (tabId === 'tab-topology') {
        setTimeout(() => renderTopology('concentric'), 50);
    } else if (tabId === 'tab-history') {
        refreshHistory();
    } else if (tabId === 'tab-alerts') {
        refreshAlerts();
    }
}

function addTerminalLog(message, isHighlight = false) {
    const terminal = document.getElementById('terminal-log');
    const timeStr = new Date().toLocaleTimeString();
    const line = document.createElement('div');
    line.className = 'log-line';
    if (isHighlight) line.style.color = '#10b981';
    line.textContent = `[${timeStr}] ${message}`;
    terminal.appendChild(line);
    terminal.scrollTop = terminal.scrollHeight;
}

// ============================================================================
// Metrics & Drift Display
// ============================================================================

function updateMetrics(devices) {
    const totalDevices = devices.length;
    let totalPorts = 0;
    let totalCves = 0;
    let criticalCount = 0;
    let kevCount = 0;

    devices.forEach(d => {
        totalPorts += (d.ports || []).length;
        const cves = d.cves || [];
        totalCves += cves.length;
        if (d.risk_level === 'CRITICAL') criticalCount++;
        cves.forEach(c => { if (c.is_kev) kevCount++; });
    });

    document.getElementById('stat-devices').textContent = totalDevices;
    document.getElementById('stat-ports').textContent = totalPorts;
    document.getElementById('stat-critical').textContent = criticalCount;
    document.getElementById('stat-kev').textContent = kevCount;
    document.getElementById('stat-cves').textContent = totalCves;

    document.getElementById('btn-report-html').disabled = totalDevices === 0;
    document.getElementById('btn-report-json').disabled = totalDevices === 0;
}

function renderDriftBanner(drift) {
    const banner = document.getElementById('drift-banner');
    const detailBox = document.getElementById('drift-detail-box');
    if (!drift || !drift.has_baseline) {
        banner.style.display = 'none';
        detailBox.style.display = 'none';
        return;
    }

    const items = [];
    (drift.new_devices || []).forEach(d => {
        items.push(`<strong>New Device:</strong> ${escapeHtml(d.ip)} (${escapeHtml(d.vendor)}, Risk ${d.risk_score}/100)`);
    });
    (drift.new_ports || []).forEach(p => {
        items.push(`<strong>New Open Port:</strong> Port ${p.port}/${escapeHtml(p.service)} on ${escapeHtml(p.ip)}`);
    });
    (drift.new_cves || []).forEach(c => {
        items.push(`<strong>New CVE:</strong> ${escapeHtml(c.cve_id)} on ${escapeHtml(c.ip)}${c.is_kev ? ' (CISA KEV!)' : ''}`);
    });
    (drift.risk_changes || []).filter(r => r.delta > 0).forEach(r => {
        items.push(`<strong>Risk Increased:</strong> ${escapeHtml(r.ip)} (${r.old_score} &rarr; ${r.new_score}, +${r.delta})`);
    });

    if (items.length > 0) {
        banner.className = 'drift-banner';
        banner.innerHTML = `<i class="fa-solid fa-triangle-exclamation text-warning"></i> <strong>SQLite Security Drift Detected</strong> (vs Scan #${drift.compared_against_scan_id}): ${items.slice(0, 4).join(' &bull; ')}`;
        detailBox.innerHTML = `<strong>Detected Changes vs Scan #${drift.compared_against_scan_id} (${escapeHtml(drift.compared_against_timestamp)}):</strong><ul style="margin: 8px 0 0 18px;">${items.map(i => `<li>${i}</li>`).join('')}</ul>`;
    } else {
        banner.className = 'drift-banner clean';
        banner.innerHTML = `<i class="fa-solid fa-circle-check text-success"></i> <strong>SQLite Drift Check:</strong> No new security problems compared to Scan #${drift.compared_against_scan_id}.`;
        detailBox.innerHTML = `<strong>No Security Drift:</strong> Identical attack surface compared to Scan #${drift.compared_against_scan_id}.`;
    }
    banner.style.display = 'block';
    detailBox.style.display = 'block';
}

// ============================================================================
// Device Cards Rendering (Upgrades #1, #2, #3)
// ============================================================================

function renderDevices(devicesToRender) {
    const container = document.getElementById('devices-grid');
    const emptyState = document.getElementById('empty-state');
    container.innerHTML = '';

    if (!devicesToRender || devicesToRender.length === 0) {
        emptyState.style.display = 'block';
        return;
    }
    emptyState.style.display = 'none';

    devicesToRender.forEach((dev, idx) => {
        const card = document.createElement('div');
        card.className = 'device-card';

        const riskColor = dev.risk_color || '#888';
        const ports = dev.ports || [];
        const cves = dev.cves || [];
        const findings = dev.findings || [];

        let portsHtml = ports.length > 0 ? ports.map(p => `
            <div class="port-item">
                <div>
                    <span class="port-badge">${p.port}/${escapeHtml((p.service || '').toUpperCase())}</span>
                    <strong>${escapeHtml((p.state || 'open').toUpperCase())}</strong>
                </div>
                <div class="port-banner">${escapeHtml(p.banner || p.version || 'Open TCP service')}</div>
            </div>
        `).join('') : '<p class="text-muted" style="font-size:0.85rem;">No open TCP ports detected in standard profile.</p>';

        let findingsHtml = findings.length > 0 ? findings.map(f => {
            const sevClass = (f.severity || 'medium').toLowerCase();
            return `
                <li class="finding-item ${sevClass}">
                    <div class="finding-title text-danger">[${escapeHtml(f.severity)}] ${escapeHtml(f.title)}</div>
                    <div style="color:#cbd5e1;">${escapeHtml(f.description)}</div>
                    <div class="remediation-text"><strong><i class="fa-solid fa-wrench"></i> Remediation:</strong> ${escapeHtml(f.remediation)}</div>
                </li>
            `;
        }).join('') : '<p style="color:#10b981; font-size:0.85rem;"><i class="fa-solid fa-check"></i> No direct configuration misconfigurations identified.</p>';

        let cveHtml = '';
        if (cves.length > 0) {
            const cveRows = cves.map(c => {
                const badgeClass = `badge-${(c.severity || 'medium').toLowerCase()}`;
                const epssPct = c.epss_percent !== undefined ? c.epss_percent : Math.round((c.epss_score || 0) * 1000) / 10;
                const kevPill = c.is_kev
                    ? '<span class="kev-badge"><i class="fa-solid fa-bolt"></i> CISA KEV</span>'
                    : '<span class="text-muted" style="font-size:0.78rem;">No</span>';
                return `
                    <tr>
                        <td><strong>${escapeHtml(c.cve_id)}</strong><br><small class="text-muted">${escapeHtml(c.priority_label || '')}</small></td>
                        <td><span class="cve-badge ${badgeClass}">${escapeHtml(c.severity)} (${c.cvss_score})</span></td>
                        <td>${kevPill}</td>
                        <td>
                            <strong>${epssPct}%</strong>
                            <div class="epss-bar-wrap"><div class="epss-bar-fill" style="width:${Math.min(epssPct, 100)}%;"></div></div>
                        </td>
                        <td>${escapeHtml(c.description)}<br><em style="color:#38bdf8;font-size:0.8rem;">Fix: ${escapeHtml(c.remediation)}</em></td>
                    </tr>
                `;
            }).join('');

            cveHtml = `
                <div style="margin-top:15px;">
                    <div class="subsection-title"><i class="fa-solid fa-bug"></i> Threat Intelligence (NVD + CISA KEV + EPSS)</div>
                    <table class="cve-table">
                        <thead>
                            <tr>
                                <th>CVE &amp; Priority</th>
                                <th>CVSS</th>
                                <th>CISA KEV</th>
                                <th>EPSS</th>
                                <th>Details &amp; Fix</th>
                            </tr>
                        </thead>
                        <tbody>${cveRows}</tbody>
                    </table>
                </div>
            `;
        }

        const safeDevId = `ai-box-${idx}`;
        card.innerHTML = `
            <div class="device-header">
                <div>
                    <div class="device-title">
                        <i class="fa-solid fa-microchip" style="color:#38bdf8; margin-right:6px;"></i>
                        ${escapeHtml(dev.vendor)}
                        ${dev.has_kev ? '<span class="kev-badge" style="margin-left:8px;">ACTIVELY EXPLOITED (KEV)</span>' : ''}
                    </div>
                    <div class="device-meta">
                        <strong>Class:</strong> ${escapeHtml(dev.device_class)} |
                        <strong>IP:</strong> <code>${escapeHtml(dev.ip)}</code> |
                        <strong>MAC:</strong> <code>${escapeHtml(dev.mac)}</code>
                        ${dev.discovery_method ? ` | <strong>Discovery:</strong> ${escapeHtml(dev.discovery_method)}` : ''}
                        ${dev.is_gateway ? ' | <strong style="color:#f59e0b;">[Gateway]</strong>' : ''}
                    </div>
                </div>
                <div style="display:flex; align-items:center; gap:10px;">
                    <button class="btn btn-outline-info btn-sm" onclick="askAIDevice(${idx}, '${safeDevId}')">
                        <i class="fa-solid fa-robot"></i> Ask AI Analyst
                    </button>
                    <span class="risk-pill" style="background-color:${riskColor};">
                        Risk: ${dev.risk_score || 0}/100 (${escapeHtml(dev.risk_level || 'LOW')})
                    </span>
                </div>
            </div>
            <div class="device-body">
                <div>
                    <div class="subsection-title"><i class="fa-solid fa-network-wired"></i> Open Ports (${ports.length})</div>
                    <div class="ports-list">${portsHtml}</div>
                </div>
                <div>
                    <div class="subsection-title"><i class="fa-solid fa-triangle-exclamation"></i> OWASP Security Audit</div>
                    <ul class="findings-list">${findingsHtml}</ul>
                    ${cveHtml}
                    <div id="${safeDevId}" class="device-ai-box" style="display:none;"></div>
                </div>
            </div>
        `;
        container.appendChild(card);
    });
}

function filterDevices(level) {
    currentFilter = level;
    document.querySelectorAll('.filter-btn').forEach(btn => {
        const label = btn.textContent.trim().toUpperCase();
        const match = (level === 'KEV' && label.includes('KEV')) || label === level;
        btn.classList.toggle('active', match);
    });

    if (level === 'ALL') {
        renderDevices(currentDevices);
    } else if (level === 'KEV') {
        renderDevices(currentDevices.filter(d => d.has_kev || (d.cves || []).some(c => c.is_kev)));
    } else {
        renderDevices(currentDevices.filter(d => (d.risk_level || 'LOW').toUpperCase() === level));
    }
}

// ============================================================================
// Scans (Live + Offline Demo Lab)
// ============================================================================

async function startLiveScan() {
    const subnet = document.getElementById('target-subnet').value.trim();
    const performSweep = document.getElementById('perform-sweep').checked;
    const useNmap = document.getElementById('use-nmap').checked;
    const n8nUrl = document.getElementById('n8n-webhook-url').value.trim();
    const threshold = parseInt(document.getElementById('alert-threshold').value || '75', 10);

    const progressContainer = document.getElementById('progress-container');
    const progressFill = document.getElementById('progress-fill');
    const progressText = document.getElementById('progress-text');
    const progressPercent = document.getElementById('progress-percent');
    const btnScan = document.getElementById('btn-scan');

    progressContainer.style.display = 'block';
    progressFill.style.width = '20%';
    progressPercent.textContent = '20%';
    progressText.textContent = `Running Python + Nmap discovery on ${subnet}...`;
    btnScan.disabled = true;

    addTerminalLog(`Initiating authenticated live scan on ${subnet} (Nmap=${useNmap}, ARP=${performSweep})...`);

    try {
        const response = await authFetch('/scan/live', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                subnet,
                perform_sweep: performSweep,
                use_nmap: useNmap,
                n8n_webhook_url: n8nUrl,
                alert_threshold: threshold
            })
        });

        const data = await response.json();
        if (!response.ok) {
            addTerminalLog(`[!] Scan rejected: ${data.detail || 'Error'}`);
            progressText.textContent = data.detail || 'Scan rejected.';
            return;
        }

        progressFill.style.width = '100%';
        progressPercent.textContent = '100%';
        progressText.textContent = `Scan #${data.scan_id} saved to SQLite with KEV/EPSS intel & Cytoscape topology!`;
        addTerminalLog(`Scan #${data.scan_id} complete: ${data.devices.length} devices, ${(data.alerts_triggered || []).length} alert(s) processed.`, true);

        applyScanPayload(data);
    } catch (err) {
        addTerminalLog(`[!] Error during scan: ${err.message}`);
    } finally {
        btnScan.disabled = currentUser?.role !== 'admin';
    }
}

async function loadDemoNetwork() {
    const progressContainer = document.getElementById('progress-container');
    const progressFill = document.getElementById('progress-fill');
    const progressText = document.getElementById('progress-text');
    const progressPercent = document.getElementById('progress-percent');
    const n8nUrl = document.getElementById('n8n-webhook-url').value.trim();
    const threshold = parseInt(document.getElementById('alert-threshold').value || '75', 10);

    progressContainer.style.display = 'block';
    progressFill.style.width = '55%';
    progressPercent.textContent = '55%';
    progressText.textContent = 'Loading Offline Demo Lab + SQLite Drift + Threat Intel...';
    addTerminalLog('Loading Offline Demo Lab dataset...');

    try {
        const response = await authFetch('/scan/demo', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ n8n_webhook_url: n8nUrl, alert_threshold: threshold })
        });
        const data = await response.json();

        progressFill.style.width = '100%';
        progressPercent.textContent = '100%';
        progressText.textContent = `Offline Demo Lab ready (Saved as Scan #${data.scan_id})!`;
        addTerminalLog(`Demo Scan #${data.scan_id} loaded. CISA KEV exploits, EPSS scores, Cytoscape graph, and n8n alert log updated.`, true);

        applyScanPayload(data);
    } catch (err) {
        addTerminalLog(`[!] Demo error: ${err.message}`);
    }
}

function applyScanPayload(data) {
    currentDevices = data.devices || [];
    currentTopology = data.topology || { nodes: [], edges: [] };
    updateMetrics(currentDevices);
    renderDevices(currentDevices);
    renderDriftBanner(data.drift);
    refreshHistory();
    refreshAlerts();
    if (document.getElementById('tab-topology').style.display === 'block') {
        renderTopology('concentric');
    }
}

// ============================================================================
// Upgrade #4: Network Topology (Cytoscape.js)
// ============================================================================

function renderTopology(layoutName = 'concentric') {
    const container = document.getElementById('cy-container');
    if (!currentTopology || !currentTopology.nodes || currentTopology.nodes.length === 0) {
        container.innerHTML = '<div style="padding:40px; text-align:center; color:#64748b;">Run a Live Scan or load the Offline Demo Lab to generate the Cytoscape.js network topology map.</div>';
        return;
    }

    if (typeof cytoscape === 'undefined') {
        container.innerHTML = '<div style="padding:40px; text-align:center; color:#f97316;">Cytoscape.js library could not be loaded (check internet or local static file).</div>';
        return;
    }

    container.innerHTML = '';
    const elements = [
        ...currentTopology.nodes,
        ...currentTopology.edges
    ];

    cyInstance = cytoscape({
        container,
        elements,
        style: [
            {
                selector: 'node',
                style: {
                    'background-color': 'data(color)',
                    'label': 'data(label)',
                    'color': '#f8fafc',
                    'font-size': '10px',
                    'text-wrap': 'wrap',
                    'text-valign': 'bottom',
                    'text-margin-y': 6,
                    'width': 44,
                    'height': 44,
                    'border-width': 2,
                    'border-color': '#0f172a'
                }
            },
            {
                selector: 'node[node_type = "gateway"]',
                style: {
                    'shape': 'diamond',
                    'width': 56,
                    'height': 56,
                    'border-color': '#38bdf8',
                    'border-width': 3
                }
            },
            {
                selector: 'node[?has_kev]',
                style: {
                    'border-color': '#ffffff',
                    'border-width': 4,
                    'width': 54,
                    'height': 54
                }
            },
            {
                selector: 'edge',
                style: {
                    'width': 2.5,
                    'line-color': 'data(color)',
                    'target-arrow-color': 'data(color)',
                    'target-arrow-shape': 'triangle',
                    'curve-style': 'bezier',
                    'label': 'data(label)',
                    'font-size': '9px',
                    'color': '#fca5a5',
                    'text-rotation': 'autorotate'
                }
            }
        ],
        layout: {
            name: layoutName,
            animate: true,
            padding: 35
        }
    });

    cyInstance.on('tap', 'node', evt => {
        const d = evt.target.data();
        const dev = currentDevices.find(item => item.ip === d.ip);
        const inspector = document.getElementById('node-inspector');

        const portsStr = dev && dev.ports?.length
            ? dev.ports.map(p => `<code>${p.port}/${escapeHtml(p.service)}</code>`).join(' ')
            : 'None';
        const cveCount = dev ? (dev.cves || []).length : 0;

        inspector.innerHTML = `
            <h4><i class="fa-solid fa-microchip"></i> ${escapeHtml(d.vendor)}</h4>
            <p><strong>IP:</strong> <code>${escapeHtml(d.ip)}</code></p>
            <p><strong>MAC:</strong> <code>${escapeHtml(d.mac || 'N/A')}</code></p>
            <p><strong>Class:</strong> ${escapeHtml(d.device_class)}</p>
            <p><strong>Risk Score:</strong> <span class="cve-badge" style="background:${d.color};">${d.risk_score}/100 (${escapeHtml(d.risk_level)})</span></p>
            <p><strong>CISA KEV Exploited:</strong> ${d.has_kev ? '<span class="kev-badge">YES</span>' : 'No'}</p>
            <p style="margin-top:8px;"><strong>Open Ports:</strong> ${portsStr}</p>
            <p><strong>Matched CVEs:</strong> ${cveCount}</p>
            ${dev ? `<button class="btn btn-primary btn-sm" style="margin-top:12px;" onclick="analyzeSpecificIp('${escapeHtml(d.ip)}')"><i class="fa-solid fa-robot"></i> Explain With AI Analyst</button>` : ''}
        `;
    });
}

function fitTopology() {
    if (cyInstance) cyInstance.fit(null, 35);
}

// ============================================================================
// Upgrade #3: AI Security Analyst (Gemini API + LangChain + Offline Mode)
// ============================================================================

async function askAIDevice(deviceIdx, targetBoxId) {
    const device = currentDevices[deviceIdx];
    const box = document.getElementById(targetBoxId);
    const geminiKey = document.getElementById('gemini-api-key')?.value.trim() || '';

    box.style.display = 'block';
    box.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i> Running AI Security Analyst (LangChain + Gemini / Offline Fallback)...';

    try {
        const res = await authFetch('/ai/analyze-device', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ device, gemini_api_key: geminiKey })
        });
        const ai = await res.json();
        const actionsList = (ai.urgent_actions || []).map(a => `<li>${escapeHtml(a)}</li>`).join('');
        box.innerHTML = `
            <div style="display:flex; justify-content:space-between; margin-bottom:6px;">
                <strong style="color:#38bdf8;"><i class="fa-solid fa-robot"></i> AI Security Analyst (${escapeHtml(ai.mode)})</strong>
                <small class="text-muted">${escapeHtml(ai.model)}</small>
            </div>
            <p>${escapeHtml(ai.plain_english_summary)}</p>
            ${actionsList ? `<ul style="margin:8px 0 6px 18px;">${actionsList}</ul>` : ''}
            <small class="text-muted">${escapeHtml(ai.note || '')}</small>
        `;
    } catch (err) {
        box.innerHTML = `<span class="text-danger">AI analysis failed: ${escapeHtml(err.message)}</span>`;
    }
}

async function analyzeSpecificIp(ip) {
    switchTab('tab-ai');
    const dev = currentDevices.find(d => d.ip === ip);
    if (!dev) return;
    const outBox = document.getElementById('ai-network-output');
    const geminiKey = document.getElementById('gemini-api-key')?.value.trim() || '';
    outBox.innerHTML = `<i class="fa-solid fa-spinner fa-spin"></i> Analyzing ${escapeHtml(ip)}...`;

    const res = await authFetch('/ai/analyze-device', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ device: dev, gemini_api_key: geminiKey })
    });
    const ai = await res.json();
    const actionsList = (ai.urgent_actions || []).map(a => `<li>${escapeHtml(a)}</li>`).join('');
    outBox.innerHTML = `
        <h4>${escapeHtml(dev.vendor)} (${escapeHtml(dev.ip)}) — ${escapeHtml(ai.mode)}</h4>
        <p style="margin:8px 0;">${escapeHtml(ai.plain_english_summary)}</p>
        <ul style="margin:8px 0 8px 20px;">${actionsList}</ul>
        <small class="text-muted">${escapeHtml(ai.note || '')}</small>
    `;
}

async function runNetworkAIAnalysis() {
    const outBox = document.getElementById('ai-network-output');
    const geminiKey = document.getElementById('gemini-api-key')?.value.trim() || '';
    outBox.innerHTML = '<i class="fa-solid fa-spinner fa-spin"></i> Generating Executive Network Security Briefing...';

    try {
        const res = await authFetch('/ai/analyze-network', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ devices: currentDevices, gemini_api_key: geminiKey })
        });
        const ai = await res.json();
        const actionsList = (ai.urgent_actions || []).map(a => `<li>${escapeHtml(a)}</li>`).join('');
        outBox.innerHTML = `
            <div style="display:flex; justify-content:space-between; margin-bottom:8px;">
                <strong style="color:#38bdf8;"><i class="fa-solid fa-robot"></i> ${escapeHtml(ai.mode)}</strong>
                <span class="text-muted">Model: ${escapeHtml(ai.model)}</span>
            </div>
            <p style="margin-bottom:10px;">${escapeHtml(ai.plain_english_summary)}</p>
            <strong>Recommended Priority Fixes:</strong>
            <ul style="margin:8px 0 10px 20px;">${actionsList}</ul>
            <small class="text-muted">${escapeHtml(ai.note || '')}</small>
        `;
    } catch (err) {
        outBox.innerHTML = `<span class="text-danger">Error: ${escapeHtml(err.message)}</span>`;
    }
}

// ============================================================================
// Upgrade #6: SQLite History & Drift
// ============================================================================

async function refreshHistory() {
    try {
        const res = await authFetch('/history');
        if (!res.ok) return;
        const data = await res.json();
        const scans = data.scans || [];
        document.getElementById('stat-history-count').textContent = scans.length;

        const tbody = document.getElementById('history-table-body');
        if (scans.length === 0) {
            tbody.innerHTML = '<tr><td colspan="10" class="text-muted">No scans recorded yet.</td></tr>';
            return;
        }

        tbody.innerHTML = scans.map(s => `
            <tr>
                <td><strong>#${s.id}</strong></td>
                <td>${escapeHtml(s.timestamp)}</td>
                <td><code>${escapeHtml(s.subnet)}</code></td>
                <td>${escapeHtml(s.mode)}</td>
                <td>${s.total_devices}</td>
                <td><strong class="text-danger">${s.critical_count}</strong></td>
                <td>${s.kev_count > 0 ? `<span class="kev-badge">${s.kev_count}</span>` : '0'}</td>
                <td>${s.avg_risk_score}/100</td>
                <td>${escapeHtml(s.initiated_by)}</td>
                <td><button class="btn btn-outline btn-sm" onclick="loadScanSnapshot(${s.id})">Load</button></td>
            </tr>
        `).join('');
    } catch (e) {}
}

async function loadScanSnapshot(scanId) {
    const res = await authFetch(`/history/${scanId}`);
    if (!res.ok) return;
    const data = await res.json();
    applyScanPayload(data);
    switchTab('tab-devices');
}

// ============================================================================
// Upgrade #5: n8n Automated Alerts
// ============================================================================

async function refreshAlerts() {
    try {
        const res = await authFetch('/alerts');
        if (!res.ok) return;
        const data = await res.json();
        const alerts = data.alerts || [];
        const tbody = document.getElementById('alerts-table-body');

        if (alerts.length === 0) {
            tbody.innerHTML = '<tr><td colspan="7" class="text-muted">No automated alerts triggered yet.</td></tr>';
            return;
        }

        tbody.innerHTML = alerts.map(a => {
            const badgeClass = a.delivery_status === 'SENT' ? 'badge-low' : (a.delivery_status === 'SIMULATED_OFFLINE' ? 'badge-medium' : 'badge-critical');
            return `
                <tr>
                    <td>${escapeHtml(a.timestamp)}</td>
                    <td><code>${escapeHtml(a.device_ip)}</code></td>
                    <td>${escapeHtml(a.vendor)}</td>
                    <td><strong>${a.risk_score}/100</strong> (${escapeHtml(a.severity)})</td>
                    <td>${escapeHtml(a.title)}</td>
                    <td><span class="cve-badge ${badgeClass}">${escapeHtml(a.delivery_status)}</span></td>
                    <td><small>${escapeHtml(a.webhook_url)}</small></td>
                </tr>
            `;
        }).join('');
    } catch (e) {}
}

async function sendTestAlert() {
    const webhookUrl = document.getElementById('n8n-webhook-url').value.trim();
    const res = await authFetch('/alerts/test', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ webhook_url: webhookUrl })
    });
    const data = await res.json();
    alert(data.message || data.detail || 'Test alert logged.');
    refreshAlerts();
}

function downloadN8nWorkflow() {
    window.location.href = `/alerts/workflow/download?token=${encodeURIComponent(jwtToken)}`;
}

// ============================================================================
// Reports & Modal
// ============================================================================

function downloadReport(format) {
    if (format === 'html') {
        window.location.href = `/report/download/html?token=${encodeURIComponent(jwtToken)}`;
    } else {
        window.location.href = `/report/download/json?token=${encodeURIComponent(jwtToken)}`;
    }
}

function openTheoryModal() {
    document.getElementById('theory-modal').style.display = 'flex';
}

function closeTheoryModal() {
    document.getElementById('theory-modal').style.display = 'none';
}

function escapeHtml(text) {
    if (text === null || text === undefined) return '';
    return text.toString()
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#039;");
}
