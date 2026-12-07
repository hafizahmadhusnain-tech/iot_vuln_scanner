/**
 * IoT Vulnerability Scanner - Frontend Controller (JavaScript)
 * Course: Information Security (IS)
 */

let currentDevices = [];
let currentFilter = 'ALL';

document.addEventListener('DOMContentLoaded', () => {
    checkBackendHealth();
    setInterval(checkBackendHealth, 8000);
});

// Check if FastAPI backend is reachable
async function checkBackendHealth() {
    const statusPill = document.getElementById('backend-status');
    try {
        const response = await fetch('/api/health');
        if (response.ok) {
            statusPill.className = 'status-pill online';
            statusPill.innerHTML = '<i class="fa-solid fa-circle-dot dot-indicator"></i> Backend: Connected (:8000)';
        } else {
            throw new Error();
        }
    } catch (e) {
        statusPill.className = 'status-pill';
        statusPill.innerHTML = '<i class="fa-solid fa-circle-dot dot-indicator"></i> Standalone Python Engine';
    }
}

// Append formatted log line to interactive terminal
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

// Update Top Metrics Counter
function updateMetrics(devices) {
    const totalDevices = devices.length;
    let totalPorts = 0;
    let totalCves = 0;
    let criticalCount = 0;
    let highCount = 0;

    devices.forEach(d => {
        totalPorts += (d.ports || []).length;
        totalCves += (d.cves || []).length;
        if (d.risk_level === 'CRITICAL') criticalCount++;
        if (d.risk_level === 'HIGH') highCount++;
    });

    document.getElementById('stat-devices').textContent = totalDevices;
    document.getElementById('stat-ports').textContent = totalPorts;
    document.getElementById('stat-critical').textContent = criticalCount;
    document.getElementById('stat-high').textContent = highCount;
    document.getElementById('stat-cves').textContent = totalCves;

    // Enable download buttons if devices present
    document.getElementById('btn-report-html').disabled = totalDevices === 0;
    document.getElementById('btn-report-json').disabled = totalDevices === 0;
}

// Render Device Cards
function renderDevices(devicesToRender) {
    const container = document.getElementById('devices-grid');
    const emptyState = document.getElementById('empty-state');

    container.innerHTML = '';

    if (!devicesToRender || devicesToRender.length === 0) {
        emptyState.style.display = 'block';
        return;
    }

    emptyState.style.display = 'none';

    devicesToRender.forEach(dev => {
        const card = document.createElement('div');
        card.className = 'device-card';

        const riskColor = dev.risk_color || '#888';
        const ports = dev.ports || [];
        const cves = dev.cves || [];
        const findings = dev.findings || [];
        const riskFactors = dev.risk_factors || [];

        // Build Ports List HTML
        let portsHtml = '';
        if (ports.length > 0) {
            ports.forEach(p => {
                portsHtml += `
                    <div class="port-item">
                        <div>
                            <span class="port-badge">${p.port}/${p.service.toUpperCase()}</span>
                            <strong>${p.state.toUpperCase()}</strong>
                        </div>
                        <div class="port-banner">${escapeHtml(p.banner || p.version || 'Open TCP service')}</div>
                    </div>
                `;
            });
        } else {
            portsHtml = '<p class="text-muted" style="font-size: 0.85rem;">No open TCP ports detected in standard profile.</p>';
        }

        // Build Findings List HTML
        let findingsHtml = '';
        if (findings.length > 0) {
            findings.forEach(f => {
                const sevClass = (f.severity || 'medium').toLowerCase();
                findingsHtml += `
                    <li class="finding-item ${sevClass}">
                        <div class="finding-title text-danger">[${f.severity}] ${escapeHtml(f.title)}</div>
                        <div style="color: #cbd5e1;">${escapeHtml(f.description)}</div>
                        <div class="remediation-text"><strong><i class="fa-solid fa-wrench"></i> Remediation:</strong> ${escapeHtml(f.remediation)}</div>
                    </li>
                `;
            });
        } else {
            findingsHtml = '<p style="color: #10b981; font-size: 0.85rem;"><i class="fa-solid fa-check"></i> No direct security misconfigurations identified.</p>';
        }

        // Build CVE Table HTML
        let cveHtml = '';
        if (cves.length > 0) {
            let cveRows = '';
            cves.forEach(c => {
                const badgeClass = `badge-${(c.severity || 'medium').toLowerCase()}`;
                cveRows += `
                    <tr>
                        <td><strong>${escapeHtml(c.cve_id)}</strong></td>
                        <td><span class="cve-badge ${badgeClass}">${c.severity} (${c.cvss_score})</span></td>
                        <td>${escapeHtml(c.description)}</td>
                        <td><em style="color: #38bdf8;">${escapeHtml(c.remediation)}</em></td>
                    </tr>
                `;
            });

            cveHtml = `
                <div style="margin-top: 15px;">
                    <div class="subsection-title"><i class="fa-solid fa-bug"></i> Matched CVE Vulnerabilities</div>
                    <table class="cve-table">
                        <thead>
                            <tr>
                                <th style="width: 15%;">CVE ID</th>
                                <th style="width: 15%;">Severity</th>
                                <th style="width: 40%;">Description</th>
                                <th style="width: 30%;">Remediation</th>
                            </tr>
                        </thead>
                        <tbody>${cveRows}</tbody>
                    </table>
                </div>
            `;
        }

        card.innerHTML = `
            <div class="device-header">
                <div>
                    <div class="device-title">
                        <i class="fa-solid fa-microchip" style="color: #38bdf8; margin-right: 6px;"></i>
                        ${escapeHtml(dev.vendor)}
                    </div>
                    <div class="device-meta">
                        <strong>Classification:</strong> ${escapeHtml(dev.device_class)} |
                        <strong>IP:</strong> <code>${dev.ip}</code> |
                        <strong>MAC:</strong> <code>${dev.mac}</code>
                        ${dev.is_gateway ? ' | <strong style="color: #f59e0b;">[Default Gateway]</strong>' : ''}
                        ${dev.is_self ? ' | <strong style="color: #10b981;">[Host Scanner]</strong>' : ''}
                    </div>
                </div>
                <div>
                    <span class="risk-pill" style="background-color: ${riskColor};">
                        Risk Score: ${dev.risk_score || 0}/100 (${dev.risk_level || 'LOW'})
                    </span>
                </div>
            </div>
            <div class="device-body">
                <div>
                    <div class="subsection-title"><i class="fa-solid fa-network-wired"></i> Open Ports (${ports.length})</div>
                    <div class="ports-list">${portsHtml}</div>
                </div>
                <div>
                    <div class="subsection-title"><i class="fa-solid fa-triangle-exclamation"></i> Security Auditing & Misconfigurations</div>
                    <ul class="findings-list">${findingsHtml}</ul>
                    ${cveHtml}
                </div>
            </div>
        `;

        container.appendChild(card);
    });
}

// Filter Devices
function filterDevices(level) {
    currentFilter = level;
    document.querySelectorAll('.filter-btn').forEach(btn => {
        btn.classList.toggle('active', btn.textContent.toUpperCase() === level);
    });

    if (level === 'ALL') {
        renderDevices(currentDevices);
    } else {
        const filtered = currentDevices.filter(d => (d.risk_level || 'LOW').toUpperCase() === level);
        renderDevices(filtered);
    }
}

// Start Live Network Scan
async function startLiveScan() {
    const subnet = document.getElementById('target-subnet').value.trim();
    const performSweep = document.getElementById('perform-sweep').checked;

    const progressContainer = document.getElementById('progress-container');
    const progressFill = document.getElementById('progress-fill');
    const progressText = document.getElementById('progress-text');
    const progressPercent = document.getElementById('progress-percent');
    const btnScan = document.getElementById('btn-scan');
    const btnDemo = document.getElementById('btn-demo');

    // UI state loading
    progressContainer.style.display = 'block';
    progressFill.style.width = '15%';
    progressPercent.textContent = '15%';
    progressText.textContent = `Probing subnet ${subnet} via Layer 2 ARP sweep...`;
    btnScan.disabled = true;
    btnDemo.disabled = true;

    addTerminalLog(`Initiating live vulnerability assessment on ${subnet}...`);
    addTerminalLog(`Active ARP discovery sweep enabled: ${performSweep}`);

    try {
        const response = await fetch('/scan/live', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ subnet, perform_sweep: performSweep })
        });

        progressFill.style.width = '70%';
        progressPercent.textContent = '70%';
        progressText.textContent = 'Enumerating open ports and banner grabbing...';
        addTerminalLog('ARP resolution complete. Interrogating open sockets...');

        const data = await response.json();

        progressFill.style.width = '100%';
        progressPercent.textContent = '100%';
        progressText.textContent = 'Vulnerability assessment and CVE correlation complete!';
        addTerminalLog(`Scan completed successfully! Discovered ${data.devices.length} endpoints.`, true);

        currentDevices = data.devices || [];
        updateMetrics(currentDevices);
        renderDevices(currentDevices);

    } catch (err) {
        addTerminalLog(`[!] Error occurred during scan: ${err.message}`);
        progressText.textContent = 'Scan encountered an error.';
    } finally {
        btnScan.disabled = false;
        btnDemo.disabled = false;
    }
}

// Load Demo Lab Network
async function loadDemoNetwork() {
    const progressContainer = document.getElementById('progress-container');
    const progressFill = document.getElementById('progress-fill');
    const progressText = document.getElementById('progress-text');
    const progressPercent = document.getElementById('progress-percent');

    progressContainer.style.display = 'block';
    progressFill.style.width = '50%';
    progressPercent.textContent = '50%';
    progressText.textContent = 'Loading simulated IoT lab environment...';

    addTerminalLog('Loading Course Demo Lab dataset (TP-Link, Hikvision, Raspberry Pi, ESP32)...');

    try {
        const response = await fetch('/scan/demo', { method: 'POST' });
        const data = await response.json();

        progressFill.style.width = '100%';
        progressPercent.textContent = '100%';
        progressText.textContent = 'Demo lab network loaded!';
        addTerminalLog('Demo dataset loaded with real-world CVEs and default credential findings.', true);

        currentDevices = data.devices || [];
        updateMetrics(currentDevices);
        renderDevices(currentDevices);

    } catch (err) {
        addTerminalLog(`[!] Could not load demo: ${err.message}`);
    }
}

// Download Reports
function downloadReport(format) {
    if (format === 'html') {
        window.location.href = '/report/download/html';
    } else {
        window.location.href = '/report/download/json';
    }
}

// Modal Controllers
function openTheoryModal() {
    document.getElementById('theory-modal').style.display = 'flex';
}

function closeTheoryModal() {
    document.getElementById('theory-modal').style.display = 'none';
}

// Helper: Escape HTML characters for security
function escapeHtml(text) {
    if (!text) return '';
    return text.toString()
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#039;");
}
