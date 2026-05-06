'use strict';

console.log('[SCAN.JS] Script loaded');

/**
 * Security Scanner Frontend - scan.js
 * Y2K/Brutalist Windows 95 styled security scanner
 */

// Mock scan data for when backend is unavailable
const MOCK_SCAN_DATA = {
    "domain": "example.com",
    "scan_id": "MOCK-20260506-140000",
    "scan_date": "2026-05-06T14:00:00",
    "findings": [
        {
            "id": "HDR-001",
            "type": "missing_security_header",
            "severity": "CRITICAL",
            "description": "Missing Strict-Transport-Security (HSTS) header",
            "remediation": "Add HSTS header with max-age=31536000; includeSubDomains"
        },
        {
            "id": "HDR-002",
            "type": "missing_security_header",
            "severity": "HIGH",
            "description": "Missing Content-Security-Policy header",
            "remediation": "Implement CSP to prevent XSS attacks"
        },
        {
            "id": "TLS-001",
            "type": "certificate_expiration",
            "severity": "MEDIUM",
            "description": "SSL certificate expires in 45 days",
            "remediation": "Renew certificate before expiration"
        },
        {
            "id": "DNS-001",
            "type": "subdomain_discovery",
            "severity": "INFO",
            "description": "Found 3 active subdomains",
            "remediation": "Review subdomain exposure and security"
        }
    ],
    "summary": {
        "total_findings": 4,
        "severity_counts": {
            "CRITICAL": 1,
            "HIGH": 1,
            "MEDIUM": 1,
            "LOW": 0,
            "INFO": 1
        },
        "risk_level": "HIGH",
        "subdomains_found": 3
    },
    "metadata": {
        "subdomains": [
            {"subdomain": "www.example.com", "ip": "93.184.216.34"},
            {"subdomain": "mail.example.com", "ip": "93.184.216.34"},
            {"subdomain": "ftp.example.com", "ip": "93.184.216.34"}
        ],
        "dns_records": {
            "A": ["93.184.216.34"],
            "MX": ["mail.example.com"],
            "TXT": ["v=spf1 include:_spf.example.com ~all"]
        },
        "technologies": [
            {"type": "server", "name": "nginx/1.18.0"},
            {"type": "framework", "name": "React 18.2"}
        ],
        "cloud_services": [
            {"provider": "Cloudflare", "service": "Cloudflare CDN", "header": "cf-ray", "source": "http_header"}
        ]
    }
};

// DOM elements (cached for performance)
let elements = {};

/**
 * Fetch with timeout wrapper
 */
async function fetchWithTimeout(url, options = {}, timeout = 30000) {
    console.log('[SCAN.JS] Fetch request:', url, options);
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), timeout);

    try {
        const response = await fetch(url, {
            ...options,
            signal: controller.signal
        });
        clearTimeout(timeoutId);
        console.log('[SCAN.JS] Fetch response:', response.status, response.statusText);
        return response;
    } catch (error) {
        clearTimeout(timeoutId);
        console.error('[SCAN.JS] Fetch error:', error);
        if (error.name === 'AbortError') {
            throw new Error('Request timed out after 30 seconds');
        }
        throw error;
    }
}

/**
 * Show error message to user
 */
function showError(message) {
    console.error('[SCAN.JS] Showing error:', message);
    elements.loading.classList.add('hidden');
    document.querySelector('.scan-input-window').classList.remove('hidden');
    document.querySelector('.scan-info-window').classList.remove('hidden');
    elements.scanBtn.disabled = false;

    elements.scanStatus.textContent = `ERROR: ${message}`;
    elements.scanStatus.style.color = '#000';
    elements.loading.classList.remove('hidden');

    setTimeout(() => {
        elements.loading.classList.add('hidden');
        elements.scanStatus.style.color = '#000';
    }, 5000);
}

/**
 * Reset form and UI state
 */
function resetForm() {
    console.log('[SCAN.JS] Resetting form');
    elements.domainInput.value = '';
    elements.results.classList.add('hidden');
    elements.loading.classList.add('hidden');
    document.querySelector('.scan-input-window').classList.remove('hidden');
    document.querySelector('.scan-info-window').classList.remove('hidden');
    elements.scanBtn.disabled = false;
    elements.progress.style.width = '0%';
    elements.scanStatus.textContent = 'initializing scan...';
    window.currentScanDomain = null;
}

/**
 * Animate progress bar during scan
 */
function animateProgress(duration = 15000) {
    console.log('[SCAN.JS] Animating progress bar');
    const steps = [
        { percent: 20, message: 'checking DNS records...' },
        { percent: 40, message: 'analyzing security headers...' },
        { percent: 60, message: 'checking TLS certificate...' },
        { percent: 80, message: 'checking email security...' },
        { percent: 95, message: 'finalizing scan...' }
    ];

    let currentStep = 0;
    const stepDuration = duration / steps.length;

    const interval = setInterval(() => {
        if (currentStep < steps.length) {
            elements.progress.style.width = `${steps[currentStep].percent}%`;
            elements.scanStatus.textContent = steps[currentStep].message;
            currentStep++;
        } else {
            clearInterval(interval);
        }
    }, stepDuration);

    return interval;
}

/**
 * Render summary section
 */
function renderSummary(data) {
    console.log('[SCAN.JS] Rendering summary');
    const summary = data?.summary || {};

    elements.resultDomain.textContent = data?.domain || '-';
    elements.resultScanId.textContent = data?.scan_id || '-';
    elements.resultTotal.textContent = summary?.total_findings ?? '-';

    // Risk level with symbol prefix for B/W differentiation
    const riskLevel = summary?.risk_level || 'UNKNOWN';
    const riskSymbol = {
        'CRITICAL': '!!! ',
        'HIGH': '!! ',
        'MEDIUM': '! ',
        'LOW': '• ',
        'GOOD': '✓ '
    };
    elements.resultRisk.textContent = (riskSymbol[riskLevel] || '') + riskLevel;
    elements.resultRisk.className = `value risk-badge ${riskLevel}`;
}

/**
 * Render severity breakdown table
 */
function renderSeverityTable(data) {
    console.log('[SCAN.JS] Rendering severity table');
    const counts = data?.summary?.severity_counts || {};
    const severities = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];
    const tbody = elements.severityTbody;

    tbody.innerHTML = '';

    const max = Math.max(...Object.values(counts), 1);

    severities.forEach(severity => {
        const count = counts[severity] || 0;
        const percentage = (count / max) * 100;

        const row = document.createElement('tr');

        // Severity with symbol prefix
        const severityCell = document.createElement('td');
        const symbols = {'CRITICAL': '!!!', 'HIGH': '!!', 'MEDIUM': '!', 'LOW': '•', 'INFO': 'i'};
        severityCell.textContent = `${symbols[severity] || ''} ${severity}`;

        const countCell = document.createElement('td');
        countCell.textContent = count;

        const barCell = document.createElement('td');
        const barDiv = document.createElement('div');
        barDiv.className = 'severity-bar';
        barDiv.style.width = `${percentage}%`;
        barCell.appendChild(barDiv);

        row.appendChild(severityCell);
        row.appendChild(countCell);
        row.appendChild(barCell);

        tbody.appendChild(row);
    });
}

/**
 * Render findings list
 */
function renderFindings(data) {
    console.log('[SCAN.JS] Rendering findings');
    const findings = data?.findings || [];
    const container = elements.findingsList;

    container.innerHTML = '';

    if (findings.length === 0) {
        const noFindings = document.createElement('p');
        noFindings.textContent = '✓ No security issues detected';
        noFindings.style.fontWeight = 'bold';
        container.appendChild(noFindings);
        return;
    }

    const fragment = document.createDocumentFragment();

    findings.forEach(finding => {
        const div = document.createElement('div');
        div.className = `finding ${finding?.severity || 'INFO'}`;

        // Header with ID and severity badge
        const header = document.createElement('div');
        header.className = 'finding-header';

        const idSpan = document.createElement('span');
        idSpan.className = 'finding-id';
        const symbols = {'CRITICAL': '!!!', 'HIGH': '!!', 'MEDIUM': '!', 'LOW': '•', 'INFO': 'i'};
        idSpan.textContent = `${symbols[finding?.severity] || ''} ${finding?.id || 'UNKNOWN'}`;

        const severitySpan = document.createElement('span');
        severitySpan.className = `finding-severity ${finding?.severity || 'INFO'}`;
        severitySpan.textContent = finding?.severity || 'INFO';

        header.appendChild(idSpan);
        header.appendChild(severitySpan);

        // Type
        const typeDiv = document.createElement('div');
        typeDiv.className = 'finding-type';
        typeDiv.textContent = `Type: ${finding?.type || 'unknown'}`;

        // Description
        const descDiv = document.createElement('div');
        descDiv.className = 'finding-description';
        descDiv.textContent = finding?.description || 'No description available';

        div.appendChild(header);
        div.appendChild(typeDiv);
        div.appendChild(descDiv);

        // Remediation
        if (finding?.remediation) {
            const remDiv = document.createElement('div');
            remDiv.className = 'finding-remediation';
            const strong = document.createElement('strong');
            strong.textContent = 'Remediation: ';
            remDiv.appendChild(strong);
            const text = document.createTextNode(finding.remediation);
            remDiv.appendChild(text);
            div.appendChild(remDiv);
        }

        fragment.appendChild(div);
    });

    container.appendChild(fragment);
}

/**
 * Render metadata section
 */
function renderMetadata(data) {
    console.log('[SCAN.JS] Rendering metadata');
    const metadata = data?.metadata || {};
    const container = elements.metadataContent;

    container.innerHTML = '';

    // Subdomains table
    if (metadata.subdomains && metadata.subdomains.length > 0) {
        const section = document.createElement('div');
        section.className = 'metadata-section';

        const h4 = document.createElement('h4');
        h4.textContent = 'Discovered Subdomains';
        section.appendChild(h4);

        const table = document.createElement('table');
        table.className = 'metadata-table';

        metadata.subdomains.forEach(sub => {
            const row = document.createElement('tr');

            const subCell = document.createElement('td');
            subCell.textContent = sub?.subdomain || '-';

            const ipCell = document.createElement('td');
            ipCell.textContent = sub?.ip || '-';

            row.appendChild(subCell);
            row.appendChild(ipCell);
            table.appendChild(row);
        });

        section.appendChild(table);
        container.appendChild(section);
    }

    // DNS Records list
    if (metadata.dns_records && Object.keys(metadata.dns_records).length > 0) {
        const section = document.createElement('div');
        section.className = 'metadata-section';

        const h4 = document.createElement('h4');
        h4.textContent = 'DNS Records';
        section.appendChild(h4);

        const ul = document.createElement('ul');
        ul.className = 'metadata-list';

        Object.entries(metadata.dns_records).forEach(([type, records]) => {
            const li = document.createElement('li');
            const strong = document.createElement('strong');
            strong.textContent = `${type}: `;
            li.appendChild(strong);
            const recordText = Array.isArray(records) ? records.join(', ') : String(records);
            li.appendChild(document.createTextNode(recordText));
            ul.appendChild(li);
        });

        section.appendChild(ul);
        container.appendChild(section);
    }

    // Technologies list
    if (metadata.technologies && metadata.technologies.length > 0) {
        const section = document.createElement('div');
        section.className = 'metadata-section';

        const h4 = document.createElement('h4');
        h4.textContent = 'Detected Technologies';
        section.appendChild(h4);

        const ul = document.createElement('ul');
        ul.className = 'metadata-list';

        metadata.technologies.forEach(tech => {
            const li = document.createElement('li');
            const strong = document.createElement('strong');
            strong.textContent = `${tech?.type || 'Unknown'}: `;
            li.appendChild(strong);
            li.appendChild(document.createTextNode(tech?.name || 'Unknown'));
            ul.appendChild(li);
        });

        section.appendChild(ul);
        container.appendChild(section);
    }

    // Cloud Services list
    if (metadata.cloud_services && metadata.cloud_services.length > 0) {
        const section = document.createElement('div');
        section.className = 'metadata-section';

        const h4 = document.createElement('h4');
        h4.textContent = 'Cloud Infrastructure';
        section.appendChild(h4);

        const ul = document.createElement('ul');
        ul.className = 'metadata-list';

        metadata.cloud_services.forEach(cloud => {
            const li = document.createElement('li');
            const strong = document.createElement('strong');
            strong.textContent = `${cloud?.provider || 'Unknown'} - ${cloud?.service || 'Unknown'}: `;
            li.appendChild(strong);

            // Show hostname or header depending on source
            const detail = cloud?.hostname || cloud?.header || '-';
            li.appendChild(document.createTextNode(detail));

            // Add source indicator
            const sourceSpan = document.createElement('span');
            sourceSpan.style.color = '#666';
            sourceSpan.style.fontSize = '0.9em';
            sourceSpan.textContent = ` (${cloud?.source === 'hostname_pattern' ? 'hostname' : 'header'})`;
            li.appendChild(sourceSpan);

            ul.appendChild(li);
        });

        section.appendChild(ul);
        container.appendChild(section);
    }
}

/**
 * Handle scan form submission
 */
async function handleScan(event) {
    event.preventDefault();
    console.log('[SCAN.JS] Form submit triggered');

    // Get and validate domain input
    const domain = elements.domainInput.value.trim();
    console.log('[SCAN.JS] Domain input:', domain);

    if (!domain) {
        showError('Please enter a domain name');
        return;
    }

    // Disable submit button
    elements.scanBtn.disabled = true;
    console.log('[SCAN.JS] Button disabled');

    // Show loading state - hide input windows
    document.querySelector('.scan-input-window').classList.add('hidden');
    document.querySelector('.scan-info-window').classList.add('hidden');
    elements.results.classList.add('hidden');
    elements.loading.classList.remove('hidden');
    elements.progress.style.width = '0%';
    elements.scanStatus.textContent = 'initializing scan...';
    elements.scanStatus.style.color = '#000';

    // Start progress animation
    const progressInterval = animateProgress();

    try {
        console.log('[SCAN.JS] Sending API request to /api/scan');

        // Call scan API
        const response = await fetchWithTimeout('/api/scan', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({ domain })
        });

        clearInterval(progressInterval);

        if (!response.ok) {
            let errorMessage = `HTTP ${response.status}`;
            try {
                const errorData = await response.json();
                errorMessage = errorData?.detail || errorMessage;
            } catch {
                // JSON parse failed
            }
            throw new Error(errorMessage);
        }

        let data;
        try {
            data = await response.json();
            console.log('[SCAN.JS] API response data:', data);
        } catch {
            throw new Error('Malformed response from server');
        }

        // Complete progress bar
        elements.progress.style.width = '100%';
        elements.scanStatus.textContent = 'scan complete!';

        await new Promise(resolve => setTimeout(resolve, 500));

        // Hide loading, show results
        elements.loading.classList.add('hidden');
        elements.results.classList.remove('hidden');
        console.log('[SCAN.JS] Results container shown');

        // Render all result sections
        renderSummary(data);
        renderSeverityTable(data);
        renderFindings(data);
        renderMetadata(data);

        window.currentScanDomain = domain;

    } catch (error) {
        clearInterval(progressInterval);
        console.error('[SCAN.JS] Scan failed:', error);

        // Check if it's a fetch/network error - use mock data
        if (error.message.includes('fetch') || error.message.includes('Failed to fetch') ||
            error.message.includes('NetworkError') || error.message.includes('timed out')) {

            console.log('[SCAN.JS] Using mock data due to backend unavailable');

            // Use mock data
            MOCK_SCAN_DATA.domain = domain;

            // Complete progress bar
            elements.progress.style.width = '100%';
            elements.scanStatus.textContent = 'scan complete (mock data)';

            await new Promise(resolve => setTimeout(resolve, 500));

            // Hide loading, show results
            elements.loading.classList.add('hidden');
            elements.results.classList.remove('hidden');

            // Render mock data
            renderSummary(MOCK_SCAN_DATA);
            renderSeverityTable(MOCK_SCAN_DATA);
            renderFindings(MOCK_SCAN_DATA);
            renderMetadata(MOCK_SCAN_DATA);

            window.currentScanDomain = domain;
        } else {
            showError(error?.message || 'Network error occurred');
        }
    }
}

/**
 * Handle Markdown export button
 */
async function handleExportMD() {
    console.log('[SCAN.JS] Export MD clicked');

    if (!window.currentScanDomain) {
        showError('No scan data to export');
        return;
    }

    try {
        const response = await fetchWithTimeout('/api/report/markdown', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({ domain: window.currentScanDomain })
        });

        if (!response.ok) {
            throw new Error('Export failed');
        }

        const blob = await response.blob();
        const url = window.URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `security-scan-${window.currentScanDomain.replace(/\./g, '-')}.md`;
        document.body.appendChild(a);
        a.click();
        window.URL.revokeObjectURL(url);
        document.body.removeChild(a);
        console.log('[SCAN.JS] MD export complete');

    } catch (error) {
        console.error('[SCAN.JS] MD export error:', error);
        showError('Failed to export Markdown report');
    }
}

/**
 * Handle PDF export button
 */
async function handleExportPDF() {
    console.log('[SCAN.JS] Export PDF clicked');

    if (!window.currentScanDomain) {
        showError('No scan data to export');
        return;
    }

    try {
        const response = await fetchWithTimeout('/api/report/pdf', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({ domain: window.currentScanDomain })
        });

        if (!response.ok) {
            throw new Error('Export failed');
        }

        const blob = await response.blob();
        const url = window.URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `security-scan-${window.currentScanDomain.replace(/\./g, '-')}.pdf`;
        document.body.appendChild(a);
        a.click();
        window.URL.revokeObjectURL(url);
        document.body.removeChild(a);
        console.log('[SCAN.JS] PDF export complete');

    } catch (error) {
        console.error('[SCAN.JS] PDF export error:', error);
        showError('Failed to export PDF report');
    }
}

/**
 * Make windows draggable
 */
function makeDraggable(windowElement) {
    const titlebar = windowElement.querySelector('.titlebar');
    if (!titlebar) return;

    let isDragging = false;
    let currentX;
    let currentY;
    let initialX;
    let initialY;

    titlebar.style.cursor = 'move';

    titlebar.addEventListener('mousedown', (e) => {
        // Don't drag if clicking window controls
        if (e.target.classList.contains('window-control')) return;

        isDragging = true;

        const rect = windowElement.getBoundingClientRect();
        initialX = e.clientX - rect.left;
        initialY = e.clientY - rect.top;

        windowElement.style.position = 'absolute';
        windowElement.style.zIndex = '1000';
    });

    document.addEventListener('mousemove', (e) => {
        if (!isDragging) return;

        e.preventDefault();

        currentX = e.clientX - initialX;
        currentY = e.clientY - initialY;

        windowElement.style.left = currentX + 'px';
        windowElement.style.top = currentY + 'px';
    });

    document.addEventListener('mouseup', () => {
        if (isDragging) {
            isDragging = false;
            // Save position to localStorage
            const windowClasses = windowElement.className.split(' ');
            const windowId = windowClasses.find(c => c.includes('-window'));
            if (windowId) {
                localStorage.setItem(`window-pos-${windowId}`, JSON.stringify({
                    left: windowElement.style.left,
                    top: windowElement.style.top
                }));
            }
        }
    });

    // Restore saved position
    const windowClasses = windowElement.className.split(' ');
    const windowId = windowClasses.find(c => c.includes('-window'));
    if (windowId) {
        const savedPos = localStorage.getItem(`window-pos-${windowId}`);
        if (savedPos) {
            const pos = JSON.parse(savedPos);
            windowElement.style.left = pos.left;
            windowElement.style.top = pos.top;
        }
    }
}

/**
 * Add taskbar button for minimized window
 */
function addTaskbarButton(windowElement) {
    const taskbarButtons = document.getElementById('taskbar-buttons');
    const titlebar = windowElement.querySelector('.titlebar');

    // Get window ID for button
    const windowClasses = windowElement.className.split(' ');
    const windowId = windowClasses.find(c => c.includes('-window')) || 'window-' + Date.now();

    // Check if button already exists
    if (document.getElementById(`taskbar-btn-${windowId}`)) {
        return;
    }

    // Clone the titlebar instead of creating a simple button
    const titlebarClone = titlebar.cloneNode(true);
    titlebarClone.id = `taskbar-btn-${windowId}`;
    titlebarClone.className = 'titlebar taskbar-titlebar';
    titlebarClone.dataset.windowId = windowId;
    titlebarClone.style.cursor = 'pointer';

    titlebarClone.addEventListener('click', () => {
        // Restore window
        windowElement.style.display = '';
        // Remove taskbar titlebar
        titlebarClone.remove();
    });

    taskbarButtons.appendChild(titlebarClone);
}

/**
 * Remove taskbar button for window
 */
function removeTaskbarButton(windowElement) {
    const windowClasses = windowElement.className.split(' ');
    const windowId = windowClasses.find(c => c.includes('-window'));
    if (windowId) {
        const button = document.getElementById(`taskbar-btn-${windowId}`);
        if (button) {
            button.remove();
        }
    }
}

/**
 * Add window control functionality
 */
function setupWindowControls() {
    document.querySelectorAll('.window').forEach(windowElement => {
        const controls = windowElement.querySelectorAll('.window-control');
        controls.forEach((control, index) => {
            control.style.cursor = 'pointer';

            control.addEventListener('click', (e) => {
                e.stopPropagation();

                // _ = minimize, □ = maximize, × = close
                if (index === 0) {
                    // Minimize - hide and add to taskbar
                    windowElement.style.display = 'none';
                    addTaskbarButton(windowElement);
                } else if (index === 1) {
                    // Maximize/restore (toggle)
                    if (windowElement.dataset.maximized === 'true') {
                        // Restore
                        windowElement.style.width = windowElement.dataset.origWidth || '';
                        windowElement.style.height = windowElement.dataset.origHeight || '';
                        windowElement.style.left = windowElement.dataset.origLeft || '';
                        windowElement.style.top = windowElement.dataset.origTop || '';
                        windowElement.dataset.maximized = 'false';
                    } else {
                        // Maximize
                        windowElement.dataset.origWidth = windowElement.style.width;
                        windowElement.dataset.origHeight = windowElement.style.height;
                        windowElement.dataset.origLeft = windowElement.style.left;
                        windowElement.dataset.origTop = windowElement.style.top;
                        windowElement.style.width = 'calc(100% - 80px)';
                        windowElement.style.height = 'calc(100% - 80px)';
                        windowElement.style.left = '40px';
                        windowElement.style.top = '40px';
                        windowElement.dataset.maximized = 'true';
                    }
                } else if (index === 2) {
                    // Close - hide and remove from taskbar
                    windowElement.style.display = 'none';
                    removeTaskbarButton(windowElement);
                }
            });
        });
    });
}

/**
 * Make windows resizable
 */
function makeResizable(windowElement) {
    // Add resize handles to window
    const handles = ['nw', 'ne', 'sw', 'se'];
    handles.forEach(position => {
        const handle = document.createElement('div');
        handle.className = `resize-handle ${position}`;
        windowElement.appendChild(handle);

        let isResizing = false;
        let startX, startY, startWidth, startHeight, startLeft, startTop;

        handle.addEventListener('mousedown', (e) => {
            e.preventDefault();
            e.stopPropagation();

            isResizing = true;
            startX = e.clientX;
            startY = e.clientY;

            const rect = windowElement.getBoundingClientRect();
            startWidth = rect.width;
            startHeight = rect.height;
            startLeft = rect.left;
            startTop = rect.top;

            windowElement.style.position = 'absolute';
            windowElement.style.zIndex = '1000';
        });

        document.addEventListener('mousemove', (e) => {
            if (!isResizing) return;

            e.preventDefault();

            const deltaX = e.clientX - startX;
            const deltaY = e.clientY - startY;

            let newWidth = startWidth;
            let newHeight = startHeight;
            let newLeft = startLeft;
            let newTop = startTop;

            // Calculate new dimensions based on handle position
            if (position.includes('e')) {
                newWidth = Math.max(300, startWidth + deltaX);
            }
            if (position.includes('w')) {
                newWidth = Math.max(300, startWidth - deltaX);
                newLeft = startLeft + deltaX;
            }
            if (position.includes('s')) {
                newHeight = Math.max(200, startHeight + deltaY);
            }
            if (position.includes('n')) {
                newHeight = Math.max(200, startHeight - deltaY);
                newTop = startTop + deltaY;
            }

            // Apply new dimensions
            windowElement.style.width = newWidth + 'px';
            windowElement.style.height = newHeight + 'px';
            windowElement.style.left = newLeft + 'px';
            windowElement.style.top = newTop + 'px';
        });

        document.addEventListener('mouseup', () => {
            if (isResizing) {
                isResizing = false;

                // Save dimensions to localStorage
                const windowClasses = windowElement.className.split(' ');
                const windowId = windowClasses.find(c => c.includes('-window'));
                if (windowId) {
                    localStorage.setItem(`window-size-${windowId}`, JSON.stringify({
                        width: windowElement.style.width,
                        height: windowElement.style.height,
                        left: windowElement.style.left,
                        top: windowElement.style.top
                    }));
                }
            }
        });
    });

    // Restore saved dimensions
    const windowClasses = windowElement.className.split(' ');
    const windowId = windowClasses.find(c => c.includes('-window'));
    if (windowId) {
        const savedSize = localStorage.getItem(`window-size-${windowId}`);
        if (savedSize) {
            const size = JSON.parse(savedSize);
            if (size.width) windowElement.style.width = size.width;
            if (size.height) windowElement.style.height = size.height;
            if (size.left) windowElement.style.left = size.left;
            if (size.top) windowElement.style.top = size.top;
        }
    }
}

/**
 * Initialize application
 * Fixed DOMContentLoaded race condition
 */
function initializeApp() {
    console.log('[SCAN.JS] Initializing app');

    // Cache all element references
    elements = {
        scanForm: document.getElementById('scan-form'),
        domainInput: document.getElementById('domain'),
        scanBtn: document.getElementById('scan-btn'),
        loading: document.getElementById('loading'),
        scanStatus: document.getElementById('scan-status'),
        progress: document.getElementById('progress'),
        results: document.getElementById('results'),
        resultDomain: document.getElementById('result-domain'),
        resultScanId: document.getElementById('result-scan-id'),
        resultRisk: document.getElementById('result-risk'),
        resultTotal: document.getElementById('result-total'),
        severityTbody: document.getElementById('severity-tbody'),
        findingsList: document.getElementById('findings-list'),
        metadataContent: document.getElementById('metadata-content'),
        exportMd: document.getElementById('export-md'),
        exportPdf: document.getElementById('export-pdf'),
        newScan: document.getElementById('new-scan')
    };

    console.log('[SCAN.JS] Elements cached:', Object.keys(elements));

    // Verify critical elements exist
    if (!elements.scanForm) {
        console.error('[SCAN.JS] CRITICAL: scan-form element not found!');
        return;
    }

    // Attach event listeners
    elements.scanForm.addEventListener('submit', handleScan);
    elements.exportMd.addEventListener('click', handleExportMD);
    elements.exportPdf.addEventListener('click', handleExportPDF);
    elements.newScan.addEventListener('click', resetForm);

    console.log('[SCAN.JS] Event listeners attached');

    // Make all windows draggable and resizable
    document.querySelectorAll('.window').forEach(windowElement => {
        makeDraggable(windowElement);
        makeResizable(windowElement);
    });

    // Setup window control buttons
    setupWindowControls();

    console.log('[SCAN.JS] Windows made draggable, resizable, and controls enabled');
}

// Call immediately if DOM ready, otherwise wait
// This fixes the DOMContentLoaded race condition
if (document.readyState === 'loading') {
    console.log('[SCAN.JS] DOM still loading, waiting for DOMContentLoaded');
    document.addEventListener('DOMContentLoaded', initializeApp);
} else {
    console.log('[SCAN.JS] DOM already ready, initializing immediately');
    initializeApp();
}
