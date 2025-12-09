// API Base URL
const API_BASE = 'http://localhost:5000/api';

// DOM Elements
const startScanBtn = document.getElementById('startScan');
const targetInput = document.getElementById('target');
const scanTypeSelect = document.getElementById('scanType');
const portRangeInput = document.getElementById('portRange');
const scanStatus = document.getElementById('scanStatus');
const resultsTableBody = document.getElementById('resultsTableBody');
const scanInfo = document.getElementById('scanInfo');

const addRuleBtn = document.getElementById('addRule');
const clearRulesBtn = document.getElementById('clearRules');
const simulateFirewallBtn = document.getElementById('simulateFirewall');
const rulesTableBody = document.getElementById('rulesTableBody');
const trafficVisualization = document.getElementById('trafficVisualization');
const trafficSummary = document.getElementById('trafficSummary');

// Event Listeners
startScanBtn.addEventListener('click', performScan);
addRuleBtn.addEventListener('click', addFirewallRule);
clearRulesBtn.addEventListener('click', clearFirewallRules);
simulateFirewallBtn.addEventListener('click', simulateFirewall);

// Load firewall rules on page load
window.addEventListener('load', () => {
    loadFirewallRules();
});

// Perform Network Scan
async function performScan() {
    const target = targetInput.value.trim();
    const scanType = scanTypeSelect.value;
    const portRange = portRangeInput.value.trim();

    if (!target) {
        showStatus('Please enter a target IP or hostname', 'error');
        return;
    }

    // Disable button and show loading
    startScanBtn.disabled = true;
    startScanBtn.innerHTML = '<span class="spinner"></span> Scanning...';
    showStatus('Scanning in progress... This may take a while.', 'loading');

    try {
        const response = await fetch(`${API_BASE}/scan`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
            },
            body: JSON.stringify({
                target: target,
                scan_type: scanType,
                port_range: portRange
            })
        });

        const data = await response.json();

        if (response.ok) {
            if (data.error) {
                showStatus(`Error: ${data.error}`, 'error');
            } else {
                displayScanResults(data);
                showStatus(`Scan completed successfully! Found ${data.results.length} open ports.`, 'success');
            }
        } else {
            showStatus(`Error: ${data.error || 'Scan failed'}`, 'error');
        }
    } catch (error) {
        showStatus(`Network error: ${error.message}`, 'error');
    } finally {
        startScanBtn.disabled = false;
        startScanBtn.innerHTML = 'Start Scan';
    }
}

// Display Scan Results
function displayScanResults(data) {
    // Show scan info
    scanInfo.innerHTML = `
        <p><strong>Target:</strong> ${data.target}</p>
        <p><strong>Scan Type:</strong> ${data.scan_type.toUpperCase()}</p>
        <p><strong>Timestamp:</strong> ${data.timestamp}</p>
        <p><strong>Results Found:</strong> ${data.results.length}</p>
    `;
    scanInfo.classList.add('show');

    // Clear and populate results table
    resultsTableBody.innerHTML = '';

    if (data.results.length === 0) {
        resultsTableBody.innerHTML = '<tr><td colspan="6" class="no-data">No open ports found.</td></tr>';
        return;
    }

    data.results.forEach(result => {
        const row = document.createElement('tr');
        const stateClass = result.state === 'open' ? 'state-open' : 
                          result.state === 'closed' ? 'state-closed' : 'state-filtered';
        
        const version = result.version || result.product || 'N/A';
        
        row.innerHTML = `
            <td>${result.ip}</td>
            <td>${result.port}</td>
            <td>${result.protocol.toUpperCase()}</td>
            <td class="${stateClass}">${result.state.toUpperCase()}</td>
            <td>${result.service}</td>
            <td>${version}</td>
        `;
        resultsTableBody.appendChild(row);
    });
}

// Add Firewall Rule
async function addFirewallRule() {
    const action = document.getElementById('ruleAction').value;
    const ipAddress = document.getElementById('ruleIp').value.trim();
    const port = document.getElementById('rulePort').value.trim();
    const protocol = document.getElementById('ruleProtocol').value;
    const priority = parseInt(document.getElementById('rulePriority').value);

    if (!ipAddress || !port) {
        alert('Please fill in all fields');
        return;
    }

    try {
        const response = await fetch(`${API_BASE}/firewall/rules`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
            },
            body: JSON.stringify({
                action: action,
                ip_address: ipAddress,
                port: port,
                protocol: protocol,
                priority: priority
            })
        });

        const data = await response.json();

        if (response.ok) {
            loadFirewallRules();
            // Reset form
            document.getElementById('ruleIp').value = 'any';
            document.getElementById('rulePort').value = 'any';
            document.getElementById('rulePriority').value = '100';
        } else {
            alert(`Error: ${data.error || 'Failed to add rule'}`);
        }
    } catch (error) {
        alert(`Network error: ${error.message}`);
    }
}

// Load Firewall Rules
async function loadFirewallRules() {
    try {
        const response = await fetch(`${API_BASE}/firewall/rules`);
        const rules = await response.json();

        rulesTableBody.innerHTML = '';

        if (rules.length === 0) {
            rulesTableBody.innerHTML = '<tr><td colspan="6" class="no-data">No firewall rules defined.</td></tr>';
            return;
        }

        rules.forEach(rule => {
            const row = document.createElement('tr');
            const actionClass = rule.action === 'allow' ? 'action-allow' : 'action-deny';
            
            row.innerHTML = `
                <td>${rule.priority}</td>
                <td class="${actionClass}">${rule.action.toUpperCase()}</td>
                <td>${rule.ip_address}</td>
                <td>${rule.port}</td>
                <td>${rule.protocol.toUpperCase()}</td>
                <td>
                    <button class="btn btn-danger" onclick="deleteRule(${rule.id})">Delete</button>
                </td>
            `;
            rulesTableBody.appendChild(row);
        });
    } catch (error) {
        console.error('Failed to load firewall rules:', error);
    }
}

// Delete Firewall Rule
async function deleteRule(ruleId) {
    try {
        const response = await fetch(`${API_BASE}/firewall/rules`, {
            method: 'DELETE',
            headers: {
                'Content-Type': 'application/json',
            },
            body: JSON.stringify({ rule_id: ruleId })
        });

        if (response.ok) {
            loadFirewallRules();
        } else {
            alert('Failed to delete rule');
        }
    } catch (error) {
        alert(`Network error: ${error.message}`);
    }
}

// Clear All Firewall Rules
async function clearFirewallRules() {
    if (!confirm('Are you sure you want to clear all firewall rules?')) {
        return;
    }

    try {
        const response = await fetch(`${API_BASE}/firewall/clear`, {
            method: 'POST'
        });

        if (response.ok) {
            loadFirewallRules();
            trafficVisualization.innerHTML = '<div class="visualization-placeholder"><p>Run a scan and simulate firewall rules to see traffic flow visualization</p></div>';
            trafficSummary.classList.remove('show');
        } else {
            alert('Failed to clear rules');
        }
    } catch (error) {
        alert(`Network error: ${error.message}`);
    }
}

// Simulate Firewall on Scan Results
async function simulateFirewall() {
    simulateFirewallBtn.disabled = true;
    simulateFirewallBtn.innerHTML = '<span class="spinner"></span> Simulating...';

    try {
        const response = await fetch(`${API_BASE}/firewall/simulate`, {
            method: 'POST'
        });

        const data = await response.json();

        if (response.ok) {
            displayFirewallSimulation(data);
        } else {
            alert(`Error: ${data.error || 'Simulation failed'}`);
        }
    } catch (error) {
        alert(`Network error: ${error.message}`);
    } finally {
        simulateFirewallBtn.disabled = false;
        simulateFirewallBtn.innerHTML = 'Simulate on Scan Results';
    }
}

// Display Firewall Simulation Results
function displayFirewallSimulation(data) {
    // Clear visualization
    trafficVisualization.innerHTML = '';

    if (data.results.length === 0) {
        trafficVisualization.innerHTML = '<div class="visualization-placeholder"><p>No traffic to simulate. Run a scan first.</p></div>';
        return;
    }

    // Create traffic flow visualization
    const flowContainer = document.createElement('div');
    flowContainer.className = 'traffic-flow';

    data.results.forEach(result => {
        const item = document.createElement('div');
        item.className = `traffic-item ${result.allowed ? 'allowed' : 'blocked'}`;
        
        const matchedRule = result.matched_rule ? 
            `Rule: Priority ${result.matched_rule.priority} (${result.matched_rule.action})` : 
            'Default: Allow';
        
        item.innerHTML = `
            <h4>${result.allowed ? '✅' : '🚫'} ${result.ip}:${result.port}</h4>
            <p><strong>Service:</strong> ${result.service}</p>
            <p><strong>Protocol:</strong> ${result.protocol.toUpperCase()}</p>
            <p><strong>State:</strong> ${result.state.toUpperCase()}</p>
            <p><strong>Action:</strong> ${result.firewall_action.toUpperCase()}</p>
            <p><strong>Matched:</strong> ${matchedRule}</p>
        `;
        flowContainer.appendChild(item);
    });

    trafficVisualization.appendChild(flowContainer);

    // Display summary
    trafficSummary.innerHTML = `
        <h3>Simulation Summary</h3>
        <div class="summary-stats">
            <div class="stat-box total">
                <h3>${data.summary.total}</h3>
                <p>Total Ports</p>
            </div>
            <div class="stat-box allowed">
                <h3>${data.summary.allowed}</h3>
                <p>Allowed</p>
            </div>
            <div class="stat-box blocked">
                <h3>${data.summary.blocked}</h3>
                <p>Blocked</p>
            </div>
        </div>
    `;
    trafficSummary.classList.add('show');
}

// Show Status Message
function showStatus(message, type) {
    scanStatus.textContent = message;
    scanStatus.className = `status-message ${type}`;
    
    if (type === 'success' || type === 'error') {
        setTimeout(() => {
            scanStatus.classList.remove(type);
            scanStatus.style.display = 'none';
        }, 5000);
    }
}
