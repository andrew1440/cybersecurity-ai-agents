#!/usr/bin/env python3
"""
Simplified Cybersecurity AI Agents Web Interface
This version runs without heavy dependencies for demonstration
"""

from flask import Flask, render_template, jsonify, request
import json
import time
from datetime import datetime
import random

import os
template_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'web', 'templates')
app = Flask(__name__, template_folder=template_dir)

# Mock data for demonstration
system_status = {
    'monitoring': False,
    'packets_captured': 0,
    'model_trained': False,
    'blocked_ips': 0,
    'active_cases': 0
}

alerts = []
cases = []

@app.route('/')
def dashboard():
    """Main dashboard page"""
    html_content = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Cybersecurity AI Agents - Demo Dashboard</title>
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.1.3/dist/css/bootstrap.min.css" rel="stylesheet">
    <style>
        .status-card { transition: all 0.3s ease; }
        .status-card:hover { transform: translateY(-2px); box-shadow: 0 4px 8px rgba(0,0,0,0.1); }
        .alert-high { background-color: #f8d7da; border-color: #f5c6cb; }
        .alert-medium { background-color: #fff3cd; border-color: #ffeaa7; }
        .alert-low { background-color: #d1ecf1; border-color: #bee5eb; }
        .threat-indicator { width: 20px; height: 20px; border-radius: 50%; display: inline-block; margin-right: 10px; }
        .threat-high { background-color: #dc3545; }
        .threat-medium { background-color: #ffc107; }
        .threat-low { background-color: #17a2b8; }
    </style>
</head>
<body>
    <nav class="navbar navbar-dark bg-dark">
        <div class="container-fluid">
            <span class="navbar-brand mb-0 h1">
                <i class="fas fa-shield-alt"></i> Cybersecurity AI Agents - Demo
            </span>
            <div class="d-flex">
                <button id="startMonitoring" class="btn btn-success me-2">Start Monitoring</button>
                <button id="stopMonitoring" class="btn btn-danger me-2">Stop Monitoring</button>
                <button id="trainModel" class="btn btn-primary me-2">Train Model</button>
                <button id="simulateThreat" class="btn btn-warning">Simulate Threat</button>
            </div>
        </div>
    </nav>

    <div class="container-fluid mt-4">
        <div class="row">
            <!-- System Status -->
            <div class="col-md-4">
                <div class="card status-card">
                    <div class="card-header">
                        <h5>System Status</h5>
                    </div>
                    <div class="card-body">
                        <div class="mb-3">
                            <strong>Monitoring:</strong>
                            <span id="monitoringStatus" class="badge bg-secondary">Stopped</span>
                        </div>
                        <div class="mb-3">
                            <strong>Packets Captured:</strong>
                            <span id="packetsCount">0</span>
                        </div>
                        <div class="mb-3">
                            <strong>AI Model:</strong>
                            <span id="modelStatus" class="badge bg-secondary">Not Trained</span>
                        </div>
                        <div class="mb-3">
                            <strong>Blocked IPs:</strong>
                            <span id="blockedIPs">0</span>
                        </div>
                        <div class="mb-3">
                            <strong>Active Cases:</strong>
                            <span id="activeCases">0</span>
                        </div>
                    </div>
                </div>
            </div>

            <!-- Real-time Alerts -->
            <div class="col-md-8">
                <div class="card status-card">
                    <div class="card-header d-flex justify-content-between align-items-center">
                        <h5>Real-time Alerts</h5>
                        <button id="clearAlerts" class="btn btn-sm btn-outline-secondary">Clear</button>
                    </div>
                    <div class="card-body">
                        <div id="alertsContainer" style="max-height: 400px; overflow-y: auto;">
                            <div class="text-center text-muted">
                                No alerts detected
                            </div>
                        </div>
                    </div>
                </div>
            </div>
        </div>

        <div class="row mt-4">
            <!-- Active Cases -->
            <div class="col-md-6">
                <div class="card status-card">
                    <div class="card-header">
                        <h5>Active Cases</h5>
                    </div>
                    <div class="card-body">
                        <div id="casesContainer" style="max-height: 300px; overflow-y: auto;">
                            <div class="text-center text-muted">
                                No active cases
                            </div>
                        </div>
                    </div>
                </div>
            </div>

            <!-- System Info -->
            <div class="col-md-6">
                <div class="card status-card">
                    <div class="card-header">
                        <h5>System Information</h5>
                    </div>
                    <div class="card-body">
                        <h6>Features:</h6>
                        <ul class="list-unstyled">
                            <li><i class="fas fa-check text-success"></i> Real-time threat detection</li>
                            <li><i class="fas fa-check text-success"></i> AI-powered anomaly detection</li>
                            <li><i class="fas fa-check text-success"></i> Autonomous response system</li>
                            <li><i class="fas fa-check text-success"></i> Incident case management</li>
                            <li><i class="fas fa-check text-success"></i> Interactive web dashboard</li>
                        </ul>
                        <hr>
                        <p class="text-muted small">
                            This is a demonstration version of the Cybersecurity AI Agents system.
                            The full version includes network monitoring, machine learning models,
                            and automated response capabilities.
                        </p>
                    </div>
                </div>
            </div>
        </div>
    </div>

    <script src="https://cdn.jsdelivr.net/npm/bootstrap@5.1.3/dist/js/bootstrap.bundle.min.js"></script>
    <script>
        // Update status every 2 seconds
        setInterval(updateStatus, 2000);
        setInterval(updateAlerts, 1000);
        setInterval(updateCases, 3000);

        // Initial load
        updateStatus();
        updateAlerts();
        updateCases();

        // Event listeners
        document.getElementById('startMonitoring').addEventListener('click', startMonitoring);
        document.getElementById('stopMonitoring').addEventListener('click', stopMonitoring);
        document.getElementById('trainModel').addEventListener('click', trainModel);
        document.getElementById('simulateThreat').addEventListener('click', simulateThreat);
        document.getElementById('clearAlerts').addEventListener('click', clearAlerts);

        async function updateStatus() {
            try {
                const response = await fetch('/api/status');
                const status = await response.json();

                // Update monitoring status
                const monitoringStatus = document.getElementById('monitoringStatus');
                monitoringStatus.textContent = status.monitor.is_monitoring ? 'Active' : 'Stopped';
                monitoringStatus.className = status.monitor.is_monitoring ? 'badge bg-success' : 'badge bg-secondary';

                // Update other fields
                document.getElementById('packetsCount').textContent = status.monitor.packets_captured;
                document.getElementById('modelStatus').textContent = status.threat_detector.is_trained ? 'Trained' : 'Not Trained';
                document.getElementById('modelStatus').className = status.threat_detector.is_trained ? 'badge bg-success' : 'badge bg-warning';
                document.getElementById('blockedIPs').textContent = status.response_system.blocked_ips.length;
                document.getElementById('activeCases').textContent = status.case_system.open_cases;

            } catch (error) {
                console.error('Error updating status:', error);
            }
        }

        async function updateAlerts() {
            try {
                const response = await fetch('/api/alerts');
                const alerts = await response.json();

                const container = document.getElementById('alertsContainer');

                if (alerts.length === 0) {
                    container.innerHTML = '<div class="text-center text-muted">No alerts detected</div>';
                    return;
                }

                container.innerHTML = '';
                alerts.slice(-5).forEach(function(alert) {
                    const severity = alert.severity || 'low';
                    const alertHtml = '<div class="alert alert-' + severity + ' alert-dismissible fade show" role="alert">' +
                        '<div class="d-flex align-items-center">' +
                        '<span class="threat-indicator threat-' + severity + '"></span>' +
                        '<div class="flex-grow-1">' +
                        '<strong>' + (alert.threat_type || 'Threat Detected') + '</strong><br>' +
                        '<small>Source: ' + alert.src_ip + ' → ' + alert.dst_ip + '</small><br>' +
                        '<small>Score: ' + (alert.threat_score * 100).toFixed(1) + '%</small>' +
                        '</div>' +
                        '<small class="text-muted">' + new Date(alert.timestamp).toLocaleTimeString() + '</small>' +
                        '</div>' +
                        '</div>';
                    container.insertAdjacentHTML('afterbegin', alertHtml);
                });

            } catch (error) {
                console.error('Error updating alerts:', error);
            }
        }

        async function updateCases() {
            try {
                const response = await fetch('/api/cases');
                const cases = await response.json();

                const container = document.getElementById('casesContainer');

                if (cases.length === 0) {
                    container.innerHTML = '<div class="text-center text-muted">No active cases</div>';
                    return;
                }

                container.innerHTML = '';
                cases.forEach(function(caseItem) {
                    const priorityClass = getPriorityClass(caseItem.priority);
                    const caseHtml = '<div class="card mb-2">' +
                        '<div class="card-body p-2">' +
                        '<div class="d-flex justify-content-between align-items-center">' +
                        '<div>' +
                        '<strong>' + caseItem.case_id + '</strong>' +
                        '<span class="badge bg-' + priorityClass + ' ms-2">' + caseItem.priority + '</span>' +
                        '<span class="badge bg-success">' + caseItem.status + '</span>' +
                        '</div>' +
                        '<small class="text-muted">' + new Date(caseItem.created_at).toLocaleString() + '</small>' +
                        '</div>' +
                        '<div class="mt-1">' +
                        '<small>Severity: ' + (caseItem.severity * 100).toFixed(1) + '%</small>' +
                        '</div>' +
                        '</div>' +
                        '</div>';
                    container.insertAdjacentHTML('beforeend', caseHtml);
                });

            } catch (error) {
                console.error('Error updating cases:', error);
            }
        }

        function getPriorityClass(priority) {
            const classes = {
                'critical': 'danger',
                'high': 'warning',
                'medium': 'info',
                'low': 'secondary'
            };
            return classes[priority] || 'secondary';
        }

        async function startMonitoring() {
            try {
                const response = await fetch('/api/start_monitoring', { method: 'POST' });
                const result = await response.json();
                alert(result.message);
            } catch (error) {
                alert('Error: ' + error.message);
            }
        }

        async function stopMonitoring() {
            try {
                const response = await fetch('/api/stop_monitoring', { method: 'POST' });
                const result = await response.json();
                alert(result.message);
            } catch (error) {
                alert('Error: ' + error.message);
            }
        }

        async function trainModel() {
            try {
                const response = await fetch('/api/train_model', { method: 'POST' });
                const result = await response.json();
                alert(result.message);
            } catch (error) {
                alert('Error: ' + error.message);
            }
        }

        async function simulateThreat() {
            try {
                const response = await fetch('/api/simulate_threat', { method: 'POST' });
                const result = await response.json();
                alert(result.message);
            } catch (error) {
                alert('Error: ' + error.message);
            }
        }

        async function clearAlerts() {
            try {
                const response = await fetch('/api/clear_data', { method: 'POST' });
                const result = await response.json();
                document.getElementById('alertsContainer').innerHTML = '<div class="text-center text-muted">No alerts detected</div>';
            } catch (error) {
                alert('Error: ' + error.message);
            }
        }
    </script>
</body>
</html>
    """
    return html_content

@app.route('/api/status')
def get_status():
    """Get system status"""
    return jsonify({
        'timestamp': datetime.now().isoformat(),
        'monitor': {
            'is_monitoring': system_status['monitoring'],
            'packets_captured': system_status['packets_captured']
        },
        'threat_detector': {
            'is_trained': system_status['model_trained'],
            'model_type': 'isolation_forest'
        },
        'response_system': {
            'blocked_ips': [f'192.168.1.{i}' for i in range(system_status['blocked_ips'])],
            'isolated_devices': [],
            'total_responses': len(alerts)
        },
        'case_system': {
            'open_cases': system_status['active_cases'],
            'closed_cases': 0,
            'total_cases': system_status['active_cases']
        }
    })

@app.route('/api/alerts')
def get_alerts():
    """Get recent alerts"""
    return jsonify(alerts[-10:])

@app.route('/api/cases')
def get_cases():
    """Get active cases"""
    return jsonify([{
        'case_id': case['id'],
        'priority': case['priority'],
        'status': case['status'],
        'created_at': case['created_at'],
        'severity': case['severity']
    } for case in cases])

@app.route('/api/start_monitoring', methods=['POST'])
def start_monitoring():
    """Start network monitoring"""
    system_status['monitoring'] = True
    return jsonify({'status': 'success', 'message': 'Monitoring started'})

@app.route('/api/stop_monitoring', methods=['POST'])
def stop_monitoring():
    """Stop network monitoring"""
    system_status['monitoring'] = False
    return jsonify({'status': 'success', 'message': 'Monitoring stopped'})

@app.route('/api/train_model', methods=['POST'])
def train_model():
    """Train the AI model"""
    system_status['model_trained'] = True
    return jsonify({'status': 'success', 'message': 'Model trained successfully'})

@app.route('/api/simulate_threat', methods=['POST'])
def simulate_threat():
    """Simulate a threat for testing"""
    threat_types = ['Port Scan', 'DDoS Attempt', 'Malware Detection', 'Anomaly Detected']
    severities = ['low', 'medium', 'high']
    priorities = ['low', 'medium', 'high', 'critical']

    threat = {
        'timestamp': datetime.now().isoformat(),
        'src_ip': f'192.168.1.{random.randint(100, 200)}',
        'dst_ip': '192.168.1.1',
        'threat_type': random.choice(threat_types),
        'threat_score': round(random.uniform(0.1, 0.9), 2),
        'severity': random.choice(severities),
        'is_threat': True
    }

    alerts.append(threat)
    system_status['packets_captured'] += random.randint(10, 100)

    # Create a case
    case = {
        'id': f'CASE-{len(cases) + 1}',
        'priority': random.choice(priorities),
        'status': 'open',
        'created_at': datetime.now().isoformat(),
        'severity': threat['threat_score']
    }
    cases.append(case)
    system_status['active_cases'] = len(cases)

    # Simulate blocking
    if threat['severity'] in ['high', 'medium']:
        system_status['blocked_ips'] += 1

    return jsonify({'status': 'success', 'message': 'Threat simulated'})

@app.route('/api/clear_data', methods=['POST'])
def clear_data():
    """Clear captured data"""
    alerts.clear()
    cases.clear()
    system_status['packets_captured'] = 0
    system_status['blocked_ips'] = 0
    system_status['active_cases'] = 0
    return jsonify({'status': 'success', 'message': 'Data cleared'})

if __name__ == '__main__':
    print("Starting Simplified Cybersecurity AI Agents Web Interface")
    print("Web interface will be available at: http://localhost:5000")
    print("Dashboard: http://localhost:5000/")
    print("Press Ctrl+C to stop the server")

    try:
        app.run(
            host='0.0.0.0',
            port=5000,
            debug=True,
            use_reloader=False
        )
    except KeyboardInterrupt:
        print("\nShutting down web interface...")
    except Exception as e:
        print(f"Error starting web interface: {e}")