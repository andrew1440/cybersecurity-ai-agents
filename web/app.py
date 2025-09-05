from flask import Flask, render_template, jsonify, request, Response
import json
import time
from datetime import datetime
import threading
import queue

# Import our AI agents
from src.monitoring.monitor import NetworkMonitor
from src.data.preprocessing import DataPreprocessor
from src.ai.threat_detector import ThreatDetector, VulnerabilityScanner
from src.response.response_system import AutonomousResponseSystem
from src.incident.patching import AutomatedPatchingSystem
from src.case.case_management import CaseManagementSystem

app = Flask(__name__)

# Global system components
monitor = NetworkMonitor()
preprocessor = DataPreprocessor()
threat_detector = ThreatDetector()
vuln_scanner = VulnerabilityScanner()
response_system = AutonomousResponseSystem()
patching_system = AutomatedPatchingSystem()
case_system = CaseManagementSystem()

# Real-time data queue
alerts_queue = queue.Queue()

@app.route('/')
def dashboard():
    """Main dashboard page"""
    return render_template('dashboard.html')

@app.route('/api/status')
def get_status():
    """Get system status"""
    status = {
        'timestamp': datetime.now().isoformat(),
        'monitor': {
            'is_monitoring': monitor.is_monitoring,
            'packets_captured': len(monitor.captured_packets)
        },
        'threat_detector': {
            'is_trained': threat_detector.is_trained,
            'model_type': threat_detector.model_type
        },
        'response_system': response_system.get_status(),
        'case_system': case_system.get_case_summary()
    }
    return jsonify(status)

@app.route('/api/alerts')
def get_alerts():
    """Get recent alerts"""
    df = monitor.get_captured_data()
    if df.empty:
        return jsonify([])

    # Process recent data
    processed_df = preprocessor.clean_data(df)
    threat_results = threat_detector.detect_threats(processed_df)
    alerts = []

    for _, row in threat_results.iterrows():
        if row.get('is_threat', False):
            alert = {
                'timestamp': row.get('timestamp', datetime.now()).isoformat(),
                'src_ip': row.get('src_ip'),
                'dst_ip': row.get('dst_ip'),
                'threat_score': float(row.get('threat_score', 0)),
                'severity': float(row.get('threat_severity', 0)),
                'is_threat': bool(row.get('is_threat', False))
            }
            alerts.append(alert)

    return jsonify(alerts[-10:])  # Return last 10 alerts

@app.route('/api/cases')
def get_cases():
    """Get active cases"""
    cases = case_system.cases[-10:]  # Last 10 cases
    return jsonify([{
        'case_id': case['case_id'],
        'priority': case['priority'],
        'status': case['status'],
        'created_at': case['created_at'],
        'severity': case['severity']
    } for case in cases])

@app.route('/api/start_monitoring', methods=['POST'])
def start_monitoring():
    """Start network monitoring"""
    try:
        monitor_thread = monitor.start_monitoring()
        return jsonify({'status': 'success', 'message': 'Monitoring started'})
    except Exception as e:
        return jsonify({'status': 'error', 'message': str(e)})

@app.route('/api/stop_monitoring', methods=['POST'])
def stop_monitoring():
    """Stop network monitoring"""
    try:
        monitor.stop_monitoring()
        return jsonify({'status': 'success', 'message': 'Monitoring stopped'})
    except Exception as e:
        return jsonify({'status': 'error', 'message': str(e)})

@app.route('/api/train_model', methods=['POST'])
def train_model():
    """Train the AI model"""
    try:
        # Get sample data for training
        df = monitor.get_captured_data()
        if df.empty:
            return jsonify({'status': 'error', 'message': 'No data available for training'})

        processed_df = preprocessor.clean_data(df)
        X_train, _, _, _ = preprocessor.prepare_training_data(processed_df)

        if X_train is not None:
            threat_detector.train_model(X_train)
            threat_detector.save_model('models/threat_detector.pkl')
            return jsonify({'status': 'success', 'message': 'Model trained successfully'})
        else:
            return jsonify({'status': 'error', 'message': 'Failed to prepare training data'})

    except Exception as e:
        return jsonify({'status': 'error', 'message': str(e)})

@app.route('/api/simulate_threat', methods=['POST'])
def simulate_threat():
    """Simulate a threat for testing"""
    threat_data = {
        'timestamp': datetime.now(),
        'src_ip': '192.168.1.100',
        'dst_ip': '192.168.1.1',
        'src_port': 4444,
        'dst_port': 22,
        'protocol': 6,
        'packet_length': 1500,
        'ttl': 64,
        'flags': 2,
        'payload_size': 1000
    }

    # Add to monitor data
    monitor.captured_packets.append(threat_data)

    # Process threat
    df = monitor.get_captured_data()
    processed_df = preprocessor.clean_data(df)
    threat_results = threat_detector.detect_threats(processed_df)

    # Create case if threat detected
    if not threat_results.empty and threat_results.iloc[-1].get('is_threat'):
        case = case_system.create_case(threat_results.iloc[-1].to_dict())
        response_system.evaluate_threat(threat_results.iloc[-1].to_dict())

    return jsonify({'status': 'success', 'message': 'Threat simulated'})

@app.route('/api/clear_data', methods=['POST'])
def clear_data():
    """Clear captured data"""
    monitor.captured_packets.clear()
    return jsonify({'status': 'success', 'message': 'Data cleared'})

def generate_alerts():
    """Generator for real-time alerts"""
    while True:
        if not alerts_queue.empty():
            alert = alerts_queue.get()
            yield f"data: {json.dumps(alert)}\n\n"
        time.sleep(1)

@app.route('/api/stream_alerts')
def stream_alerts():
    """Server-sent events for real-time alerts"""
    return Response(generate_alerts(), mimetype='text/event-stream')

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)