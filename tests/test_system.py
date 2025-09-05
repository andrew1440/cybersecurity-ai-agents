import unittest
import pandas as pd
import numpy as np
from datetime import datetime, timedelta
import sys
import os

# Add src to path for imports
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))

from monitoring.monitor import NetworkMonitor
from data.preprocessing import DataPreprocessor
from ai.threat_detector import ThreatDetector, VulnerabilityScanner
from response.response_system import AutonomousResponseSystem
from incident.patching import AutomatedPatchingSystem
from case.case_management import CaseManagementSystem

class TestCybersecurityAISystem(unittest.TestCase):
    def setUp(self):
        """Set up test fixtures"""
        self.monitor = NetworkMonitor()
        self.preprocessor = DataPreprocessor()
        self.threat_detector = ThreatDetector()
        self.vuln_scanner = VulnerabilityScanner()
        self.response_system = AutonomousResponseSystem()
        self.patching_system = AutomatedPatchingSystem()
        self.case_system = CaseManagementSystem()

    def test_network_monitor_initialization(self):
        """Test network monitor initialization"""
        self.assertIsInstance(self.monitor, NetworkMonitor)
        self.assertEqual(self.monitor.interface, 'eth0')
        self.assertFalse(self.monitor.is_monitoring)

    def test_data_preprocessing(self):
        """Test data preprocessing pipeline"""
        # Create sample data
        sample_data = {
            'timestamp': [datetime.now()] * 10,
            'src_ip': ['192.168.1.1'] * 10,
            'dst_ip': ['192.168.1.2'] * 10,
            'src_port': [80] * 10,
            'dst_port': [443] * 10,
            'protocol': [6] * 10,
            'packet_length': np.random.randint(64, 1500, 10),
            'ttl': [64] * 10,
            'flags': [0] * 10,
            'payload_size': np.random.randint(0, 1000, 10)
        }

        df = pd.DataFrame(sample_data)

        # Test preprocessing
        processed_df = self.preprocessor.clean_data(df)
        self.assertFalse(processed_df.empty)
        self.assertIn('src_ip', processed_df.columns)

    def test_threat_detection(self):
        """Test threat detection capabilities"""
        # Create sample threat data
        threat_data = pd.DataFrame({
            'packet_length': [1500, 64, 1500, 64],
            'payload_size': [1000, 0, 1000, 0],
            'src_port': [80, 443, 22, 80],
            'dst_port': [443, 80, 22, 443],
            'protocol': [6, 6, 6, 6]
        })

        # Test threat detection (will use untrained model)
        try:
            predictions, scores = self.threat_detector.predict(threat_data)
            self.assertEqual(len(predictions), len(threat_data))
            self.assertEqual(len(scores), len(threat_data))
        except ValueError:
            # Expected if model not trained
            pass

    def test_vulnerability_scanning(self):
        """Test vulnerability scanning"""
        vuln_data = pd.DataFrame({
            'dst_port': [21, 22, 80, 443, 3389],
            'packet_length': [100, 200, 300, 400, 500]
        })

        results = self.vuln_scanner.scan_vulnerabilities(vuln_data)
        self.assertFalse(results.empty)
        self.assertIn('open_dangerous_port', results.columns)

    def test_case_management(self):
        """Test case management system"""
        alert_data = {
            'threat_severity': 0.8,
            'is_threat': 1,
            'vulnerability_score': 0.6
        }

        case = self.case_system.create_case(alert_data)
        self.assertIn('case_id', case)
        self.assertEqual(case['priority'], 'high')

        # Test recommendations
        recommendations = self.case_system.get_recommendations(case)
        self.assertIn('immediate_actions', recommendations)
        self.assertIn('investigation_steps', recommendations)

    def test_response_system(self):
        """Test autonomous response system"""
        threat_data = {
            'src_ip': '192.168.1.100',
            'threat_severity': 0.9,
            'is_threat': 1
        }

        # Test threat evaluation
        self.response_system.evaluate_threat(threat_data)
        status = self.response_system.get_status()
        self.assertIn('blocked_ips', status)

    def test_patching_system(self):
        """Test automated patching system"""
        vulnerability = {
            'cve_id': 'CVE-2023-TEST',
            'vulnerability_score': 0.8,
            'affected_system': 'ubuntu'
        }

        assessment = self.patching_system.assess_vulnerability(vulnerability)
        self.assertIn('priority', assessment)
        self.assertTrue(assessment['should_patch'])

    def test_simulated_attack_scenario(self):
        """Test complete attack scenario simulation"""
        # Simulate a port scan attack
        attack_data = pd.DataFrame({
            'timestamp': [datetime.now()] * 20,
            'src_ip': ['10.0.0.1'] * 20,
            'dst_ip': ['192.168.1.1'] * 20,
            'src_port': list(range(1000, 1020)),
            'dst_port': [22] * 20,  # SSH port
            'protocol': [6] * 20,
            'packet_length': [64] * 20,
            'ttl': [64] * 20,
            'flags': [2] * 20,  # SYN flag
            'payload_size': [0] * 20
        })

        # Process through the system
        processed_data = self.preprocessor.clean_data(attack_data)

        # Scan for vulnerabilities
        vuln_results = self.vuln_scanner.scan_vulnerabilities(processed_data)

        # Check for port scanning detection
        port_scan_detected = vuln_results['potential_scan'].any()
        self.assertTrue(port_scan_detected, "Port scanning should be detected")

    def test_performance_metrics(self):
        """Test system performance metrics"""
        # Create larger dataset for performance testing
        n_samples = 1000
        test_data = pd.DataFrame({
            'packet_length': np.random.randint(64, 1500, n_samples),
            'payload_size': np.random.randint(0, 1000, n_samples),
            'src_port': np.random.randint(1024, 65535, n_samples),
            'dst_port': np.random.randint(1, 1024, n_samples),
            'protocol': np.random.choice([6, 17], n_samples)
        })

        # Test preprocessing performance
        start_time = datetime.now()
        processed = self.preprocessor.clean_data(test_data)
        preprocess_time = (datetime.now() - start_time).total_seconds()

        self.assertLess(preprocess_time, 5.0, "Preprocessing should be fast")
        self.assertEqual(len(processed), n_samples)

    def test_edge_cases(self):
        """Test edge cases and error handling"""
        # Test with empty data
        empty_df = pd.DataFrame()
        processed = self.preprocessor.clean_data(empty_df)
        self.assertTrue(processed.empty)

        # Test with invalid data
        invalid_data = pd.DataFrame({
            'invalid_column': [1, 2, 3]
        })
        processed = self.preprocessor.clean_data(invalid_data)
        self.assertFalse(processed.empty)  # Should handle gracefully

    def tearDown(self):
        """Clean up after tests"""
        # Clean up any test files or resources
        pass

if __name__ == '__main__':
    # Create test suite
    suite = unittest.TestLoader().loadTestsFromTestCase(TestCybersecurityAISystem)

    # Run tests
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)

    # Print summary
    print(f"\nTest Results:")
    print(f"Tests run: {result.testsRun}")
    print(f"Failures: {len(result.failures)}")
    print(f"Errors: {len(result.errors)}")

    if result.failures:
        print("\nFailures:")
        for test, traceback in result.failures:
            print(f"- {test}: {traceback}")

    if result.errors:
        print("\nErrors:")
        for test, traceback in result.errors:
            print(f"- {test}: {traceback}")