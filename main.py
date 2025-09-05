#!/usr/bin/env python3
"""
Cybersecurity AI Agents - Main Application
Real-time threat detection and response system for network infrastructure
"""

import time
import logging
import signal
import sys
import os
import pandas as pd
from datetime import datetime

# Import our modules
from src.monitoring.monitor import NetworkMonitor
from src.data.preprocessing import DataPreprocessor
from src.ai.threat_detector import ThreatDetector, VulnerabilityScanner
from src.response.response_system import AutonomousResponseSystem

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

class CybersecurityAIAgent:
    def __init__(self, interface='eth0', model_path='models/threat_detector.pkl'):
        self.interface = interface
        self.model_path = model_path
        self.is_running = False

        # Initialize components
        self.monitor = NetworkMonitor(interface=interface)
        self.preprocessor = DataPreprocessor()
        self.threat_detector = ThreatDetector()
        self.vulnerability_scanner = VulnerabilityScanner()
        self.response_system = AutonomousResponseSystem()

        # Load trained model if available
        try:
            self.threat_detector.load_model(model_path)
            logger.info("Loaded trained model")
        except FileNotFoundError:
            logger.warning("No trained model found. Will use untrained model.")

        # Setup signal handlers for graceful shutdown
        signal.signal(signal.SIGINT, self.signal_handler)
        signal.signal(signal.SIGTERM, self.signal_handler)

    def signal_handler(self, signum, frame):
        """Handle shutdown signals"""
        logger.info("Received shutdown signal")
        self.stop()

    def start(self):
        """Start the AI agent system"""
        logger.info("Starting Cybersecurity AI Agent...")
        self.is_running = True

        try:
            # Start network monitoring
            monitor_thread = self.monitor.start_monitoring()

            logger.info("System started. Monitoring network traffic...")

            while self.is_running:
                # Process captured packets
                self.process_network_data()

                # Perform adaptive threat hunting
                self.perform_threat_hunting()

                # Sleep for a short interval
                time.sleep(5)

        except Exception as e:
            logger.error(f"Error in main loop: {e}")
        finally:
            self.stop()

    def stop(self):
        """Stop the AI agent system"""
        logger.info("Stopping Cybersecurity AI Agent...")
        self.is_running = False
        self.monitor.stop_monitoring()

        # Save final state
        self.save_system_state()

    def process_network_data(self):
        """Process captured network data"""
        df = self.monitor.get_captured_data()
        if df.empty:
            return

        logger.info(f"Processing {len(df)} captured packets")

        # Preprocess data (simplified - in real implementation, save to temp file)
        temp_file = 'temp_traffic.csv'
        df.to_csv(temp_file, index=False)
        processed_df = self.preprocessor.process_pipeline(temp_file)
        os.remove(temp_file)

        # Detect threats
        threat_results = self.threat_detector.detect_threats(processed_df)

        # Scan for vulnerabilities
        vuln_results = self.vulnerability_scanner.scan_vulnerabilities(threat_results)

        # Process each detected threat
        threats = vuln_results[vuln_results['is_threat'] == 1]
        for _, threat in threats.iterrows():
            self.handle_threat(threat.to_dict())

        # Clear processed data
        self.monitor.captured_packets.clear()

    def handle_threat(self, threat_data):
        """Handle detected threat"""
        logger.warning(f"Threat detected: {threat_data}")

        # Evaluate and respond to threat
        self.response_system.evaluate_threat(threat_data)

        # Update model with new data for continuous learning
        if 'is_threat' in threat_data:
            # Prepare data for model update
            feature_cols = [col for col in self.preprocessor.feature_columns
                          if col in threat_data and isinstance(threat_data[col], (int, float))]
            if feature_cols:
                new_data = pd.DataFrame([threat_data])[feature_cols]
                self.threat_detector.update_model(new_data)

    def perform_threat_hunting(self):
        """Perform adaptive threat hunting"""
        # Get recent data for threat hunting
        df = self.monitor.get_captured_data()
        if not df.empty:
            patterns = self.threat_detector.adaptive_threat_hunting(df)
            if patterns:
                logger.info(f"Threat patterns identified: {patterns}")

    def save_system_state(self):
        """Save current system state"""
        try:
            # Save model
            self.threat_detector.save_model(self.model_path)

            # Save response system state
            status = self.response_system.get_status()
            with open('system_status.json', 'w') as f:
                import json
                json.dump(status, f, indent=4)

            logger.info("System state saved")
        except Exception as e:
            logger.error(f"Error saving system state: {e}")

    def get_system_status(self):
        """Get current system status"""
        return {
            'is_running': self.is_running,
            'packets_captured': len(self.monitor.captured_packets),
            'threats_detected': len(self.response_system.get_response_log()),
            'blocked_ips': len(self.response_system.blocked_ips),
            'isolated_devices': len(self.response_system.isolated_devices),
            'model_trained': self.threat_detector.is_trained
        }

def main():
    """Main entry point"""
    import argparse

    parser = argparse.ArgumentParser(description='Cybersecurity AI Agents')
    parser.add_argument('--interface', default='eth0', help='Network interface to monitor')
    parser.add_argument('--model-path', default='models/threat_detector.pkl', help='Path to trained model')

    args = parser.parse_args()

    # Create and start the AI agent
    agent = CybersecurityAIAgent(
        interface=args.interface,
        model_path=args.model_path
    )

    try:
        agent.start()
    except KeyboardInterrupt:
        logger.info("Interrupted by user")
    except Exception as e:
        logger.error(f"Unexpected error: {e}")
    finally:
        agent.stop()

if __name__ == "__main__":
    main()