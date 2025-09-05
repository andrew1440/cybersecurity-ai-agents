import subprocess
import logging
import json
from datetime import datetime
import os

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

class AutonomousResponseSystem:
    def __init__(self, config_file='response_config.json'):
        self.config_file = config_file
        self.blocked_ips = set()
        self.isolated_devices = set()
        self.response_log = []
        self.load_config()

    def load_config(self):
        """Load response configuration"""
        if os.path.exists(self.config_file):
            with open(self.config_file, 'r') as f:
                self.config = json.load(f)
        else:
            self.config = {
                'auto_response': True,
                'severity_threshold': 0.7,
                'max_blocked_ips': 100,
                'isolation_duration': 3600,  # 1 hour
                'firewall_command': 'iptables'  # or 'ufw', 'firewalld'
            }
            self.save_config()

    def save_config(self):
        """Save response configuration"""
        with open(self.config_file, 'w') as f:
            json.dump(self.config, f, indent=4)

    def evaluate_threat(self, threat_data):
        """Evaluate threat and determine response action"""
        severity = threat_data.get('threat_severity', 0)
        is_threat = threat_data.get('is_threat', 0)
        src_ip = threat_data.get('src_ip', '')
        dst_ip = threat_data.get('dst_ip', '')

        if not self.config['auto_response']:
            logger.info("Auto-response disabled. Logging threat only.")
            self.log_response('threat_detected', threat_data, 'logged_only')
            return

        if severity >= self.config['severity_threshold'] and is_threat:
            if severity >= 0.9:
                # High severity: Block IP and isolate device
                self.block_ip(src_ip)
                self.isolate_device(dst_ip)
                action = 'block_and_isolate'
            elif severity >= 0.7:
                # Medium severity: Block IP
                self.block_ip(src_ip)
                action = 'block_ip'
            else:
                # Low severity: Log and monitor
                action = 'monitor'

            self.log_response('threat_mitigated', threat_data, action)
        else:
            self.log_response('normal_traffic', threat_data, 'no_action')

    def block_ip(self, ip_address):
        """Block an IP address using firewall"""
        if ip_address in self.blocked_ips:
            logger.info(f"IP {ip_address} already blocked")
            return

        if len(self.blocked_ips) >= self.config['max_blocked_ips']:
            logger.warning("Maximum blocked IPs reached")
            return

        try:
            # Use iptables to block IP (Linux)
            if self.config['firewall_command'] == 'iptables':
                cmd = f"sudo iptables -A INPUT -s {ip_address} -j DROP"
                result = subprocess.run(cmd, shell=True, capture_output=True, text=True)

                if result.returncode == 0:
                    self.blocked_ips.add(ip_address)
                    logger.info(f"Successfully blocked IP: {ip_address}")
                else:
                    logger.error(f"Failed to block IP {ip_address}: {result.stderr}")

            # For Windows firewall (if running on Windows)
            elif self.config['firewall_command'] == 'netsh':
                cmd = f"netsh advfirewall firewall add rule name=\"Block {ip_address}\" dir=in action=block remoteip={ip_address}"
                result = subprocess.run(cmd, shell=True, capture_output=True, text=True)

                if result.returncode == 0:
                    self.blocked_ips.add(ip_address)
                    logger.info(f"Successfully blocked IP: {ip_address}")
                else:
                    logger.error(f"Failed to block IP {ip_address}: {result.stderr}")

        except Exception as e:
            logger.error(f"Error blocking IP {ip_address}: {e}")

    def unblock_ip(self, ip_address):
        """Unblock a previously blocked IP address"""
        if ip_address not in self.blocked_ips:
            logger.info(f"IP {ip_address} not in blocked list")
            return

        try:
            if self.config['firewall_command'] == 'iptables':
                cmd = f"sudo iptables -D INPUT -s {ip_address} -j DROP"
                result = subprocess.run(cmd, shell=True, capture_output=True, text=True)

                if result.returncode == 0:
                    self.blocked_ips.remove(ip_address)
                    logger.info(f"Successfully unblocked IP: {ip_address}")
                else:
                    logger.error(f"Failed to unblock IP {ip_address}: {result.stderr}")

        except Exception as e:
            logger.error(f"Error unblocking IP {ip_address}: {e}")

    def isolate_device(self, device_ip):
        """Isolate a device from the network"""
        if device_ip in self.isolated_devices:
            logger.info(f"Device {device_ip} already isolated")
            return

        try:
            # Create a separate VLAN or use firewall rules to isolate
            # This is a simplified implementation
            if self.config['firewall_command'] == 'iptables':
                # Block all traffic to/from the device except essential services
                cmds = [
                    f"sudo iptables -A INPUT -s {device_ip} -j DROP",
                    f"sudo iptables -A OUTPUT -d {device_ip} -j DROP"
                ]

                for cmd in cmds:
                    result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
                    if result.returncode != 0:
                        logger.error(f"Failed to isolate device {device_ip}: {result.stderr}")
                        return

                self.isolated_devices.add(device_ip)
                logger.info(f"Successfully isolated device: {device_ip}")

        except Exception as e:
            logger.error(f"Error isolating device {device_ip}: {e}")

    def release_device(self, device_ip):
        """Release an isolated device back to the network"""
        if device_ip not in self.isolated_devices:
            logger.info(f"Device {device_ip} not isolated")
            return

        try:
            if self.config['firewall_command'] == 'iptables':
                cmds = [
                    f"sudo iptables -D INPUT -s {device_ip} -j DROP",
                    f"sudo iptables -D OUTPUT -d {device_ip} -j DROP"
                ]

                for cmd in cmds:
                    result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
                    if result.returncode != 0:
                        logger.error(f"Failed to release device {device_ip}: {result.stderr}")
                        return

                self.isolated_devices.remove(device_ip)
                logger.info(f"Successfully released device: {device_ip}")

        except Exception as e:
            logger.error(f"Error releasing device {device_ip}: {e}")

    def log_response(self, event_type, threat_data, action_taken):
        """Log response actions"""
        log_entry = {
            'timestamp': datetime.now().isoformat(),
            'event_type': event_type,
            'threat_data': threat_data,
            'action_taken': action_taken,
            'blocked_ips_count': len(self.blocked_ips),
            'isolated_devices_count': len(self.isolated_devices)
        }

        self.response_log.append(log_entry)
        logger.info(f"Response logged: {event_type} -> {action_taken}")

    def get_response_log(self):
        """Get the response log"""
        return self.response_log

    def get_status(self):
        """Get current system status"""
        return {
            'blocked_ips': list(self.blocked_ips),
            'isolated_devices': list(self.isolated_devices),
            'total_responses': len(self.response_log),
            'auto_response_enabled': self.config['auto_response']
        }

    def cleanup_expired_blocks(self):
        """Clean up expired blocks (simplified implementation)"""
        # In a real system, this would check timestamps and remove expired blocks
        logger.info("Cleanup expired blocks - not implemented in simulation")

if __name__ == "__main__":
    # Example usage
    response_system = AutonomousResponseSystem()

    # Simulate threat detection
    threat_data = {
        'src_ip': '192.168.1.100',
        'dst_ip': '192.168.1.1',
        'threat_severity': 0.85,
        'is_threat': 1
    }

    response_system.evaluate_threat(threat_data)
    print("Response system status:", response_system.get_status())