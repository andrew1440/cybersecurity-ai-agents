import scapy.all as scapy
from scapy.layers.inet import IP, TCP, UDP
import pandas as pd
from datetime import datetime
import threading
import queue
import logging

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

class NetworkMonitor:
    def __init__(self, interface='eth0', capture_duration=60):
        self.interface = interface
        self.capture_duration = capture_duration
        self.packet_queue = queue.Queue()
        self.is_monitoring = False
        self.captured_packets = []

    def packet_callback(self, packet):
        """Callback function for each captured packet"""
        if IP in packet:
            packet_data = self.extract_packet_features(packet)
            self.packet_queue.put(packet_data)
            self.captured_packets.append(packet_data)

    def extract_packet_features(self, packet):
        """Extract relevant features from packet for analysis"""
        features = {
            'timestamp': datetime.now(),
            'src_ip': packet[IP].src,
            'dst_ip': packet[IP].dst,
            'src_port': None,
            'dst_port': None,
            'protocol': packet[IP].proto,
            'packet_length': len(packet),
            'ttl': packet[IP].ttl,
            'flags': None,
            'payload_size': 0
        }

        if TCP in packet:
            features['src_port'] = packet[TCP].sport
            features['dst_port'] = packet[TCP].dport
            features['flags'] = packet[TCP].flags
            features['payload_size'] = len(packet[TCP].payload)
        elif UDP in packet:
            features['src_port'] = packet[UDP].sport
            features['dst_port'] = packet[UDP].dport
            features['payload_size'] = len(packet[UDP].payload)

        return features

    def start_monitoring(self):
        """Start network traffic monitoring"""
        self.is_monitoring = True
        logger.info(f"Starting network monitoring on interface {self.interface}")

        # Start packet capture in a separate thread
        capture_thread = threading.Thread(target=self._capture_packets)
        capture_thread.daemon = True
        capture_thread.start()

        return capture_thread

    def _capture_packets(self):
        """Internal method to capture packets"""
        try:
            scapy.sniff(
                iface=self.interface,
                prn=self.packet_callback,
                store=0,
                timeout=self.capture_duration
            )
        except Exception as e:
            logger.error(f"Error during packet capture: {e}")
        finally:
            self.is_monitoring = False

    def stop_monitoring(self):
        """Stop network monitoring"""
        self.is_monitoring = False
        logger.info("Stopping network monitoring")

    def get_captured_data(self):
        """Return captured packet data as DataFrame"""
        if self.captured_packets:
            df = pd.DataFrame(self.captured_packets)
            return df
        return pd.DataFrame()

    def save_to_csv(self, filename='network_traffic.csv'):
        """Save captured data to CSV file"""
        df = self.get_captured_data()
        if not df.empty:
            df.to_csv(filename, index=False)
            logger.info(f"Data saved to {filename}")
        else:
            logger.warning("No data to save")

if __name__ == "__main__":
    # Example usage
    monitor = NetworkMonitor(interface='eth0', capture_duration=30)
    monitor.start_monitoring()

    # Wait for monitoring to complete
    import time
    time.sleep(35)

    monitor.stop_monitoring()
    df = monitor.get_captured_data()
    print(f"Captured {len(df)} packets")
    print(df.head())

    monitor.save_to_csv()