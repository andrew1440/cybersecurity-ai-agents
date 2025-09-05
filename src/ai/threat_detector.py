import pandas as pd
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.svm import OneClassSVM
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import classification_report, confusion_matrix
import joblib
import logging
import os

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

class ThreatDetector:
    def __init__(self, model_type='isolation_forest', contamination=0.1):
        self.model_type = model_type
        self.contamination = contamination
        self.model = None
        self.scaler = StandardScaler()
        self.is_trained = False

    def train_model(self, X_train):
        """Train the anomaly detection model"""
        logger.info(f"Training {self.model_type} model...")

        if self.model_type == 'isolation_forest':
            self.model = IsolationForest(
                contamination=self.contamination,
                random_state=42,
                n_estimators=100
            )
        elif self.model_type == 'one_class_svm':
            self.model = OneClassSVM(
                nu=self.contamination,
                kernel='rbf',
                gamma='auto'
            )
        else:
            raise ValueError(f"Unsupported model type: {self.model_type}")

        # Scale the features
        X_scaled = self.scaler.fit_transform(X_train)

        # Train the model
        self.model.fit(X_scaled)
        self.is_trained = True

        logger.info("Model training completed")

    def predict(self, X):
        """Predict anomalies in new data"""
        if not self.is_trained:
            raise ValueError("Model must be trained before making predictions")

        X_scaled = self.scaler.transform(X)

        if self.model_type == 'isolation_forest':
            # IsolationForest returns -1 for anomalies, 1 for normal
            predictions = self.model.predict(X_scaled)
            scores = self.model.decision_function(X_scaled)
            # Convert to 0 (normal) and 1 (anomaly)
            predictions = np.where(predictions == -1, 1, 0)
        else:  # OneClassSVM
            predictions = self.model.predict(X_scaled)
            # OneClassSVM returns -1 for anomalies, 1 for normal
            predictions = np.where(predictions == -1, 1, 0)
            scores = self.model.decision_function(X_scaled)

        return predictions, scores

    def detect_threats(self, df):
        """Detect threats in a DataFrame of network traffic"""
        if df.empty:
            return pd.DataFrame()

        # Select feature columns (exclude non-numeric and target columns)
        feature_cols = [col for col in df.columns
                       if col not in ['timestamp', 'label', 'threat_score', 'is_threat']
                       and df[col].dtype in ['int64', 'float64']]

        X = df[feature_cols]

        predictions, scores = self.predict(X)

        # Add results to DataFrame
        df = df.copy()
        df['threat_score'] = scores
        df['is_threat'] = predictions

        # Calculate threat severity
        df['threat_severity'] = self._calculate_severity(scores)

        return df

    def _calculate_severity(self, scores):
        """Calculate threat severity based on anomaly scores"""
        # Normalize scores to 0-1 range for severity
        min_score = np.min(scores)
        max_score = np.max(scores)

        if max_score == min_score:
            return np.zeros(len(scores))

        severity = (scores - min_score) / (max_score - min_score)
        return severity

    def save_model(self, filepath):
        """Save the trained model to disk"""
        if not self.is_trained:
            raise ValueError("Model must be trained before saving")

        model_data = {
            'model': self.model,
            'scaler': self.scaler,
            'model_type': self.model_type,
            'contamination': self.contamination
        }

        joblib.dump(model_data, filepath)
        logger.info(f"Model saved to {filepath}")

    def load_model(self, filepath):
        """Load a trained model from disk"""
        if not os.path.exists(filepath):
            raise FileNotFoundError(f"Model file not found: {filepath}")

        model_data = joblib.load(filepath)
        self.model = model_data['model']
        self.scaler = model_data['scaler']
        self.model_type = model_data['model_type']
        self.contamination = model_data['contamination']
        self.is_trained = True

        logger.info(f"Model loaded from {filepath}")

    def evaluate_model(self, X_test, y_test):
        """Evaluate model performance"""
        predictions, _ = self.predict(X_test)

        print("Model Evaluation:")
        print(classification_report(y_test, predictions))
        print("Confusion Matrix:")
        print(confusion_matrix(y_test, predictions))

    def update_model(self, new_data, labels=None):
        """Update model with new data for continuous learning"""
        if not self.is_trained:
            logger.warning("Model not trained yet. Training with new data.")
            self.train_model(new_data)
            return

        logger.info("Updating model with new data...")

        # For online learning, we could retrain with combined data
        # For simplicity, we'll retrain the model with new data
        new_data_scaled = self.scaler.transform(new_data)
        self.model.fit(new_data_scaled)

        logger.info("Model updated successfully")

    def adaptive_threat_hunting(self, df, time_window='1H'):
        """Perform adaptive threat hunting on recent data"""
        if df.empty or 'timestamp' not in df.columns:
            return pd.DataFrame()

        # Convert timestamp to datetime if needed
        df['timestamp'] = pd.to_datetime(df['timestamp'])

        # Get recent data
        recent_cutoff = pd.Timestamp.now() - pd.Timedelta(time_window)
        recent_data = df[df['timestamp'] > recent_cutoff].copy()

        if recent_data.empty:
            return pd.DataFrame()

        # Look for patterns that might indicate emerging threats
        threat_patterns = self._identify_threat_patterns(recent_data)

        # Update model with recent normal traffic
        normal_traffic = recent_data[recent_data['is_threat'] == 0]
        if not normal_traffic.empty:
            feature_cols = [col for col in self.feature_columns if col in normal_traffic.columns]
            if feature_cols:
                self.update_model(normal_traffic[feature_cols])

        return threat_patterns

    def _identify_threat_patterns(self, df):
        """Identify potential threat patterns in data"""
        patterns = []

        # Pattern 1: Unusual port activity
        port_activity = df.groupby('dst_port').size()
        unusual_ports = port_activity[port_activity > port_activity.quantile(0.95)]
        if not unusual_ports.empty:
            patterns.append({
                'pattern_type': 'unusual_port_activity',
                'description': f'Unusual activity on ports: {unusual_ports.index.tolist()}',
                'severity': 'medium'
            })

        # Pattern 2: High frequency from single IP
        ip_activity = df.groupby('src_ip').size()
        high_freq_ips = ip_activity[ip_activity > ip_activity.quantile(0.99)]
        if not high_freq_ips.empty:
            patterns.append({
                'pattern_type': 'high_frequency_ip',
                'description': f'High frequency activity from IPs: {high_freq_ips.index.tolist()}',
                'severity': 'high'
            })

        # Pattern 3: Large packet anomalies
        large_packets = df[df['packet_length'] > df['packet_length'].quantile(0.99)]
        if len(large_packets) > 0:
            patterns.append({
                'pattern_type': 'large_packet_anomaly',
                'description': f'Large packet anomalies detected: {len(large_packets)} packets',
                'severity': 'low'
            })

        return patterns

class VulnerabilityScanner:
    def __init__(self):
        self.vulnerabilities = {
            'open_ports': [21, 22, 23, 25, 53, 80, 110, 143, 443, 993, 995],
            'suspicious_ports': [4444, 6667, 31337],
            'large_packets': 1500  # MTU size
        }

    def scan_vulnerabilities(self, df):
        """Scan for known vulnerabilities in network traffic"""
        if df.empty:
            return pd.DataFrame()

        df = df.copy()

        # Check for open dangerous ports
        df['open_dangerous_port'] = df['dst_port'].isin(self.vulnerabilities['open_ports'])

        # Check for suspicious ports
        df['suspicious_port'] = df['dst_port'].isin(self.vulnerabilities['suspicious_ports'])

        # Check for unusually large packets
        df['large_packet'] = df['packet_length'] > self.vulnerabilities['large_packets']

        # Check for potential port scanning
        df['potential_scan'] = self._detect_port_scanning(df)

        # Calculate vulnerability score
        df['vulnerability_score'] = (
            df['open_dangerous_port'].astype(int) * 0.3 +
            df['suspicious_port'].astype(int) * 0.5 +
            df['large_packet'].astype(int) * 0.1 +
            df['potential_scan'].astype(int) * 0.4
        )

        return df

    def _detect_port_scanning(self, df):
        """Detect potential port scanning activity"""
        # Simple heuristic: many connections to different ports from same IP
        port_scan_threshold = 10

        if 'src_ip' in df.columns and 'dst_port' in df.columns:
            scan_activity = df.groupby('src_ip')['dst_port'].nunique() > port_scan_threshold
            return df['src_ip'].map(scan_activity).fillna(False)
        else:
            return pd.Series([False] * len(df), index=df.index)

if __name__ == "__main__":
    # Example usage
    detector = ThreatDetector(model_type='isolation_forest', contamination=0.1)

    # Load and preprocess sample data
    from src.data.preprocessing import DataPreprocessor
    preprocessor = DataPreprocessor()
    df = preprocessor.process_pipeline('network_traffic.csv')

    if not df.empty:
        X_train, X_test, y_train, y_test = preprocessor.prepare_training_data(df)

        # Train model
        detector.train_model(X_train)

        # Make predictions
        results = detector.detect_threats(df)
        print(results.head())

        # Evaluate
        detector.evaluate_model(X_test, y_test)

        # Save model
        detector.save_model('models/threat_detector.pkl')