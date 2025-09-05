import pandas as pd
import numpy as np
from sklearn.preprocessing import StandardScaler, LabelEncoder
from sklearn.model_selection import train_test_split
import logging

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

class DataPreprocessor:
    def __init__(self):
        self.scaler = StandardScaler()
        self.label_encoders = {}
        self.feature_columns = [
            'src_ip', 'dst_ip', 'src_port', 'dst_port', 'protocol',
            'packet_length', 'ttl', 'flags', 'payload_size'
        ]

    def load_data(self, filepath):
        """Load network traffic data from CSV"""
        try:
            df = pd.read_csv(filepath)
            logger.info(f"Loaded {len(df)} records from {filepath}")
            return df
        except Exception as e:
            logger.error(f"Error loading data: {e}")
            return pd.DataFrame()

    def clean_data(self, df):
        """Clean and preprocess the raw data"""
        if df.empty:
            return df

        # Handle missing values
        df = df.fillna(0)

        # Convert timestamp to datetime if needed
        if 'timestamp' in df.columns:
            df['timestamp'] = pd.to_datetime(df['timestamp'])

        # Encode categorical variables
        categorical_cols = ['src_ip', 'dst_ip', 'flags']
        for col in categorical_cols:
            if col in df.columns:
                if col not in self.label_encoders:
                    self.label_encoders[col] = LabelEncoder()
                df[col] = self.label_encoders[col].fit_transform(df[col].astype(str))

        return df

    def extract_features(self, df):
        """Extract and engineer features for ML models"""
        if df.empty:
            return df

        # Time-based features
        if 'timestamp' in df.columns:
            df['hour'] = df['timestamp'].dt.hour
            df['minute'] = df['timestamp'].dt.minute
            df['second'] = df['timestamp'].dt.second

        # Network flow features
        df['is_internal'] = df.apply(self._is_internal_traffic, axis=1)

        # Statistical features (rolling windows)
        numeric_cols = ['packet_length', 'payload_size']
        for col in numeric_cols:
            if col in df.columns:
                df[f'{col}_rolling_mean'] = df[col].rolling(window=10).mean()
                df[f'{col}_rolling_std'] = df[col].rolling(window=10).std()

        # Fill NaN values from rolling operations
        df = df.fillna(0)

        return df

    def _is_internal_traffic(self, row):
        """Determine if traffic is internal to the network"""
        # Simple heuristic: check if IPs are in private ranges
        private_ranges = ['192.168.', '10.', '172.']
        src_private = any(row['src_ip'].startswith(range) for range in private_ranges)
        dst_private = any(row['dst_ip'].startswith(range) for range in private_ranges)
        return int(src_private and dst_private)

    def normalize_features(self, df):
        """Normalize numerical features"""
        if df.empty:
            return df

        numeric_cols = df.select_dtypes(include=[np.number]).columns
        if len(numeric_cols) > 0:
            df[numeric_cols] = self.scaler.fit_transform(df[numeric_cols])

        return df

    def prepare_training_data(self, df, test_size=0.2):
        """Prepare data for model training"""
        if df.empty:
            return None, None, None, None

        # Assume 'label' column exists for supervised learning
        if 'label' not in df.columns:
            logger.warning("No 'label' column found. Adding dummy labels for unsupervised learning.")
            df['label'] = 0  # Normal traffic

        feature_cols = [col for col in self.feature_columns if col in df.columns]
        X = df[feature_cols]
        y = df['label']

        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=test_size, random_state=42
        )

        return X_train, X_test, y_train, y_test

    def process_pipeline(self, filepath):
        """Complete preprocessing pipeline"""
        df = self.load_data(filepath)
        df = self.clean_data(df)
        df = self.extract_features(df)
        df = self.normalize_features(df)

        logger.info(f"Preprocessing complete. Final shape: {df.shape}")
        return df

if __name__ == "__main__":
    # Example usage
    preprocessor = DataPreprocessor()
    processed_df = preprocessor.process_pipeline('network_traffic.csv')
    print(processed_df.head())