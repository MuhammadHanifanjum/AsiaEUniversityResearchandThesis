import pandas as pd
import numpy as np
import subprocess
import os
import json
import time
from scapy.all import sniff, wrpcap
import threading
from sklearn.ensemble import RandomForestClassifier
from sklearn.svm import SVC
from tensorflow.keras.models import Sequential, load_model
from tensorflow.keras.layers import LSTM, Dense, SimpleRNN
import hashlib

# ===========================
# 1. Packet Capture Component
# ===========================
class PacketCapture:
    def __init__(self, interface, output_dir="captures"):
        self.interface = interface
        self.output_dir = output_dir
        self.capture_file = None
        os.makedirs(output_dir, exist_ok=True)
        
    def start_capture(self, duration=60):
        """Capture packets for specified duration"""
        timestamp = int(time.time())
        self.capture_file = f"{self.output_dir}/capture_{timestamp}.pcap"
        
        print(f"Starting packet capture on {self.interface} for {duration} seconds...")
        packets = sniff(iface=self.interface, timeout=duration)
        wrpcap(self.capture_file, packets)
        print(f"Capture complete. Saved to {self.capture_file}")
        return self.capture_file

# ===========================
# 2. Argus Feature Extraction
# ===========================
class ArgusProcessor:
    def __init__(self, argus_path="argus", ra_path="ra"):
        self.argus_path = argus_path
        self.ra_path = ra_path
        
    def process_pcap(self, pcap_file, output_csv=None):
        """Convert pcap to features using Argus"""
        if output_csv is None:
            output_csv = pcap_file.replace(".pcap", "_features.csv")
            
        # Generate Argus data
        argus_file = pcap_file.replace(".pcap", ".argus")
        argus_cmd = f"{self.argus_path} -r {pcap_file} -w {argus_file}"
        subprocess.run(argus_cmd, shell=True, check=True)
        
        # Convert to CSV with all 31 features
        ra_cmd = (
            f"{self.ra_path} -r {argus_file} -c ',' -s stime ltime flgs proto "
            f"saddr sport daddr dport pkts bytes state dur mean stddev smac dmac "
            f"min max soui doui spkts dpkts sbytes dbytes rate srate drate > {output_csv}"
        )
        subprocess.run(ra_cmd, shell=True, check=True)
        
        # Clean up
        os.remove(argus_file)
        
        print(f"Argus processing complete. Features saved to {output_csv}")
        return output_csv

# ===========================
# 3. Feature Engineering (31 to 17 features)
# ===========================
class FeatureEngineer:
    def __init__(self):
        self.state_encoding = {'CON': 0, 'REQ': 1, 'RST': 2, 'FIN': 3, 'INT': 4, 'OTHER': 5}
        self.protocol_encoding = {'TCP': 6, 'UDP': 17, 'ICMP': 1, 'OTHER': 0}
        
    def load_features(self, csv_file):
        """Load the 31 features from CSV"""
        df = pd.read_csv(csv_file)
        print(f"Loaded {len(df)} flows with {len(df.columns)} features")
        return df
    
    def engineer_features(self, df):
        """Convert 31 features to 17 engineered features"""
        # Create a copy to avoid modifying the original
        result_df = pd.DataFrame()
        
        # 1. Direct features
        result_df['mean'] = df['mean']
        result_df['drate'] = df['drate']
        result_df['pkts'] = df['pkts']
        result_df['bytes'] = df['bytes']
        result_df['rate'] = df['rate']
        result_df['max'] = df['max']
        
        # 2. Encoded features
        result_df['state_number'] = df['state'].apply(
            lambda x: self.state_encoding.get(x, self.state_encoding['OTHER'])
        )
        result_df['proto_encoded'] = df['proto'].apply(
            lambda x: self.protocol_encoding.get(x, self.protocol_encoding['OTHER'])
        )
        result_df['dport_encoded'] = df['dport'].apply(lambda x: hash(x) % 1000)  # Simple encoding
        
        # 3. Aggregate features (these require grouping by IP and protocol)
        # For a single flow, these will be the same as the flow's values
        # In a real implementation, we'd aggregate across multiple flows
        result_df['TnP_PSrcIP'] = df['pkts']
        result_df['TnP_PDstIP'] = df['dpkts']
        result_df['TnBPSrcIP'] = df['sbytes']
        result_df['TnBPDstIP'] = df['dbytes']
        
        # 4. Rate features (simplified for single flow)
        result_df['AR_P_Proto_P_DstIP'] = df['drate']
        result_df['AR_P_Proto_P_SrcIP'] = df['srate']
        
        # 5. Connection features (simplified for single flow)
        result_df['N_IN_Conn_P_DstIP'] = (df['daddr'] == df['daddr']).astype(int)  # Placeholder
        
        # 6. Complex aggregated feature (simplified)
        result_df['Pkts_P_State_P_Protocol_P_SrcIP'] = df['pkts']
        
        print(f"Engineered {len(result_df)} flows with {len(result_df.columns)} features")
        return result_df

# ===========================
# 4. ML Model Loading and Prediction
# ===========================
class DDoSDetector:
    def __init__(self, model_paths):
        self.models = {}
        self.load_models(model_paths)
        
    def load_models(self, model_paths):
        """Load pre-trained models"""
        # In a real implementation, we'd load actual trained models
        # For this POC, we'll create simple placeholder models
        
        # Decision Tree (placeholder)
        self.models['dt'] = RandomForestClassifier(n_estimators=10)
        
        # SVM (placeholder)
        self.models['svm'] = SVC(probability=True)
        
        # LSTM (placeholder)
        self.models['lstm'] = self.create_lstm_model()
        
        # RNN (placeholder)
        self.models['rnn'] = self.create_rnn_model()
        
        # Dummy training for placeholder models
        X_dummy = np.random.rand(100, 17)
        y_dummy = np.random.randint(0, 2, 100)
        for name, model in self.models.items():
            if name in ['lstm', 'rnn']:
                model.fit(X_dummy.reshape(100, 1, 17), y_dummy, epochs=1, verbose=0)
            else:
                model.fit(X_dummy, y_dummy)
                
        print("ML models loaded and initialized")
    
    def create_lstm_model(self):
        """Create a simple LSTM model placeholder"""
        model = Sequential([
            LSTM(10, input_shape=(1, 17)),
            Dense(1, activation='sigmoid')
        ])
        model.compile(optimizer='adam', loss='binary_crossentropy')
        return model
    
    def create_rnn_model(self):
        """Create a simple RNN model placeholder"""
        model = Sequential([
            SimpleRNN(10, input_shape=(1, 17)),
            Dense(1, activation='sigmoid')
        ])
        model.compile(optimizer='adam', loss='binary_crossentropy')
        return model
    
    def predict_ddos(self, features):
        """Predict DDoS using all models"""
        predictions = {}
        
        # Prepare features for models
        X = features.values.astype(np.float32)
        
        # Ensure we have data for sequence models
        if len(X.shape) == 2:
            X_lstm = X.reshape(X.shape[0], 1, X.shape[1])
        else:
            X_lstm = X
            
        # Get predictions from each model
        predictions['dt'] = self.models['dt'].predict_proba(X)[:, 1]
        predictions['svm'] = self.models['svm'].predict_proba(X)[:, 1]
        predictions['lstm'] = self.models['lstm'].predict(X_lstm).flatten()
        predictions['rnn'] = self.models['rnn'].predict(X_lstm).flatten()
        
        # Ensemble prediction (average of all models)
        ensemble_pred = np.mean(list(predictions.values()), axis=0)
        predictions['ensemble'] = ensemble_pred
        
        return predictions

# ===========================
# 5. Blockchain Components
# ===========================
class CDDPoSBlockchain:
    """Consensus-Driven Defense Proof-of-Stake Blockchain Simulator"""
    def __init__(self):
        self.chain = []
        self.pending_transactions = []
        self.trading_node_set = []  # List of validator nodes
        self.create_genesis_block()
        
    def create_genesis_block(self):
        """Create the first block in the chain"""
        genesis_block = {
            'index': 0,
            'timestamp': time.time(),
            'transactions': [],
            'previous_hash': '0',
            'hash': self.calculate_hash(0, '0', [], time.time())
        }
        self.chain.append(genesis_block)
        
    def calculate_hash(self, index, previous_hash, transactions, timestamp):
        """Calculate SHA-256 hash of a block"""
        block_string = f"{index}{previous_hash}{json.dumps(transactions)}{timestamp}"
        return hashlib.sha256(block_string.encode()).hexdigest()
    
    def add_validator_node(self, node_id):
        """Add a node to the trading node set"""
        if node_id not in self.trading_node_set:
            self.trading_node_set.append(node_id)
            print(f"Added validator node: {node_id}")
    
    def add_transaction(self, transaction):
        """Add a transaction to the pending pool"""
        self.pending_transactions.append(transaction)
        print(f"Added transaction to pool: {transaction}")
        
    def mine_block(self, miner_id):
        """Mine a new block with pending transactions"""
        if not self.pending_transactions:
            print("No transactions to mine")
            return None
            
        if miner_id not in self.trading_node_set:
            print(f"Node {miner_id} is not a validator")
            return None
            
        last_block = self.chain[-1]
        index = last_block['index'] + 1
        timestamp = time.time()
        
        # Create new block
        new_block = {
            'index': index,
            'timestamp': timestamp,
            'transactions': self.pending_transactions.copy(),
            'previous_hash': last_block['hash'],
            'miner': miner_id
        }
        
        # Calculate hash (simplified PoS - no real mining)
        new_block['hash'] = self.calculate_hash(
            index, last_block['hash'], new_block['transactions'], timestamp
        )
        
        # Add to chain
        self.chain.append(new_block)
        
        # Clear pending transactions
        self.pending_transactions = []
        
        print(f"Block #{index} mined by {miner_id} with {len(new_block['transactions'])} transactions")
        return new_block

class SDNCClient:
    """Software-Defined Networking Controller Client"""
    def __init__(self, controller_url):
        self.controller_url = controller_url
        
    def send_block(self, block):
        """Send a mined block to the SDN controller"""
        print(f"Sending block #{block['index']} to SDNC at {self.controller_url}")
        # In a real implementation, we'd use HTTP or another protocol
        # to send the block data to the SDN controller
        
        # Simulate SDNC processing
        for tx in block['transactions']:
            if tx.get('DDoS', False):
                print(f"SDNC: Taking action against {tx['IP']} ({tx['MAC']}) - Blocking traffic")
            else:
                print(f"SDNC: No action needed for {tx['IP']}")

# ===========================
# 6. Main BIN Pipeline
# ===========================
class BINPipeline:
    def __init__(self):
        # Initialize components
        self.packet_capture = PacketCapture("eth0")  # Adjust interface as needed
        self.argus_processor = ArgusProcessor()
        self.feature_engineer = FeatureEngineer()
        self.ddos_detector = DDoSDetector({
            'dt': 'models/dt_model.pkl',
            'svm': 'models/svm_model.pkl',
            'lstm': 'models/lstm_model.h5',
            'rnn': 'models/rnn_model.h5'
        })
        
        # Initialize blockchain components
        self.blockchain = CDDPoSBlockchain()
        self.sdnc_client = SDNCClient("https://sdn-controller.example.com")
        
        # Add ourselves as a validator node
        self.node_id = "bin_node_1"
        self.blockchain.add_validator_node(self.node_id)
        
    def run(self, capture_duration=60):
        """Run the complete BIN pipeline"""
        print("Starting BIN Pipeline...")
        
        # Step 1: Capture packets
        pcap_file = self.packet_capture.start_capture(capture_duration)
        
        # Step 2: Process with Argus to get 31 features
        try:
            features_31_file = self.argus_processor.process_pcap(pcap_file)
        except Exception as e:
            print(f"Argus processing failed: {e}")
            # Fallback: Create dummy data for demonstration
            features_31_file = self.create_dummy_features_file()
        
        # Step 3: Load and engineer features to 17
        df_31 = self.feature_engineer.load_features(features_31_file)
        df_17 = self.feature_engineer.engineer_features(df_31)
        
        # Step 4: Predict DDoS using ML models
        predictions = self.ddos_detector.predict_ddos(df_17)
        
        # Step 5: Generate blockchain transactions for detected attacks
        threshold = 0.7  # Confidence threshold
        for i, (idx, row) in enumerate(df_17.iterrows()):
            if predictions['ensemble'][i] > threshold:
                # Create transaction for detected attack
                transaction = {
                    'IP': df_31.iloc[i]['saddr'] if i < len(df_31) else '192.168.1.100',
                    'MAC': df_31.iloc[i]['smac'] if i < len(df_31) and 'smac' in df_31.columns else '00:11:22:33:44:55',
                    'DDoS': True,
                    'confidence': float(predictions['ensemble'][i]),
                    'timestamp': time.time()
                }
                self.blockchain.add_transaction(transaction)
        
        # Step 6: Mine a block with all detected attacks
        if self.blockchain.pending_transactions:
            mined_block = self.blockchain.mine_block(self.node_id)
            
            # Step 7: Send the block to SDNC
            if mined_block:
                self.sdnc_client.send_block(mined_block)
        else:
            print("No DDoS attacks detected in this capture period")
        
        print("BIN Pipeline execution completed")
        
    def create_dummy_features_file(self):
        """Create a dummy features file for demonstration purposes"""
        dummy_file = "dummy_features.csv"
        """
        # Create dummy data with the 31 features
        dummy_data = {
            'pkSeqID': range(10),
            'stime': [time.time() - i*10 for i in range(10)],
            'flgs': ['PA', 'SA', 'PA', 'FA', 'PA', 'SA', 'PA', 'FA', 'PA', 'SA'],
            'proto': ['TCP', 'TCP', 'UDP', 'TCP', 'UDP', 'TCP', 'TCP', 'UDP', 'TCP', 'UDP'],
            'saddr': [f'192.168.1.{100+i}' for i in range(10)],
            'sport': [44380 + i for i in range(10)],
            'daddr': ['10.0.0.1'] * 10,
            'dport': [80, 443, 53, 80, 53, 443, 80, 53, 443, 80],
            'pkts': [10, 15, 20, 5, 30, 8, 12, 25, 7, 18],
            'bytes': [5120, 7680, 10240, 2560, 15360, 4096, 6144, 12800, 3584, 9216],
            'state': ['CON', 'CON', 'REQ', 'FIN', 'REQ', 'CON', 'CON', 'REQ', 'FIN', 'CON'],
            'ltime': [time.time() - i*5 for i in range(10)],
            'seq': [1000 + i*100 for i in range(10)],
            'dur': [5.0, 4.5, 3.2, 6.1, 2.8, 5.5, 4.2, 3.9, 5.8, 4.7],
            'mean': [512, 512, 512, 512, 512, 512, 512, 512, 512, 512],
            'stddev': [64, 72, 58, 81, 62, 68, 71, 59, 77, 65],
            'smac': [f'00:11:22:33:44:{55+i}' for i in range(10)],
            'dmac': ['AA:BB:CC:DD:EE:FF'] * 10,
            'sum': [5120, 7680, 10240, 2560, 15360, 4096, 6144, 12800, 3584, 9216],
            'min': [64, 64, 64, 64, 64, 64, 64, 64, 64, 64],
            'max': [1024, 1024, 1024, 1024, 1024, 1024, 1024, 1024, 1024, 1024],
            'soui': ['001122'] * 10,
            'doui': ['AABBCC'] * 10,
            'sco': ['US'] * 10,
            'dco': ['DE'] * 10,
            'spkts': [10, 15, 20, 5, 30, 8, 12, 25, 7, 18],
            'dpkts': [8, 12, 15, 4, 25, 6, 10, 20, 5, 15],
            'sbytes': [5120, 7680, 10240, 2560, 15360, 4096, 6144, 12800, 3584, 9216],
            'dbytes': [4096, 6144, 7680, 2048, 12288, 3276, 4915, 10240, 2867, 7372],
            'rate': [1024, 1706, 3200, 419, 5485, 745, 1462, 3282, 617, 1961],
            'srate': [1024, 1706, 3200, 419, 5485, 745, 1462, 3282, 617, 1961],
            'drate': [819, 1365, 2400, 335, 4388, 596, 1169, 2625, 494, 1569]
        }
        """
        
        df = pd.DataFrame(dummy_data)
        df.to_csv(dummy_file, index=False)
        print(f"Created dummy features file: {dummy_file}")
        return dummy_file

# ===========================
# 7. Main Execution
# ===========================
if __name__ == "__main__":
    # Create and run the pipeline
    pipeline = BINPipeline()
    
    # Run the pipeline continuously
    while True:
        pipeline.run(capture_duration=300)  # Capture for 5 minutes
        print("Waiting for next capture cycle...")
        time.sleep(60)  # Wait 1 minute before next capture