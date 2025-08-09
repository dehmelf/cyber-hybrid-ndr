#!/usr/bin/env python3
"""
Enhanced unsupervised anomaly detection:
- Network: Per-host peer-group z-scores + online autoencoder
- Logs: Drain3 template extraction + sequence anomaly detection
"""
from __future__ import annotations
import sys
import os
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import json
import math
import numpy as np
from typing import Dict, List, Tuple, Optional
from collections import defaultdict, deque
from datetime import datetime, timedelta
from drain3 import TemplateMiner
from drain3.template_miner_config import TemplateMinerConfig
from sklearn.preprocessing import StandardScaler
from common.config import KAFKA_BROKER, TOPIC_ENRICHED, TOPIC_NET_ANOM, TOPIC_LOG_ANOM
from common.kafka import make_consumer, make_producer

# Configuration
ALPHA = 0.2  # EWMA smoothing
PEER_WINDOW = 100  # Events to consider for peer group
SEQUENCE_LEN = 10  # Log sequence length for anomaly detection

class EWMA:
    """Exponentially Weighted Moving Average"""
    def __init__(self, alpha=ALPHA):
        self.alpha = alpha
        self.mean = 0.0
        self.var = 1.0
        self.init = False
    
    def update(self, x: float):
        if not self.init:
            self.mean = x
            self.var = 1.0
            self.init = True
            return
        delta = x - self.mean
        self.mean += self.alpha * delta
        self.var = (1 - self.alpha) * (self.var + self.alpha * delta * delta)
    
    def z_score(self, x: float) -> float:
        if not self.init:
            return 0.0
        std = math.sqrt(max(self.var, 1e-6))
        return abs(x - self.mean) / std

class OnlineAutoencoder:
    """Simple online autoencoder for network anomaly detection"""
    def __init__(self, input_dim=4, encoding_dim=2, learning_rate=0.01):
        self.input_dim = input_dim
        self.encoding_dim = encoding_dim
        self.lr = learning_rate
        
        # Initialize weights
        np.random.seed(42)
        self.W_encode = np.random.randn(input_dim, encoding_dim) * 0.1
        self.W_decode = np.random.randn(encoding_dim, input_dim) * 0.1
        self.b_encode = np.zeros(encoding_dim)
        self.b_decode = np.zeros(input_dim)
        
        self.scaler = StandardScaler()
        self.fitted = False
        self.buffer = []
        
    def sigmoid(self, x):
        return 1 / (1 + np.exp(-np.clip(x, -500, 500)))
    
    def forward(self, x):
        """Forward pass through autoencoder"""
        # Encode
        encoded = self.sigmoid(np.dot(x, self.W_encode) + self.b_encode)
        # Decode
        decoded = self.sigmoid(np.dot(encoded, self.W_decode) + self.b_decode)
        return encoded, decoded
    
    def update(self, x):
        """Online update of autoencoder weights"""
        if not self.fitted:
            self.buffer.append(x)
            if len(self.buffer) >= 10:
                self.scaler.fit(self.buffer)
                self.fitted = True
            return 0.0
        
        # Normalize input
        x_norm = self.scaler.transform([x])[0]
        
        # Forward pass
        encoded, decoded = self.forward(x_norm)
        
        # Reconstruction error
        error = x_norm - decoded
        reconstruction_error = np.mean(error ** 2)
        
        # Backpropagation (simplified)
        d_decode = error * decoded * (1 - decoded)
        d_encode = np.dot(d_decode, self.W_decode.T) * encoded * (1 - encoded)
        
        # Update weights
        self.W_decode += self.lr * np.outer(encoded, d_decode)
        self.b_decode += self.lr * d_decode
        self.W_encode += self.lr * np.outer(x_norm, d_encode)
        self.b_encode += self.lr * d_encode
        
        return reconstruction_error

class PeerGroupAnalyzer:
    """Analyze hosts relative to their peer groups"""
    def __init__(self):
        self.host_segments: Dict[str, str] = {}  # host -> segment mapping
        self.segment_stats: Dict[str, Dict[str, EWMA]] = defaultdict(lambda: defaultdict(EWMA))
        self.host_stats: Dict[str, Dict[str, EWMA]] = defaultdict(lambda: defaultdict(EWMA))
        
    def assign_segment(self, host_id: str) -> str:
        """Assign host to network segment based on ID pattern"""
        if host_id not in self.host_segments:
            # Simple segmentation based on host prefix
            if host_id.startswith('h1'):
                segment = 'segment_a'
            elif host_id.startswith('h2'):
                segment = 'segment_b'
            else:
                segment = 'segment_default'
            self.host_segments[host_id] = segment
        return self.host_segments[host_id]
    
    def analyze(self, host_id: str, metric: str, value: float) -> Dict[str, float]:
        """Analyze host metric against peer group"""
        segment = self.assign_segment(host_id)
        
        # Update host statistics
        host_stat = self.host_stats[host_id][metric]
        host_z = host_stat.z_score(value)
        host_stat.update(value)
        
        # Update segment statistics
        segment_stat = self.segment_stats[segment][metric]
        segment_z = segment_stat.z_score(value)
        segment_stat.update(value)
        
        return {
            'host_z': host_z,
            'segment_z': segment_z,
            'segment': segment
        }

class LogSequenceAnalyzer:
    """Analyze log sequences using Drain3 and sequence modeling"""
    def __init__(self):
        config = TemplateMinerConfig()
        config.load("""
            [DRAIN]
            sim_th = 0.4
            depth = 4
            max_children = 100
            max_clusters = 1024
            extra_delimiters = ["|", ",", "=", ":"]
        """)
        self.drain = TemplateMiner(config=config)
        self.sequences: Dict[str, deque] = defaultdict(lambda: deque(maxlen=SEQUENCE_LEN))
        self.template_freq: Dict[int, EWMA] = defaultdict(EWMA)
        self.transition_matrix: Dict[Tuple[int, int], float] = defaultdict(float)
        self.total_transitions = 0
        
    def process_log(self, host_id: str, log_line: str) -> Dict[str, any]:
        """Process log line and detect anomalies"""
        # Extract template
        result = self.drain.add_log_message(log_line)
        template_id = result.cluster_id
        
        # Update sequence for host
        sequence = self.sequences[host_id]
        sequence.append(template_id)
        
        # Calculate template rarity
        template_stat = self.template_freq[template_id]
        template_rarity = template_stat.z_score(1.0)
        template_stat.update(1.0)
        
        # Calculate sequence anomaly
        sequence_anomaly = 0.0
        if len(sequence) >= 2:
            # Check transition probability
            prev_template = sequence[-2]
            transition = (prev_template, template_id)
            
            if self.total_transitions > 0:
                transition_prob = self.transition_matrix[transition] / self.total_transitions
                if transition_prob < 0.01:  # Rare transition
                    sequence_anomaly = 1.0 - transition_prob
            
            # Update transition matrix
            self.transition_matrix[transition] += 1
            self.total_transitions += 1
        
        return {
            'template_id': template_id,
            'template': result.get_template(),
            'template_rarity': min(1.0, template_rarity / 3),  # Normalize
            'sequence_anomaly': sequence_anomaly,
            'sequence_len': len(sequence)
        }

class NetworkAnomalyDetector:
    """Advanced network anomaly detection"""
    def __init__(self):
        self.baselines = defaultdict(lambda: defaultdict(EWMA))
        self.peer_analyzer = PeerGroupAnalyzer()
        self.autoencoders: Dict[str, OnlineAutoencoder] = {}
        
    def analyze(self, event: dict) -> Dict[str, any]:
        """Analyze network event for anomalies"""
        host = event.get("host_id", "unknown")
        body = event.get("body", {})
        
        # Extract features
        bytes_out = float(body.get("bytes_out", 0))
        conn_rate = float(body.get("connection_rate", 1))
        unique_dsts = float(body.get("unique_destinations", 1))
        dns_rate = 1.0 if body.get("dns_query") else 0.0
        
        # Basic EWMA anomaly
        bytes_z = self.baselines[host]["bytes_out"].z_score(bytes_out)
        self.baselines[host]["bytes_out"].update(bytes_out)
        
        dns_z = self.baselines[host]["dns_rate"].z_score(dns_rate)
        self.baselines[host]["dns_rate"].update(dns_rate)
        
        # Peer group analysis
        peer_bytes = self.peer_analyzer.analyze(host, "bytes_out", bytes_out)
        peer_dns = self.peer_analyzer.analyze(host, "dns_rate", dns_rate)
        
        # Autoencoder anomaly
        if host not in self.autoencoders:
            self.autoencoders[host] = OnlineAutoencoder()
        
        features = [bytes_out / 10000, conn_rate / 100, unique_dsts / 10, dns_rate]
        reconstruction_error = self.autoencoders[host].update(features)
        
        # Combine scores
        anomaly_score = (
            0.3 * min(1.0, bytes_z / 3) +
            0.2 * min(1.0, dns_z / 3) +
            0.2 * min(1.0, peer_bytes['segment_z'] / 3) +
            0.3 * min(1.0, reconstruction_error * 10)
        )
        
        reasons = []
        if bytes_z > 2:
            reasons.append(f"High bytes_out (z={bytes_z:.1f})")
        if dns_z > 2:
            reasons.append(f"DNS spike (z={dns_z:.1f})")
        if peer_bytes['segment_z'] > 2:
            reasons.append(f"Outlier in {peer_bytes['segment']}")
        if reconstruction_error > 0.1:
            reasons.append(f"Pattern anomaly (err={reconstruction_error:.2f})")
        
        return {
            "a_net": round(anomaly_score, 3),
            "bytes_z": round(bytes_z, 2),
            "dns_z": round(dns_z, 2),
            "peer_segment_z": round(peer_bytes['segment_z'], 2),
            "reconstruction_error": round(reconstruction_error, 3),
            "reasons": reasons
        }

class LogAnomalyDetector:
    """Advanced log anomaly detection using Drain3"""
    def __init__(self):
        self.sequence_analyzer = LogSequenceAnalyzer()
        self.process_chains: Dict[str, List[str]] = defaultdict(list)
        
    def analyze(self, event: dict) -> Dict[str, any]:
        """Analyze log event for anomalies"""
        host = event.get("host_id", "unknown")
        body = event.get("body", {})
        enrich = event.get("enrich", {})
        
        # Build log line from event
        process = body.get("exe", "unknown.exe")
        parent = body.get("parent", "unknown")
        action = body.get("action", "execute")
        
        log_line = f"{action} process={process} parent={parent}"
        
        # Analyze with Drain3
        log_analysis = self.sequence_analyzer.process_log(host, log_line)
        
        # Process chain analysis
        self.process_chains[host].append(process)
        if len(self.process_chains[host]) > 10:
            self.process_chains[host].pop(0)
        
        # Calculate anomaly score
        anomaly_score = 0.0
        reasons = []
        
        # First-seen binary
        if enrich.get("hash_first_seen"):
            anomaly_score += 0.4
            reasons.append("First-seen binary")
        
        # Unsigned executable
        if body.get("exe_unsigned"):
            anomaly_score += 0.3
            reasons.append("Unsigned executable")
        
        # Template rarity
        if log_analysis['template_rarity'] > 0.7:
            anomaly_score += 0.2
            reasons.append(f"Rare pattern: {log_analysis['template'][:50]}")
        
        # Sequence anomaly
        if log_analysis['sequence_anomaly'] > 0.5:
            anomaly_score += 0.1
            reasons.append("Unusual sequence")
        
        return {
            "a_log": round(min(1.0, anomaly_score), 3),
            "template_id": log_analysis['template_id'],
            "template_rarity": round(log_analysis['template_rarity'], 3),
            "sequence_anomaly": round(log_analysis['sequence_anomaly'], 3),
            "reasons": reasons
        }

def run():
    """Main processing loop"""
    consumer = make_consumer(KAFKA_BROKER, "unsup_enhanced", [TOPIC_ENRICHED])
    producer = make_producer(KAFKA_BROKER)
    
    net_detector = NetworkAnomalyDetector()
    log_detector = LogAnomalyDetector()
    
    while True:
        msg = consumer.poll(0.5)
        if not msg:
            continue
        if msg.error():
            print("Unsupervised error:", msg.error())
            continue
            
        try:
            event = json.loads(msg.value())
            category = event.get("category")
            event_id = event["event_id"]
            host_id = event["host_id"]
            
            # Network anomaly detection
            if category == "net":
                result = net_detector.analyze(event)
                output = {
                    "event_id": event_id,
                    "host_id": host_id,
                    **result
                }
                producer.produce(TOPIC_NET_ANOM, json.dumps(output).encode("utf-8"))
            
            # Log anomaly detection
            elif category == "proc":
                result = log_detector.analyze(event)
                output = {
                    "event_id": event_id,
                    "host_id": host_id,
                    **result
                }
                producer.produce(TOPIC_LOG_ANOM, json.dumps(output).encode("utf-8"))
                
        except Exception as e:
            print(f"Unsupervised processing error: {e}")

if __name__ == "__main__":
    run()
