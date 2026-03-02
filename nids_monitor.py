#!/usr/bin/env python3
"""
Network Intrusion Detection System - Real-time Monitor
"""

import pickle
import numpy as np
import pandas as pd
from scapy.all import sniff, IP, TCP, UDP, ICMP
from datetime import datetime
import warnings
from collections import defaultdict
import time
import os
import sys

warnings.filterwarnings('ignore')

class NetworkIDSMonitor:
    def __init__(self, model_path='nids_model.pkl', interface=None):
        """Initialize the IDS monitor"""
        print("\n" + "="*60)
        print("Network Intrusion Detection System - Real-time Monitor")
        print("="*60 + "\n")
        
        # Check if model exists
        if not os.path.exists(model_path):
            print(f"ERROR: Model file '{model_path}' not found!")
            print("\nSOLUTION:")
            print("1. Make sure you downloaded 'nids_model.pkl' from Google Colab")
            print("2. Put 'nids_model.pkl' in the same folder as this script")
            print("3. Run this script again")
            sys.exit(1)
        
        # Load trained model
        print("[*] Loading trained model...")
        with open(model_path, 'rb') as f:
            model_package = pickle.load(f)
        
        self.model = model_package['model']
        self.scaler = model_package['scaler']
        self.label_encoders = model_package['label_encoders']
        self.model_name = model_package['model_name']
        self.accuracy = model_package['accuracy']
        
        print(f"[+] Loaded model: {self.model_name}")
        print(f"[+] Model accuracy: {self.accuracy:.4f}")
        
        self.interface = interface
        
        # Connection tracking
        self.connections = defaultdict(lambda: {
            'packets': 0,
            'bytes_sent': 0,
            'bytes_received': 0,
            'start_time': time.time(),
            'protocol': None,
            'service': None,
            'flags': set()
        })
        
        # Statistics
        self.total_packets = 0
        self.normal_packets = 0
        self.attack_packets = 0
        self.alerts = []
        
        # Feature names
        self.feature_names = [
            'duration', 'protocol_type', 'service', 'flag', 'src_bytes', 'dst_bytes',
            'land', 'wrong_fragment', 'urgent', 'hot', 'num_failed_logins', 'logged_in',
            'num_compromised', 'root_shell', 'su_attempted', 'num_root', 'num_file_creations',
            'num_shells', 'num_access_files', 'num_outbound_cmds', 'is_host_login',
            'is_guest_login', 'count', 'srv_count', 'serror_rate', 'srv_serror_rate',
            'rerror_rate', 'srv_rerror_rate', 'same_srv_rate', 'diff_srv_rate',
            'srv_diff_host_rate', 'dst_host_count', 'dst_host_srv_count',
            'dst_host_same_srv_rate', 'dst_host_diff_srv_rate', 'dst_host_same_src_port_rate',
            'dst_host_srv_diff_host_rate', 'dst_host_serror_rate', 'dst_host_srv_serror_rate',
            'dst_host_rerror_rate', 'dst_host_srv_rerror_rate'
        ]
    
    def extract_features(self, packet):
        """Extract features from a network packet"""
        features = {}
        
        for feature in self.feature_names:
            features[feature] = 0
        
        try:
            if IP in packet:
                src_ip = packet[IP].src
                dst_ip = packet[IP].dst
                connection_key = f"{src_ip}-{dst_ip}"
                
                conn = self.connections[connection_key]
                conn['packets'] += 1
                
                if hasattr(packet[IP], 'len'):
                    features['src_bytes'] = packet[IP].len
                
                features['duration'] = int(time.time() - conn['start_time'])
                
                if TCP in packet:
                    features['protocol_type'] = 0
                    conn['protocol'] = 'tcp'
                    
                    if hasattr(packet[TCP], 'flags'):
                        flags = packet[TCP].flags
                        if 'S' in str(flags):
                            conn['flags'].add('S')
                        if 'F' in str(flags):
                            conn['flags'].add('F')
                        if 'R' in str(flags):
                            conn['flags'].add('R')
                    
                    if hasattr(packet[TCP], 'dport'):
                        dport = packet[TCP].dport
                        if dport == 80 or dport == 8080:
                            features['service'] = 0
                        elif dport == 443:
                            features['service'] = 1
                        elif dport == 22:
                            features['service'] = 2
                        elif dport == 21:
                            features['service'] = 3
                        else:
                            features['service'] = 4
                    
                elif UDP in packet:
                    features['protocol_type'] = 1
                    conn['protocol'] = 'udp'
                    
                    if hasattr(packet[UDP], 'dport'):
                        dport = packet[UDP].dport
                        if dport == 53:
                            features['service'] = 5
                        else:
                            features['service'] = 4
                    
                elif ICMP in packet:
                    features['protocol_type'] = 2
                    conn['protocol'] = 'icmp'
                    features['service'] = 6
                
                features['count'] = conn['packets']
                
                if 'S' in conn['flags'] and 'F' not in conn['flags']:
                    features['flag'] = 0
                elif 'R' in conn['flags']:
                    features['flag'] = 1
                else:
                    features['flag'] = 2
                
                if src_ip == dst_ip:
                    features['land'] = 1
                
                if conn['packets'] > 3:
                    features['logged_in'] = 1
                
                features['same_srv_rate'] = 1.0
                features['diff_srv_rate'] = 0.0
                
            return features
            
        except Exception as e:
            return features
    
    def predict_packet(self, packet):
        """Predict if a packet is normal or malicious"""
        try:
            features = self.extract_features(packet)
            feature_df = pd.DataFrame([features])
            feature_df = feature_df[self.feature_names]
            features_scaled = self.scaler.transform(feature_df)
            prediction = self.model.predict(features_scaled)[0]
            
            return prediction, features
            
        except Exception as e:
            return 0, None
    
    def packet_callback(self, packet):
        """Callback function for each captured packet"""
        try:
            if IP not in packet:
                return
            
            self.total_packets += 1
            
            src_ip = packet[IP].src
            dst_ip = packet[IP].dst
            timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            
            prediction, features = self.predict_packet(packet)
            
            if prediction == 0:
                self.normal_packets += 1
                status = "NORMAL"
                color = "\033[92m"
            else:
                self.attack_packets += 1
                status = "ATTACK"
                color = "\033[91m"
                
                alert = {
                    'timestamp': timestamp,
                    'src_ip': src_ip,
                    'dst_ip': dst_ip,
                    'protocol': features.get('protocol_type', 'unknown'),
                    'service': features.get('service', 'unknown')
                }
                self.alerts.append(alert)
                
                with open('intrusion_alerts.log', 'a') as f:
                    f.write(f"{timestamp} | ALERT | {src_ip} -> {dst_ip}\n")
            
            if self.total_packets % 10 == 0 or prediction == 1:
                protocol = "Unknown"
                if TCP in packet:
                    protocol = f"TCP:{packet[TCP].dport}"
                elif UDP in packet:
                    protocol = f"UDP:{packet[UDP].dport}"
                elif ICMP in packet:
                    protocol = "ICMP"
                
                print(f"{color}[{timestamp}] {status}\033[0m | "
                      f"{src_ip:15} -> {dst_ip:15} | "
                      f"{protocol:12} | "
                      f"Total: {self.total_packets} | "
                      f"Normal: {self.normal_packets} | "
                      f"Attacks: {self.attack_packets}")
            
        except KeyboardInterrupt:
            raise
        except Exception as e:
            pass
    
    def start_monitoring(self):
        """Start monitoring network traffic"""
        print(f"\n[*] Starting network monitoring...")
        if self.interface:
            print(f"[*] Interface: {self.interface}")
        else:
            print(f"[*] Interface: All interfaces")
        
        print("[*] Press Ctrl+C to stop\n")
        print("="*100)
        print(f"{'Timestamp':^19} | {'Status':^6} | {'Source IP':^15} -> "
              f"{'Dest IP':^15} | {'Protocol':^12} | Statistics")
        print("="*100)
        
        try:
            sniff(
                iface=self.interface,
                prn=self.packet_callback,
                store=False
            )
        except KeyboardInterrupt:
            self.print_summary()
        except PermissionError:
            print("\nERROR: Permission denied!")
            print("\nSOLUTION:")
            if os.name == 'nt':  # Windows
                print("Run Command Prompt as Administrator, then run this script")
            else:  # Linux/Mac
                print("Run with sudo: sudo python3 nids_monitor.py")
    
    def print_summary(self):
        """Print monitoring summary"""
        print("\n\n" + "="*60)
        print("Monitoring Summary")
        print("="*60)
        print(f"Total packets analyzed: {self.total_packets}")
        print(f"Normal packets: {self.normal_packets} ({self.normal_packets/max(1,self.total_packets)*100:.2f}%)")
        print(f"Attack packets detected: {self.attack_packets} ({self.attack_packets/max(1,self.total_packets)*100:.2f}%)")
        
        if self.alerts:
            print(f"\nTotal alerts: {len(self.alerts)}")
            print("\nRecent alerts:")
            for alert in self.alerts[-10:]:
                print(f"  {alert['timestamp']} | {alert['src_ip']} -> {alert['dst_ip']}")
            print(f"\n[+] All alerts saved to 'intrusion_alerts.log'")
        
        print("\n[+] Monitoring stopped.")

def main():
    print("\n" + "="*70)
    print(" NETWORK INTRUSION DETECTION SYSTEM")
    print("="*70)
    
    # Check for admin/root privileges
    try:
        is_admin = os.geteuid() == 0
    except AttributeError:
        import ctypes
        is_admin = ctypes.windll.shell32.IsUserAnAdmin() != 0
    
    if not is_admin:
        print("\n WARNING: Not running with administrator privileges")
        print("Some features may not work properly\n")
    
    # Create and start monitor
    monitor = NetworkIDSMonitor(model_path='nids_model.pkl', interface=None)
    monitor.start_monitoring()

if __name__ == "__main__":
    main()