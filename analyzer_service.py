#!/usr/bin/env python3
"""
Simplified Analyzer - Guaranteed output
"""

import os
import json
import time
from datetime import datetime
from collections import defaultdict
import re
import sys

class SimpleAnalyzer:
    def __init__(self):
        self.sniffer_log = 'arp_detector.log'
        self.analysis_output = 'analyzer_analysis_output.json'
        self.last_position = 0
        self.packets = []
        self.device_summary = {}
    
    def read_log(self):
        """Read sniffer log"""
        if not os.path.exists(self.sniffer_log):
            return []
        
        try:
            with open(self.sniffer_log, 'r') as f:
                f.seek(self.last_position)
                new_lines = f.readlines()
                self.last_position = f.tell()
            return new_lines
        except:
            return []
    
    def extract_ips(self, text):
        """Extract IPs"""
        ips = re.findall(r'\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b', text)
        return ips
    
    def extract_macs(self, text):
        """Extract MACs"""
        macs = re.findall(r'(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}', text)
        return macs
    
    def is_private(self, ip):
        """Check if private IP"""
        try:
            parts = list(map(int, ip.split('.')))
            return (parts[0] == 10 or 
                   (parts[0] == 172 and 16 <= parts[1] <= 31) or
                   (parts[0] == 192 and parts[1] == 168) or
                   parts[0] == 127)
        except:
            return False
    
    def analyze(self, lines):
        """Analyze lines"""
        for line in lines:
            line = line.strip()
            if not line or '=====' in line:
                continue
            
            ips = self.extract_ips(line)
            macs = self.extract_macs(line)
            
            if not ips:
                continue
            
            src_ip = ips[0]
            dst_ip = ips[1] if len(ips) > 1 else 'Unknown'
            src_mac = macs[0] if macs else 'Unknown'
            
            # Track device
            if src_ip not in self.device_summary:
                self.device_summary[src_ip] = {
                    'packets': 0,
                    'macs': set(),
                    'arp_requests': 0,
                    'arp_replies': 0,
                    'tcp_packets': 0,
                    'udp_packets': 0,
                    'icmp_packets': 0,
                    'ip_packets': 0,
                    'first_seen': datetime.now().isoformat(),
                    'last_seen': datetime.now().isoformat()
                }
            
            device = self.device_summary[src_ip]
            device['packets'] += 1
            device['last_seen'] = datetime.now().isoformat()
            
            if src_mac != 'Unknown':
                device['macs'].add(src_mac)
            
            # Categorize
            if 'ARP Request' in line:
                device['arp_requests'] += 1
            elif 'ARP Reply' in line:
                device['arp_replies'] += 1
            
            if 'TCP' in line:
                device['tcp_packets'] += 1
                device['ip_packets'] += 1
            elif 'UDP' in line:
                device['udp_packets'] += 1
                device['ip_packets'] += 1
            elif 'ICMP' in line:
                device['icmp_packets'] += 1
                device['ip_packets'] += 1
            
            # Create analysis string
            analysis_str = f"[{src_ip}] "
            
            # Payload
            if 'ALERT' in line:
                analysis_str += "🔴 PAYLOAD: Alert "
            else:
                analysis_str += "✅ PAYLOAD: Normal "
            
            # Geolocation
            if self.is_private(src_ip):
                analysis_str += "| 🌍 GEO: Private "
            else:
                analysis_str += "| 🌍 GEO: Public "
            
            # Protocol
            if 'ARP Request' in line:
                analysis_str += "| 📡 PROTOCOL: ARP Request "
            elif 'ARP Reply' in line:
                analysis_str += "| 📡 PROTOCOL: ARP Reply "
            elif 'TCP' in line:
                analysis_str += "| 📡 PROTOCOL: TCP "
            elif 'UDP' in line:
                analysis_str += "| 📡 PROTOCOL: UDP "
            elif 'ICMP' in line:
                analysis_str += "| 📡 PROTOCOL: ICMP "
            
            # Behavior
            if len(device['macs']) > 1:
                analysis_str += f"| 🔴 BEHAVIOR: {len(device['macs'])} MACs detected"
            elif device['arp_requests'] > 15:
                analysis_str += f"| 🟠 BEHAVIOR: ARP Scan ({device['arp_requests']} requests)"
            else:
                analysis_str += "| ✅ BEHAVIOR: Normal"
            
            self.packets.append(analysis_str)
            
            if len(self.packets) > 100:
                self.packets = self.packets[-100:]
            
            print(analysis_str, file=sys.stderr, flush=True)
    
    def save(self):
        """Save output"""
        try:
            # Convert sets to lists for JSON
            device_summary_json = {}
            for ip, data in self.device_summary.items():
                device_summary_json[ip] = {
                    'packets': data['packets'],
                    'macs': list(data['macs']),
                    'arp_requests': data['arp_requests'],
                    'arp_replies': data['arp_replies'],
                    'tcp_packets': data['tcp_packets'],
                    'udp_packets': data['udp_packets'],
                    'icmp_packets': data['icmp_packets'],
                    'ip_packets': data['ip_packets'],
                    'first_seen': data['first_seen'],
                    'last_seen': data['last_seen']
                }
            
            with open(self.analysis_output, 'w') as f:
                json.dump({
                    'timestamp': datetime.now().isoformat(),
                    'total_packets': len(self.packets),
                    'analysis': self.packets,
                    'device_summary': device_summary_json
                }, f, indent=2)
            
            print(f"[✓] Saved to {self.analysis_output}", file=sys.stderr, flush=True)
        except Exception as e:
            print(f"[!] Error: {e}", file=sys.stderr, flush=True)
    
    def run(self):
        """Main loop"""
        print("[✓] Analyzer started", file=sys.stderr, flush=True)
        
        try:
            while True:
                new_lines = self.read_log()
                
                if new_lines:
                    self.analyze(new_lines)
                    self.save()
                
                time.sleep(1)
        
        except KeyboardInterrupt:
            print("[*] Stopped", file=sys.stderr, flush=True)
            self.save()

if __name__ == '__main__':
    analyzer = SimpleAnalyzer()
    analyzer.run()
