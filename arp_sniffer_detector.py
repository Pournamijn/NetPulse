#!/usr/bin/env python3
"""
Advanced Packet Sniffer + ARP Spoofing Detector
Real-time ARP spoofing detection and network packet analysis
Uses Scapy for packet capture and analysis
"""

import sys
import json
import logging
from datetime import datetime
from collections import defaultdict, deque
from scapy.all import sniff, ARP, IP, ICMP, TCP, UDP, get_if_list
import threading
import time
from typing import Dict, List, Tuple, Set


class ARPCache:
    """Maintains ARP IP-to-MAC mappings for spoofing detection"""
    
    def __init__(self, max_age=3600):
        self.cache: Dict[str, str] = {}
        self.timestamps: Dict[str, float] = {}
        self.max_age = max_age
    
    def update(self, ip: str, mac: str) -> bool:
        """Update cache and return True if this is a legitimate new mapping"""
        current_time = time.time()
        
        # Clean old entries
        self._cleanup()
        
        # If IP already has a different MAC, potential spoofing
        if ip in self.cache and self.cache[ip] != mac:
            return False  # Spoofing detected
        
        self.cache[ip] = mac
        self.timestamps[ip] = current_time
        return True
    
    def _cleanup(self):
        """Remove expired entries"""
        current_time = time.time()
        expired = [ip for ip, ts in self.timestamps.items() 
                  if current_time - ts > self.max_age]
        for ip in expired:
            del self.cache[ip]
            del self.timestamps[ip]
    
    def get(self, ip: str) -> str:
        """Get cached MAC for IP"""
        self._cleanup()
        return self.cache.get(ip)


class AnomalyDetector:
    """Detects ARP spoofing patterns and anomalies"""
    
    def __init__(self):
        self.arp_requests: Dict[str, deque] = defaultdict(lambda: deque(maxlen=10))
        self.gratuitous_arps: Dict[str, int] = defaultdict(int)
        self.sender_ips: Dict[str, Set[str]] = defaultdict(set)
        self.alerts: List[Dict] = []
    
    def analyze_arp(self, packet_info: Dict) -> List[str]:
        """Analyze ARP packet for suspicious patterns"""
        alerts = []
        src_ip = packet_info['src_ip']
        src_mac = packet_info['src_mac']
        dst_ip = packet_info['dst_ip']
        is_request = packet_info['is_request']
        
        # Skip analysis for special/reserved IPs (these generate false positives)
        if self._is_reserved_ip(src_ip):
            return alerts  # Don't analyze reserved IPs
        
        # Detect gratuitous ARP (source and destination IP are the same)
        if src_ip == dst_ip:
            self.gratuitous_arps[src_ip] += 1
            if self.gratuitous_arps[src_ip] > 5:
                alerts.append(f"SUSPICIOUS: Excessive gratuitous ARP from {src_ip} ({src_mac})")
        
        # Detect one IP claiming multiple MACs (classic spoofing)
        if src_ip in self.sender_ips and src_mac not in self.sender_ips[src_ip]:
            alerts.append(f"SPOOFING DETECTED: IP {src_ip} claims multiple MACs: "
                         f"{', '.join(self.sender_ips[src_ip])} and {src_mac}")
        
        self.sender_ips[src_ip].add(src_mac)
        
        # Track request frequency
        self.arp_requests[src_ip].append(time.time())
        
        # Detect ARP flood (>5 requests per second)
        if len(self.arp_requests[src_ip]) > 5:
            time_span = self.arp_requests[src_ip][-1] - self.arp_requests[src_ip][0]
            if time_span < 1:
                alerts.append(f"ARP FLOOD: {src_ip} sent {len(self.arp_requests[src_ip])} requests in {time_span:.2f}s")
        
        # Detect suspicious MAC addresses
        if self._is_suspicious_mac(src_mac):
            alerts.append(f"SUSPICIOUS MAC: {src_mac} from {src_ip}")
        
        return alerts
    
    def _is_suspicious_mac(self, mac: str) -> bool:
        """Check if MAC has suspicious patterns"""
        # All zeros or all ones
        mac_clean = mac.replace(':', '').replace('-', '')
        if mac_clean == '000000000000' or mac_clean == 'ffffffffffff':
            return True
        # Repeated patterns
        if len(set(mac_clean[i:i+2] for i in range(0, 12, 2))) == 1:
            return True
        return False
    
    def _is_reserved_ip(self, ip: str) -> bool:
        """Check if IP is reserved/special (to avoid false positives)"""
        try:
            octets = list(map(int, ip.split('.')))
            
            # 0.0.0.0 - This network (DHCP/bootstrap)
            if octets[0] == 0:
                return True
            
            # 127.x.x.x - Loopback
            if octets[0] == 127:
                return True
            
            # 169.254.x.x - Link-local (APIPA)
            if octets[0] == 169 and octets[1] == 254:
                return True
            
            # 224-239.x.x.x - Multicast
            if 224 <= octets[0] <= 239:
                return True
            
            # 240-255.x.x.x - Reserved
            if octets[0] >= 240:
                return True
            
            return False
        except:
            return False


class PacketSniffer:
    """Packet capture and analysis engine"""
    
    def __init__(self, interface=None, packet_limit=0):
        self.interface = interface
        self.packet_limit = packet_limit
        self.packet_count = 0
        self.running = False
        self.arp_cache = ARPCache()
        self.anomaly_detector = AnomalyDetector()
        
        # Statistics
        self.stats = {
            'total_packets': 0,
            'arp_packets': 0,
            'ip_packets': 0,
            'tcp_packets': 0,
            'udp_packets': 0,
            'icmp_packets': 0,
            'suspicious_packets': 0,
            'spoofing_alerts': []
        }
        
        # Setup logging
        self.setup_logging()
    
    def setup_logging(self):
        # Remove existing handlers
        for handler in logging.root.handlers[:]:
            logging.root.removeHandler(handler)
    
        # Create file handler
        file_handler = logging.FileHandler('arp_detector.log', mode='w', encoding='utf-8')
        file_handler.setLevel(logging.DEBUG)
    
        # Create console handler
        console_handler = logging.StreamHandler()
        console_handler.setLevel(logging.WARNING)
    
        # Create formatter
        formatter = logging.Formatter('%(asctime)s - %(levelname)s - %(message)s')
        file_handler.setFormatter(formatter)
        console_handler.setFormatter(formatter)
    
        # Configure root logger
        self.logger = logging.getLogger(__name__)
        self.logger.setLevel(logging.DEBUG)
        self.logger.addHandler(file_handler)
        self.logger.addHandler(console_handler)
    
    def packet_callback(self, packet):
        """Process each captured packet"""
        self.stats['total_packets'] += 1
        self.packet_count += 1
        
        try:
            # Process ARP packets
            if ARP in packet:
                self.process_arp_packet(packet)
            
            # Process IP packets
            elif IP in packet:
                self.process_ip_packet(packet)
            
            # Print progress
            if self.packet_count % 100 == 0:
                print(f"\n[*] Processed {self.packet_count} packets | "
                      f"ARP: {self.stats['arp_packets']} | "
                      f"IP: {self.stats['ip_packets']} | "
                      f"Alerts: {self.stats['suspicious_packets']}")
        
        except Exception as e:
            self.logger.error(f"Error processing packet: {e}")
    
    def process_arp_packet(self, packet):
        """Analyze ARP packet for spoofing"""
        arp_layer = packet[ARP]
        self.stats['arp_packets'] += 1
        
        packet_info = {
            'src_ip': arp_layer.psrc,
            'src_mac': arp_layer.hwsrc,
            'dst_ip': arp_layer.pdst,
            'dst_mac': arp_layer.hwdst,
            'is_request': arp_layer.op == 1,
            'timestamp': datetime.now().isoformat()
        }
        
        # Check cache for spoofing
        cached_mac = self.arp_cache.get(packet_info['src_ip'])
        if cached_mac and cached_mac != packet_info['src_mac']:
            alert = f"⚠️ SPOOFING ALERT: IP {packet_info['src_ip']} changed MAC from {cached_mac} to {packet_info['src_mac']}"
            self._handle_alert(alert, packet_info)
        
        # Analyze for other anomalies
        alerts = self.anomaly_detector.analyze_arp(packet_info)
        for alert in alerts:
            self._handle_alert(alert, packet_info)
        
        # Update cache
        self.arp_cache.update(packet_info['src_ip'], packet_info['src_mac'])
        
        # Log normal ARP
        if not alerts:
            self.logger.debug(f"ARP {'Request' if packet_info['is_request'] else 'Reply'}: "
                            f"{packet_info['src_ip']} ({packet_info['src_mac']})")
    
    def process_ip_packet(self, packet):
        """Analyze IP packet"""
        ip_layer = packet[IP]
        self.stats['ip_packets'] += 1
        
        # Count protocol types
        if TCP in packet:
            self.stats['tcp_packets'] += 1
        elif UDP in packet:
            self.stats['udp_packets'] += 1
        elif ICMP in packet:
            self.stats['icmp_packets'] += 1
        
        # Detect IP spoofing (source IP is from reserved/private ranges incorrectly used)
        if self._is_spoofed_ip(ip_layer.src):
            alert = f"⚠️ IP SPOOFING: Suspicious source IP {ip_layer.src} detected"
            self._handle_alert(alert, {'src_ip': ip_layer.src, 'dst_ip': ip_layer.dst})
    
    def _is_spoofed_ip(self, ip: str) -> bool:
        """Detect obvious IP spoofing patterns"""
        octets = list(map(int, ip.split('.')))
        
        # All zeros or all 255
        if all(o == 0 for o in octets) or all(o == 255 for o in octets):
            return True
        
        # Reserved ranges (simplified check)
        if octets[0] == 0 or octets[0] == 255:
            return True
        
        return False
    
    def _handle_alert(self, alert_msg: str, packet_info: Dict):
        """Handle and log security alerts"""
        self.stats['suspicious_packets'] += 1
        self.stats['spoofing_alerts'].append({
            'alert': alert_msg,
            'timestamp': datetime.now().isoformat(),
            'packet_info': packet_info
        })
        
        self.logger.warning(alert_msg)
        print(f"\n{alert_msg}")
    
    def start_sniffing(self):
        """Start packet capture"""
        if not self.interface:
            print("[*] Available interfaces:")
            interfaces = get_if_list()
            for i, iface in enumerate(interfaces, 1):
                print(f"    {i}. {iface}")
            print("[!] Use -i <interface> to specify an interface")
            return
        
        print(f"\n[*] Starting packet capture on interface: {self.interface}")
        print("[*] Press Ctrl+C to stop...")
        print("[*] Alerts will be displayed in real-time\n")
        
        self.running = True
        
        try:
            sniff(iface=self.interface,
                  prn=self.packet_callback,
                  store=False,
                  filter="arp or ip",
                  stop_filter=lambda x: not self.running and self.packet_count >= self.packet_limit if self.packet_limit else False)
        except PermissionError:
            print("[!] Error: This tool requires root/administrator privileges")
            print("[!] Please run with: sudo python3 arp_sniffer_detector.py")
            sys.exit(1)
        except Exception as e:
            self.logger.error(f"Sniffing error: {e}")
        finally:
            self.stop_sniffing()
    
    def stop_sniffing(self):
        """Stop packet capture"""
        self.running = False
        self.print_statistics()
    
    def print_statistics(self):
        """Print captured statistics"""
        print("\n" + "="*70)
        print("NETWORK STATISTICS")
        print("="*70)
        print(f"Total Packets:        {self.stats['total_packets']}")
        print(f"ARP Packets:          {self.stats['arp_packets']}")
        print(f"IP Packets:           {self.stats['ip_packets']}")
        print(f"  ├─ TCP:             {self.stats['tcp_packets']}")
        print(f"  ├─ UDP:             {self.stats['udp_packets']}")
        print(f"  └─ ICMP:            {self.stats['icmp_packets']}")
        print(f"Suspicious Packets:   {self.stats['suspicious_packets']}")
        print("="*70)
        
        if self.stats['spoofing_alerts']:
            print("\nSPOOFING ALERTS:")
            print("="*70)
            for i, alert in enumerate(self.stats['spoofing_alerts'], 1):
                print(f"\n{i}. {alert['alert']}")
                print(f"   Time: {alert['timestamp']}")
        
        print("\n[*] Detailed logs saved to: arp_detector.log")


def main():
    import argparse
    
    parser = argparse.ArgumentParser(
        description='Advanced Packet Sniffer + ARP Spoofing Detector',
        epilog='Example: sudo python3 arp_sniffer_detector.py -i eth0'
    )
    parser.add_argument('-i', '--interface', 
                       help='Network interface to sniff on')
    parser.add_argument('-c', '--count',
                       type=int,
                       default=0,
                       help='Stop after capturing N packets (0 = infinite)')
    parser.add_argument('-l', '--list',
                       action='store_true',
                       help='List available network interfaces')
    
    args = parser.parse_args()
    
    if args.list:
        print("[*] Available network interfaces:")
        for iface in get_if_list():
            print(f"    - {iface}")
        sys.exit(0)
    
    # Create sniffer instance
    sniffer = PacketSniffer(interface=args.interface, packet_limit=args.count)
    
    # Start sniffing
    try:
        sniffer.start_sniffing()
    except KeyboardInterrupt:
        print("\n[*] Capture stopped by user")
        sniffer.stop_sniffing()


if __name__ == '__main__':
    main()
