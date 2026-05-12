#!/usr/bin/env python3
"""
Installation and setup script for Advanced Packet Sniffer + ARP Spoofing Detector
"""

import subprocess
import sys
import os

REQUIREMENTS = """
scapy>=2.5.0
"""

INSTALL_INSTRUCTIONS = """
╔══════════════════════════════════════════════════════════════════════════════╗
║         ADVANCED PACKET SNIFFER + ARP SPOOFING DETECTOR                      ║
║                        Installation Guide                                     ║
╚══════════════════════════════════════════════════════════════════════════════╝

REQUIREMENTS:
─────────────────────────────────────────────────────────────────────────────
• Python 3.7+
• Scapy library
• Root/Administrator privileges (for packet capture)
• Linux/Unix system (macOS or Linux recommended)

INSTALLATION STEPS:
─────────────────────────────────────────────────────────────────────────────

1. INSTALL PYTHON DEPENDENCIES
   $ sudo pip3 install scapy

   On Ubuntu/Debian:
   $ sudo apt-get install python3-scapy

   On macOS (with Homebrew):
   $ brew install scapy

2. CLONE OR DOWNLOAD PROJECT FILES
   $ git clone <repository>
   $ cd arp-sniffer-detector

3. VERIFY INSTALLATION
   $ python3 -c "import scapy; print(scapy.__version__)"

4. CHECK AVAILABLE NETWORK INTERFACES
   $ sudo python3 arp_sniffer_detector.py -l

   Example output:
   [*] Available network interfaces:
       - eth0
       - wlan0
       - lo
       - docker0


USAGE:
─────────────────────────────────────────────────────────────────────────────

BASIC USAGE:
   $ sudo python3 arp_sniffer_detector.py -i <interface>

   Example:
   $ sudo python3 arp_sniffer_detector.py -i eth0


ADVANCED USAGE:

1. Sniff on specific interface and limit to 1000 packets:
   $ sudo python3 arp_sniffer_detector.py -i eth0 -c 1000

2. List all available interfaces:
   $ sudo python3 arp_sniffer_detector.py -l

3. Sniff on WiFi adapter:
   $ sudo python3 arp_sniffer_detector.py -i wlan0

4. Run in background:
   $ sudo python3 arp_sniffer_detector.py -i eth0 &
   
   To stop:
   $ killall python3


OUTPUT FILES:
─────────────────────────────────────────────────────────────────────────────
• arp_detector.log - Detailed logging of all packets and alerts
• Console output - Real-time alerts and statistics


FEATURES:
─────────────────────────────────────────────────────────────────────────────

✓ Real-time ARP Packet Capture
  - Monitors all ARP packets on network interface
  - Displays ARP requests and replies in real-time

✓ ARP Spoofing Detection
  - Detects when same IP claims multiple MAC addresses
  - Identifies MAC address changes for known IPs
  - Monitors for suspicious MAC patterns

✓ Anomaly Detection
  - ARP flood detection (excessive requests)
  - Gratuitous ARP monitoring
  - Suspicious MAC address detection

✓ IP Spoofing Detection
  - Detects invalid source IP addresses
  - Identifies reserved IP range misuse

✓ Protocol Analysis
  - Counts packets by protocol (TCP, UDP, ICMP)
  - Detailed IP packet analysis
  - Statistics and protocol breakdown

✓ Comprehensive Logging
  - Console output with real-time alerts
  - File logging to arp_detector.log
  - Timestamp and packet details


EXAMPLE OUTPUT:
─────────────────────────────────────────────────────────────────────────────

[*] Starting packet capture on interface: eth0
[*] Press Ctrl+C to stop...
[*] Alerts will be displayed in real-time

[*] Processed 100 packets | ARP: 12 | IP: 88 | Alerts: 0

⚠️ SPOOFING ALERT: IP 192.168.1.50 changed MAC from aa:bb:cc:dd:ee:01 to aa:bb:cc:dd:ee:02

[*] Processed 200 packets | ARP: 25 | IP: 175 | Alerts: 1

⚠️ ARP FLOOD: 192.168.1.100 sent 8 requests in 0.15s

======================================================================
NETWORK STATISTICS
======================================================================
Total Packets:        250
ARP Packets:          30
IP Packets:           220
  ├─ TCP:             180
  ├─ UDP:             35
  └─ ICMP:            5
Suspicious Packets:   2
======================================================================

SPOOFING ALERTS:
======================================================================

1. ⚠️ SPOOFING ALERT: IP 192.168.1.50 changed MAC from aa:bb:cc:dd:ee:01 to aa:bb:cc:dd:ee:02
   Time: 2024-01-15T14:32:45.123456

2. ⚠️ ARP FLOOD: 192.168.1.100 sent 8 requests in 0.15s
   Time: 2024-01-15T14:32:22.654321


TROUBLESHOOTING:
─────────────────────────────────────────────────────────────────────────────

PERMISSION DENIED:
   Error: "This tool requires root/administrator privileges"
   Solution: Use sudo
   $ sudo python3 arp_sniffer_detector.py -i eth0

NO PACKETS CAPTURED:
   - Verify interface name: sudo python3 arp_sniffer_detector.py -l
   - Check interface is connected: ifconfig or ip addr
   - Try different interface

SCAPY NOT FOUND:
   Error: "No module named 'scapy'"
   Solution: Install Scapy
   $ sudo pip3 install scapy

INTERFACE NOT FOUND:
   Error: "Interface eth0 not found"
   Solution: List available interfaces
   $ sudo python3 arp_sniffer_detector.py -l


ETHICAL AND LEGAL CONSIDERATIONS:
─────────────────────────────────────────────────────────────────────────────

⚠️ IMPORTANT:

1. AUTHORIZATION: Only use this tool on networks you own or have explicit
   written permission to monitor. Unauthorized network monitoring may be illegal.

2. PRIVACY: Be aware that packet sniffing may capture sensitive data.
   Follow your organization's privacy policy and regulations.

3. COMPLIANCE: Ensure your use complies with:
   - Local and international laws
   - Network usage policies
   - Data protection regulations (GDPR, CCPA, etc.)

4. RESPONSIBLE DISCLOSURE: If you detect actual attacks, report them to:
   - Your network administrator
   - Appropriate security response team
   - Legal authorities if necessary

This tool is designed for defensive purposes and educational use only.


PROJECT STRUCTURE:
─────────────────────────────────────────────────────────────────────────────

arp-sniffer-detector/
├── arp_sniffer_detector.py  ← Main sniffer application
├── dashboard.html            ← Web-based monitoring dashboard
├── requirements.txt          ← Python dependencies
├── INSTALL.py               ← This file
├── arp_detector.log         ← Output log file (generated)
└── README.md                ← Project documentation


WEB DASHBOARD:
─────────────────────────────────────────────────────────────────────────────

A modern web dashboard (dashboard.html) is included for monitoring:
- Real-time network statistics
- Live alert display
- Protocol breakdown
- ARP cache monitoring

Open in browser: file://dashboard.html

Note: The dashboard is a static interface. For live integration, connect it
to the Python backend using Flask or WebSockets.


ADVANCED CONFIGURATION:
─────────────────────────────────────────────────────────────────────────────

Modify detection sensitivity in arp_sniffer_detector.py:

ARP Cache max_age (line ~40):
    arp_cache = ARPCache(max_age=3600)  # Default: 1 hour
    
Change to detect older MAC changes:
    arp_cache = ARPCache(max_age=1800)  # 30 minutes

Gratuitous ARP threshold (line ~80):
    if self.gratuitous_arps[src_ip] > 5:  # Default: 5 occurrences
    
Lower for stricter detection:
    if self.gratuitous_arps[src_ip] > 3:  # 3 occurrences


PERFORMANCE TIPS:
─────────────────────────────────────────────────────────────────────────────

1. Use BPF filters to reduce load:
   - Only capture ARP packets
   - Ignore broadcast traffic

2. Run on dedicated monitoring interface

3. Archive logs periodically to prevent disk space issues

4. Use -c option to limit packet count for testing


SUPPORT & DOCUMENTATION:
─────────────────────────────────────────────────────────────────────────────

For more information:
- Scapy Documentation: https://scapy.readthedocs.io/
- ARP Protocol: https://en.wikipedia.org/wiki/Address_Resolution_Protocol
- Network Security: OWASP, SANS, EC-Council resources


═══════════════════════════════════════════════════════════════════════════════
                           Happy Monitoring! 🛡️
═══════════════════════════════════════════════════════════════════════════════
"""

def main():
    print(INSTALL_INSTRUCTIONS)
    
    # Attempt auto-installation
    try:
        response = input("\nWould you like to install Scapy now? (y/n): ").strip().lower()
        if response == 'y':
            print("\n[*] Installing Scapy...")
            subprocess.check_call([sys.executable, '-m', 'pip', 'install', 'scapy'])
            print("[✓] Scapy installed successfully!")
    except Exception as e:
        print(f"[!] Installation failed: {e}")
        print("[*] Please install manually: sudo pip3 install scapy")

if __name__ == '__main__':
    main()
