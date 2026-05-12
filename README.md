# NetPulse
Real-time ARP spoofing detector and network traffic analyzer with a live web dashboard

A sophisticated Python tool for detecting ARP spoofing attacks in real-time using the Scapy library. Designed for network administrators, security professionals, and educational purposes.

## 🎯 Overview

**ARP Spoofing** (Address Resolution Protocol Spoofing) is a common network attack where attackers send forged ARP messages to link their MAC address to a legitimate IP address. This tool detects such attacks by:

- Monitoring ARP packets in real-time
- Detecting MAC address changes for known IPs
- Identifying suspicious ARP patterns
- Logging all network activity
- Providing comprehensive statistics

## ✨ Features

### 🔍 Core Detection Capabilities

1. **ARP Spoofing Detection**
   - Detects when an IP claims multiple MAC addresses
   - Identifies unexpected MAC address changes
   - Maintains ARP cache with time-based expiration

2. **Anomaly Detection**
   - **ARP Flood Detection**: Identifies excessive ARP requests from single source
   - **Gratuitous ARP Monitoring**: Detects abnormal gratuitous ARP patterns
   - **Suspicious MAC Detection**: Flags MACs with invalid patterns

3. **IP Spoofing Detection**
   - Detects invalid/reserved IP addresses
   - Identifies broadcast/multicast abuse

4. **Protocol Analysis**
   - Packet counting by type (ARP, IP, TCP, UDP, ICMP)
   - Real-time statistics and protocol breakdown
   - Network traffic analysis

### 📊 Monitoring & Logging

- **Real-time Console Alerts**: Immediate notification of suspicious activity
- **File Logging**: Persistent storage in `arp_detector.log`
- **Detailed Statistics**: Comprehensive packet and threat statistics
- **Web Dashboard**: Modern HTML5 interface for monitoring

## 📋 Requirements

- **Python**: 3.7+
- **Scapy**: 2.5.0+
- **OS**: Linux or macOS (Unix-like systems)
- **Privileges**: Root/Administrator access (required for packet capture)

## 🚀 Installation

### Quick Install

```bash
# Install Scapy
sudo pip3 install scapy

# Clone the project
git clone <repository-url>
cd arp-sniffer-detector

# Verify installation
python3 -c "import scapy; print(f'Scapy {scapy.__version__} installed')"
```

### Platform-Specific Installation

**Ubuntu/Debian:**
```bash
sudo apt-get update
sudo apt-get install python3-scapy
```

**macOS:**
```bash
brew install scapy
```

**Fedora/RHEL:**
```bash
sudo dnf install python3-scapy
```

## 💻 Usage

### Basic Usage

```bash
# List available network interfaces
sudo python3 arp_sniffer_detector.py -l

# Start monitoring on specific interface
sudo python3 arp_sniffer_detector.py -i eth0

# Capture specific number of packets
sudo python3 arp_sniffer_detector.py -i eth0 -c 5000
```

### Real-World Examples

**Example 1: Monitor Home Network**
```bash
# Check your WiFi interface
ifconfig
# Output: wlan0: flags=...

# Start monitoring
sudo python3 arp_sniffer_detector.py -i wlan0
```

**Example 2: Capture and Analyze**
```bash
# Capture 10,000 packets for analysis
sudo python3 arp_sniffer_detector.py -i eth0 -c 10000

# View the detailed log
tail -f arp_detector.log
```

**Example 3: Background Monitoring**
```bash
# Run in background
sudo python3 arp_sniffer_detector.py -i eth0 > monitor.log 2>&1 &

# Check status
ps aux | grep arp_sniffer

# Stop monitoring
kill <pid>
```

## 🔔 Alert Examples

### ARP Spoofing Detection Alert
```
⚠️ SPOOFING ALERT: IP 192.168.1.50 changed MAC from aa:bb:cc:dd:ee:01 to aa:bb:cc:dd:ee:02
Timestamp: 2024-01-15T14:32:45.123456
```

**What it means:** The same IP address is claiming different MAC addresses, indicating possible ARP spoofing.

### ARP Flood Alert
```
⚠️ ARP FLOOD: 192.168.1.100 sent 8 requests in 0.15s
Timestamp: 2024-01-15T14:32:22.654321
```

**What it means:** A host sent excessive ARP requests, possibly scanning the network or conducting DoS.

### Gratuitous ARP Alert
```
⚠️ SUSPICIOUS: Excessive gratuitous ARP from 192.168.1.75 (aa:bb:cc:dd:ee:03)
Timestamp: 2024-01-15T14:31:08.987654
```

**What it means:** A host is sending too many gratuitous ARP packets, used in network takeover attacks.

## 📊 Output Statistics

```
======================================================================
NETWORK STATISTICS
======================================================================
Total Packets:        2,547
ARP Packets:          342
IP Packets:           2,105
  ├─ TCP:             1,368 (65%)
  ├─ UDP:             463   (22%)
  └─ ICMP:            168   (8%)
Suspicious Packets:   3
======================================================================
```

## 🛡️ Understanding ARP Spoofing

### What is ARP Spoofing?

ARP (Address Resolution Protocol) normally maps IP addresses to MAC addresses. ARP Spoofing occurs when an attacker sends forged ARP packets to associate their MAC address with a legitimate IP.

### Attack Example

```
Normal:    IP 192.168.1.1 → MAC aa:bb:cc:dd:ee:01 (Router)
Spoofed:   IP 192.168.1.1 → MAC aa:bb:cc:dd:ee:99 (Attacker)
```

### Attack Consequences

- **Man-in-the-Middle (MITM)**: Intercept and modify traffic
- **Denial of Service (DoS)**: Render devices unreachable
- **Session Hijacking**: Take over user sessions
- **Data Theft**: Access sensitive information

### How This Tool Detects It

1. **Maintains ARP Cache**: Tracks IP-to-MAC mappings
2. **Detects Changes**: Alerts when MAC changes for known IP
3. **Anomaly Analysis**: Identifies suspicious patterns
4. **Real-time Monitoring**: Immediate notification

## 📁 Project Structure

```
arp-sniffer-detector/
├── arp_sniffer_detector.py    Main application with packet capture logic
├── dashboard.html              Web-based monitoring interface
├── INSTALL.py                  Installation script
├── README.md                   This file
├── requirements.txt            Python dependencies
└── arp_detector.log           Generated log file (created at runtime)
```

## 🔧 Configuration

### Adjust Detection Sensitivity

Edit `arp_sniffer_detector.py` to customize detection:

**ARP Cache Timeout (Line ~40):**
```python
# Default: 3600 seconds (1 hour)
arp_cache = ARPCache(max_age=3600)

# For stricter detection (30 minutes):
arp_cache = ARPCache(max_age=1800)
```

**Gratuitous ARP Threshold (Line ~80):**
```python
# Default: Alert after 5 occurrences
if self.gratuitous_arps[src_ip] > 5:

# For stricter detection (alert after 3):
if self.gratuitous_arps[src_ip] > 3:
```

**ARP Flood Detection (Line ~85):**
```python
# Default: Alert if >5 requests in 1 second
if len(self.arp_requests[src_ip]) > 5:

# For stricter detection:
if len(self.arp_requests[src_ip]) > 3:
```

## 🖥️ Web Dashboard

A modern web dashboard is included (`dashboard.html`) featuring:

- **Real-time Statistics**: Live packet counts and protocol breakdown
- **Alert Display**: Visual representation of detected threats
- **Network Monitoring**: Interface and status information
- **Data Export**: Export monitoring data for analysis

To use:
```bash
# Open in web browser
open dashboard.html

# Or from command line
firefox dashboard.html
```

## 🔐 Security & Privacy Considerations

### ⚠️ Legal Requirements

- **Obtain Permission**: Only monitor networks you own or have explicit permission
- **Respect Privacy**: Be aware of data protection laws (GDPR, CCPA, etc.)
- **Comply with Policies**: Follow organizational network policies
- **Document Authority**: Keep records of authorization

### 📋 Best Practices

1. **Use on Your Network**: Monitor only networks under your control
2. **Secure Logs**: Protect log files containing network data
3. **Regular Review**: Monitor logs regularly for suspicious activity
4. **Archive Safely**: Securely store historical data
5. **Responsible Disclosure**: Report actual attacks to appropriate authorities

## 🐛 Troubleshooting

### Permission Denied

```bash
# Error: This tool requires root/administrator privileges
# Solution: Use sudo
```

### No Packets Captured

```bash
# Verify interface name
sudo python3 arp_sniffer_detector.py -l

# Check interface is connected
ip addr show

# Try different interface
```

### Scapy Not Found

```bash
# Error: No module named 'scapy'
# Solution:
sudo pip3 install scapy

# Or on Debian/Ubuntu:
sudo apt-get install python3-scapy
```

### High CPU Usage

```bash
# Use BPF filter to reduce load
# Edit arp_sniffer_detector.py and modify sniff() call:
filter="arp"  # Monitor only ARP packets
```

## 📚 Learning Resources

### Recommended Reading

1. **ARP Protocol**: [RFC 826](https://tools.ietf.org/html/rfc826)
2. **Scapy Documentation**: https://scapy.readthedocs.io/
3. **Network Security**: OWASP Top 10, SANS Institute
4. **ARP Spoofing**: [Wikipedia](https://en.wikipedia.org/wiki/ARP_spoofing)

### Hands-On Learning

1. Set up a virtual network (VirtualBox, VMware)
2. Test detection capabilities
3. Review generated log files
4. Understand packet structures
5. Practice network forensics

## 🤝 Contributing

Contributions welcome! Areas for enhancement:

- GUI interface improvement
- Real-time web dashboard integration
- Additional detection algorithms
- Performance optimization
- Cross-platform support

## 📝 License

This project is provided for educational and authorized defensive use only.

## ⚖️ Disclaimer

This tool is designed for:
- ✅ Educational purposes
- ✅ Authorized network monitoring
- ✅ Defensive security research
- ✅ Network administration

This tool is NOT designed for:
- ❌ Unauthorized network access
- ❌ Malicious attacks
- ❌ Privacy violation
- ❌ Illegal activities

**Users are solely responsible for their use of this tool. Unauthorized access to computer networks is illegal.**

## 🎓 Educational Context

This tool teaches important cybersecurity concepts:

1. **ARP Protocol**: How devices discover each other on networks
2. **Network Security**: Detecting and preventing common attacks
3. **Packet Analysis**: Understanding network traffic
4. **Defensive Techniques**: Protecting networks from threats
5. **Incident Response**: Identifying and responding to attacks

## 📞 Support

For issues or questions:

1. Check the Troubleshooting section above
2. Review Scapy documentation
3. Verify network interface names
4. Check file permissions
5. Ensure proper dependencies installed

## 🎯 Quick Start Checklist

- [ ] Python 3.7+ installed
- [ ] Scapy installed (`pip3 install scapy`)
- [ ] Root/sudo access available
- [ ] Network interface identified (`sudo python3 arp_sniffer_detector.py -l`)
- [ ] Tool executed with proper syntax
- [ ] Logs being generated (`tail -f arp_detector.log`)
- [ ] Alerts displayed in real-time

---

**Version**: 1.0.0  
**Last Updated**: January 2024  
**Status**: Production Ready

**Happy Monitoring! 🛡️**
