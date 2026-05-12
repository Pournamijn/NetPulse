# 🚀 Quick Start Guide - ARP Spoofing Detector

Get started in **5 minutes**!

## Step 1: Check Your Setup (30 seconds)

```bash
# Verify Python installed
python3 --version
# Output should be: Python 3.7+

# Check if you have sudo
sudo -l
```

## Step 2: Install Dependencies (1 minute)

```bash
# Install Scapy
sudo pip3 install scapy

# Verify installation
python3 -c "import scapy; print('✓ Scapy ready')"
```

## Step 3: Identify Your Network Interface (1 minute)

```bash
# List all interfaces
sudo python3 arp_sniffer_detector.py -l

# You should see something like:
# [*] Available network interfaces:
#     - eth0
#     - wlan0
#     - docker0
```

**Choose the interface connected to your network** (usually `eth0`, `en0`, or `wlan0`)

## Step 4: Start Monitoring (1 minute)

```bash
# Replace 'eth0' with your interface name
sudo python3 arp_sniffer_detector.py -i eth0

# You should see:
# [*] Starting packet capture on interface: eth0
# [*] Press Ctrl+C to stop...
# [*] Alerts will be displayed in real-time
```

## Step 5: Observe Results (1 minute)

The tool will show:
- Real-time packet statistics
- **ARP activity**: requests/replies
- **⚠️ ALERTS** for suspicious activity
- Final statistics when you stop (Ctrl+C)

---

## 📊 Understanding the Output

### Normal Output
```
[*] Processed 100 packets | ARP: 12 | IP: 88 | Alerts: 0
[*] Processed 200 packets | ARP: 24 | IP: 176 | Alerts: 0
```
✓ Everything is normal!

### Alert Output
```
⚠️ SPOOFING ALERT: IP 192.168.1.50 changed MAC from aa:bb:cc:dd:ee:01 to aa:bb:cc:dd:ee:02
```
⚠️ Potential ARP spoofing detected!

---

## 💡 Common Tasks

### Run for exactly 5 minutes
```bash
# Capture 10,000 packets (roughly 5 min at 30pps)
sudo python3 arp_sniffer_detector.py -i eth0 -c 10000
```

### Run in background
```bash
# Start monitoring
sudo python3 arp_sniffer_detector.py -i eth0 > detector.log 2>&1 &

# Get job ID
jobs

# Stop it later
sudo killall python3

# View results
tail -f detector.log
```

### Monitor specific interface
```bash
# WiFi
sudo python3 arp_sniffer_detector.py -i wlan0

# Ethernet
sudo python3 arp_sniffer_detector.py -i eth0

# macOS
sudo python3 arp_sniffer_detector.py -i en0
```

---

## ⚙️ What The Tool Does

### Captures
- ✓ All ARP packets (requests/replies)
- ✓ All IP packets (TCP, UDP, ICMP)
- ✓ Packet metadata (source, destination, timestamps)

### Detects
- ⚠️ **ARP Spoofing**: Same IP, different MAC
- ⚠️ **ARP Flooding**: Excessive requests from one IP
- ⚠️ **Gratuitous ARP**: Suspicious ARP broadcast patterns
- ⚠️ **Suspicious MACs**: Invalid MAC patterns
- ⚠️ **IP Spoofing**: Invalid source IP addresses

### Logs
- 📝 Console output (real-time)
- 📝 `arp_detector.log` file (permanent)
- 📊 Statistics (when stopped)

---

## 🆘 Quick Troubleshooting

| Problem | Solution |
|---------|----------|
| "Permission denied" | Use `sudo`: `sudo python3 arp_sniffer_detector.py -i eth0` |
| "No module 'scapy'" | Install it: `sudo pip3 install scapy` |
| "Interface not found" | List interfaces: `sudo python3 arp_sniffer_detector.py -l` |
| "No packets captured" | Check interface is online: `ifconfig eth0` |
| "Too much output" | Redirect to file: `sudo python3 ... > output.log 2>&1` |

---

## 📚 Next Steps

1. **Read the full README** for detailed documentation
2. **Check the logs** for detailed analysis: `cat arp_detector.log`
3. **Review alerts** and investigate suspicious activity
4. **Use the dashboard** (dashboard.html) for visual monitoring
5. **Configure sensitivity** in arp_sniffer_detector.py for your network

---

## ✅ Success Checklist

- [ ] Python 3.7+ installed
- [ ] Scapy installed and verified
- [ ] Network interface identified
- [ ] Tool runs without permission errors
- [ ] Packets are being captured (counter increasing)
- [ ] Logs are being written to arp_detector.log
- [ ] Understand the alert messages

---

## 🎯 What To Look For

### Normal Network Activity
- ARP requests/replies between devices
- Gradual increase in packet count
- Low number of alerts

### Suspicious Activity
- ⚠️ Same IP with multiple MACs → ARP Spoofing
- ⚠️ Rapid ARP bursts → ARP Flood/Network Scan
- ⚠️ Invalid source IPs → IP Spoofing
- ⚠️ Unusual MAC patterns → Possible Attack

### Action Items
1. **Identify the source IP** of alerts
2. **Check the MAC address** with your network admin
3. **Verify the device** is legitimate
4. **Document** suspicious activity
5. **Report** to your network administrator

---

## 💬 Examples

### Example 1: Home Network Monitoring
```bash
# Check WiFi interface
ifconfig
# Found: en0 (WiFi)

# Start monitoring
sudo python3 arp_sniffer_detector.py -i en0

# Wait a few minutes, observe normal activity
# Press Ctrl+C to stop
```

### Example 2: Office Network Audit
```bash
# Identify ethernet interface
ip addr show
# Found: eth0 is your network

# Run 1000 packet capture
sudo python3 arp_sniffer_detector.py -i eth0 -c 1000

# Analyze results and log
cat arp_detector.log
```

### Example 3: Test Spoofing Detection
```bash
# Start monitoring in terminal 1
sudo python3 arp_sniffer_detector.py -i eth0

# In another terminal, simulate activity
# (Don't do this in production!)
sudo arp-scan -l
sudo arping -c 5 192.168.1.1

# Tool will show normal vs spoofed patterns
```

---

## 📞 Need Help?

1. **Check INSTALL.py** - Detailed installation steps
2. **Read README.md** - Comprehensive documentation  
3. **View arp_detector.log** - Detailed logging output
4. **Scapy docs** - https://scapy.readthedocs.io/

---

## ⚠️ Remember

- ✅ Run **only on networks you own** or have permission to monitor
- ✅ Respect **privacy and organizational policies**
- ✅ **Document** your monitoring activities
- ✅ **Report findings** to appropriate authorities
- ✅ Use **responsibly and ethically**

---

**Ready? Run this now:**
```bash
sudo python3 arp_sniffer_detector.py -i eth0
```

**Happy Monitoring! 🛡️**
