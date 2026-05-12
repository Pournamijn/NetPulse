#!/usr/bin/env python3
"""
Flask API Backend for ARP Spoofing Detector Dashboard
Starts both sniffer and analyzer service
"""

from flask import Flask, jsonify, send_file
import subprocess
import os
import json
from datetime import datetime
import signal

app = Flask(__name__)

# Global variables
sniffer_process = None
analyzer_process = None
INTERFACE = "Wi-Fi"
LOG_FILE = 'arp_detector.log'
ANALYZER_OUTPUT = 'analyzer_results.json'

def parse_log_file():
    """Parse arp_detector.log and extract statistics"""
    if not os.path.exists(LOG_FILE):
        return {
            'total_packets': 0,
            'arp_packets': 0,
            'ip_packets': 0,
            'tcp_packets': 0,
            'udp_packets': 0,
            'icmp_packets': 0,
            'alerts': 0,
            'alert_list': []
        }

    try:
        with open(LOG_FILE, 'r') as f:
            content = f.read()
    except:
        return None

    lines = content.split('\n')

    arp_count = len([l for l in lines if 'ARP' in l and ('Request' in l or 'Reply' in l)])
    tcp_count = len([l for l in lines if 'TCP' in l])
    udp_count = len([l for l in lines if 'UDP' in l])
    icmp_count = len([l for l in lines if 'ICMP' in l])
    ip_count = tcp_count + udp_count + icmp_count
    alert_lines = [l.strip() for l in lines if 'ALERT' in l or 'SPOOFING' in l or 'SUSPICIOUS' in l]

    stats = {
        'total_packets': arp_count + ip_count,
        'arp_packets': arp_count,
        'ip_packets': ip_count,
        'tcp_packets': tcp_count,
        'udp_packets': udp_count,
        'icmp_packets': icmp_count,
        'alerts': len(alert_lines),
        'alert_list': alert_lines
    }

    return stats

def parse_analyzer_output():
    """Parse analyzer_results.json"""
    if not os.path.exists(ANALYZER_OUTPUT):
        return None

    try:
        with open(ANALYZER_OUTPUT, 'r') as f:
            return json.load(f)
    except:
        return None

def is_sniffer_running():
    global sniffer_process
    if sniffer_process is None:
        return False
    try:
        if sniffer_process.poll() is None:
            return True
        else:
            sniffer_process = None
            return False
    except:
        return False

def is_analyzer_running():
    global analyzer_process
    if analyzer_process is None:
        return False
    try:
        if analyzer_process.poll() is None:
            return True
        else:
            analyzer_process = None
            return False
    except:
        return False

@app.route('/')
def index():
    return send_file('dashboard.html')

@app.route('/api/start', methods=['POST', 'GET'])
def start_capture():
    global sniffer_process, analyzer_process

    if is_sniffer_running():
        return jsonify({'status': 'error', 'message': 'Sniffer already running!'}), 400

    for f in [LOG_FILE, ANALYZER_OUTPUT, 'analyzer_analysis_output.json']:
        if os.path.exists(f):
            try:
                os.remove(f)
            except:
                pass

    try:
        sniffer_process = subprocess.Popen(
            ['python', 'arp_sniffer_detector.py', '-i', INTERFACE],
            creationflags=subprocess.CREATE_NEW_CONSOLE if os.name == 'nt' else 0
        )

        analyzer_process = subprocess.Popen(
            ['python', 'analyzer_service.py'],
            creationflags=subprocess.CREATE_NEW_CONSOLE if os.name == 'nt' else 0
        )

        return jsonify({
            'status': 'success',
            'message': f'Sniffer & Analyzer started on interface: {INTERFACE}',
            'sniffer_pid': sniffer_process.pid,
            'analyzer_pid': analyzer_process.pid
        })

    except Exception as e:
        return jsonify({'status': 'error', 'message': str(e)}), 500

@app.route('/api/stop', methods=['POST', 'GET'])
def stop_capture():
    global sniffer_process, analyzer_process

    if not is_sniffer_running() and not is_analyzer_running():
        return jsonify({'status': 'error', 'message': 'No processes running'}), 400

    try:
        if is_sniffer_running():
            if os.name == 'nt':
                os.kill(sniffer_process.pid, signal.SIGTERM)
            else:
                sniffer_process.terminate()
            sniffer_process.wait(timeout=5)
            sniffer_process = None

        if is_analyzer_running():
            if os.name == 'nt':
                os.kill(analyzer_process.pid, signal.SIGTERM)
            else:
                analyzer_process.terminate()
            analyzer_process.wait(timeout=5)
            analyzer_process = None

        return jsonify({'status': 'success', 'message': 'Sniffer & Analyzer stopped'})

    except Exception as e:
        try:
            if sniffer_process:
                os.kill(sniffer_process.pid, signal.SIGKILL)
            if analyzer_process:
                os.kill(analyzer_process.pid, signal.SIGKILL)
        except:
            pass
        sniffer_process = None
        analyzer_process = None
        return jsonify({'status': 'success', 'message': 'Processes force stopped'})

@app.route('/api/stats', methods=['GET'])
def get_stats():
    stats = parse_log_file()
    if stats is None:
        return jsonify({'status': 'error', 'message': 'Could not read log file'}), 500
    return jsonify({
        'status': 'success',
        'timestamp': datetime.now().isoformat(),
        'running': is_sniffer_running(),
        'interface': INTERFACE,
        'data': stats
    })

# ── THIS IS THE MISSING ROUTE THE DASHBOARD NEEDS ──
@app.route('/api/analysis-output', methods=['GET'])
def get_analysis_output():
    """
    Reads analyzer_analysis_output.json written by analyzer_service.py
    and returns analysis lines + device_summary for the live packet feed.
    """
    analysis_file = 'analyzer_analysis_output.json'

    if not os.path.exists(analysis_file):
        return jsonify({
            'status': 'no_data',
            'analysis': [],
            'device_summary': {},
            'total_packets': 0
        }), 202

    try:
        with open(analysis_file, 'r') as f:
            data = json.load(f)

        return jsonify({
            'status': 'success',
            'timestamp': data.get('timestamp'),
            'total_packets': data.get('total_packets', 0),
            'analysis': data.get('analysis', []),
            'device_summary': data.get('device_summary', {})
        })

    except Exception as e:
        return jsonify({'status': 'error', 'message': str(e)}), 500

@app.route('/api/analysis', methods=['GET'])
def get_analysis():
    analysis = parse_analyzer_output()
    if analysis is None:
        return jsonify({'status': 'no_data', 'message': 'Analyzer not started or no results yet'}), 202
    return jsonify({
        'status': 'success',
        'timestamp': datetime.now().isoformat(),
        'analyzer_running': is_analyzer_running(),
        'data': analysis
    })

@app.route('/api/alerts', methods=['GET'])
def get_alerts():
    stats = parse_log_file()
    alerts = stats['alert_list'] if stats else []
    return jsonify({'status': 'success', 'count': len(alerts), 'alerts': alerts})

@app.route('/api/clear-alerts', methods=['POST', 'GET'])
def clear_alerts():
    try:
        if os.path.exists(LOG_FILE):
            with open(LOG_FILE, 'r') as f:
                lines = f.readlines()
            filtered = [l for l in lines if 'ALERT' not in l and 'SPOOFING' not in l and 'SUSPICIOUS' not in l]
            with open(LOG_FILE, 'w') as f:
                f.writelines(filtered)
        return jsonify({'status': 'success', 'message': 'Alerts cleared'})
    except Exception as e:
        return jsonify({'status': 'error', 'message': str(e)}), 500

@app.route('/api/export', methods=['GET'])
def export_data():
    try:
        stats = parse_log_file()
        analysis = parse_analyzer_output()
        export = {
            'timestamp': datetime.now().isoformat(),
            'interface': INTERFACE,
            'sniffer_statistics': stats,
            'advanced_analysis': analysis
        }
        filename = f'arp_report_{datetime.now().strftime("%Y%m%d_%H%M%S")}.json'
        with open(filename, 'w') as f:
            json.dump(export, f, indent=2)
        return send_file(filename, as_attachment=True)
    except Exception as e:
        return jsonify({'status': 'error', 'message': str(e)}), 500

@app.route('/api/sniffer-output', methods=['GET'])
def get_sniffer_output():
    sniffer_output_file = 'analyzer_sniffer_output.json'
    if not os.path.exists(sniffer_output_file):
        return jsonify({'status': 'no_data', 'lines': []}), 202
    try:
        with open(sniffer_output_file, 'r') as f:
            data = json.load(f)
        return jsonify({'status': 'success', 'lines': data.get('lines', []), 'total_packets': data.get('total_packets', 0)})
    except:
        return jsonify({'status': 'error', 'lines': []}), 500

@app.route('/api/packet-details', methods=['GET'])
def get_packet_details():
    analysis_output_file = 'analyzer_analysis_output.json'
    if not os.path.exists(analysis_output_file):
        return jsonify({'status': 'no_data', 'detailed_packets': []}), 202
    try:
        with open(analysis_output_file, 'r') as f:
            data = json.load(f)
        return jsonify({'status': 'success', 'detailed_packets': data.get('detailed_packets', [])})
    except:
        return jsonify({'status': 'error', 'detailed_packets': []}), 500

@app.route('/api/status', methods=['GET'])
def get_status():
    return jsonify({
        'sniffer_running': is_sniffer_running(),
        'analyzer_running': is_analyzer_running(),
        'interface': INTERFACE,
        'log_exists': os.path.exists(LOG_FILE),
        'analysis_exists': os.path.exists(ANALYZER_OUTPUT)
    })

if __name__ == '__main__':
    print("\n" + "="*70)
    print("ARP SPOOFING DETECTOR - DASHBOARD SERVER")
    print("="*70)
    print(f"\n[*] Interface: {INTERFACE}")
    print("[*] Will start both:")
    print("    ├─ arp_sniffer_detector.py (Packet capture)")
    print("    └─ analyzer_service.py (Advanced analysis)")
    print("[*] Open: http://localhost:5000")
    print("[*] Press Ctrl+C to stop\n")

    try:
        app.run(debug=False, host='localhost', port=5000, threaded=True)
    except KeyboardInterrupt:
        print("\n[*] Stopping...")
        if sniffer_process and is_sniffer_running():
            sniffer_process.terminate()
        if analyzer_process and is_analyzer_running():
            analyzer_process.terminate()
