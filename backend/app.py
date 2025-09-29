from flask import Flask, jsonify, render_template
from flask_cors import CORS
from flask_socketio import SocketIO, emit
import pyshark
import psutil
import threading
import time
from datetime import datetime
from collections import defaultdict, deque
import socket

app = Flask(__name__, template_folder='../templates', static_folder='../static')
CORS(app)
socketio = SocketIO(app, cors_allowed_origins="*")

class NetworkMonitor:
    def __init__(self):
        self.traffic_data = defaultdict(lambda: {'sent': 0, 'received': 0, 'connections': 0})
        self.recent_activities = deque(maxlen=50)
        self.alerts = deque(maxlen=20)
        self.monitoring = False
        self.capture = None
        
    def categorize_traffic(self, packet):
        """Categorize traffic into user-friendly categories"""
        categories = {
            'Web Browsing': ['HTTP', 'HTTPS', 'DNS'],
            'Video Streaming': ['QUIC', 'RTMP', 'RTSP'],
            'File Transfer': ['FTP', 'SFTP', 'SMB'],
            'Email': ['SMTP', 'IMAP', 'POP3'],
            'Gaming': ['UDP'],
            'System': ['ARP', 'ICMP', 'DHCP']
        }
        
        highest_layer = packet.highest_layer
        for category, protocols in categories.items():
            if highest_layer in protocols:
                return category
                
        if hasattr(packet, 'tcp'):
            port = int(packet.tcp.dstport) if hasattr(packet.tcp, 'dstport') else 0
            if port == 443 or port == 80:
                return 'Web Browsing'
            elif port == 22:
                return 'Remote Access'
            elif port in [3389, 5900]:
                return 'Remote Desktop'
                
        return 'Other'
    
    def get_friendly_description(self, packet):
        """Convert technical packet info to user-friendly description"""
        try:
            category = self.categorize_traffic(packet)
            
            if hasattr(packet, 'ip'):
                src = packet.ip.src
                dst = packet.ip.dst
                
                src_name = self.get_friendly_host(src)
                dst_name = self.get_friendly_host(dst)
                
                if category == 'Web Browsing':
                    if hasattr(packet, 'http'):
                        if hasattr(packet.http, 'host'):
                            return f"Visiting website: {packet.http.host}"
                    return f"Loading web content from {dst_name}"
                elif category == 'Video Streaming':
                    return f"Streaming video from {dst_name}"
                elif category == 'Email':
                    return f"Checking email"
                elif category == 'File Transfer':
                    return f"Transferring files with {dst_name}"
                else:
                    return f"{category} activity with {dst_name}"
            
            return f"{category} network activity"
        except:
            return "Network activity"
    
    def get_friendly_host(self, ip):
        """Convert IP to friendly hostname when possible"""
        known_services = {
            '8.8.8.8': 'Google DNS',
            '1.1.1.1': 'Cloudflare',
            '208.67.222.222': 'OpenDNS',
        }
        
        if ip in known_services:
            return known_services[ip]
            
        if ip.startswith('192.168.') or ip.startswith('10.') or ip.startswith('172.'):
            return 'Local Network'
            
        try:
            host = socket.gethostbyaddr(ip)[0]
            if 'google' in host.lower():
                return 'Google'
            elif 'facebook' in host.lower() or 'fbcdn' in host.lower():
                return 'Facebook'
            elif 'netflix' in host.lower():
                return 'Netflix'
            elif 'youtube' in host.lower() or 'ytimg' in host.lower():
                return 'YouTube'
            elif 'amazon' in host.lower() or 'aws' in host.lower():
                return 'Amazon'
            elif 'microsoft' in host.lower() or 'msft' in host.lower():
                return 'Microsoft'
            return host.split('.')[0].title()
        except:
            return ip
    
    def analyze_packet(self, packet):
        """Analyze packet and update statistics"""
        try:
            category = self.categorize_traffic(packet)
            description = self.get_friendly_description(packet)
            
            packet_size = int(packet.length) if hasattr(packet, 'length') else 0
            
            if hasattr(packet, 'ip'):
                src = packet.ip.src
                dst = packet.ip.dst
                
                if src.startswith('192.168.') or src.startswith('10.'):
                    self.traffic_data[category]['sent'] += packet_size
                else:
                    self.traffic_data[category]['received'] += packet_size
                    
                self.traffic_data[category]['connections'] += 1
            
            activity = {
                'time': datetime.now().strftime('%H:%M:%S'),
                'category': category,
                'description': description,
                'size': self.format_bytes(packet_size)
            }
            
            self.recent_activities.append(activity)
            
            if packet_size > 10000000:
                self.alerts.append({
                    'time': datetime.now().strftime('%H:%M:%S'),
                    'type': 'warning',
                    'message': f'Large data transfer detected: {self.format_bytes(packet_size)}'
                })
                
            socketio.emit('update', {
                'traffic': dict(self.traffic_data),
                'activities': list(self.recent_activities)[-10:],
                'alerts': list(self.alerts)[-5:]
            })
            
        except Exception as e:
            print(f"Error analyzing packet: {e}")
    
    def format_bytes(self, bytes):
        """Format bytes to human readable format"""
        for unit in ['B', 'KB', 'MB', 'GB']:
            if bytes < 1024.0:
                return f"{bytes:.1f} {unit}"
            bytes /= 1024.0
        return f"{bytes:.1f} TB"
    
    def start_capture(self, interface='any'):
        """Start packet capture"""
        try:
            self.monitoring = True
            self.capture = pyshark.LiveCapture(interface=interface)
            
            for packet in self.capture.sniff_continuously():
                if not self.monitoring:
                    break
                self.analyze_packet(packet)
                
        except Exception as e:
            print(f"Capture error: {e}")
            self.alerts.append({
                'time': datetime.now().strftime('%H:%M:%S'),
                'type': 'error',
                'message': f'Monitoring error: {str(e)}'
            })
    
    def stop_capture(self):
        """Stop packet capture"""
        self.monitoring = False
        if self.capture:
            self.capture.close()

monitor = NetworkMonitor()

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/api/status')
def get_status():
    """Get current monitoring status"""
    return jsonify({
        'monitoring': monitor.monitoring,
        'traffic': dict(monitor.traffic_data),
        'activities': list(monitor.recent_activities)[-10:],
        'alerts': list(monitor.alerts)[-5:],
        'interfaces': [iface for iface in psutil.net_if_addrs().keys()]
    })

@app.route('/api/network-stats')
def get_network_stats():
    """Get network statistics"""
    stats = psutil.net_io_counters()
    return jsonify({
        'total_sent': monitor.format_bytes(stats.bytes_sent),
        'total_received': monitor.format_bytes(stats.bytes_recv),
        'packets_sent': stats.packets_sent,
        'packets_received': stats.packets_recv
    })

@socketio.on('start_monitoring')
def handle_start_monitoring(data):
    """Start monitoring network traffic"""
    if not monitor.monitoring:
        interface = data.get('interface', 'any')
        thread = threading.Thread(target=monitor.start_capture, args=(interface,))
        thread.daemon = True
        thread.start()
        emit('status', {'monitoring': True})

@socketio.on('stop_monitoring')
def handle_stop_monitoring():
    """Stop monitoring network traffic"""
    monitor.stop_capture()
    emit('status', {'monitoring': False})

@socketio.on('clear_data')
def handle_clear_data():
    """Clear all collected data"""
    monitor.traffic_data.clear()
    monitor.recent_activities.clear()
    monitor.alerts.clear()
    emit('data_cleared', {})

if __name__ == '__main__':
    socketio.run(app, debug=True, host='0.0.0.0', port=5000)