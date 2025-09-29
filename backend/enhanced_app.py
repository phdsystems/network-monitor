from flask import Flask, jsonify, render_template, request
from flask_cors import CORS
from flask_socketio import SocketIO, emit
import psutil
import threading
import time
from datetime import datetime
from collections import defaultdict, deque

# Try to import the C++ module, fallback to pyshark if not available
try:
    import wireshark_core
    USE_CPP_CORE = True
    print("Using Wireshark C++ core for advanced features!")
except ImportError:
    USE_CPP_CORE = False
    print("C++ core not available, using basic Python implementation")
    import pyshark

app = Flask(__name__, template_folder='../templates', static_folder='../static')
CORS(app)
socketio = SocketIO(app, cors_allowed_origins="*")

class EnhancedNetworkMonitor:
    def __init__(self):
        self.traffic_data = defaultdict(lambda: {'sent': 0, 'received': 0, 'connections': 0})
        self.recent_activities = deque(maxlen=100)
        self.alerts = deque(maxlen=50)
        self.monitoring = False
        
        # Initialize C++ analyzer if available
        if USE_CPP_CORE:
            self.analyzer = wireshark_core.PacketAnalyzer()
            self.analyzer.initialize()
            self.protocol_hierarchy = {}
            self.conversations = []
            self.tcp_streams = {}
        else:
            self.capture = None
    
    def analyze_with_cpp(self, interface='any', capture_filter=''):
        """Use C++ Wireshark core for advanced analysis"""
        self.monitoring = True
        
        if not self.analyzer.start_capture(interface, capture_filter):
            self.alerts.append({
                'time': datetime.now().strftime('%H:%M:%S'),
                'type': 'error',
                'message': 'Failed to start capture on interface'
            })
            return
        
        # Capture packets in a loop
        import pcap
        pc = pcap.pcap(interface)
        
        while self.monitoring:
            try:
                for timestamp, packet in pc:
                    if not self.monitoring:
                        break
                    
                    # Analyze packet with C++ core
                    packet_info = self.analyzer.analyze_packet(packet, timestamp)
                    
                    # Process packet info
                    self.process_cpp_packet(packet_info)
                    
                    # Emit updates periodically
                    if len(self.recent_activities) % 10 == 0:
                        self.emit_advanced_stats()
                        
            except Exception as e:
                print(f"Capture error: {e}")
                break
        
        self.analyzer.stop_capture()
    
    def process_cpp_packet(self, packet_info):
        """Process packet analyzed by C++ core"""
        # Update traffic data
        category = self.categorize_protocol(packet_info.protocol)
        self.traffic_data[category]['received'] += packet_info.length
        self.traffic_data[category]['connections'] += 1
        
        # Create user-friendly description
        description = self.get_advanced_description(packet_info)
        
        # Add to recent activities
        activity = {
            'time': datetime.strftime(datetime.fromtimestamp(packet_info.timestamp), '%H:%M:%S'),
            'category': category,
            'description': description,
            'size': self.format_bytes(packet_info.length),
            'packet_number': packet_info.number,
            'protocols': ', '.join(packet_info.protocols_in_frame),
            'expert_info': packet_info.expert_info
        }
        
        self.recent_activities.append(activity)
        
        # Check for alerts based on expert info
        if packet_info.expert_info:
            self.alerts.append({
                'time': activity['time'],
                'type': 'warning',
                'message': f"Packet #{packet_info.number}: {packet_info.expert_info}"
            })
        
        # Update stream tracking
        tcp_stream = packet_info.layers.get('tcp.stream')
        if tcp_stream:
            if tcp_stream not in self.tcp_streams:
                self.tcp_streams[tcp_stream] = []
            self.tcp_streams[tcp_stream].append(packet_info.number)
    
    def get_advanced_description(self, packet_info):
        """Generate advanced description using Wireshark data"""
        description_parts = []
        
        # Basic flow
        if packet_info.source and packet_info.destination:
            description_parts.append(f"{packet_info.source} → {packet_info.destination}")
        
        # Protocol stack
        if packet_info.protocols_in_frame:
            proto_stack = ' / '.join(packet_info.protocols_in_frame[:3])
            description_parts.append(f"[{proto_stack}]")
        
        # Application layer info
        if 'http.request.method' in packet_info.layers:
            method = packet_info.layers['http.request.method']
            uri = packet_info.layers.get('http.request.uri', '')
            description_parts.append(f"HTTP {method} {uri}")
        elif 'dns.qry.name' in packet_info.layers:
            domain = packet_info.layers['dns.qry.name']
            description_parts.append(f"DNS Query: {domain}")
        elif 'tls.handshake.type' in packet_info.layers:
            description_parts.append("TLS Handshake")
        
        return ' '.join(description_parts) if description_parts else packet_info.info
    
    def emit_advanced_stats(self):
        """Emit advanced statistics from C++ analyzer"""
        stats = {
            'traffic': dict(self.traffic_data),
            'activities': list(self.recent_activities)[-20:],
            'alerts': list(self.alerts)[-10:],
            'advanced': {}
        }
        
        if USE_CPP_CORE:
            # Get advanced stats from C++ core
            stats['advanced'] = {
                'protocol_hierarchy': self.analyzer.get_protocol_hierarchy(),
                'endpoint_stats': self.analyzer.get_endpoint_statistics(),
                'conversations': self.analyzer.get_conversations()[:10],
                'io_graph': self.analyzer.get_io_graph(),
                'total_packets': len(self.analyzer.get_recent_packets(1))
            }
        
        socketio.emit('advanced_update', stats)
    
    def follow_stream(self, stream_type, stream_index):
        """Follow a network stream using C++ core"""
        if not USE_CPP_CORE:
            return "Advanced features require C++ core"
        
        if stream_type == 'tcp':
            return self.analyzer.follow_tcp_stream(stream_index)
        elif stream_type == 'http':
            return self.analyzer.follow_http_stream(stream_index)
        else:
            return "Unsupported stream type"
    
    def categorize_protocol(self, protocol):
        """Categorize protocol into user-friendly groups"""
        protocol = protocol.upper()
        
        categories = {
            'Web Browsing': ['HTTP', 'HTTPS', 'DNS', 'TLS'],
            'Video Streaming': ['QUIC', 'RTMP', 'RTSP', 'RTP'],
            'File Transfer': ['FTP', 'SFTP', 'SMB', 'NFS'],
            'Email': ['SMTP', 'IMAP', 'POP3', 'POP'],
            'Messaging': ['XMPP', 'IRC', 'MQTT'],
            'Remote Access': ['SSH', 'TELNET', 'RDP'],
            'VPN': ['IPSEC', 'OPENVPN', 'WIREGUARD'],
            'Database': ['MYSQL', 'POSTGRESQL', 'MONGODB'],
            'Gaming': ['STEAM', 'XBOX'],
            'System': ['ARP', 'ICMP', 'DHCP', 'IGMP']
        }
        
        for category, protocols in categories.items():
            if protocol in protocols:
                return category
        
        if 'TCP' in protocol or 'UDP' in protocol:
            return 'General Network'
        
        return 'Other'
    
    def format_bytes(self, bytes):
        """Format bytes to human readable format"""
        for unit in ['B', 'KB', 'MB', 'GB']:
            if bytes < 1024.0:
                return f"{bytes:.1f} {unit}"
            bytes /= 1024.0
        return f"{bytes:.1f} TB"
    
    def start_monitoring(self, interface='any', use_cpp=None):
        """Start network monitoring"""
        if use_cpp is None:
            use_cpp = USE_CPP_CORE
        
        self.monitoring = True
        
        if use_cpp and USE_CPP_CORE:
            # Use C++ core for advanced analysis
            thread = threading.Thread(target=self.analyze_with_cpp, args=(interface,))
            thread.daemon = True
            thread.start()
        else:
            # Fallback to basic Python implementation
            thread = threading.Thread(target=self.basic_capture, args=(interface,))
            thread.daemon = True
            thread.start()
    
    def basic_capture(self, interface):
        """Basic capture using pyshark (fallback)"""
        try:
            self.capture = pyshark.LiveCapture(interface=interface)
            for packet in self.capture.sniff_continuously():
                if not self.monitoring:
                    break
                # Basic packet processing (simplified)
                self.process_basic_packet(packet)
        except Exception as e:
            print(f"Basic capture error: {e}")
    
    def process_basic_packet(self, packet):
        """Process packet with basic pyshark (fallback)"""
        # Simplified processing for fallback mode
        pass
    
    def stop_monitoring(self):
        """Stop monitoring"""
        self.monitoring = False
        if USE_CPP_CORE:
            self.analyzer.stop_capture()
        elif hasattr(self, 'capture') and self.capture:
            self.capture.close()

# Initialize monitor
monitor = EnhancedNetworkMonitor()

@app.route('/')
def index():
    return render_template('enhanced_index.html')

@app.route('/api/status')
def get_status():
    """Get monitoring status"""
    return jsonify({
        'monitoring': monitor.monitoring,
        'cpp_core_available': USE_CPP_CORE,
        'traffic': dict(monitor.traffic_data),
        'activities': list(monitor.recent_activities)[-20:],
        'alerts': list(monitor.alerts)[-10:],
        'interfaces': [iface for iface in psutil.net_if_addrs().keys()],
        'features': {
            'stream_following': USE_CPP_CORE,
            'protocol_hierarchy': USE_CPP_CORE,
            'expert_analysis': USE_CPP_CORE,
            'io_graphs': USE_CPP_CORE,
            'conversations': USE_CPP_CORE
        }
    })

@app.route('/api/follow-stream/<stream_type>/<int:stream_index>')
def follow_stream(stream_type, stream_index):
    """Follow a network stream"""
    result = monitor.follow_stream(stream_type, stream_index)
    return jsonify({'stream_data': result})

@app.route('/api/protocol-hierarchy')
def get_protocol_hierarchy():
    """Get protocol hierarchy statistics"""
    if USE_CPP_CORE:
        hierarchy = monitor.analyzer.get_protocol_hierarchy()
        return jsonify(hierarchy)
    return jsonify({'error': 'Feature requires C++ core'})

@app.route('/api/conversations')
def get_conversations():
    """Get network conversations"""
    if USE_CPP_CORE:
        conversations = monitor.analyzer.get_conversations()
        return jsonify({'conversations': conversations})
    return jsonify({'error': 'Feature requires C++ core'})

@app.route('/api/expert-info/<int:packet_number>')
def get_expert_info(packet_number):
    """Get expert analysis for a packet"""
    if USE_CPP_CORE:
        info = monitor.analyzer.get_expert_info(packet_number)
        return jsonify({'expert_info': info})
    return jsonify({'error': 'Feature requires C++ core'})

@app.route('/api/apply-filter', methods=['POST'])
def apply_filter():
    """Apply display or capture filter"""
    data = request.json
    filter_type = data.get('type', 'display')
    filter_string = data.get('filter', '')
    
    if USE_CPP_CORE:
        if filter_type == 'display':
            success = monitor.analyzer.apply_display_filter(filter_string)
        else:
            success = monitor.analyzer.apply_capture_filter(filter_string)
        return jsonify({'success': success})
    
    return jsonify({'error': 'Feature requires C++ core'})

@socketio.on('start_monitoring')
def handle_start_monitoring(data):
    """Start monitoring"""
    interface = data.get('interface', 'any')
    use_cpp = data.get('use_cpp', True)
    monitor.start_monitoring(interface, use_cpp)
    emit('status', {'monitoring': True, 'cpp_core': USE_CPP_CORE and use_cpp})

@socketio.on('stop_monitoring')
def handle_stop_monitoring():
    """Stop monitoring"""
    monitor.stop_monitoring()
    emit('status', {'monitoring': False})

@socketio.on('get_stream_list')
def handle_get_stream_list():
    """Get list of available streams"""
    if USE_CPP_CORE:
        streams = list(monitor.tcp_streams.keys())
        emit('stream_list', {'streams': streams})
    else:
        emit('stream_list', {'error': 'Feature requires C++ core'})

if __name__ == '__main__':
    print(f"Enhanced Network Monitor starting...")
    print(f"C++ Core Available: {USE_CPP_CORE}")
    if USE_CPP_CORE:
        print(f"Supported protocols: {wireshark_core.supported_protocols()}")
    socketio.run(app, debug=True, host='0.0.0.0', port=5000)