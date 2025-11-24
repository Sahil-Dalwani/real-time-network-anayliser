from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw
from collections import defaultdict
import threading
import time
from datetime import datetime
import json

class NetworkAnalyzer:
    def __init__(self):
        self.packets = []
        self.stats = {
            'total_packets': 0,
            'tcp': 0,
            'udp': 0,
            'icmp': 0,
            'other': 0,
            'total_bytes': 0
        }
        self.connections = defaultdict(lambda: {
            'count': 0, 
            'bytes': 0, 
            'last_seen': None,
            'ports': set(),
            'flags': []
        })
        self.port_stats = defaultdict(int)
        self.running = False
        self.capture_thread = None
        self.packet_rate = []
        self.last_second = int(time.time())
        self.current_second_count = 0
        
        # Common ports for detection
        self.well_known_ports = {
            20: 'FTP-DATA', 21: 'FTP', 22: 'SSH', 23: 'TELNET',
            25: 'SMTP', 53: 'DNS', 80: 'HTTP', 110: 'POP3',
            143: 'IMAP', 443: 'HTTPS', 445: 'SMB', 3306: 'MySQL',
            3389: 'RDP', 5432: 'PostgreSQL', 6379: 'Redis',
            8080: 'HTTP-Alt', 27017: 'MongoDB'
        }
        
        # Suspicious patterns
        self.suspicious_patterns = []
        
    def detect_suspicious_activity(self, packet, src_ip, dst_ip, protocol):
        """Detect potentially suspicious network activity"""
        alerts = []
        
        # Port scanning detection (many different ports from same source)
        conn_key = f"{src_ip} -> {dst_ip}"
        if len(self.connections[conn_key]['ports']) > 20:
            alerts.append({
                'type': 'PORT_SCAN',
                'severity': 'HIGH',
                'message': f'Possible port scan from {src_ip}',
                'details': f'{len(self.connections[conn_key]["ports"])} ports accessed'
            })
        
        # High frequency connection attempts
        if self.connections[conn_key]['count'] > 1000:
            alerts.append({
                'type': 'HIGH_FREQUENCY',
                'severity': 'MEDIUM',
                'message': f'High frequency traffic: {src_ip} -> {dst_ip}',
                'details': f'{self.connections[conn_key]["count"]} packets'
            })
        
        # SYN flood detection (many SYN flags without completion)
        if packet.haslayer(TCP):
            flags = packet[TCP].flags
            if 'S' in str(flags) and 'A' not in str(flags):
                syn_count = sum(1 for f in self.connections[conn_key]['flags'] if 'SYN' in f)
                if syn_count > 50:
                    alerts.append({
                        'type': 'SYN_FLOOD',
                        'severity': 'HIGH',
                        'message': f'Possible SYN flood attack from {src_ip}',
                        'details': f'{syn_count} SYN packets'
                    })
        
        return alerts
        
    def packet_callback(self, packet):
        """Process each captured packet with deep inspection"""
        try:
            self.stats['total_packets'] += 1
            self.current_second_count += 1
            
            # Track packet rate per second
            current_time = int(time.time())
            if current_time > self.last_second:
                self.packet_rate.append({
                    'time': self.last_second,
                    'count': self.current_second_count
                })
                if len(self.packet_rate) > 60:
                    self.packet_rate.pop(0)
                self.current_second_count = 0
                self.last_second = current_time
            
            # Get packet size
            packet_size = len(packet)
            self.stats['total_bytes'] += packet_size
            
            # Initialize packet info
            src_port = dst_port = None
            flags = None
            payload_info = None
            
            # Analyze protocols and extract port information
            if packet.haslayer(TCP):
                self.stats['tcp'] += 1
                protocol = 'TCP'
                src_port = packet[TCP].sport
                dst_port = packet[TCP].dport
                flags = str(packet[TCP].flags)
                
                # Track TCP flags
                flag_names = []
                if 'S' in flags: flag_names.append('SYN')
                if 'A' in flags: flag_names.append('ACK')
                if 'F' in flags: flag_names.append('FIN')
                if 'R' in flags: flag_names.append('RST')
                if 'P' in flags: flag_names.append('PSH')
                
            elif packet.haslayer(UDP):
                self.stats['udp'] += 1
                protocol = 'UDP'
                src_port = packet[UDP].sport
                dst_port = packet[UDP].dport
                
            elif packet.haslayer(ICMP):
                self.stats['icmp'] += 1
                protocol = 'ICMP'
                
            else:
                self.stats['other'] += 1
                protocol = 'Other'
            
            # Track port usage
            if dst_port:
                self.port_stats[dst_port] += 1
            
            # Extract IP information
            if packet.haslayer(IP):
                src_ip = packet[IP].src
                dst_ip = packet[IP].dst
                ttl = packet[IP].ttl
                
                # Track connections with enhanced data
                conn_key = f"{src_ip} -> {dst_ip}"
                self.connections[conn_key]['count'] += 1
                self.connections[conn_key]['bytes'] += packet_size
                self.connections[conn_key]['last_seen'] = datetime.now().strftime('%H:%M:%S')
                self.connections[conn_key]['protocol'] = protocol
                
                if dst_port:
                    self.connections[conn_key]['ports'].add(dst_port)
                
                if flags:
                    flag_list = []
                    if 'S' in flags: flag_list.append('SYN')
                    if 'A' in flags: flag_list.append('ACK')
                    if 'F' in flags: flag_list.append('FIN')
                    if 'R' in flags: flag_list.append('RST')
                    self.connections[conn_key]['flags'].append(','.join(flag_list))
                    if len(self.connections[conn_key]['flags']) > 100:
                        self.connections[conn_key]['flags'].pop(0)
                
                # Detect suspicious activity
                alerts = self.detect_suspicious_activity(packet, src_ip, dst_ip, protocol)
                for alert in alerts:
                    if alert not in self.suspicious_patterns:
                        self.suspicious_patterns.append(alert)
                        if len(self.suspicious_patterns) > 50:
                            self.suspicious_patterns.pop(0)
                
                # Try to extract payload preview for HTTP/DNS
                if packet.haslayer(Raw):
                    payload = packet[Raw].load
                    try:
                        payload_preview = payload[:50].decode('utf-8', errors='ignore')
                        if payload_preview:
                            payload_info = payload_preview
                    except:
                        pass
                
                # Get service name for well-known ports
                service = None
                if dst_port in self.well_known_ports:
                    service = self.well_known_ports[dst_port]
                
                # Store detailed packet info
                packet_info = {
                    'time': datetime.now().strftime('%H:%M:%S.%f')[:-3],
                    'src': src_ip,
                    'dst': dst_ip,
                    'src_port': src_port,
                    'dst_port': dst_port,
                    'protocol': protocol,
                    'size': packet_size,
                    'ttl': ttl,
                    'flags': flags,
                    'service': service,
                    'payload': payload_info
                }
                
                self.packets.append(packet_info)
                if len(self.packets) > 200:
                    self.packets.pop(0)
                    
        except Exception as e:
            print(f"Error processing packet: {e}")
    
    def start_capture(self, interface=None):
        """Start packet capture in a separate thread"""
        if self.running:
            return False
        
        self.running = True
        
        def capture():
            try:
                print(f"Starting capture on interface: {interface or 'default'}")
                sniff(prn=self.packet_callback, 
                      store=False, 
                      iface=interface,
                      filter="ip",
                      stop_filter=lambda x: not self.running)
            except Exception as e:
                print(f"Capture error: {e}")
                self.running = False
        
        self.capture_thread = threading.Thread(target=capture, daemon=True)
        self.capture_thread.start()
        return True
    
    def stop_capture(self):
        """Stop packet capture"""
        self.running = False
        if self.capture_thread:
            self.capture_thread.join(timeout=2)
    
    def get_stats(self):
        """Return current statistics with enhanced data"""
        # Get top connections with serializable data
        top_connections = []
        for k, v in sorted(
            self.connections.items(),
            key=lambda x: x[1]['count'],
            reverse=True
        )[:15]:
            conn_data = {
                'connection': k,
                'count': v['count'],
                'bytes': v['bytes'],
                'last_seen': v['last_seen'],
                'protocol': v['protocol'],
                'ports': list(v['ports'])[:10],  # Limit to first 10 ports
                'port_count': len(v['ports'])
            }
            top_connections.append(conn_data)
        
        # Get top ports
        top_ports = sorted(
            [{'port': k, 'count': v, 'service': self.well_known_ports.get(k, 'Unknown')} 
             for k, v in self.port_stats.items()],
            key=lambda x: x['count'],
            reverse=True
        )[:10]
        
        return {
            'stats': self.stats,
            'recent_packets': self.packets[-30:],
            'top_connections': top_connections,
            'top_ports': top_ports,
            'packet_rate': self.packet_rate,
            'suspicious_patterns': self.suspicious_patterns[-10:],
            'is_running': self.running
        }
    
    def reset_stats(self):
        """Reset all statistics"""
        self.packets = []
        self.stats = {
            'total_packets': 0,
            'tcp': 0,
            'udp': 0,
            'icmp': 0,
            'other': 0,
            'total_bytes': 0
        }
        self.connections.clear()
        self.port_stats.clear()
        self.packet_rate = []
        self.suspicious_patterns = []