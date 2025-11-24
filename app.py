from flask import Flask, render_template, jsonify, request
from analyzer import NetworkAnalyzer
import psutil

app = Flask(__name__)
analyzer = NetworkAnalyzer()

@app.route('/')
def index():
    """Serve the main page"""
    return render_template('index.html')

@app.route('/api/interfaces')
def get_interfaces():
    """Get list of network interfaces"""
    try:
        interfaces = psutil.net_if_addrs()
        interface_list = list(interfaces.keys())
        return jsonify({'interfaces': interface_list})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/start', methods=['POST'])
def start_capture():
    """Start packet capture"""
    try:
        data = request.json
        interface = data.get('interface', None)
        
        if analyzer.start_capture(interface):
            return jsonify({'status': 'started', 'message': 'Capture started successfully'})
        else:
            return jsonify({'status': 'error', 'message': 'Capture already running'}), 400
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/stop', methods=['POST'])
def stop_capture():
    """Stop packet capture"""
    try:
        analyzer.stop_capture()
        return jsonify({'status': 'stopped', 'message': 'Capture stopped'})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/stats')
def get_stats():
    """Get current statistics"""
    try:
        stats = analyzer.get_stats()
        return jsonify(stats)
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/reset', methods=['POST'])
def reset_stats():
    """Reset statistics"""
    try:
        analyzer.reset_stats()
        return jsonify({'status': 'reset', 'message': 'Statistics reset'})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/ports')
def get_port_stats():
    """Get port statistics"""
    try:
        stats = analyzer.get_stats()
        return jsonify({'ports': stats.get('top_ports', [])})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

if __name__ == '__main__':
    print("="*50)
    print("Network Analyzer Starting...")
    print("="*50)
    print("\nIMPORTANT:")
    print("- Windows: Make sure Npcap is installed")
    print("- Linux/Mac: Run with 'sudo python app.py'")
    print("\nAccess the analyzer at: http://localhost:5000")
    print("="*50)
    
    # Run Flask app
    app.run(debug=True, host='0.0.0.0', port=5000, threaded=True)