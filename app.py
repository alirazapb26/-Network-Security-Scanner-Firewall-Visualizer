from flask import Flask, render_template, request, jsonify
from flask_cors import CORS
import nmap
import json
import socket
from datetime import datetime
import threading
import re

app = Flask(__name__)
CORS(app)

# Global storage for firewall rules
firewall_rules = []
scan_results = []

class FirewallRule:
    def __init__(self, rule_id, action, ip_address, port, protocol, priority):
        self.rule_id = rule_id
        self.action = action  # 'allow' or 'deny'
        self.ip_address = ip_address
        self.port = port
        self.protocol = protocol  # 'tcp', 'udp', 'any'
        self.priority = priority

    def matches(self, traffic_ip, traffic_port, traffic_protocol):
        """Check if this rule matches the given traffic"""
        # Check IP match (support wildcards)
        if self.ip_address != 'any' and self.ip_address != traffic_ip:
            if not self._ip_matches(self.ip_address, traffic_ip):
                return False
        
        # Check port match
        if self.port != 'any' and str(self.port) != str(traffic_port):
            return False
        
        # Check protocol match
        if self.protocol != 'any' and self.protocol.lower() != traffic_protocol.lower():
            return False
        
        return True
    
    def _ip_matches(self, rule_ip, traffic_ip):
        """Check if IP matches with wildcard support"""
        if rule_ip == 'any' or rule_ip == '*':
            return True
        # Support for subnet notation like 192.168.1.*
        rule_parts = rule_ip.split('.')
        traffic_parts = traffic_ip.split('.')
        
        if len(rule_parts) != len(traffic_parts):
            return False
        
        for r, t in zip(rule_parts, traffic_parts):
            if r != '*' and r != t:
                return False
        return True

    def to_dict(self):
        return {
            'id': self.rule_id,
            'action': self.action,
            'ip_address': self.ip_address,
            'port': self.port,
            'protocol': self.protocol,
            'priority': self.priority
        }

class NetworkScanner:
    def __init__(self):
        self.nm = nmap.PortScanner()
    
    def scan_target(self, target, scan_type='tcp', port_range='1-1000'):
        """
        Scan a target with specified parameters
        scan_type: 'tcp', 'syn', 'udp', 'full'
        """
        try:
            # Validate target
            if not self._validate_target(target):
                return {'error': 'Invalid target IP or hostname'}
            
            # Map scan types to nmap arguments
            scan_args = {
                'tcp': '-sT',      # TCP Connect scan
                'syn': '-sS',      # SYN scan (requires root)
                'udp': '-sU',      # UDP scan
                'full': '-sV -sC'  # Full scan with service/version detection
            }
            
            arguments = scan_args.get(scan_type, '-sT')
            
            # Add port range
            if port_range:
                arguments += f' -p {port_range}'
            
            # Perform scan
            self.nm.scan(target, arguments=arguments)
            
            results = []
            
            # Parse results
            for host in self.nm.all_hosts():
                for proto in self.nm[host].all_protocols():
                    ports = self.nm[host][proto].keys()
                    for port in ports:
                        port_info = self.nm[host][proto][port]
                        results.append({
                            'ip': host,
                            'port': port,
                            'protocol': proto,
                            'state': port_info['state'],
                            'service': port_info.get('name', 'unknown'),
                            'version': port_info.get('version', ''),
                            'product': port_info.get('product', '')
                        })
            
            return {
                'target': target,
                'scan_type': scan_type,
                'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                'results': results
            }
            
        except nmap.PortScannerError as e:
            return {'error': f'Nmap scan error: {str(e)}'}
        except Exception as e:
            return {'error': f'Scan failed: {str(e)}'}
    
    def _validate_target(self, target):
        """Validate IP address or hostname"""
        # Try to resolve hostname to IP
        try:
            socket.gethostbyname(target)
            return True
        except socket.error:
            return False

class FirewallSimulator:
    def __init__(self):
        self.rules = []
    
    def add_rule(self, rule):
        """Add a firewall rule"""
        self.rules.append(rule)
        # Sort by priority (lower number = higher priority)
        self.rules.sort(key=lambda x: x.priority)
    
    def remove_rule(self, rule_id):
        """Remove a firewall rule by ID"""
        self.rules = [r for r in self.rules if r.rule_id != rule_id]
    
    def check_traffic(self, ip_address, port, protocol):
        """Check if traffic is allowed based on rules"""
        # Check rules in priority order
        for rule in self.rules:
            if rule.matches(ip_address, port, protocol):
                return {
                    'allowed': rule.action == 'allow',
                    'rule_id': rule.rule_id,
                    'action': rule.action,
                    'matched_rule': rule.to_dict()
                }
        
        # Default action if no rules match: allow
        return {
            'allowed': True,
            'rule_id': None,
            'action': 'allow (default)',
            'matched_rule': None
        }
    
    def get_all_rules(self):
        """Get all firewall rules"""
        return [rule.to_dict() for rule in self.rules]
    
    def clear_rules(self):
        """Clear all firewall rules"""
        self.rules = []

# Initialize scanner and firewall
scanner = NetworkScanner()
firewall = FirewallSimulator()

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/api/scan', methods=['POST'])
def scan():
    """API endpoint to perform network scan"""
    data = request.json
    target = data.get('target')
    scan_type = data.get('scan_type', 'tcp')
    port_range = data.get('port_range', '1-1000')
    
    if not target:
        return jsonify({'error': 'No target specified'}), 400
    
    # Perform scan
    results = scanner.scan_target(target, scan_type, port_range)
    
    if 'error' in results:
        return jsonify(results), 500
    
    # Store results globally for firewall simulation
    global scan_results
    scan_results = results.get('results', [])
    
    return jsonify(results)

@app.route('/api/firewall/rules', methods=['GET', 'POST', 'DELETE'])
def manage_firewall_rules():
    """API endpoint to manage firewall rules"""
    if request.method == 'GET':
        # Get all rules
        return jsonify(firewall.get_all_rules())
    
    elif request.method == 'POST':
        # Add new rule
        data = request.json
        rule = FirewallRule(
            rule_id=len(firewall.rules) + 1,
            action=data.get('action'),
            ip_address=data.get('ip_address'),
            port=data.get('port'),
            protocol=data.get('protocol'),
            priority=data.get('priority', 100)
        )
        firewall.add_rule(rule)
        return jsonify({'message': 'Rule added successfully', 'rule': rule.to_dict()})
    
    elif request.method == 'DELETE':
        # Delete rule
        rule_id = request.json.get('rule_id')
        firewall.remove_rule(rule_id)
        return jsonify({'message': 'Rule deleted successfully'})

@app.route('/api/firewall/check', methods=['POST'])
def check_firewall():
    """Check if traffic is allowed by firewall rules"""
    data = request.json
    ip_address = data.get('ip_address')
    port = data.get('port')
    protocol = data.get('protocol')
    
    result = firewall.check_traffic(ip_address, port, protocol)
    return jsonify(result)

@app.route('/api/firewall/simulate', methods=['POST'])
def simulate_firewall():
    """Simulate firewall rules against scan results"""
    if not scan_results:
        return jsonify({'error': 'No scan results available. Run a scan first.'}), 400
    
    simulation_results = []
    
    for result in scan_results:
        traffic_check = firewall.check_traffic(
            result['ip'],
            result['port'],
            result['protocol']
        )
        
        simulation_results.append({
            'ip': result['ip'],
            'port': result['port'],
            'protocol': result['protocol'],
            'service': result['service'],
            'state': result['state'],
            'firewall_action': traffic_check['action'],
            'allowed': traffic_check['allowed'],
            'matched_rule': traffic_check['matched_rule']
        })
    
    # Count blocked vs allowed
    blocked_count = sum(1 for r in simulation_results if not r['allowed'])
    allowed_count = sum(1 for r in simulation_results if r['allowed'])
    
    return jsonify({
        'results': simulation_results,
        'summary': {
            'total': len(simulation_results),
            'blocked': blocked_count,
            'allowed': allowed_count
        }
    })

@app.route('/api/firewall/clear', methods=['POST'])
def clear_firewall_rules():
    """Clear all firewall rules"""
    firewall.clear_rules()
    return jsonify({'message': 'All firewall rules cleared'})

if __name__ == '__main__':
    print("=" * 60)
    print("Network Security Scanner & Firewall Visualizer")
    print("=" * 60)
    print("\nStarting Flask server on http://localhost:5000")
    print("\nIMPORTANT NOTES:")
    print("- Only scan networks you have permission to test")
    print("- Some scan types require administrator privileges")
    print("- For testing, use: 127.0.0.1 or scanme.nmap.org")
    print("=" * 60)
    
    app.run(debug=True, host='0.0.0.0', port=5000)
