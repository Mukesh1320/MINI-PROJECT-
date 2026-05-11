import os
import psutil
import hashlib
import yara
import requests
import socket
import subprocess
import threading
import time
import json
import winreg
import win32api
import win32security
import win32evtlog
from datetime import datetime, timedelta
from collections import defaultdict, deque
import sqlite3
import hashlib
import base64
import re

class AntivirusMonitor:
    def __init__(self):
        self.suspicious_processes = set()
        self.malware_signatures = {
            'cmd_injection': [
                r'cmd\.exe.*\/c',
                r'powershell.*\-enc',
                r'wmic.*process.*call',
                r'rundll32.*javascript',
                r'regsvr32.*\/s.*\/n.*\/i',
                r'mshta.*javascript',
                r'certutil.*\-decode',
                r'bitsadmin.*\/transfer',
                r'certreq.*\-submit',
                r'reg.*add.*HKEY_CURRENT_USER'
            ],
            'network_anomaly': [
                r'outbound.*connection.*to.*suspicious.*ip',
                r'data.*exfiltration.*detected',
                r'unusual.*network.*traffic.*pattern',
                r'connection.*to.*known.*malware.*domain',
                r'large.*data.*transfer.*to.*external.*ip'
            ],
            'file_anomaly': [
                r'encrypted.*file.*creation',
                r'suspicious.*file.*extension',
                r'file.*with.*double.*extension',
                r'hidden.*file.*creation',
                r'file.*in.*temp.*with.*admin.*privileges'
            ]
        }
        
        self.known_malware_hashes = set()
        self.suspicious_ips = set()
        self.malware_domains = set()
        self.alert_history = deque(maxlen=1000)
        self.performance_metrics = defaultdict(list)
        self.network_connections = []
        self.active_threats = []
        
        # Initialize database
        self.init_database()
        
        # Load threat intelligence
        self.load_threat_intelligence()
        
    def init_database(self):
        """Initialize SQLite database for threat tracking"""
        conn = sqlite3.connect('antivirus.db')
        cursor = conn.cursor()
        
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS threats (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                threat_type TEXT,
                severity TEXT,
                description TEXT,
                process_name TEXT,
                file_path TEXT,
                ip_address TEXT,
                hash_value TEXT,
                status TEXT DEFAULT 'active'
            )
        ''')
        
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS malware_signatures (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                signature TEXT,
                threat_type TEXT,
                description TEXT,
                added_date TEXT
            )
        ''')
        
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS performance_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                cpu_percent REAL,
                memory_percent REAL,
                disk_usage REAL,
                network_connections INTEGER,
                active_processes INTEGER
            )
        ''')
        
        conn.commit()
        conn.close()
    
    def load_threat_intelligence(self):
        """Load known malware signatures and threat intelligence"""
        try:
            # Load from local file if exists
            if os.path.exists('threat_intelligence.json'):
                with open('threat_intelligence.json', 'r') as f:
                    data = json.load(f)
                    self.known_malware_hashes.update(data.get('malware_hashes', []))
                    self.suspicious_ips.update(data.get('suspicious_ips', []))
                    self.malware_domains.update(data.get('malware_domains', []))
        except Exception as e:
            print(f"Error loading threat intelligence: {e}")
    
    def scan_process_memory(self, pid):
        """Scan process memory for suspicious patterns"""
        try:
            process = psutil.Process(pid)
            memory_info = process.memory_info()
            
            # Check for suspicious memory patterns
            if memory_info.rss > 500 * 1024 * 1024:  # 500MB
                return {
                    'type': 'memory_anomaly',
                    'severity': 'medium',
                    'description': f'Process {process.name()} using excessive memory: {memory_info.rss / 1024 / 1024:.1f}MB'
                }
            
            return None
        except Exception as e:
            return None
    
    def scan_file_signature(self, file_path):
        """Scan file for malware signatures"""
        try:
            if not os.path.exists(file_path):
                return None
            
            # Calculate file hash
            with open(file_path, 'rb') as f:
                file_hash = hashlib.sha256(f.read()).hexdigest()
            
            # Check against known malware hashes
            if file_hash in self.known_malware_hashes:
                return {
                    'type': 'known_malware',
                    'severity': 'critical',
                    'description': f'Known malware detected: {os.path.basename(file_path)}',
                    'hash': file_hash,
                    'details': 'This file hash matches a known malware signature in our database',
                    'recommendation': 'Immediately quarantine and delete this file. Run a full system scan.',
                    'risk_level': 'Critical - Known Malware'
                }
            
            # Check file extension
            suspicious_extensions = ['.exe', '.dll', '.bat', '.cmd', '.ps1', '.vbs', '.js']
            file_ext = os.path.splitext(file_path)[1].lower()
            
            if file_ext in suspicious_extensions:
                # Check for suspicious strings in file
                try:
                    with open(file_path, 'rb') as f:
                        content = f.read(1024)  # Read first 1KB
                        content_str = content.decode('utf-8', errors='ignore')
                        
                        # Check for various malware indicators
                        malware_indicators = {
                            'encryption_keywords': ['encrypt', 'decrypt', 'aes', 'des', 'rc4', 'xor'],
                            'network_keywords': ['http', 'https', 'socket', 'connect', 'download'],
                            'system_keywords': ['registry', 'regedit', 'cmd', 'powershell', 'wmic'],
                            'malware_keywords': ['trojan', 'backdoor', 'keylogger', 'spyware', 'ransomware']
                        }
                        
                        for category, keywords in malware_indicators.items():
                            for keyword in keywords:
                                if keyword.lower() in content_str.lower():
                                    return {
                                        'type': 'suspicious_content',
                                        'severity': 'high',
                                        'description': f'Suspicious content found in {os.path.basename(file_path)}',
                                        'pattern': keyword,
                                        'details': f'File contains suspicious keyword: {keyword}',
                                        'recommendation': 'Investigate this file and consider quarantining it',
                                        'risk_level': f'High - Suspicious Content ({category})'
                                    }
                except:
                    pass
                
                # Check file location (suspicious locations)
                suspicious_locations = [
                    'temp', 'downloads', 'desktop', 'appdata', 'roaming',
                    'local', 'programdata', 'windows\\temp'
                ]
                
                file_path_lower = file_path.lower()
                for location in suspicious_locations:
                    if location in file_path_lower:
                        return {
                            'type': 'suspicious_location',
                            'severity': 'medium',
                            'description': f'Executable in suspicious location: {os.path.basename(file_path)}',
                            'details': f'File located in suspicious directory: {location}',
                            'recommendation': 'Review this file and its purpose',
                            'risk_level': 'Medium - Suspicious Location'
                        }
            
            return None
        except Exception as e:
            return None
    
    def monitor_network_connections(self):
        """Monitor network connections for suspicious activity"""
        try:
            connections = psutil.net_connections()
            suspicious_connections = []
            
            for conn in connections:
                if conn.status == 'ESTABLISHED':
                    # Check for connections to suspicious IPs
                    if conn.raddr and conn.raddr.ip in self.suspicious_ips:
                        suspicious_connections.append({
                            'type': 'suspicious_connection',
                            'severity': 'high',
                            'description': f'Connection to suspicious IP: {conn.raddr.ip}:{conn.raddr.port}',
                            'local_addr': f'{conn.laddr.ip}:{conn.laddr.port}',
                            'remote_addr': f'{conn.raddr.ip}:{conn.raddr.port}'
                        })
                    
                    # Check for unusual outbound connections
                    if conn.raddr and conn.raddr.port in [80, 443, 8080, 8443]:
                        # Get process info
                        try:
                            process = psutil.Process(conn.pid)
                            if process.name() in ['chrome.exe', 'firefox.exe', 'msedge.exe']:
                                # Check if it's an unusual connection pattern
                                if self.is_unusual_connection(conn):
                                    suspicious_connections.append({
                                        'type': 'unusual_connection',
                                        'severity': 'medium',
                                        'description': f'Unusual connection from {process.name()}',
                                        'remote_addr': f'{conn.raddr.ip}:{conn.raddr.port}'
                                    })
                        except:
                            pass
            
            return suspicious_connections
        except Exception as e:
            print(f"Network monitoring error: {e}")
            return []
    
    def is_unusual_connection(self, connection):
        """Check if connection pattern is unusual"""
        # Implement logic to detect unusual connection patterns
        # This could include checking against known good domains, time patterns, etc.
        return False
    
    def monitor_system_performance(self):
        """Monitor system performance for anomalies"""
        try:
            cpu_percent = psutil.cpu_percent(interval=1)
            memory = psutil.virtual_memory()
            disk = psutil.disk_usage('/')
            
            # Check for performance anomalies
            anomalies = []
            
            if cpu_percent > 90:
                anomalies.append({
                    'type': 'high_cpu_usage',
                    'severity': 'medium',
                    'description': f'High CPU usage: {cpu_percent:.1f}%'
                })
            
            if memory.percent > 90:
                anomalies.append({
                    'type': 'high_memory_usage',
                    'severity': 'medium',
                    'description': f'High memory usage: {memory.percent:.1f}%'
                })
            
            if disk.percent > 95:
                anomalies.append({
                    'type': 'low_disk_space',
                    'severity': 'medium',
                    'description': f'Low disk space: {disk.percent:.1f}% used'
                })
            
            # Log performance metrics
            self.log_performance_metrics(cpu_percent, memory.percent, disk.percent)
            
            return anomalies
        except Exception as e:
            print(f"Performance monitoring error: {e}")
            return []
    
    def log_performance_metrics(self, cpu, memory, disk):
        """Log performance metrics to database"""
        try:
            conn = sqlite3.connect('antivirus.db')
            cursor = conn.cursor()
            
            cursor.execute('''
                INSERT INTO performance_logs 
                (timestamp, cpu_percent, memory_percent, disk_usage, network_connections, active_processes)
                VALUES (?, ?, ?, ?, ?, ?)
            ''', (
                datetime.now().isoformat(),
                cpu,
                memory,
                disk,
                len(psutil.net_connections()),
                len(psutil.pids())
            ))
            
            conn.commit()
            conn.close()
        except Exception as e:
            print(f"Error logging performance metrics: {e}")
    
    def scan_running_processes(self):
        """Scan all running processes for suspicious activity"""
        try:
            suspicious_processes = []
            
            for proc in psutil.process_iter(['pid', 'name', 'exe']):
                try:
                    # Check process memory
                    memory_threat = self.scan_process_memory(proc.info['pid'])
                    if memory_threat:
                        suspicious_processes.append(memory_threat)
                    
                    # Check process executable
                    if proc.info['exe']:
                        file_threat = self.scan_file_signature(proc.info['exe'])
                        if file_threat:
                            suspicious_processes.append(file_threat)
                    
                    # Check for suspicious process names
                    process_name = proc.info['name'].lower()
                    suspicious_names = [
                        'cryptominer', 'miner', 'xmr', 'monero', 'bitcoin', 'eth', 'ethereum',
                        'keylogger', 'spyware', 'trojan', 'backdoor', 'rootkit', 'worm',
                        'ransomware', 'crypto', 'encrypt', 'decrypt', 'stealer', 'spy',
                        'rat', 'remote', 'access', 'tool', 'hack', 'exploit', 'payload'
                    ]
                    
                    for suspicious_name in suspicious_names:
                        if suspicious_name in process_name:
                            suspicious_processes.append({
                                'type': 'suspicious_process_name',
                                'severity': 'high',
                                'description': f'Suspicious process name detected: {proc.info["name"]}',
                                'process': proc.info['name'],
                                'pid': proc.info['pid'],
                                'details': f'Process name contains suspicious keyword: {suspicious_name}',
                                'recommendation': 'Investigate this process immediately and terminate if suspicious'
                            })
                            break
                    
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue
            
            return suspicious_processes
        except Exception as e:
            print(f"Process scanning error: {e}")
            return []
    
    def monitor_windows_events(self):
        """Monitor Windows Event Log for security events"""
        try:
            hand = win32evtlog.OpenEventLog("localhost", "Security")
            flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ
            events = win32evtlog.ReadEventLog(hand, flags, 0)
            
            security_threats = []
            
            # Define risky event IDs with explanations
            risky_events = {
                4625: {
                    'name': 'Failed Logon Attempt',
                    'severity': 'high',
                    'details': 'Multiple failed login attempts may indicate brute force attack',
                    'recommendation': 'Check for unauthorized access attempts and review account security'
                },
                4673: {
                    'name': 'Privileged Service Called',
                    'severity': 'critical',
                    'details': 'Sensitive system service accessed - potential privilege escalation',
                    'recommendation': 'Immediately investigate this activity and review system permissions'
                },
                4674: {
                    'name': 'Privilege Escalation Attempt',
                    'severity': 'critical',
                    'details': 'Attempt to gain elevated privileges detected',
                    'recommendation': 'Review system logs and check for unauthorized privilege changes'
                },
                4719: {
                    'name': 'Audit Policy Change',
                    'severity': 'high',
                    'details': 'System audit policy modified - may indicate tampering',
                    'recommendation': 'Verify audit policy changes are legitimate'
                },
                5038: {
                    'name': 'System Integrity Violation',
                    'severity': 'critical',
                    'details': 'System integrity compromised - potential malware activity',
                    'recommendation': 'Run full system scan and check for rootkits'
                },
                4656: {
                    'name': 'Access Request to Sensitive Object',
                    'severity': 'medium',
                    'details': 'Access attempt to sensitive system object',
                    'recommendation': 'Review access patterns and verify legitimacy'
                },
                4658: {
                    'name': 'Handle to Sensitive Object Closed',
                    'severity': 'medium',
                    'details': 'Sensitive object handle closed - may indicate data exfiltration',
                    'recommendation': 'Monitor for unusual data access patterns'
                },
                4690: {
                    'name': 'Attempt to Duplicate Handle',
                    'severity': 'high',
                    'details': 'Handle duplication attempt - potential privilege escalation',
                    'recommendation': 'Investigate process attempting handle duplication'
                },
                4624: {
                    'name': 'Successful Logon',
                    'severity': 'info',
                    'details': 'Successful login event - monitor for unusual patterns',
                    'recommendation': 'Verify login is from expected source'
                },
                4634: {
                    'name': 'Account Logoff',
                    'severity': 'info',
                    'details': 'User account logged off',
                    'recommendation': 'Monitor for unusual logout patterns'
                }
            }
            
            for event in events:
                if event.EventID in risky_events:
                    event_info = risky_events[event.EventID]
                    security_threats.append({
                        'type': 'security_event',
                        'severity': event_info['severity'],
                        'description': f'{event_info["name"]} (Event ID {event.EventID})',
                        'event_id': event.EventID,
                        'time': event.TimeGenerated.isoformat(),
                        'source': 'Windows Event Log',
                        'details': event_info['details'],
                        'recommendation': event_info['recommendation'],
                        'risk_level': f'{event_info["severity"].title()} - {event_info["name"]}'
                    })
            
            win32evtlog.CloseEventLog(hand)
            return security_threats
        except Exception as e:
            print(f"Windows event monitoring error: {e}")
            return []
    
    def control_firewall(self, action, rule_name, direction='in', protocol='any', port='any', ip='any'):
        """Control Windows Firewall rules"""
        try:
            if action == 'add':
                cmd = f'netsh advfirewall firewall add rule name="{rule_name}" dir={direction} action=block protocol={protocol}'
                if port != 'any':
                    cmd += f' localport={port}'
                if ip != 'any':
                    cmd += f' remoteip={ip}'
            elif action == 'delete':
                cmd = f'netsh advfirewall firewall delete rule name="{rule_name}"'
            elif action == 'enable':
                cmd = f'netsh advfirewall set allprofiles state on'
            elif action == 'disable':
                cmd = f'netsh advfirewall set allprofiles state off'
            
            result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
            return {
                'success': result.returncode == 0,
                'output': result.stdout,
                'error': result.stderr
            }
        except Exception as e:
            return {
                'success': False,
                'error': str(e)
            }
    
    def get_firewall_status(self):
        """Get current firewall status"""
        try:
            result = subprocess.run('netsh advfirewall show allprofiles', shell=True, capture_output=True, text=True)
            return {
                'success': result.returncode == 0,
                'output': result.stdout,
                'error': result.stderr
            }
        except Exception as e:
            return {
                'success': False,
                'error': str(e)
            }
    
    def quarantine_file(self, file_path):
        """Quarantine suspicious file"""
        try:
            quarantine_dir = os.path.join(os.getcwd(), 'quarantine')
            os.makedirs(quarantine_dir, exist_ok=True)
            
            filename = os.path.basename(file_path)
            quarantine_path = os.path.join(quarantine_dir, f"quarantined_{int(time.time())}_{filename}")
            
            # Move file to quarantine
            os.rename(file_path, quarantine_path)
            
            # Log quarantine action
            self.log_threat({
                'type': 'file_quarantined',
                'severity': 'medium',
                'description': f'File quarantined: {filename}',
                'file_path': file_path,
                'quarantine_path': quarantine_path
            })
            
            return {
                'success': True,
                'quarantine_path': quarantine_path
            }
        except Exception as e:
            return {
                'success': False,
                'error': str(e)
            }
    
    def log_threat(self, threat):
        """Log threat to database"""
        try:
            conn = sqlite3.connect('antivirus.db')
            cursor = conn.cursor()
            
            cursor.execute('''
                INSERT INTO threats 
                (timestamp, threat_type, severity, description, process_name, file_path, ip_address, hash_value)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                datetime.now().isoformat(),
                threat.get('type', 'unknown'),
                threat.get('severity', 'medium'),
                threat.get('description', ''),
                threat.get('process', ''),
                threat.get('file_path', ''),
                threat.get('ip_address', ''),
                threat.get('hash', '')
            ))
            
            conn.commit()
            conn.close()
            
            # Add to alert history
            self.alert_history.append(threat)
            
        except Exception as e:
            print(f"Error logging threat: {e}")
    
    def get_threat_summary(self):
        """Get summary of current threats"""
        try:
            conn = sqlite3.connect('antivirus.db')
            cursor = conn.cursor()
            
            cursor.execute('''
                SELECT threat_type, severity, COUNT(*) as count
                FROM threats 
                WHERE status = 'active'
                GROUP BY threat_type, severity
            ''')
            
            threats = cursor.fetchall()
            conn.close()
            
            return {
                'total_threats': len(self.alert_history),
                'active_threats': len([t for t in self.alert_history if t.get('status') != 'resolved']),
                'threat_breakdown': threats,
                'recent_alerts': list(self.alert_history)[-10:]  # Last 10 alerts
            }
        except Exception as e:
            print(f"Error getting threat summary: {e}")
            return {}
    
    def start_monitoring(self):
        """Start comprehensive security monitoring"""
        def monitor_loop():
            while True:
                try:
                    # Scan processes
                    process_threats = self.scan_running_processes()
                    for threat in process_threats:
                        self.log_threat(threat)
                    
                    # Monitor network
                    network_threats = self.monitor_network_connections()
                    for threat in network_threats:
                        self.log_threat(threat)
                    
                    # Monitor performance
                    performance_threats = self.monitor_system_performance()
                    for threat in performance_threats:
                        self.log_threat(threat)
                    
                    # Monitor Windows events
                    security_threats = self.monitor_windows_events()
                    for threat in security_threats:
                        self.log_threat(threat)
                    
                    time.sleep(30)  # Check every 30 seconds
                    
                except Exception as e:
                    print(f"Monitoring error: {e}")
                    time.sleep(60)
        
        # Start monitoring in background thread
        monitor_thread = threading.Thread(target=monitor_loop, daemon=True)
        monitor_thread.start()
        return monitor_thread

# Global instance
antivirus_monitor = AntivirusMonitor() 