import threading
import time
import psutil
import win32evtlog
from datetime import datetime
import sqlite3
import os
import uuid
import ctypes
import win32api
import win32security
import win32net
import win32netcon
import hashlib
import json
from collections import defaultdict, deque
import logging
from win10toast import ToastNotifier

WATCHED_APPS = {
    "chrome.exe": "🌐 Chrome",
    "firefox.exe": "🦊 Firefox"
}

DB_PATH = 'siem_events.db'
recent_alerts = deque(maxlen=100)
alerts_lock = threading.Lock()
seen_event_ids = set()
browser_actions = {}
app_access_state = {app: 'allowed' for app in WATCHED_APPS}
app_access_history = {app: [] for app in WATCHED_APPS}

# Multi-system monitoring
SYSTEMS = {
    'local': {
        'name': 'Local System',
        'hostname': os.environ.get('COMPUTERNAME', 'Unknown'),
        'ip': '127.0.0.1',
        'status': 'online',
        'last_seen': datetime.now(),
        'health': {}
    }
}

# === Windows Toast Notification Setup ===
toaster = ToastNotifier()

def send_windows_alert(title, message, duration=10):
    """Send a Windows toast notification"""
    try:
        toaster.show_toast(
            title,
            message,
            duration=duration,
            threaded=True
        )
    except Exception as e:
        print(f"Windows toast error: {e}")

# === Log File Setup ===
LOG_FILE = 'siem_events.log'
logging.basicConfig(filename=LOG_FILE, level=logging.INFO, format='%(asctime)s %(message)s')

def log_event(event, explanation=None):
    try:
        msg = f"EventID: {event.EventID}, Time: {event.TimeGenerated}, Info: {event.StringInserts[:5]}"
        if explanation:
            msg += f", Explanation: {explanation}"
        logging.info(msg)
    except Exception as e:
        print(f"Log event error: {e}")

# === Configurable Risky Event IDs ===
RISKY_EVENT_IDS = [4625, 4673, 4674, 4719, 5038, 4656, 4658, 4690, 4663]

def set_risky_event_ids(new_ids):
    global RISKY_EVENT_IDS
    RISKY_EVENT_IDS = new_ids

def get_risky_event_ids():
    return RISKY_EVENT_IDS

def add_system(system_id, name, ip):
    """Add a new system to monitor"""
    SYSTEMS[system_id] = {
        'name': name,
        'hostname': name,
        'ip': ip,
        'status': 'online',
        'last_seen': datetime.now(),
        'health': {}
    }

def remove_system(system_id):
    """Remove a system from monitoring"""
    if system_id in SYSTEMS and system_id != 'local':
        del SYSTEMS[system_id]

def get_systems():
    """Get all monitored systems"""
    return SYSTEMS

def update_system_health(system_id):
    """Update health metrics for a system"""
    if system_id == 'local':
        try:
            SYSTEMS[system_id]['health'] = {
                'cpu': psutil.cpu_percent(interval=0.5),
                'ram': psutil.virtual_memory().percent,
                'disk': psutil.disk_usage('/').percent,
                'uptime': time.time() - psutil.boot_time(),
                'processes': len(psutil.pids())
            }
            SYSTEMS[system_id]['last_seen'] = datetime.now()
            SYSTEMS[system_id]['status'] = 'online'
        except Exception as e:
            SYSTEMS[system_id]['status'] = 'error'
            SYSTEMS[system_id]['health'] = {'error': str(e)}
    else:
        # For remote systems, this would be updated via API calls
        SYSTEMS[system_id]['status'] = 'offline'

def get_system_health(system_id):
    """Get health metrics for a specific system"""
    if system_id in SYSTEMS:
        update_system_health(system_id)
        return SYSTEMS[system_id]
    return None

def get_all_systems_health():
    """Get health metrics for all systems"""
    for system_id in SYSTEMS:
        update_system_health(system_id)
    return SYSTEMS

# --- Persistent Event History ---
def init_db():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute('''CREATE TABLE IF NOT EXISTS events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        system_id TEXT,
        type TEXT,
        explanation TEXT,
        label TEXT,
        time TEXT,
        info TEXT
    )''')
    conn.commit()
    conn.close()

def save_event(event, system_id='local'):
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute('''INSERT INTO events (system_id, type, explanation, label, time, info) VALUES (?, ?, ?, ?, ?, ?)''',
              (system_id, event.get('type'), event.get('explanation'), event.get('label'), event.get('time'), event.get('info')))
    conn.commit()
    conn.close()

def get_event_history(system_id=None):
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    if system_id:
        c.execute('SELECT system_id, type, explanation, label, time, info FROM events WHERE system_id = ? ORDER BY id DESC LIMIT 500', (system_id,))
    else:
        c.execute('SELECT system_id, type, explanation, label, time, info FROM events ORDER BY id DESC LIMIT 500')
    rows = c.fetchall()
    conn.close()
    history = []
    for row in rows:
        history.append({
            'system_id': row[0],
            'type': row[1],
            'explanation': row[2],
            'label': row[3],
            'time': row[4],
            'info': row[5]
        })
    return history

# --- System Stats ---
def get_system_stats(system_id='local'):
    if system_id == 'local':
        return {
            'cpu': psutil.cpu_percent(interval=0.5),
            'ram': psutil.virtual_memory().percent,
            'disk': psutil.disk_usage('/').percent
        }
    else:
        system = get_system_health(system_id)
        if system and 'health' in system:
            return system['health']
        return {'cpu': 0, 'ram': 0, 'disk': 0}

# --- Watched Apps Management ---
def add_watched_app(app_name):
    if app_name and app_name not in WATCHED_APPS:
        WATCHED_APPS[app_name] = app_name
        app_access_state[app_name] = 'allowed'

def remove_watched_app(app_name):
    if app_name in WATCHED_APPS:
        del WATCHED_APPS[app_name]
        if app_name in app_access_state:
            del app_access_state[app_name]

def get_watched_apps():
    return WATCHED_APPS

def get_app_access_state():
    return app_access_state

def set_app_access_state(app, state):
    if app in app_access_state:
        app_access_state[app] = state
        # Log the action
        if app not in app_access_history:
            app_access_history[app] = []
        app_access_history[app].append({'action': state, 'time': datetime.now().strftime('%Y-%m-%d %H:%M:%S')})

# --- Monitoring Functions ---
def monitor_system_logs():
    try:
        hand = win32evtlog.OpenEventLog("localhost", "Security")
        flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ
        events = win32evtlog.ReadEventLog(hand, flags, 0)

        for event in events:
            # Skip events that have already been processed
            if event.RecordNumber in seen_event_ids:
                continue

            explanation = ""
            alert = False

            # Handle risky event IDs
            if event.EventID in RISKY_EVENT_IDS:
                explanation = f"Risky Event ID Detected ({event.EventID})"
                alert = True

            # Send alert if event is risky
            if alert:
                seen_event_ids.add(event.RecordNumber)
                
                # Send Telegram alert (existing)
                msg = f"⚠️ Event ID: {event.EventID}\n{explanation}\n🕒 Time: {event.TimeGenerated}\n📝 Info: {event.StringInserts[:5]}"
                bot.send_message(chat_id=CHAT_ID, text=msg)
                
                # Send Windows toast notification
                toast_title = "🚨 SIEM Security Alert"
                toast_message = f"Risky Event ID {event.EventID} detected!\n{explanation}\nTime: {event.TimeGenerated}"
                send_windows_alert(toast_title, toast_message)
                
                # Log the risky event
                log_event(event, explanation)
                break
            else:
                # Log all events (for audit)
                log_event(event)

        win32evtlog.CloseEventLog(hand)
    except Exception as e:
        print("Event log error:", e)

def monitor_browsers():
    while True:
        try:
            procs = {p.info['name'].lower(): p.info['pid'] for p in psutil.process_iter(['name', 'pid']) if p.info['name']}
            for app, label in WATCHED_APPS.items():
                # If denied, kill the app if running and skip alert
                if app_access_state.get(app) == 'denied':
                    if app in procs:
                        psutil.Process(procs[app]).terminate()
                    continue
                if app in procs and not browser_actions.get(app):
                    msg = {
                        'type': 'browser',
                        'explanation': '',
                        'label': label,
                        'time': datetime.now().strftime('%H:%M:%S'),
                        'info': '',
                        'status': 'pending',
                        'app': app
                    }
                    with alerts_lock:
                        recent_alerts.append(msg)
                        if len(recent_alerts) > 100:
                            recent_alerts.pop(0)
                    browser_actions[app] = 'pending'
                    save_event(msg)
            time.sleep(1)
        except Exception as e:
            with alerts_lock:
                recent_alerts.append({'type': 'error', 'explanation': 'Browser monitoring error', 'label': '', 'time': str(datetime.now()), 'info': str(e)})
            time.sleep(5)

def start_background_monitors():
    if not os.path.exists(DB_PATH):
        init_db()
    
    # Start all monitoring threads
    threading.Thread(target=monitor_system_logs, daemon=True).start()
    threading.Thread(target=monitor_browsers, daemon=True).start()
    threading.Thread(target=monitor_network_connections, daemon=True).start()
    threading.Thread(target=monitor_file_integrity, daemon=True).start()
    threading.Thread(target=monitor_user_activity, daemon=True).start()
    threading.Thread(target=evaluate_alert_rules, daemon=True).start()

def get_recent_alerts():
    with alerts_lock:
        return list(recent_alerts)

def handle_browser_action(app, action):
    if app in browser_actions and browser_actions[app] == 'pending':
        if action == 'deny':
            set_app_access_state(app, 'denied')
            for proc in psutil.process_iter(['pid', 'name']):
                if proc.info['name'] and proc.info['name'].lower() == app:
                    psutil.Process(proc.info['pid']).terminate()
            browser_actions[app] = 'denied'
            msg = {'type': 'browser', 'explanation': '', 'label': WATCHED_APPS.get(app), 'time': datetime.now().strftime('%H:%M:%S'), 'info': '', 'status': 'denied', 'app': app}
            with alerts_lock:
                recent_alerts.append(msg)
            save_event(msg)
            return {'result': 'denied'}
        elif action == 'allow':
            set_app_access_state(app, 'allowed')
            browser_actions[app] = 'allowed'
            msg = {'type': 'browser', 'explanation': '', 'label': WATCHED_APPS.get(app), 'time': datetime.now().strftime('%H:%M:%S'), 'info': '', 'status': 'allowed', 'app': app}
            with alerts_lock:
                recent_alerts.append(msg)
            save_event(msg)
            return {'result': 'allowed'}
    return {'result': 'ignored'}

def get_app_process_info():
    procs = {p.info['name'].lower(): p.info['pid'] for p in psutil.process_iter(['name', 'pid']) if p.info['name']}
    info = {}
    for app in WATCHED_APPS:
        info[app] = {
            'running': app in procs,
            'pid': procs.get(app)
        }
    return info

def get_app_access_history(app):
    return app_access_history.get(app, [])

# === Database Setup ===
def init_database():
    conn = sqlite3.connect('siem_events.db')
    cursor = conn.cursor()
    
    # Create tables for new features
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS network_connections (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            process_name TEXT,
            local_address TEXT,
            remote_address TEXT,
            status TEXT
        )
    ''')
    
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS file_integrity (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            file_path TEXT,
            action TEXT,
            old_hash TEXT,
            new_hash TEXT
        )
    ''')
    
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS user_activity (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            username TEXT,
            action TEXT,
            session_id TEXT
        )
    ''')
    
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS alert_rules (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT,
            condition TEXT,
            action TEXT,
            enabled INTEGER DEFAULT 1
        )
    ''')
    
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS system_backups (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            backup_type TEXT,
            data TEXT
        )
    ''')
    
    conn.commit()
    conn.close()

# === Global Variables ===
system_stats = {}
event_history = []
watched_apps = ["chrome.exe", "msedge.exe", "firefox.exe"]
app_process_info = {}
systems = {}
system_health = {}
alert_rules = []
file_hashes = {}
network_connections = []
user_sessions = {}

# === Network Monitoring ===
def monitor_network_connections():
    """Monitor active network connections"""
    try:
        connections = psutil.net_connections()
        suspicious_connections = []
        
        for conn in connections:
            if conn.status == 'ESTABLISHED' and conn.raddr and hasattr(conn.laddr, 'ip') and hasattr(conn.raddr, 'ip'):
                process = psutil.Process(conn.pid) if conn.pid else None
                process_name = process.name() if process else "Unknown"
                
                # Check for suspicious connections
                if conn.raddr.port in [22, 23, 3389, 5900]:  # SSH, Telnet, RDP, VNC
                    suspicious_connections.append({
                        'process': process_name,
                        'local': f"{conn.laddr.ip}:{conn.laddr.port}",
                        'remote': f"{conn.raddr.ip}:{conn.raddr.port}",
                        'type': 'Suspicious Port'
                    })
                
                # Store connection info
                network_connections.append({
                    'timestamp': datetime.now().isoformat(),
                    'process': process_name,
                    'local': f"{conn.laddr.ip}:{conn.laddr.port}",
                    'remote': f"{conn.raddr.ip}:{conn.raddr.port}",
                    'status': conn.status
                })
        
        if suspicious_connections:
            alert = {
                'type': 'network',
                'severity': 'high',
                'message': f"🚨 Suspicious Network Connections Detected",
                'details': suspicious_connections,
                'timestamp': datetime.now().isoformat()
            }
            recent_alerts.append(alert)
            
    except Exception as e:
        print(f"Network monitoring error: {e}")

# === File Integrity Monitoring ===
def calculate_file_hash(file_path):
    """Calculate SHA-256 hash of a file"""
    try:
        with open(file_path, 'rb') as f:
            return hashlib.sha256(f.read()).hexdigest()
    except:
        return None

def monitor_file_integrity():
    """Monitor important system files for changes"""
    critical_files = [
        r"C:\Windows\System32\drivers\etc\hosts",
        r"C:\Windows\System32\config\SAM",
        r"C:\Windows\System32\config\SYSTEM",
        r"C:\Windows\System32\config\SECURITY"
    ]
    
    try:
        for file_path in critical_files:
            if os.path.exists(file_path):
                current_hash = calculate_file_hash(file_path)
                if current_hash:
                    if file_path not in file_hashes:
                        file_hashes[file_path] = current_hash
                    elif file_hashes[file_path] != current_hash:
                        # File has changed!
                        alert = {
                            'type': 'file_integrity',
                            'severity': 'critical',
                            'message': f"🛡️ Critical File Modified: {os.path.basename(file_path)}",
                            'details': {
                                'file': file_path,
                                'old_hash': file_hashes[file_path][:8],
                                'new_hash': current_hash[:8]
                            },
                            'timestamp': datetime.now().isoformat()
                        }
                        recent_alerts.append(alert)
                        file_hashes[file_path] = current_hash
                        
    except Exception as e:
        print(f"File integrity monitoring error: {e}")

# === User Activity Tracking ===
def monitor_user_activity():
    """Monitor user login/logout events"""
    try:
        hand = win32evtlog.OpenEventLog("localhost", "Security")
        flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ
        events = win32evtlog.ReadEventLog(hand, flags, 0)
        
        for event in events:
            if event.EventID == 4624:  # Successful logon
                username = event.StringInserts[5] if len(event.StringInserts) > 5 else "Unknown"
                session_id = event.StringInserts[3] if len(event.StringInserts) > 3 else "Unknown"
                
                user_sessions[session_id] = {
                    'username': username,
                    'login_time': event.TimeGenerated,
                    'active': True
                }
                
                alert = {
                    'type': 'user_activity',
                    'severity': 'info',
                    'message': f"👤 User Login: {username}",
                    'details': {
                        'session_id': session_id,
                        'login_time': str(event.TimeGenerated)
                    },
                    'timestamp': datetime.now().isoformat()
                }
                recent_alerts.append(alert)
                
            elif event.EventID == 4634:  # Logoff
                session_id = event.StringInserts[3] if len(event.StringInserts) > 3 else "Unknown"
                if session_id in user_sessions:
                    username = user_sessions[session_id]['username']
                    user_sessions[session_id]['active'] = False
                    
                    alert = {
                        'type': 'user_activity',
                        'severity': 'info',
                        'message': f"👤 User Logout: {username}",
                        'details': {
                            'session_id': session_id,
                            'logout_time': str(event.TimeGenerated)
                        },
                        'timestamp': datetime.now().isoformat()
                    }
                    recent_alerts.append(alert)
        
        win32evtlog.CloseEventLog(hand)
        
    except Exception as e:
        print(f"User activity monitoring error: {e}")

# === Alert Rules Engine ===
def add_alert_rule(name, condition, action):
    """Add a custom alert rule"""
    alert_rules.append({
        'name': name,
        'condition': condition,
        'action': action,
        'enabled': True
    })

def evaluate_alert_rules():
    """Evaluate custom alert rules"""
    try:
        for rule in alert_rules:
            if not rule['enabled']:
                continue
                
            # Simple rule evaluation (can be extended)
            if rule['condition'] == 'high_cpu' and psutil.cpu_percent() > 80:
                alert = {
                    'type': 'rule_triggered',
                    'severity': 'warning',
                    'message': f"⚠️ Alert Rule Triggered: {rule['name']}",
                    'details': {
                        'rule': rule['name'],
                        'condition': rule['condition'],
                        'action': rule['action']
                    },
                    'timestamp': datetime.now().isoformat()
                }
                recent_alerts.append(alert)
                
    except Exception as e:
        print(f"Alert rules evaluation error: {e}")

# === Backup & Restore ===
def create_system_backup():
    """Create a backup of system configuration"""
    try:
        backup_data = {
            'watched_apps': watched_apps,
            'app_access_state': app_access_state,
            'systems': systems,
            'alert_rules': alert_rules,
            'timestamp': datetime.now().isoformat()
        }
        
        conn = sqlite3.connect('siem_events.db')
        cursor = conn.cursor()
        cursor.execute('''
            INSERT INTO system_backups (timestamp, backup_type, data)
            VALUES (?, ?, ?)
        ''', (datetime.now().isoformat(), 'configuration', json.dumps(backup_data)))
        conn.commit()
        conn.close()
        
        return True
    except Exception as e:
        print(f"Backup error: {e}")
        return False

def restore_system_backup(backup_id):
    """Restore system configuration from backup"""
    try:
        conn = sqlite3.connect('siem_events.db')
        cursor = conn.cursor()
        cursor.execute('SELECT data FROM system_backups WHERE id = ?', (backup_id,))
        result = cursor.fetchone()
        conn.close()
        
        if result:
            backup_data = json.loads(result[0])
            global watched_apps, app_access_state, systems, alert_rules
            
            watched_apps = backup_data.get('watched_apps', watched_apps)
            app_access_state = backup_data.get('app_access_state', app_access_state)
            systems = backup_data.get('systems', systems)
            alert_rules = backup_data.get('alert_rules', alert_rules)
            
            return True
        return False
    except Exception as e:
        print(f"Restore error: {e}")
        return False

# === Enhanced System Stats ===
def get_enhanced_system_stats(system_id='local'):
    """Get enhanced system statistics"""
    try:
        # Network stats
        net_io = psutil.net_io_counters()
        
        # Disk stats
        disk_usage = psutil.disk_usage('/')
        disk_io = psutil.disk_io_counters()
        
        # Memory detailed stats
        memory = psutil.virtual_memory()
        swap = psutil.swap_memory()
        
        # Process stats
        processes = len(psutil.pids())
        
        # Temperature (if available)
        try:
            temps = psutil.sensors_temperatures()
            if temps.get('coretemp') and len(temps['coretemp']) > 0:
                cpu_temp = temps['coretemp'][0].current
            else:
                cpu_temp = None
        except:
            cpu_temp = None
        
        return {
            'cpu_percent': psutil.cpu_percent(interval=1),
            'memory_percent': memory.percent,
            'memory_used': memory.used,
            'memory_total': memory.total,
            'swap_percent': swap.percent,
            'disk_percent': disk_usage.percent,
            'disk_used': disk_usage.used,
            'disk_total': disk_usage.total,
            'network_bytes_sent': net_io.bytes_sent,
            'network_bytes_recv': net_io.bytes_recv,
            'disk_read_bytes': disk_io.read_bytes if disk_io else 0,
            'disk_write_bytes': disk_io.write_bytes if disk_io else 0,
            'processes': processes,
            'cpu_temp': cpu_temp,
            'network_connections': len(network_connections),
            'active_users': len([s for s in user_sessions.values() if s['active']]),
            'timestamp': datetime.now().isoformat()
        }
    except Exception as e:
        print(f"Enhanced stats error: {e}")
        return {}

# === Initialize Database ===
init_database()

# === Add Default Alert Rules ===
add_alert_rule("High CPU Usage", "high_cpu", "Send alert when CPU > 80%")
add_alert_rule("High Memory Usage", "high_memory", "Send alert when memory > 90%")

# === Log File Reading/Search for Dashboard ===
def read_log_file(lines=100):
    try:
        with open(LOG_FILE, 'r', encoding='utf-8') as f:
            return ''.join(f.readlines()[-lines:])
    except Exception as e:
        return f"Log read error: {e}"

def search_log_file(keyword):
    try:
        with open(LOG_FILE, 'r', encoding='utf-8') as f:
            return [line for line in f if keyword in line]
    except Exception as e:
        return [f"Log search error: {e}"] 