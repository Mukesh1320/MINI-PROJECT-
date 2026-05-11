from flask import Flask, render_template, jsonify, request, redirect, url_for, flash, send_file
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, login_user, login_required, logout_user, UserMixin, current_user
from flask_mail import Mail, Message
import threading
import io
import csv
import sqlite3
import datetime
from monitor import start_background_monitors, get_recent_alerts, handle_browser_action, get_system_stats, get_event_history, add_watched_app, remove_watched_app, get_watched_apps, get_app_access_state, set_app_access_state, get_app_process_info, get_app_access_history, get_systems, add_system, remove_system, get_system_health, get_all_systems_health, monitor_network_connections, monitor_file_integrity, monitor_user_activity, evaluate_alert_rules, create_system_backup, restore_system_backup, get_enhanced_system_stats, add_alert_rule, read_log_file, search_log_file, get_risky_event_ids, set_risky_event_ids
from antivirus_monitor import antivirus_monitor

app = Flask(__name__)
app.config['SECRET_KEY'] = 'your_secret_key'
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///siem.db'
app.config['MAIL_SERVER'] = 'smtp.example.com'
app.config['MAIL_PORT'] = 587
app.config['MAIL_USE_TLS'] = True
app.config['MAIL_USERNAME'] = 'your_email@example.com'
app.config['MAIL_PASSWORD'] = 'your_email_password'

db = SQLAlchemy(app)
login_manager = LoginManager(app)
mail = Mail(app)

class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password = db.Column(db.String(120), nullable=False)
    role = db.Column(db.String(20), default='user')  # 'admin' or 'user'
    email = db.Column(db.String(120), unique=True, nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.datetime.utcnow)
    last_login = db.Column(db.DateTime, nullable=True)
    is_active = db.Column(db.Boolean, default=True)

class UserSystem(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    system_id = db.Column(db.String(100), nullable=False)
    system_name = db.Column(db.String(100), nullable=False)
    assigned_at = db.Column(db.DateTime, default=datetime.datetime.utcnow)
    is_active = db.Column(db.Boolean, default=True)

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        print(f"Login attempt: {username} / {password}")
        user = User.query.filter_by(username=username, password=password, is_active=True).first()
        print(f"User found: {user}")
        if user:
            user.last_login = datetime.datetime.utcnow()
            db.session.commit()
            login_user(user)
            flash(f'Welcome back, {user.username}!')
            return redirect(url_for('dashboard'))
        else:
            flash('Invalid credentials or account disabled')
    return render_template('login.html')

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        email = request.form.get('email', '')
        
        # Check if user already exists
        if User.query.filter_by(username=username).first():
            flash('Username already exists')
            return render_template('register.html')
        
        if User.query.filter_by(email=email).first():
            flash('Email already registered')
            return render_template('register.html')
        
        # Create new user (default role is 'user')
        new_user = User(username=username, password=password, email=email, role='user')
        db.session.add(new_user)
        db.session.commit()
        
        flash('Registration successful! Please login.')
        return redirect(url_for('login'))
    
    return render_template('register.html')

@app.route('/admin/users')
@login_required
def admin_users():
    """Admin panel to manage users"""
    if current_user.role != 'admin':
        flash('Access denied. Admin privileges required.')
        return redirect(url_for('dashboard'))
    
    users = User.query.all()
    return render_template('admin_users.html', users=users)

@app.route('/admin/create_user', methods=['POST'])
@login_required
def create_user():
    """Create new user (admin only)"""
    if current_user.role != 'admin':
        return jsonify({'result': 'error', 'message': 'Admin privileges required'})
    
    data = request.json
    username = data.get('username')
    password = data.get('password')
    email = data.get('email', '')
    role = data.get('role', 'user')
    
    if User.query.filter_by(username=username).first():
        return jsonify({'result': 'error', 'message': 'Username already exists'})
    
    new_user = User(username=username, password=password, email=email, role=role)
    db.session.add(new_user)
    db.session.commit()
    
    return jsonify({'result': 'ok', 'message': 'User created successfully'})

@app.route('/admin/delete_user', methods=['POST'])
@login_required
def delete_user():
    """Delete user (admin only)"""
    if current_user.role != 'admin':
        return jsonify({'result': 'error', 'message': 'Admin privileges required'})
    
    data = request.json
    user_id = data.get('user_id')
    
    user = User.query.get(user_id)
    if user and user.id != current_user.id:  # Prevent self-deletion
        db.session.delete(user)
        db.session.commit()
        return jsonify({'result': 'ok', 'message': 'User deleted successfully'})
    
    return jsonify({'result': 'error', 'message': 'User not found or cannot delete self'})

@app.route('/admin/assign_system', methods=['POST'])
@login_required
def assign_system():
    """Assign system to user (admin only)"""
    if current_user.role != 'admin':
        return jsonify({'result': 'error', 'message': 'Admin privileges required'})
    
    data = request.json
    user_id = data.get('user_id')
    system_id = data.get('system_id')
    system_name = data.get('system_name')
    
    # Check if assignment already exists
    existing = UserSystem.query.filter_by(user_id=user_id, system_id=system_id).first()
    if existing:
        return jsonify({'result': 'error', 'message': 'System already assigned to this user'})
    
    assignment = UserSystem(user_id=user_id, system_id=system_id, system_name=system_name)
    db.session.add(assignment)
    db.session.commit()
    
    return jsonify({'result': 'ok', 'message': 'System assigned successfully'})

@app.route('/admin/unassign_system', methods=['POST'])
@login_required
def unassign_system():
    """Unassign system from user (admin only)"""
    if current_user.role != 'admin':
        return jsonify({'result': 'error', 'message': 'Admin privileges required'})
    
    data = request.json
    user_id = data.get('user_id')
    system_id = data.get('system_id')
    
    assignment = UserSystem.query.filter_by(user_id=user_id, system_id=system_id).first()
    if assignment:
        db.session.delete(assignment)
        db.session.commit()
        return jsonify({'result': 'ok', 'message': 'System unassigned successfully'})
    
    return jsonify({'result': 'error', 'message': 'Assignment not found'})

@app.route('/user/systems')
@login_required
def user_systems():
    """Get systems assigned to current user"""
    if current_user.role == 'admin':
        # Admin can see all systems
        return jsonify(get_systems())
    else:
        # User can only see assigned systems
        assignments = UserSystem.query.filter_by(user_id=current_user.id, is_active=True).all()
        user_systems = []
        for assignment in assignments:
            system_health = get_system_health(assignment.system_id)
            user_systems.append({
                'system_id': assignment.system_id,
                'name': assignment.system_name,
                'health': system_health
            })
        return jsonify(user_systems)

@app.route('/logout')
@login_required
def logout():
    logout_user()
    return redirect(url_for('login'))

@app.route('/')
@login_required
def dashboard():
    return render_template('siem_dashboard.html', user=current_user)

@app.route('/antivirus')
@login_required
def antivirus_dashboard():
    return render_template('antivirus_dashboard.html', user=current_user)

@app.route('/alerts')
@login_required
def alerts():
    return jsonify(get_recent_alerts())

@app.route('/systems')
@login_required
def systems():
    return jsonify(get_systems())

@app.route('/add_system', methods=['POST'])
@login_required
def add_system_route():
    data = request.json
    system_id = data.get('system_id')
    name = data.get('name')
    ip = data.get('ip')
    if system_id and name and ip:
        add_system(system_id, name, ip)
        return jsonify({'result': 'ok'})
    return jsonify({'result': 'error', 'message': 'Missing required fields'})

@app.route('/remove_system', methods=['POST'])
@login_required
def remove_system_route():
    data = request.json
    system_id = data.get('system_id')
    if system_id:
        remove_system(system_id)
        return jsonify({'result': 'ok'})
    return jsonify({'result': 'error', 'message': 'Missing system_id'})

@app.route('/system_health/<system_id>')
@login_required
def system_health(system_id):
    return jsonify(get_system_health(system_id))

@app.route('/all_systems_health')
@login_required
def all_systems_health():
    return jsonify(get_all_systems_health())

@app.route('/stats')
@login_required
def stats():
    system_id = request.args.get('system_id', 'local')
    return jsonify(get_system_stats(system_id))

@app.route('/enhanced_stats')
@login_required
def enhanced_stats():
    system_id = request.args.get('system_id', 'local')
    return jsonify(get_enhanced_system_stats(system_id))

@app.route('/event_history')
@login_required
def event_history():
    system_id = request.args.get('system_id')
    return jsonify(get_event_history(system_id))

@app.route('/browser_action', methods=['POST'])
@login_required
def browser_action():
    data = request.json
    app_name = data.get('app')
    action = data.get('action')
    return jsonify(handle_browser_action(app_name, action))

@app.route('/export_csv')
@login_required
def export_csv():
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(['Type', 'Event', 'Time', 'Info'])
    for alert in get_event_history():
        writer.writerow([alert.get('type'), alert.get('explanation', alert.get('label', '')), alert.get('time'), alert.get('info', '')])
    output.seek(0)
    return send_file(io.BytesIO(output.read().encode()), mimetype='text/csv', as_attachment=True, download_name='event_history.csv')

@app.route('/settings', methods=['GET', 'POST'])
@login_required
def settings():
    if request.method == 'POST':
        if 'add_app' in request.form:
            add_watched_app(request.form['add_app'])
        if 'remove_app' in request.form:
            remove_watched_app(request.form['remove_app'])
        flash('Settings updated!')
    return render_template('settings.html', watched_apps=get_watched_apps())

@app.route('/app_control_state')
@login_required
def app_control_state():
    return jsonify(get_app_access_state())

@app.route('/set_app_access', methods=['POST'])
@login_required
def set_app_access():
    data = request.json
    app = data.get('app')
    state = data.get('state')
    set_app_access_state(app, state)
    return jsonify({'result': 'ok'})

@app.route('/app_process_info')
@login_required
def app_process_info():
    return jsonify(get_app_process_info())

@app.route('/app_access_history/<app>')
@login_required
def app_access_history(app):
    return jsonify(get_app_access_history(app))

# === New Enhanced Routes ===

@app.route('/network_connections')
@login_required
def network_connections():
    """Get current network connections"""
    monitor_network_connections()
    from monitor import network_connections
    return jsonify({'connections': network_connections})

@app.route('/file_integrity')
@login_required
def file_integrity():
    """Check file integrity"""
    monitor_file_integrity()
    return jsonify({'status': 'checked'})

@app.route('/user_activity')
@login_required
def user_activity():
    """Get user activity data"""
    monitor_user_activity()
    from monitor import user_sessions
    return jsonify({'sessions': user_sessions})

@app.route('/alert_rules')
@login_required
def alert_rules():
    """Get alert rules"""
    from monitor import alert_rules
    return jsonify({'rules': alert_rules})

@app.route('/add_alert_rule', methods=['POST'])
@login_required
def add_alert_rule_route():
    """Add a new alert rule"""
    data = request.json
    name = data.get('name')
    condition = data.get('condition')
    action = data.get('action')
    
    if name and condition and action:
        add_alert_rule(name, condition, action)
        return jsonify({'result': 'ok'})
    return jsonify({'result': 'error', 'message': 'Missing required fields'})

@app.route('/evaluate_rules')
@login_required
def evaluate_rules():
    """Evaluate alert rules"""
    evaluate_alert_rules()
    return jsonify({'result': 'ok'})

@app.route('/create_backup', methods=['POST'])
@login_required
def create_backup_route():
    """Create system backup"""
    success = create_system_backup()
    return jsonify({'result': 'ok' if success else 'error'})

@app.route('/restore_backup', methods=['POST'])
@login_required
def restore_backup_route():
    """Restore system from backup"""
    data = request.json
    backup_id = data.get('backup_id')
    if backup_id:
        success = restore_system_backup(backup_id)
        return jsonify({'result': 'ok' if success else 'error'})
    return jsonify({'result': 'error', 'message': 'Missing backup_id'})

@app.route('/backups')
@login_required
def list_backups():
    """List available backups"""
    import sqlite3
    conn = sqlite3.connect('siem_events.db')
    cursor = conn.cursor()
    cursor.execute('SELECT id, timestamp, backup_type FROM system_backups ORDER BY timestamp DESC')
    backups = [{'id': row[0], 'timestamp': row[1], 'type': row[2]} for row in cursor.fetchall()]
    conn.close()
    return jsonify({'backups': backups})

@app.route('/logs')
@login_required
def logs():
    lines = int(request.args.get('lines', 100))
    log_content = read_log_file(lines)
    return jsonify({'log': log_content})

@app.route('/search_logs')
@login_required
def search_logs():
    keyword = request.args.get('keyword', '')
    results = search_log_file(keyword)
    return jsonify({'results': results})

@app.route('/risky_event_ids', methods=['GET', 'POST'])
@login_required
def risky_event_ids():
    if request.method == 'POST':
        data = request.json
        ids = data.get('ids', [])
        set_risky_event_ids(ids)
        return jsonify({'result': 'ok'})
    else:
        return jsonify({'ids': get_risky_event_ids()})

# === Antivirus Monitoring Routes ===

@app.route('/antivirus/status')
@login_required
def antivirus_status():
    """Get antivirus monitoring status"""
    return jsonify(antivirus_monitor.get_threat_summary())

@app.route('/antivirus/scan')
@login_required
def antivirus_scan():
    """Perform full system scan"""
    try:
        # Scan processes
        process_threats = antivirus_monitor.scan_running_processes()
        # Scan network
        network_threats = antivirus_monitor.monitor_network_connections()
        # Monitor performance
        performance_threats = antivirus_monitor.monitor_system_performance()
        # Monitor Windows events
        security_threats = antivirus_monitor.monitor_windows_events()
        
        all_threats = process_threats + network_threats + performance_threats + security_threats
        
        return jsonify({
            'result': 'ok',
            'threats_found': len(all_threats),
            'threats': all_threats
        })
    except Exception as e:
        return jsonify({'result': 'error', 'message': str(e)})

@app.route('/antivirus/quarantine', methods=['POST'])
@login_required
def quarantine_file_route():
    """Quarantine suspicious file"""
    data = request.json
    file_path = data.get('file_path')
    if file_path:
        result = antivirus_monitor.quarantine_file(file_path)
        return jsonify(result)
    return jsonify({'result': 'error', 'message': 'Missing file_path'})

@app.route('/antivirus/firewall/status')
@login_required
def firewall_status():
    """Get firewall status"""
    return jsonify(antivirus_monitor.get_firewall_status())

@app.route('/antivirus/firewall/control', methods=['POST'])
@login_required
def firewall_control():
    """Control firewall rules"""
    data = request.json
    action = data.get('action')
    rule_name = data.get('rule_name', '')
    direction = data.get('direction', 'in')
    protocol = data.get('protocol', 'any')
    port = data.get('port', 'any')
    ip = data.get('ip', 'any')
    
    result = antivirus_monitor.control_firewall(action, rule_name, direction, protocol, port, ip)
    return jsonify(result)

@app.route('/antivirus/performance')
@login_required
def antivirus_performance():
    """Get system performance metrics"""
    try:
        conn = sqlite3.connect('antivirus.db')
        cursor = conn.cursor()
        cursor.execute('''
            SELECT timestamp, cpu_percent, memory_percent, disk_usage, network_connections, active_processes
            FROM performance_logs 
            ORDER BY timestamp DESC 
            LIMIT 50
        ''')
        metrics = cursor.fetchall()
        conn.close()
        
        return jsonify({
            'metrics': [
                {
                    'timestamp': row[0],
                    'cpu_percent': row[1],
                    'memory_percent': row[2],
                    'disk_usage': row[3],
                    'network_connections': row[4],
                    'active_processes': row[5]
                }
                for row in metrics
            ]
        })
    except Exception as e:
        return jsonify({'error': str(e)})

@app.route('/antivirus/threats')
@login_required
def antivirus_threats():
    """Get all threats"""
    try:
        conn = sqlite3.connect('antivirus.db')
        cursor = conn.cursor()
        cursor.execute('''
            SELECT timestamp, threat_type, severity, description, process_name, file_path, ip_address, hash_value, status
            FROM threats 
            ORDER BY timestamp DESC 
            LIMIT 100
        ''')
        threats = cursor.fetchall()
        conn.close()
        
        return jsonify({
            'threats': [
                {
                    'timestamp': row[0],
                    'threat_type': row[1],
                    'severity': row[2],
                    'description': row[3],
                    'process_name': row[4],
                    'file_path': row[5],
                    'ip_address': row[6],
                    'hash_value': row[7],
                    'status': row[8]
                }
                for row in threats
            ]
        })
    except Exception as e:
        return jsonify({'error': str(e)})

@app.route('/antivirus/start_monitoring')
@login_required
def start_antivirus_monitoring():
    """Start antivirus monitoring"""
    try:
        antivirus_monitor.start_monitoring()
        return jsonify({'result': 'ok', 'message': 'Antivirus monitoring started'})
    except Exception as e:
        return jsonify({'result': 'error', 'message': str(e)})

if __name__ == '__main__':
    with app.app_context():
        db.create_all()
    start_background_monitors()
    # Start antivirus monitoring
    antivirus_monitor.start_monitoring()
    app.run(debug=True, host='0.0.0.0', port=5000) 