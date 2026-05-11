# Enhanced SIEM Security Monitoring Tool 🛡️

A comprehensive Security Information and Event Management (SIEM) tool with real-time monitoring, multi-system support, and advanced security features.

## ✨ Features

### 🔍 **Real-time Monitoring**
- **System Event Logs** - Monitor Windows security events
- **Browser Control** - Allow/deny browser launches with Telegram integration
- **Network Monitoring** - Track suspicious network connections
- **File Integrity** - Monitor critical system files for changes
- **User Activity** - Track user login/logout events

### 🖥️ **Multi-System Support**
- Monitor multiple computers from a central dashboard
- System health metrics and status tracking
- Centralized event history across all systems

### 🎛️ **Application Control**
- Strict access control for applications
- Real-time process monitoring
- Automatic termination of denied applications
- Application access history tracking

### 📊 **Advanced Analytics**
- Real-time performance charts
- Alert distribution analysis
- Enhanced system statistics
- Custom alert rules engine

### 🔧 **Security Features**
- **File Integrity Monitoring** - SHA-256 hash verification
- **Network Connection Analysis** - Detect suspicious ports
- **User Session Tracking** - Monitor active sessions
- **Custom Alert Rules** - Create custom security rules
- **Backup & Restore** - System configuration backup

### 🎨 **Modern UI**
- **Dark Mode Toggle** - Switch between light and dark themes
- **Mobile Responsive** - Works on all devices
- **Real-time Updates** - Live data refresh
- **Motion Graphics** - Smooth animations and transitions

## 🚀 Quick Start

### 1. Install Dependencies
```bash
pip install -r requirements.txt
```

### 2. Create Admin User
```bash
python create_admin.py
```

### 3. Run the Application
```bash
python app.py
```

### 4. Access Dashboard
- **Local:** http://127.0.0.1:5000
- **Network:** http://[your-ip]:5000
- **Login:** admin / admin

## 📋 Dashboard Tabs

### 🏠 **Dashboard**
- Real-time system statistics
- Performance charts
- Recent alerts
- Export functionality

### 🖥️ **Systems**
- Add/remove monitored systems
- System health overview
- Multi-system management

### 🌐 **Network**
- Active network connections
- Suspicious connection detection
- Network statistics

### 🛡️ **Security**
- File integrity monitoring
- Security event tracking
- Critical file change alerts

### 👥 **Users**
- User activity monitoring
- Session tracking
- Login/logout events

### ⚙️ **Rules**
- Custom alert rules
- Rule evaluation
- Security policy management

### 💾 **Backup**
- System configuration backup
- Restore functionality
- Backup history

### 🖥️ **App Control**
- Application access control
- Process monitoring
- Access history

## 🔧 Configuration

### Telegram Integration
Edit `chrome_alert.py` to configure:
- `BOT_TOKEN` - Your Telegram bot token
- `CHAT_ID` - Your chat ID for alerts

### Watched Applications
Add applications to monitor in the Settings tab or edit `monitor.py`:
```python
WATCHED_APPS = {
    "chrome.exe": "🌐 Chrome",
    "msedge.exe": "🧭 Edge",
    "firefox.exe": "🦊 Firefox"
}
```

### Alert Rules
Create custom alert rules in the Rules tab:
- High CPU usage alerts
- Memory usage monitoring
- Network connection rules
- File change detection

## 📊 Monitoring Capabilities

### System Events
- Failed login attempts (Event ID 4625)
- Privilege escalation (Event ID 4674)
- System integrity violations (Event ID 5038)
- Audit policy changes (Event ID 4719)

### Network Security
- Suspicious port detection (SSH, Telnet, RDP, VNC)
- Process-to-connection mapping
- Real-time connection monitoring

### File Integrity
- Critical system file monitoring
- SHA-256 hash verification
- Change detection and alerting

### User Activity
- Login/logout event tracking
- Session management
- User behavior analysis

## 🛡️ Security Features

### Application Control
- **Allow/Deny** - Control application execution
- **Process Termination** - Automatically close denied apps
- **Access History** - Track application usage
- **Real-time Monitoring** - Instant detection

### Network Protection
- **Connection Analysis** - Monitor all network activity
- **Suspicious Port Detection** - Alert on dangerous ports
- **Process Mapping** - Identify which processes make connections

### File Protection
- **Critical File Monitoring** - Watch important system files
- **Hash Verification** - Detect unauthorized changes
- **Change Alerts** - Immediate notification of modifications

## 📈 Analytics & Reporting

### Real-time Charts
- CPU and memory usage trends
- Alert distribution analysis
- System performance metrics

### Export Capabilities
- CSV export of event history
- System configuration backup
- Alert log export

### Custom Rules
- Create custom security rules
- Set threshold-based alerts
- Configure automated responses

## 🔄 Backup & Recovery

### System Backup
- Configuration backup
- Alert rules backup
- System settings backup

### Restore Functionality
- One-click restore
- Backup history
- Configuration rollback

## 🎨 UI Features

### Dark Mode
- Toggle between light and dark themes
- Persistent theme preference
- Eye-friendly interface

### Mobile Responsive
- Works on all screen sizes
- Touch-friendly interface
- Optimized for mobile devices

### Real-time Updates
- Live data refresh
- Smooth animations
- Instant alert notifications

## 🚨 Alert Types

### Security Alerts
- **Critical** - File integrity violations, system changes
- **High** - Suspicious network connections, privilege escalation
- **Medium** - Failed logins, policy changes
- **Low** - User activity, system events
- **Info** - Normal operations, status updates

### Browser Alerts
- **Pending** - Browser launch detected, awaiting decision
- **Allowed** - Browser access granted
- **Denied** - Browser access blocked, process terminated

## 📱 Mobile Support

The dashboard is fully responsive and works on:
- 📱 Smartphones
- 📱 Tablets
- 💻 Laptops
- 🖥️ Desktop computers

## 🔧 Advanced Configuration

### Custom Alert Rules
```python
# Example: High CPU usage alert
add_alert_rule("High CPU Usage", "high_cpu", "Send alert when CPU > 80%")
```

### Network Monitoring
```python
# Suspicious ports to monitor
SUSPICIOUS_PORTS = [22, 23, 3389, 5900]  # SSH, Telnet, RDP, VNC
```

### File Integrity
```python
# Critical files to monitor
CRITICAL_FILES = [
    r"C:\Windows\System32\drivers\etc\hosts",
    r"C:\Windows\System32\config\SAM",
    r"C:\Windows\System32\config\SYSTEM"
]
```

## 🆘 Troubleshooting

### Common Issues

1. **Login Issues**
   - Run `python create_admin.py` to create admin user
   - Check database file permissions

2. **Monitoring Not Working**
   - Ensure Windows Event Log service is running
   - Check administrator privileges
   - Verify psutil installation

3. **Network Access**
   - Check firewall settings
   - Verify IP address configuration
   - Ensure port 5000 is accessible

### Log Files
- Application logs: Check console output
- Database: `siem_events.db`
- Event history: Available in dashboard

## 🤝 Contributing

Feel free to contribute to this project by:
- Reporting bugs
- Suggesting new features
- Improving documentation
- Adding new monitoring capabilities

## 📄 License

This project is open source and available under the MIT License.

---

**🔒 Secure • 🚀 Fast • 🎨 Beautiful • 📊 Powerful**

Your comprehensive SIEM solution for Windows security monitoring! 🛡️ 