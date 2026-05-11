import win32evtlog
import time
import threading
import telebot
import psutil
import os
from datetime import datetime

# === Telegram Bot Config ===
BOT_TOKEN = "8084367519:AAHqp61-fPIk7IcFRkv5cWvtXnBZGZjLBbc".strip()  # Ensure no extra spaces
CHAT_ID = "1180151743"

# Debugging: Print the bot token to check its validity
print("Bot token:", BOT_TOKEN)  # This will show you the actual token

# Validate the token format before proceeding
if not BOT_TOKEN or ':' not in BOT_TOKEN:
    raise ValueError("Invalid Bot Token! Ensure the token format is correct.")

try:
    bot = telebot.TeleBot(BOT_TOKEN)
except Exception as e:
    print(f"Error initializing bot: {e}")
    exit(1)

# === Security Event IDs ===
SECURITY_EVENT_IDS = [
    4625,  # Failed logon
    4720,  # User account created
    4723,  # Password change attempt
    4724,  # Password reset
    4725,  # User account disabled
    4726,  # User account deleted
    4732,  # User added to privileged group
    4767,  # Account unlocked
    4771,  # Kerberos pre-authentication failed
    1102   # Audit log cleared
]

# === Log File Path ===
LOG_FILE = "security_alerts.log"
already_alerted = set()

# === Write alert to log file ===
def write_to_log(message):
    with open(LOG_FILE, "a", encoding="utf-8") as log:
        log.write(f"[{datetime.now()}] {message}\n")

# === Send alert via Telegram ===
def send_telegram_alert(event):
    try:
        msg = f"""🚨 *Security Alert* 🚨

*Event ID:* {event.EventID}
*Source:* {event.SourceName}
*Time:* {event.TimeGenerated}
*Computer:* {event.ComputerName}
"""
        bot.send_message(CHAT_ID, msg, parse_mode="Markdown")
        write_to_log(msg)
    except Exception as e:
        print("Telegram alert error:", e)

# === Monitor Windows Security Logs ===
def monitor_event_logs():
    server = 'localhost'
    log_type = 'Security'
    flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ

    print("🔍 Monitoring Event Logs...")

    while True:
        try:
            handle = win32evtlog.OpenEventLog(server, log_type)
            total_records = win32evtlog.GetNumberOfEventLogRecords(handle)  # This counts total logs (can be useful)
            events = win32evtlog.ReadEventLog(handle, flags, 0)  # Read logs

            for event in events:
                record_id = event.RecordNumber
                if event.EventID in SECURITY_EVENT_IDS and record_id not in already_alerted:
                    send_telegram_alert(event)
                    already_alerted.add(record_id)

            win32evtlog.CloseEventLog(handle)
            time.sleep(30)
        except Exception as e:
            print("Event log monitoring error:", e)

# === Detect Chrome in Real Time ===
def chrome_process_monitor():
    print("👀 Monitoring for Chrome activity...")

    chrome_alerted = False

    while True:
        chrome_running = any("chrome.exe" in p.name().lower() for p in psutil.process_iter())
        
        if chrome_running and not chrome_alerted:
            message = f"⚠️ *Google Chrome Launched!*\nTime: {datetime.now()}"
            bot.send_message(CHAT_ID, message, parse_mode="Markdown")
            write_to_log(message)
            chrome_alerted = True
        elif not chrome_running:
            chrome_alerted = False
        time.sleep(10)

# === Send Log File Every 5 Minutes ===
def send_log_file_periodically():
    print("📤 Will send log file every 5 mins...")

    while True:
        time.sleep(300)  # 5 minutes
        if os.path.exists(LOG_FILE) and os.path.getsize(LOG_FILE) > 0:
            try:
                with open(LOG_FILE, 'rb') as file:
                    bot.send_document(CHAT_ID, file)
            except Exception as e:
                print("Failed to send log file:", e)

# === Threaded Execution ===
threading.Thread(target=monitor_event_logs, daemon=True).start()
threading.Thread(target=chrome_process_monitor, daemon=True).start()
threading.Thread(target=send_log_file_periodically, daemon=True).start()

# === Keep script running ===
print("✅ SIEM system running...")

while True:
    time.sleep(1)
