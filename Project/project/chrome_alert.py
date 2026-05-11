import os
import time
import psutil
import ctypes
import win32evtlog
from datetime import datetime
from telegram import Bot, InlineKeyboardButton, InlineKeyboardMarkup, Update
from telegram.ext import Updater, CallbackContext, CallbackQueryHandler

# === Telegram Config ===
BOT_TOKEN = '8084367519:AAHqp61-fPIk7IcFRkv5cWvtXnBZGZjLBbc'
CHAT_ID = '1180151743'
bot = Bot(token=BOT_TOKEN)

# === Watched Apps ===
WATCHED_APPS = {
    "chrome.exe": "🌐 Chrome",
    "msedge.exe": "🧭 Edge",
    "firefox.exe": "🦊 Firefox"
}

# === Hide Console ===
def hide_console():
    try:
        whnd = ctypes.windll.kernel32.GetConsoleWindow()
        if whnd:
            ctypes.windll.user32.ShowWindow(whnd, 0)
            ctypes.windll.kernel32.CloseHandle(whnd)
    except Exception as e:
        print("Console hide error:", e)

# === Kill Process ===
def kill_process(name):
    for proc in psutil.process_iter(['pid', 'name']):
        if proc.info['name'] and proc.info['name'].lower() == name:
            psutil.Process(proc.info['pid']).terminate()

# === Callback for Allow/Deny ===
def button_callback(update: Update, context: CallbackContext):
    query = update.callback_query
    query.answer()
    data = query.data

    if data.startswith("deny_"):
        app = data.split("_")[1]
        kill_process(app)
        query.edit_message_text(text=f"❌ {WATCHED_APPS.get(app)} was denied and closed.")
    elif data.startswith("allow_"):
        app = data.split("_")[1]
        query.edit_message_text(text=f"✅ {WATCHED_APPS.get(app)} usage allowed.")

# === Cache to avoid duplicate alerts ===
seen_event_ids = set()

# === Monitor System for Risky Event Logs ===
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
            if event.EventID == 4625:  # Failed logon
                explanation = "🚨 Failed Logon Attempt"
                alert = True
            elif event.EventID == 4673:  # Privileged service
                explanation = "⚠️ Privileged Service Called"
                alert = True
            elif event.EventID == 4674:  # Privilege escalation
                explanation = "⚠️ Privilege Escalation Attempt"
                alert = True
            elif event.EventID == 4719:  # Audit policy change
                explanation = "🔧 Audit Policy Changed"
                alert = True
            elif event.EventID == 5038:  # System integrity violation
                explanation = "🛑 System Integrity Violation"
                alert = True
            elif event.EventID == 4656:  # Access request to sensitive object
                explanation = "🔍 Access Request to Sensitive Object"
                alert = True
            elif event.EventID == 4658:  # Handle to sensitive object closed
                explanation = "📤 Handle to Sensitive Object Closed"
                alert = True
            elif event.EventID == 4690:  # Attempt to duplicate handle
                explanation = "🔐 Attempt to Duplicate Handle Detected"
                alert = True

            # Send alert if event is risky
            if alert:
                seen_event_ids.add(event.RecordNumber)
                msg = f"⚠️ Event ID: {event.EventID}\n{explanation}\n🕒 Time: {event.TimeGenerated}\n📝 Info: {event.StringInserts[:5]}"
                bot.send_message(chat_id=CHAT_ID, text=msg)
                break

        win32evtlog.CloseEventLog(hand)
    except Exception as e:
        print("Event log error:", e)

# === Admin File Access Monitor ===
def check_admin_file_access():
    try:
        hand = win32evtlog.OpenEventLog("localhost", "Security")
        flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ
        events = win32evtlog.ReadEventLog(hand, flags, 0)

        for event in events:
            # Skip events that have already been processed
            if event.RecordNumber in seen_event_ids:
                continue

            if event.EventID == 4663:  # File access attempt
                msg = event.StringInserts
                if msg and any("C:\\AdminFiles" in m for m in msg):
                    user = msg[1]
                    file_path = next((m for m in msg if "C:\\AdminFiles" in m), "Unknown file")
                    seen_event_ids.add(event.RecordNumber)
                    bot.send_message(chat_id=CHAT_ID, text=(
                        f"🔐 *Unauthorized File Access Alert!*\n"
                        f"👤 User: {user}\n📂 File: {file_path}\n🕒 Time: {event.TimeGenerated}\nEvent ID: {event.EventID}"
                    ), parse_mode='Markdown')
                    break

        win32evtlog.CloseEventLog(hand)
    except Exception as e:
        print("File access error:", e)

# === Generate and Send Log File Every 2 Minutes ===
def generate_and_send_log():
    try:
        # Get system logs for the last 2 minutes
        risky_logs = monitor_system_logs()

        # Log file creation
        timestamp = datetime.now().strftime('%Y%m%d%H%M%S')
        log_file_name = f"system_log_{timestamp}.txt"
        
        with open(log_file_name, "w", encoding="utf-8") as f:
            f.write(f"System Log Report - {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write("="*50 + "\n")
            if risky_logs:
                f.write("\n".join(risky_logs))
            else:
                f.write("No risky or negative events detected in the last 2 minutes.")
        
        # Send to Telegram
        bot.send_document(chat_id=CHAT_ID, document=open(log_file_name, 'rb'))
        
        # Delete log after sending
        os.remove(log_file_name)

    except Exception as e:
        print("Log sending error:", e)

# === Real-time Browser Monitoring ===
def monitor_browsers():
    active_apps = {}

    while True:
        try:
            procs = {p.info['name'].lower(): p.info['pid'] for p in psutil.process_iter(['name', 'pid']) if p.info['name']}

            for app, label in WATCHED_APPS.items():
                if app in procs:
                    # Ask for permission each time an app is opened
                    keyboard = InlineKeyboardMarkup([ 
                        [InlineKeyboardButton("✅ Allow", callback_data=f"allow_{app}"),
                         InlineKeyboardButton("❌ Deny", callback_data=f"deny_{app}")] 
                    ])

                    bot.send_message(chat_id=CHAT_ID,
                                     text=f"🚨 {label} launched at {datetime.now().strftime('%H:%M:%S')}",
                                     reply_markup=keyboard)

            time.sleep(1)  # Sleep for 1 second and check again

        except Exception as e:
            print("Browser monitoring error:", e)
            time.sleep(5)

# === Main Monitor ===
def monitor():
    import threading
    # Start real-time browser monitoring in a separate thread
    threading.Thread(target=monitor_browsers, daemon=True).start()

    while True:
        try:
            check_admin_file_access()

            # Send log file every 2 minutes
            generate_and_send_log()

            time.sleep(120)  # Wait for 2 minutes

        except Exception as e:
            print("Monitor error:", e)
            time.sleep(5)

# === Entry Point ===
if __name__ == '__main__':
    hide_console()

    updater = Updater(token=BOT_TOKEN, use_context=True)
    dispatcher = updater.dispatcher
    dispatcher.add_handler(CallbackQueryHandler(button_callback))
    updater.start_polling()

    monitor()
