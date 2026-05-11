import os
import time
import psutil
import ctypes
import logging
from datetime import datetime
from telegram import Bot, InlineKeyboardButton, InlineKeyboardMarkup, Update
from telegram.ext import Updater, CallbackQueryHandler, CallbackContext

# === Telegram Bot Config ===
BOT_TOKEN = '8084367519:AAHqp61-fPIk7IcFRkv5cWvtXnBZGZjLBbc'
CHAT_ID = 1180151743  # integer, not string!

bot = Bot(token=BOT_TOKEN)

# === Apps to Monitor ===
WATCHED_APPS = {
    "chrome.exe": "🌐 Chrome"
}

# === Hide Console Window ===
def hide_console():
    try:
        whnd = ctypes.windll.kernel32.GetConsoleWindow()
        if whnd:
            ctypes.windll.user32.ShowWindow(whnd, 0)
            ctypes.windll.kernel32.CloseHandle(whnd)
    except Exception as e:
        print("Hide console error:", e)

# === Handle Telegram Callback (Button Click) ===
def handle_callback(update: Update, context: CallbackContext):
    query = update.callback_query
    query.answer()
    action = query.data

    if action == "deny_chrome":
        query.edit_message_text("❌ Chrome access denied. Closing Chrome...")
        kill_process("chrome.exe")
    elif action == "allow_chrome":
        query.edit_message_text("✅ Chrome access granted.")

# === Kill Chrome Process ===
def kill_process(process_name):
    for proc in psutil.process_iter(['name']):
        try:
            if proc.info['name'] and proc.info['name'].lower() == process_name:
                proc.kill()
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

# === Monitor Loop ===
def monitor():
    active_apps = {}

    while True:
        try:
            current_procs = {p.info['name'].lower(): p.info['pid']
                             for p in psutil.process_iter(['name', 'pid']) if p.info['name']}

            for app, label in WATCHED_APPS.items():
                if app in current_procs and app not in active_apps:
                    active_apps[app] = {
                        "start_time": datetime.now(),
                        "pid": current_procs[app]
                    }

                    # Send message with buttons
                    keyboard = InlineKeyboardMarkup([
                        [InlineKeyboardButton("✅ Allow to Use", callback_data="allow_chrome"),
                         InlineKeyboardButton("❌ Deny Access", callback_data="deny_chrome")]
                    ])

                    bot.send_message(chat_id=CHAT_ID,
                                     text=f"🚨 {label} opened at {datetime.now().strftime('%H:%M:%S')}",
                                     reply_markup=keyboard)

            # Check for app close
            for app in list(active_apps.keys()):
                if app not in current_procs:
                    del active_apps[app]

            time.sleep(2)

        except Exception as e:
            print("Monitoring error:", e)
            time.sleep(5)

# === Main ===
def main():
    hide_console()

    # Start Telegram Bot Listener
    updater = Updater(token=BOT_TOKEN, use_context=True)
    dp = updater.dispatcher
    dp.add_handler(CallbackQueryHandler(handle_callback))
    updater.start_polling()

    # Start Monitoring
    monitor()

if __name__ == "__main__":
    main()
