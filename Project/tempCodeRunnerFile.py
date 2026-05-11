import psutil
import time
import requests

# Telegram Bot details
bot_token = '8084367519:AAHqp61-fPIk7IcFRkv5cWvtXnBZGZjLBbc'
chat_id = '1180151743'

alert_sent = False

print("Monitoring for Chrome.exe...")  # Only plain text

while True:
    chrome_running = False

    for proc in psutil.process_iter(['pid', 'name']):
        try:
            pname = proc.info['name']
            if pname:
                print(f"Found process: {pname}")
                if 'chrome' in pname.lower():
                    chrome_running = True
                    print("Chrome detected!")
                    break
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue

    if chrome_running and not alert_sent:
        message = "⚠️ Chrome has been opened!"
        url = f"https://api.telegram.org/bot{bot_token}/sendMessage?chat_id={chat_id}&text={message}"
        try:
            response = requests.get(url)
            print("Telegram alert sent. Status:", response.status_code)
        except Exception as e:
            print("Failed to send Telegram message:", e)
        alert_sent = True

    if not chrome_running:
        alert_sent = False

    time.sleep(3)
