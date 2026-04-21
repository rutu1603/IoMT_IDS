import paho.mqtt.client as mqtt
import time, json, random

BROKER    = "127.0.0.1"
PORT      = 1883
TOPIC     = "iomt/vitals/ecg"
DEVICE_ID = "ECG_Monitor_ICU_01"

client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=DEVICE_ID)
client.connect(BROKER, PORT, keepalive=60)
client.loop_start()

print(f"[{DEVICE_ID}] Running on 127.0.0.2 → broker at {BROKER}:1883")
print(f"[{DEVICE_ID}] Sending readings every 1 second\n")

try:
    while True:
        reading = {
            "device_id" : DEVICE_ID,
            "bpm"       : random.randint(62, 98),
            "rhythm"    : "normal_sinus",
            "leads"     : "II",
        }
        client.publish(TOPIC, json.dumps(reading), qos=1)
        print(f"  [{DEVICE_ID}] Sent: {reading['bpm']} bpm")
        time.sleep(1)
except KeyboardInterrupt:
    print(f"\n[{DEVICE_ID}] Stopped.")
    client.disconnect()