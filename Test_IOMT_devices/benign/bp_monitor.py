
import paho.mqtt.client as mqtt
import time, json, random

BROKER   = "localhost"    # 127.0.0.1 — loopback
PORT     = 1883           # standard MQTT port
TOPIC    = "iomt/vitals/bloodpressure"
DEVICE_ID = "BP_Monitor_Ward3_Bed7"

# NEW — version 2 syntax
client = mqtt.Client(
    mqtt.CallbackAPIVersion.VERSION2,
    client_id=DEVICE_ID
)
client.connect(BROKER, PORT, keepalive=60)
client.loop_start()

print(f"[{DEVICE_ID}] Started. Sending readings every 2 seconds.")

while True:
    reading = {
        "device_id" : DEVICE_ID,
        "systolic"  : random.randint(110, 130),   # normal range
        "diastolic" : random.randint(70,  90),
        "pulse"     : random.randint(60,  100),
        "unit"      : "mmHg",
        "timestamp" : time.strftime("%H:%M:%S")
    }
    payload = json.dumps(reading)
    client.publish(TOPIC, payload, qos=1)
    print(f"  Sent: {reading['systolic']}/{reading['diastolic']} mmHg")
    time.sleep(2)