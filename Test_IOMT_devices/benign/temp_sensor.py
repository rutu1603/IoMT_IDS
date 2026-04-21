import paho.mqtt.client as mqtt
import time, json, random

BROKER    = "127.0.0.1"
PORT      = 1883
TOPIC     = "iomt/vitals/temperature"
DEVICE_ID = "Temp_Patch_Patient_42"

client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=DEVICE_ID)
client.connect(BROKER, PORT, keepalive=60)
client.loop_start()

print(f"[{DEVICE_ID}] Running on 127.0.0.3 → broker at {BROKER}:1883")
print(f"[{DEVICE_ID}] Sending readings every 5 seconds\n")

try:
    while True:
        reading = {
            "device_id" : DEVICE_ID,
            "celsius"   : round(random.uniform(36.1, 37.2), 2),
            "location"  : "axillary",
        }
        client.publish(TOPIC, json.dumps(reading), qos=1)
        print(f"  [{DEVICE_ID}] Sent: {reading['celsius']}°C")
        time.sleep(5)
except KeyboardInterrupt:
    print(f"\n[{DEVICE_ID}] Stopped.")
    client.disconnect()