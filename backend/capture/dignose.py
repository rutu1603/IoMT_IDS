# save as diagnose.py in backend folder
import pyshark, asyncio, time

loop = asyncio.new_event_loop()
asyncio.set_event_loop(loop)

print("Testing loopback MQTT capture...")
print("Start bp_monitor.py NOW in another window\n")

cap = pyshark.LiveCapture(
    interface=r"\Device\NPF_Loopback",
    display_filter="tcp.port == 1883"
)

start = time.time()
count = 0
for pkt in cap.sniff_continuously():
    count += 1
    try:
        print(f"MQTT Packet {count}: {pkt.ip.src} → {pkt.ip.dst} | {pkt.length} bytes")
    except:
        print(f"MQTT Packet {count}: {pkt.length} bytes")
    if time.time() - start > 15:
        break

cap.close()
print(f"\nTotal: {count} packets in 15 seconds")