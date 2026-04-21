
import pyshark

LOOPBACK = r"\\Device\\NPF_Loopback', '\\Device\\NPF_{27179B3A-A365-41D0-96AE-28F93757A774}"   # paste your exact loopback name here

capture = pyshark.LiveCapture(
    interface=LOOPBACK,
    display_filter="tcp.port == 1883"   # filter only MQTT traffic (port 1883)
)

print("Capturing MQTT traffic on loopback. Start your sensors now...")
for packet in capture.sniff_continuously():
    print(f"Packet: {packet.ip.src} → {packet.ip.dst} | {packet.length} bytes")