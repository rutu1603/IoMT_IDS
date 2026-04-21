import pyshark

INTERFACE="\\Device\\NPF_{6185A873-91AC-4C89-B1B1-38D4C3C7FB7B}"
# change the interface name accordingly

print("[+] Starting live capture...")
capture = pyshark.LiveCapture(interface=INTERFACE)

for packet in capture.sniff_continuously(packet_count=5):
    print(packet)
